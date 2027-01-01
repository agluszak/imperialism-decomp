pub(super) use super::retail::stub_picture;
use crate::RetailAssetsResource;
use bevy::ecs::change_detection::{DetectChanges, DetectChangesMut, Tick};
use bevy::ecs::component::Mutable;
use bevy::ecs::world::{EntityMut, EntityRef};
use bevy::input::ButtonState;
use bevy::input::keyboard::{Key, KeyCode, KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::prelude::{App, Children, Entity, Or, Query, Res, Resource, With, World};
use imperialism_formats::{LegacySaveV62, RetailAssets};
use imperialism_model::{
    BattleReports, CityOrders, CityPhase, CivilianUnitId, Credit, DiplomacyEligible,
    DiplomacyState, FleetRoster, GameSnapshot, Holdings, MajorNationId, MapMgr, MilitaryUnitId,
    MissionObjective, MissionRoster, NationCapacities, NationEntities, NationId, Ocean, OrderLimit,
    Owner, PendingActions, PendingWorkState, Production, ProvinceOwner, RetailCrtRng, RetailLcg,
    ShipId, SimulationRng, Stockpile, TaskForceId, TechnologyState, TileId, TradeCommodity,
    TradeLedger, TradeMarket, TransportAllocation, TransportNeeds, Treasury, TurnContinuation,
    TurnState, Workforce,
};
use imperialism_simulation::{
    CityOrderId, PlayerTradeOrder, SimulationPlugin, TransportRowStatus, TurnOptions, WorldAccess,
};
use std::sync::LazyLock;

/// The default preferences, with the player's land battles.
pub const OPTIONS: TurnOptions = TurnOptions {
    alerts: true,
    tactical_battles: true,
    music: true,
};

pub const BEGINNING_OF_GAME: &[u8] =
    include_bytes!("../../../../../fixtures/retail/beginning_of_game.imp");

// Decode the map and rosters once. Tests mutate their own copy and supply the
// runtime RNG streams, which the save file does not store.
static BEGINNING: LazyLock<(TileId, GameSnapshot)> = LazyLock::new(|| {
    let save = LegacySaveV62::parse(BEGINNING_OF_GAME).expect("valid beginning-of-game fixture");
    (
        save.map_view_origin(),
        save.game_state_parts(beginning_context()).unwrap(),
    )
});

pub fn beginning_context() -> SimulationRng {
    SimulationRng {
        crt_rand: RetailCrtRng::from_state(1),
        map_generation: RetailLcg::from_state(0),
        zone_status: RetailLcg::from_state(0),
    }
}

pub fn beginning_of_game() -> GameSnapshot {
    beginning_of_game_with(beginning_context())
}

pub fn beginning_map_view_origin() -> TileId {
    BEGINNING.0
}

pub fn beginning_of_game_parts() -> GameSnapshot {
    beginning_of_game_parts_with(beginning_context())
}

pub fn beginning_of_game_with(rng: SimulationRng) -> GameSnapshot {
    beginning_of_game_parts_with(rng).with_loaded_stacks()
}

pub fn beginning_of_game_parts_with(rng: SimulationRng) -> GameSnapshot {
    GameSnapshot {
        rng,
        ..BEGINNING.1.clone()
    }
}

/// Zone-status LCG used by strategic-map presentation tests.
pub fn strategic_map_beginning_context() -> SimulationRng {
    SimulationRng {
        zone_status: RetailLcg::from_state(3_916_827_792),
        ..beginning_context()
    }
}

pub(crate) fn retail_archives() -> anyhow::Result<RetailAssetsResource> {
    // Share only the read-only archives. Each world owns its handles and mutable assets.
    static ARCHIVES: LazyLock<anyhow::Result<RetailAssetsResource>> = LazyLock::new(|| {
        let assets = RetailAssets::open(std::env::var("IMPERIALISM_RETAIL_DIR")?)?;
        Ok(RetailAssetsResource::new(assets))
    });
    ARCHIVES
        .as_ref()
        .cloned()
        .map_err(|error| anyhow::anyhow!("{error:#}"))
}

/// The controls of the one live scene of this type.
#[track_caller]
pub fn scene<T: bevy::prelude::Component + Copy>(world: &mut World) -> T {
    *world
        .query::<&T>()
        .single(world)
        .unwrap_or_else(|error| panic!("{}: {error}", std::any::type_name::<T>()))
}

/// The controls of the scene spawned at this root, when several scenes of a
/// type may be live.
#[track_caller]
pub fn scene_in<T: bevy::prelude::Component + Copy>(world: &mut World, root: Entity) -> T {
    use bevy::ecs::system::SystemState;
    let mut scenes = SystemState::<super::retail::SceneParts<T>>::new(world);
    *scenes.get(world).expect("scene query").of(root)
}

/// The recovered control names of a scene over plain nodes, for a screen test
/// that runs without the installed resources.
macro_rules! plain_scene {
    ($commands:expr, $root:expr, $scene:ident { $($control:ident),* $(,)? }) => {{
        let scene = crate::ui::generated::$scene {
            $($control: $commands.spawn((Node::default(), ChildOf($root))).id()),*
        };
        $commands.entity($root).insert(scene);
        scene
    }};
}
pub(crate) use plain_scene;

/// The tactical screen shared by the land and naval battles, without artwork.
pub fn spawn_plain_tactical(
    mut commands: bevy::prelude::Commands,
    screen: bevy::prelude::Res<bevy::prelude::State<crate::AppState>>,
) {
    use super::tactical_viewport::{BATTLEFIELD_HEIGHT_PX, BATTLEFIELD_WIDTH_PX};
    use bevy::prelude::*;
    let root = commands
        .spawn((Node::default(), DespawnOnExit(*screen.get())))
        .id();
    let scene = plain_scene!(
        commands,
        root,
        Tactical3800 {
            main,
            curs,
            dlog,
            tool,
            help,
            targ,
            done,
            retr,
            coat,
            curr,
            auto,
            tpic,
        }
    );
    commands.entity(scene.dlog).insert(Node {
        position_type: PositionType::Absolute,
        width: px(BATTLEFIELD_WIDTH_PX),
        height: px(BATTLEFIELD_HEIGHT_PX),
        ..default()
    });
    for portrait in [scene.curr, scene.tpic] {
        commands.entity(portrait).insert(ImageNode::default());
    }
}

fn headless_app() -> bevy::prelude::App {
    use bevy::prelude::*;
    let mut app = App::new();
    app.add_plugins((
        MinimalPlugins,
        bevy::state::app::StatesPlugin,
        AssetPlugin::default(),
        bevy::scene::ScenePlugin,
    ))
    .init_resource::<Assets<Image>>()
    .init_resource::<Assets<AudioSource>>()
    .init_resource::<ButtonInput<KeyCode>>();
    enable_visibility(&mut app);
    app
}

/// Same plugins, assets and initial state as a cold launch, without a renderer.
pub(super) fn game_app(save_dir: std::path::PathBuf) -> anyhow::Result<bevy::prelude::App> {
    use bevy::prelude::*;
    let mut app = headless_app();
    app.init_resource::<Assets<Font>>()
        .init_resource::<ButtonInput<MouseButton>>()
        .init_resource::<bevy::input_focus::InputFocus>()
        .init_resource::<bevy::input_focus::InputFocusVisible>();
    app.world_mut()
        .spawn((Window::default(), bevy::window::PrimaryWindow));
    crate::configure_game(&mut app, retail_archives()?, None, save_dir)?;
    Ok(app)
}

/// Test the generated scenes with the installed resources and no renderer.
pub fn retail_app(initial: crate::AppState) -> anyhow::Result<bevy::prelude::App> {
    use crate::{RetailFonts, ui};
    use bevy::prelude::*;

    let archives = retail_archives()?;
    let assets = archives.assets();
    let mut fonts = Assets::default();
    let retail_fonts = RetailFonts::load(assets, &mut fonts)?;
    let mut app = headless_app();
    app.insert_state(initial)
        .insert_resource(ui::GameCatalog(assets.game_data()))
        .insert_resource(archives)
        .insert_resource(fonts)
        .insert_resource(retail_fonts)
        .init_resource::<ui::GamePreferences>()
        .add_plugins((
            SimulationPlugin,
            ui::UiWindowPlugin,
            ui::RetailUiPlugin,
            crate::media::ImperialismMediaPlugin,
        ));
    Ok(app)
}

pub(crate) fn ship(id: ShipId, world: &World) -> Entity {
    let roster = world.resource::<FleetRoster>();
    roster.ship(id).expect("the game has the ship")
}

pub(crate) fn task_force(id: TaskForceId, world: &World) -> Entity {
    let roster = world.resource::<FleetRoster>();
    roster.task_force(id).expect("the game has the force")
}

pub(crate) fn military_unit(id: MilitaryUnitId, world: &mut World) -> Entity {
    let mut units = world.query::<(Entity, &MilitaryUnitId)>();
    let found = units.iter(world).find(|&(_, &unit)| unit == id);
    found.expect("the game has the unit").0
}

pub(crate) fn civilian(id: CivilianUnitId, world: &mut World) -> Entity {
    let mut units = world.query::<(Entity, &CivilianUnitId)>();
    let found = units.iter(world).find(|&(_, &unit)| unit == id);
    found.expect("the game has the civilian").0
}

/// Run Bevy visibility propagation in a headless app without a renderer.
pub fn enable_visibility(app: &mut App) {
    use bevy::camera::visibility::VisibilityPlugin;
    use bevy::mesh::skinning::SkinnedMeshInverseBindposes;
    use bevy::prelude::{Assets, Mesh};

    app.add_plugins(VisibilityPlugin)
        .init_resource::<Assets<Mesh>>()
        .init_resource::<Assets<SkinnedMeshInverseBindposes>>();
}
pub fn scene_app() -> App {
    let mut app = headless_app();
    app.add_plugins(super::RetailUiPlugin);
    app
}

/// Bevy UI reports a hit relative to the center of the target node.
pub fn primary_click(
    entity: bevy::prelude::Entity,
    position: bevy::prelude::Vec2,
) -> bevy::picking::events::PointerClick {
    use bevy::camera::NormalizedRenderTarget;
    use bevy::picking::backend::HitData;
    use bevy::picking::pointer::{Location, PointerId};
    use bevy::prelude::*;
    PointerClick {
        entity,
        pointer: Pointer::new(
            PointerId::Mouse,
            Location {
                target: NormalizedRenderTarget::None {
                    width: 640,
                    height: 480,
                },
                position: Vec2::ZERO,
            },
        ),
        button: PointerButton::Primary,
        hit: HitData::new(Entity::PLACEHOLDER, 0.0, Some(position.extend(0.0)), None),
        duration: std::time::Duration::ZERO,
        count: 1,
    }
}

/// Look up the scrollable message within this dialog. The underlying screen
/// may have its own info frame with the same tag.
pub fn linger_body(world: &mut World, root: Entity) -> Entity {
    let frame = scene_in::<super::generated::Linger2020>(world, root).info;
    world.get::<Children>(frame).expect("message body")[0]
}

pub fn nested_modal(world: &mut World, menu: Entity) -> Entity {
    use bevy::prelude::With;
    let mut windows = world.query_filtered::<Entity, With<super::window::ModalWindow>>();
    let mut nested = windows.iter(world).filter(|&entity| entity != menu);
    let dialog = nested.next().expect("dialog above the menu");
    assert!(nested.next().is_none(), "only one nested prompt");
    dialog
}

/// A key that no focused control consumed, delivered to the window.
pub fn key_event(window: Entity, key_code: KeyCode, letter: &str) -> FocusedInput<KeyboardInput> {
    let input = KeyboardInput {
        key_code,
        logical_key: Key::Character(letter.into()),
        state: ButtonState::Pressed,
        text: Some(letter.into()),
        repeat: false,
        window,
    };
    FocusedInput::new(window, input, window)
}

/// Marks the whole game changed without changing its value.
pub fn touch_game(world: &mut World) {
    fn touch<T: Resource<Mutability = Mutable>>(world: &mut World) {
        world.resource_mut::<T>().set_changed();
    }
    touch::<TurnState>(world);
    touch::<MapMgr>(world);
    touch::<Ocean>(world);
    touch::<TradeMarket>(world);
    touch::<TechnologyState>(world);
    touch::<DiplomacyState>(world);
    touch::<NationEntities>(world);
    touch::<MissionRoster>(world);
    touch::<PendingWorkState>(world);
    touch::<BattleReports>(world);
    touch::<TurnContinuation>(world);
    for mut object in world
        .query_filtered::<EntityMut, GameObject>()
        .iter_mut(world)
    {
        let components = object.archetype().components().to_vec();
        for id in components {
            // Relationships are immutable: they can only be replaced.
            if let Ok(mut component) = object.get_mut_by_id(id) {
                component.set_changed();
            }
        }
    }
}

type GameObject = Or<(With<Owner>, With<ProvinceOwner>, With<MissionObjective>)>;

/// When each part of the running game last changed, apart from the random
/// streams, which the worker animations draw on.
pub fn game_ticks(world: &mut World) -> ([Tick; 11], Vec<Tick>) {
    fn tick<T: Resource>(world: &World) -> Tick {
        world.resource_ref::<T>().last_changed()
    }
    let resources = [
        tick::<TurnState>(world),
        tick::<MapMgr>(world),
        tick::<Ocean>(world),
        tick::<TradeMarket>(world),
        tick::<TechnologyState>(world),
        tick::<DiplomacyState>(world),
        tick::<NationEntities>(world),
        tick::<MissionRoster>(world),
        tick::<PendingWorkState>(world),
        tick::<BattleReports>(world),
        tick::<TurnContinuation>(world),
    ];
    let objects = world
        .query_filtered::<EntityRef, GameObject>()
        .iter(world)
        .flat_map(|object| {
            let components = object.archetype().components();
            components
                .iter()
                .filter_map(|&id| Some(object.get_change_ticks_by_id(id)?.changed))
                .collect::<Vec<_>>()
        })
        .collect();
    (resources, objects)
}

/// What the player does with a commodity on the trade board.
pub fn player_trade_order(
    nation: MajorNationId,
    commodity: TradeCommodity,
    world: &mut World,
) -> PlayerTradeOrder {
    world.access(
        |nations: Res<NationEntities>, ledgers: Query<&TradeLedger>| {
            imperialism_simulation::player_trade_order(nation, commodity, &nations, &ledgers)
        },
    )
}

/// How much the city makes or trains.
pub fn city_order_quantity(nation: MajorNationId, order: CityOrderId, world: &mut World) -> i16 {
    world.access(
        |nations: Res<NationEntities>, city_orders: Query<&CityOrders>| {
            imperialism_simulation::city_order_quantity(nation, order, &nations, &city_orders)
        },
    )
}

pub fn transport_row_status(
    nation: MajorNationId,
    allocation: TransportAllocation,
    world: &mut World,
) -> TransportRowStatus {
    world.access(
        |nations: Res<NationEntities>,
         holdings: Query<&Holdings>,
         capacities: Query<&NationCapacities>,
         needs: Query<&TransportNeeds>,
         pending_actions: Query<&PendingActions>,
         city_orders: Query<&CityOrders>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>,
         city_phases: Query<&CityPhase>| {
            imperialism_simulation::transport_row_status(
                nation,
                allocation,
                &nations,
                &holdings,
                &capacities,
                &needs,
                &pending_actions,
                &city_orders,
                &production,
                &stockpiles,
                &workforces,
                &city_phases,
            )
        },
    )
}

pub fn can_afford_developer_tile_purchase(
    tile: TileId,
    buyer: NationId,
    world: &mut World,
) -> bool {
    world.access(
        |map: Res<MapMgr>,
         market: Res<TradeMarket>,
         nations: Res<NationEntities>,
         treasuries: Query<&Treasury>,
         credits: Query<&Credit>| {
            imperialism_simulation::can_afford_developer_tile_purchase(
                tile,
                &map,
                &market,
                &nations,
                &treasuries,
                &credits,
                buyer,
            )
        },
    )
}

pub fn city_order_limit(
    nation: MajorNationId,
    order: CityOrderId,
    world: &mut World,
) -> OrderLimit {
    world.access(
        |nations: Res<NationEntities>,
         treasuries: Query<&Treasury>,
         eligible: Query<&DiplomacyEligible>,
         credits: Query<&Credit>,
         city_orders: Query<&CityOrders>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            imperialism_simulation::city_order_limit(
                nation,
                order,
                &nations,
                &treasuries,
                &eligible,
                &credits,
                &city_orders,
                &production,
                &stockpiles,
                &workforces,
            )
        },
    )
}
