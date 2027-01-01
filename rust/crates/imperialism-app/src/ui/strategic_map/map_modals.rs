//! Map-triggered recovered report/roster/garrison dialogs.

mod civilians;
mod garrison;
mod roster;

use crate::ui::strategic_map::map_interaction::{order_from_map, show_next, show_next_cycle};
use roster::{StrengthBar, spawn_strength_bar};

use super::MapInteraction;
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::input::{ScreenAction, bind_control_action};
use crate::ui::linger::{bind_linger_dialog, open_linger_dialog, spawn_text_notice};
use crate::ui::retail::resources::{
    CivilianUnitKindRetailResources, EngineerConstructionChoiceRetailResources,
    ResourceKindRetailResources, ShipTypeRetailResources,
};
use crate::ui::retail::{RetailTextAssets, SceneParts, absolute_node as rect};
use crate::ui::widgets::{EnabledControls, bind_paged_rows};
use crate::ui::window::{
    DialogChoice, bind_dialog_choice, bind_modal_keys, open_dialog, window_action_scope,
};
use crate::ui::{RetailUiAssets, format_currency, generated};
use bevy::ecs::system::IntoObserverSystem;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, Pressed};
#[cfg(test)]
use bevy::ui_widgets::Activate;
use bevy::ui_widgets::Button;
use enum_map::Enum;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId};
use imperialism_model::*;
use imperialism_simulation::*;

// A page turn hides the row immediately, before Bevy propagates visibility
// to its children. Recheck both when applying queued actions in command order.
fn bind_roster_action<M: 'static>(
    commands: &mut Commands,
    root: Entity,
    row: Entity,
    button: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    commands.entity(button).insert(Button);
    bind_control_action(
        commands,
        button,
        || {
            window_action_scope(root)
                .and_then(move |controls: EnabledControls| button == row || controls.contains(row))
        },
        action,
    );
}

const ROSTER_ROW_WIDTH: f32 = 229.0;
const COLUMNS_PER_PAGE: usize = 2;

#[derive(Clone, Copy)]
struct RosterLayout {
    rows_per_column: usize,
    height: f32,
}

const CIVILIAN_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 4,
    height: 64.0,
};
const GARRISON_LAYOUT: RosterLayout = RosterLayout {
    rows_per_column: 6,
    height: 49.0,
};
const MINI_ROSTER_LAYOUT: RosterLayout = RosterLayout {
    // TPageView fits 18px lines through frameHeight - 1 (309).
    rows_per_column: 17,
    height: 18.0,
};

pub(super) fn register(app: &mut App) {
    // Only the two interactive roster views require ongoing projection.
    garrison::register(app);
    roster::register(app);
}

// Rows display live orders and membership. A portrait press can change
// the displayed frame without changing the game, including on release.
fn roster_changed<Line: Component, M: 'static>(
    shown: impl SystemCondition<M>,
) -> impl SystemCondition<()> {
    in_state(AppState::StrategicMap)
        .and_then(any_with_component::<Line>)
        .and_then(
            shown
                .or_eager(any_match_filter::<Added<Line>>)
                .or_eager(any_match_filter::<Added<Pressed>>)
                .or_eager(any_component_removed::<Pressed>),
        )
}

// Each binder consumes the opening parameters and leaves only live controls.
pub(crate) fn spawn_garrison(commands: &mut Commands, province: ProvinceId) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_3500(),
        garrison::bind_garrison,
        |root| (root, province),
    );
}

pub(crate) fn spawn_army_report(commands: &mut Commands, province: ProvinceId) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_3100(),
        bind_army_report,
        |root| (root, province),
    );
}

pub(crate) fn spawn_fleet_report(commands: &mut Commands, kind: FleetReportKind) {
    let screen = AppState::StrategicMap;
    match kind {
        FleetReportKind::Friendly(_) => {
            let scene = generated::mapview_9474();
            open_dialog(commands, screen, scene, bind_fleet_report, |root| {
                (root, kind)
            })
        }
        FleetReportKind::Intelligence { .. } | FleetReportKind::Invasion { .. } => {
            let scene = generated::mapview_9475();
            open_dialog(commands, screen, scene, bind_fleet_report, |root| {
                (root, kind)
            })
        }
    };
}

pub(crate) fn spawn_navy_roster(commands: &mut Commands, kind: NavyRosterKind) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_9478(),
        roster::bind_navy_roster,
        |root| (root, kind),
    );
}

pub(crate) fn spawn_army_roster(commands: &mut Commands) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_3500(),
        roster::bind_army_roster,
        |root| root,
    );
}

pub(crate) fn spawn_civilian_roster(commands: &mut Commands) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_3500(),
        civilians::bind_civilian_ledger,
        |root| root,
    );
}

pub(crate) fn spawn_engineer_construction(commands: &mut Commands, unit: Entity) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_7200(),
        bind_engineer_dialog,
        |root| (root, unit),
    );
}

pub(crate) fn spawn_developer_purchase(commands: &mut Commands, unit: Entity, tile: TileId) {
    open_linger_dialog(
        commands,
        AppState::StrategicMap,
        bind_purchase_dialog,
        |root| (root, unit, tile),
    );
}

pub(crate) fn spawn_civilian_report(commands: &mut Commands, unit: Entity) {
    open_dialog(
        commands,
        AppState::StrategicMap,
        generated::mapview_3012(),
        civilians::bind_civilian_report,
        |root| (root, unit),
    );
}

pub(crate) fn spawn_civilian_disband(commands: &mut Commands, unit: Entity) {
    open_linger_dialog(
        commands,
        AppState::StrategicMap,
        bind_disband_dialog,
        |root| (root, unit),
    );
}

fn bind_close_buttons(commands: &mut Commands, root: Entity, okay: Entity, cancel: Option<Entity>) {
    bind_dialog_choice(commands, okay, root);
    if let Some(cancel) = cancel {
        bind_dialog_choice(commands, cancel, root);
    }
    bind_modal_keys(commands, root, Some(okay), cancel);
}

fn bind_disband_dialog(
    In((root, unit)): In<(Entity, Entity)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    assets: RetailTextAssets,
    kinds: Query<&CivilianUnitKind>,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let kind = kinds
        .get(unit)
        .expect("disband dialog retains its civilian");
    let title = assets.get_string(0x274d, 3);
    let body = assets.string(kind.disband_confirmation_string());
    linger.set_title(&mut commands, &assets, title);
    linger.set_confirmation_body(&mut commands, &assets, body);
    commands
        .entity(linger.okay)
        .observe(move |_: On<DialogChoice>, mut commands: Commands| {
            order_from_map(
                &mut commands,
                move |from, world| imperialism_simulation::disband_civilian(from, unit, world).ok(),
                show_next_cycle,
            );
        });
}

fn show_engineer_order(
    In((unit, choice, order)): In<(
        Entity,
        EngineerConstructionChoice,
        Result<StrategicCycle, CivilianOrderRejection>,
    )>,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    forts: Query<&Fortification>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    (places, standing, work): (Query<&CivilianLocation>, StandingCivilians, CurrentWork),
    zones: Query<&SeaZone, With<TaskForceId>>,
    mut commands: Commands,
    assets: Res<crate::RetailAssetsResource>,
    mut audio: RetailAudioAssets,
) {
    match order {
        Ok(cycle) => {
            audio.play(&mut commands, choice.confirm_sound());
            map.show_cycle(
                &mut commands,
                cycle,
                &turn,
                &map_state,
                &ocean,
                &nations,
                &homes,
                &places,
                &zones,
            );
        }
        Err(CivilianOrderRejection::InsufficientFunds) => {
            let cost = engineer_construction_options(
                unit,
                &map_state,
                &provinces,
                &forts,
                &technology,
                &standing,
                &work,
            )
            .into_iter()
            .find(|entry| entry.choice == choice)
            .map(|entry| entry.cost)
            .unwrap_or(0);
            let body =
                assets.fill_brackets(&assets.get_string(0x2745, 8), &[&format_currency(cost)]);
            spawn_text_notice(&mut commands, AppState::StrategicMap, Some(""), body);
        }
        Err(_) => {}
    }
}

fn bind_engineer_dialog(
    In((root, unit)): In<(Entity, Entity)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview7200>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    forts: Query<&Fortification>,
    development: Query<&Development>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    (towns, town_tiles, town_states): (Query<&Towns>, Query<&TownTile>, Query<&TownState>),
    (places, standing, work): (Query<&CivilianLocation>, StandingCivilians, CurrentWork),
    patrols: SeaPatrols,
) {
    let scene = scenes.of(root);

    let dialog = scene.dlog;
    let title = scene.titl;
    let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(14, 1));
    let color = TextColor(assets.palette_color(0x5c));
    commands.entity(title).insert((
        Text::new(assets.ui_string(0x1c20, 6)),
        font,
        layout,
        height,
        color,
    ));
    let options = engineer_construction_previews(
        unit,
        &turn,
        &map,
        &provinces,
        &forts,
        &development,
        &technology,
        &diplomacy,
        &nations,
        &homes,
        &towns,
        &town_tiles,
        &town_states,
        &standing,
        &work,
        &patrols,
    );
    let tile = places
        .get(unit)
        .ok()
        .and_then(|location| location.tile())
        .expect("engineer dialog retains its map unit");
    let fort_level = map[tile]
        .province
        .map(|province| provinces.read(province, &forts).0)
        .unwrap_or(FortLevel::None);
    let mut y = 40;
    for (option, yields) in options {
        let option_button = commands
            .spawn((
                rect(17, y + 1, 38, 32),
                Button,
                ImageNode::new(assets.picture(option.choice.picture())),
                ChildOf(dialog),
            ))
            .observe(move |_: On<DialogChoice>, mut commands: Commands| {
                let choice = option.choice;
                order_from_map(
                    &mut commands,
                    move |from, world| {
                        let order = imperialism_simulation::order_engineer_construction(
                            from, unit, choice, world,
                        );
                        Some((unit, choice, order))
                    },
                    show_engineer_order,
                );
            })
            .id();
        bind_dialog_choice(&mut commands, option_button, root);
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(10, -2));
        commands.spawn((
            ChildOf(dialog),
            rect(84, y, 236, 38),
            Text::new(assets.string(option.choice.label_string(fort_level))),
            font,
            layout,
            height,
            color,
        ));
        y += 42;
        for (resource, amount) in yields {
            if amount <= 0 {
                continue;
            }
            // TIconBar::Draw places 32x24 keyed commodity frames in the
            // remaining dialog width, overlapping them for larger yields.
            let count = i32::from(amount);
            let spacing = ((328 - 0x60) / (count + 1)).min(32);
            let icon = assets.keyed_picture(resource.material_picture(), 0x10);
            for index in 0..count {
                commands.spawn((
                    rect(0x54 + index * spacing, y, 32, 24),
                    ImageNode::new(icon.clone()),
                    Pickable::IGNORE,
                    ChildOf(dialog),
                ));
            }
            y += 28;
        }
    }
    let cancel = commands
        .spawn((
            rect(17, y - 2, 61, 24),
            Button,
            ImageNode::new(assets.picture(PictureId::new(0x24c4))),
            ChildOf(dialog),
        ))
        .id();
    bind_dialog_choice(&mut commands, cancel, root);
    bind_modal_keys(&mut commands, root, Some(cancel), Some(cancel));
    // TViewMgr::MakeEngineeringDialog calls GetTopLeftFor after StuffValues
    // sizes both frames, centering the menu on the strategic map.
    let height = y + 30;
    let window = scene.wind;
    commands.entity(window).insert(rect(
        (512 - 328) / 2 + 5,
        (448 - height) / 2 + 22,
        328,
        height,
    ));
    commands.entity(dialog).insert(rect(0, 1, 328, height));
    let height = height as f32;
    spawn_engineer_background(
        &mut commands,
        &mut assets,
        dialog,
        0.0,
        56.0,
        PictureId::new(0x1c30),
    );
    let mut background_y = 56.0;
    while background_y < height - 14.0 {
        spawn_engineer_background(
            &mut commands,
            &mut assets,
            dialog,
            background_y,
            14.0,
            PictureId::new(0x1c32),
        );
        background_y += 14.0;
    }
    spawn_engineer_background(
        &mut commands,
        &mut assets,
        dialog,
        height - 14.0,
        14.0,
        PictureId::new(0x1c31),
    );
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn engineer_dialog_stacks_commodity_rows_and_overlaps_large_yields() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

    let mut parts = test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let major = MajorNationId::from_nation(nation).unwrap();
    let geometry = parts.map.geometry();
    let towns = &parts.nations.major(major).towns;
    let origin = TileId::all()
        .find(|&tile| {
            let neighbors = geometry.neighbors(tile);
            neighbors.into_iter().all(|neighbor| {
                neighbor.is_some_and(|id| {
                    geometry
                        .neighbors(id)
                        .into_iter()
                        .flatten()
                        .chain([id])
                        .all(|other| !towns.contains_key(&other))
                })
            })
        })
        .unwrap();
    let east = geometry.neighbor(origin, HexDirection::East).unwrap();
    for tile in geometry
        .neighbors(origin)
        .into_iter()
        .flatten()
        .chain([origin])
    {
        parts.map[tile] = TileState {
            terrain: TerrainKind::Water,
            ..default()
        };
        if tile == origin || tile == east {
            parts.map[tile].terrain = TerrainKind::Plains;
            parts.map[tile].gate = 1;
            parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
            parts.map[tile].edge_resources = [Some(ResourceKind::Grain), None];
            parts.map[tile].development.surface = DevelopmentLevel::new(3);
        }
    }
    let id = CivilianUnitId::from_serialized(1);
    parts.civilian_units.clear();
    parts.civilian_units.insert(
        id,
        CivilianUnitRecord::idle(
            nation,
            CivilianUnitKind::Engineer,
            CivilianLocation::OnMap(origin),
        ),
    );
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    let id = test_support::civilian(id, app.world_mut());
    spawn_engineer_construction(&mut app.world_mut().commands(), id);
    app.world_mut().flush();
    app.update();
    let world = app.world_mut();
    let mut text = world.query::<(&Node, &Text)>();
    let assets = world.resource::<crate::RetailAssetsResource>();
    // Direct string entries 1 and 2 label the depot and port buttons.
    for (top, index) in [(4, 6), (40, 1), (110, 2)] {
        let expected = assets.ui_string(0x1c20, index);
        assert!(
            text.iter(world)
                .any(|(node, text)| node.top == px(top) && text.0 == expected)
        );
    }
    let mut icons = world.query_filtered::<&Node, With<ImageNode>>();
    for (top, count, spacing) in [(82, 8, 25), (152, 5, 32)] {
        let mut positions = icons
            .iter(world)
            .filter(|node| node.top == px(top) && node.width == px(32) && node.height == px(24))
            .map(|node| match node.left {
                Val::Px(x) => x as i32,
                _ => unreachable!(),
            })
            .collect::<Vec<_>>();
        positions.sort_unstable();
        assert_eq!(
            positions,
            (0..count).map(|i| 84 + i * spacing).collect::<Vec<_>>()
        );
    }
    let scene = test_support::scene::<generated::Mapview7200>(world);
    let window = world.get::<Node>(scene.wind).unwrap();
    assert_eq!(
        (window.left, window.top, window.height),
        (px(97), px(141), px(210))
    );
    assert_eq!(world.get::<Node>(scene.dlog).unwrap().height, px(210));
    Ok(())
}

fn spawn_engineer_background(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    parent: Entity,
    top: f32,
    height: f32,
    picture: PictureId,
) {
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(top),
            width: px(328),
            height: px(height),
            ..default()
        },
        ImageNode::new(assets.picture(picture)),
        ZIndex(-1),
        Pickable::IGNORE,
        ChildOf(parent),
    ));
}

fn show_purchase(
    In(cycle): In<StrategicCycle>,
    mut map: MapInteraction,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    civilians: Query<&CivilianLocation>,
    zones: Query<&SeaZone, With<TaskForceId>>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
) {
    audio.play(&mut commands, SoundId::new(0x2335));
    map.show_cycle(
        &mut commands,
        cycle,
        &turn,
        &map_state,
        &ocean,
        &nations,
        &homes,
        &civilians,
        &zones,
    );
}

fn bind_purchase_dialog(
    In((root, unit, tile)): In<(Entity, Entity, TileId)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Linger2020>,
    assets: RetailTextAssets,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    names: Query<&ProvinceName>,
    market: Res<TradeMarket>,
    nations: Res<NationEntities>,
    treasuries: Query<&Treasury>,
    credits: Query<&Credit>,
    owners: Query<&Owner>,
) {
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let title = assets.get_string(0x274d, 0);
    let city = city_name(tile, &map, &provinces, &names);
    let cost = format_currency(developer_tile_purchase_cost(tile, &map, &market));
    let affordable = owners.get(unit).is_ok_and(|owner| {
        can_afford_developer_tile_purchase(
            tile,
            &map,
            &market,
            &nations,
            &treasuries,
            &credits,
            owner.0,
        )
    });
    let body = assets.fill_brackets(
        &assets.get_string(0x274d, if affordable { 1 } else { 2 }),
        &[&city, &cost],
    );
    linger.set_title(&mut commands, &assets, title);
    if affordable {
        linger.set_confirmation_body(&mut commands, &assets, body);
        commands
            .entity(linger.okay)
            .observe(move |_: On<DialogChoice>, mut commands: Commands| {
                order_from_map(
                    &mut commands,
                    move |from, world| {
                        imperialism_simulation::order_developer_purchase(from, unit, tile, world)
                            .ok()
                    },
                    show_purchase,
                );
            });
    } else {
        linger.set_notice_body(&mut commands, &assets, body);
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn escape_declines_an_affordable_developer_purchase() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};
    use bevy::input::ButtonState;
    use bevy::input::keyboard::{Key, KeyboardInput};
    use bevy::input_focus::dispatch_focused_input;
    use bevy::window::PrimaryWindow;

    let mut parts = test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let seller = NationId::new(7);
    let source = parts.map.geometry().tile(5, 10).unwrap();
    let target = parts.map.geometry().tile(5, 12).unwrap();
    parts.map[target] = TileState {
        terrain: TerrainKind::Plains,
        owner_nation: Some(TileOwnerTag::from_nation(seller)),
        gate: 8,
        edge_resources: [Some(ResourceKind::Timber), None],
        ..default()
    };
    parts.market.rows[TradeCommodity::Timber].price = 1;
    parts.diplomacy.mission_levels[nation][seller] = DiplomaticMissionLevel::Embassy;
    parts.civilian_units.clear();
    let developer = CivilianUnitId::from_serialized(1);
    parts.civilian_units.insert(
        developer,
        CivilianUnitRecord::idle(
            nation,
            CivilianUnitKind::Developer,
            CivilianLocation::OnMap(source),
        ),
    );
    let game = parts.with_loaded_stacks();
    let world = &mut game.clone().start();
    let engineer = test_support::civilian(developer, world);
    assert_eq!(
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             forts: Query<&Fortification>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             town_states: Query<&TownState>,
             (civilians, work): (StandingCivilians, CurrentWork)| {
                civilian_tile_action(
                    engineer,
                    target,
                    &map,
                    &provinces,
                    &forts,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &civilians,
                    &work,
                )
            }
        ),
        CivilianTileAction::PurchaseLand
    );
    assert!(test_support::can_afford_developer_tile_purchase(
        target, nation, world
    ));

    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), game.clone());
    app.add_message::<KeyboardInput>()
        .add_systems(PreUpdate, dispatch_focused_input::<KeyboardInput>);
    register(&mut app);
    let window = app.world_mut().spawn(PrimaryWindow).id();
    let developer = test_support::civilian(developer, app.world_mut());
    spawn_developer_purchase(&mut app.world_mut().commands(), developer, target);
    app.world_mut().flush();
    app.update();
    let modal = app
        .world_mut()
        .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
        .single(app.world())?;
    app.world_mut().write_message(KeyboardInput {
        key_code: KeyCode::Escape,
        logical_key: Key::Escape,
        state: ButtonState::Pressed,
        text: None,
        repeat: false,
        window,
    });
    app.update();
    assert!(app.world().get_entity(modal).is_err());
    assert_eq!(GameSnapshot::capture(app.world()), game);
    Ok(())
}

fn city_name(
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    names: &Query<&ProvinceName>,
) -> String {
    map[tile]
        .province
        .map(|province| provinces.read(province, names).0.clone())
        .unwrap_or_default()
}

fn bind_army_report(
    In((root, province)): In<(Entity, ProvinceId)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3100>,
    assets: RetailTextAssets,
    turn: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    names: Query<&ProvinceName>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    units: Query<(&MilitaryUnitKind, &StationedIn)>,
) {
    let scene = scenes.of(root);
    let report = army_report_model(
        province, &turn, &provinces, &owners, &names, &nations, &statuses, &units,
    );
    let composition = army_composition_text(&assets, &report.composition);
    let order_template = assets.get_string(0x2744, if report.owned_by_viewer { 0xa } else { 0xe });
    let orders = assets.fill_brackets(&order_template, &[&report.city_name]);
    for (control, text, size, alignment) in [
        (scene.titl, assets.get_string(0x2744, 0xb), 14, 1),
        (scene.lab2, assets.get_string(0x2744, 0xc), 12, 0),
        (scene.lab3, assets.get_string(0x2744, 0xd), 12, 0),
        (scene.whom, composition, 10, 3),
        (scene.gene, String::new(), 10, 3),
        (scene.ords, orders, 10, 3),
    ] {
        insert_styled_text(&mut commands, &assets, control, text, size, alignment);
    }
    bind_close_buttons(&mut commands, root, scene.okay, Some(scene.canc));
}

fn bind_fleet_report(In((root, kind)): In<(Entity, FleetReportKind)>, world: &mut World) {
    let report = world
        .run_system_cached_with(fleet_report_model, kind)
        .expect("a game is running");
    world
        .run_system_cached_with(show_fleet_report, (root, report))
        .expect("the report scene is bound");
}

fn show_fleet_report(
    In((root, report)): In<(Entity, Option<FleetReportModel>)>,
    mut commands: Commands,
    friendly: SceneParts<generated::Mapview9474>,
    enemy: SceneParts<generated::Mapview9475>,
    assets: RetailTextAssets,
) {
    let Some(model) = report else {
        commands.entity(root).try_despawn();
        return;
    };
    match model {
        FleetReportModel::Friendly(report) => {
            let scene = friendly.of(root);
            bind_friendly_fleet_report(&mut commands, root, scene, &assets, report);
        }
        FleetReportModel::Intelligence(report) => {
            bind_enemy_fleet_report(&mut commands, root, enemy.of(root), &assets, report);
        }
    }
}

fn bind_friendly_fleet_report(
    commands: &mut Commands,
    root: Entity,
    scene: &generated::Mapview9474,
    assets: &RetailTextAssets,
    report: FriendlyFleetReport,
) {
    let composition = ship_composition_text(assets, &report.composition);
    let orders = friendly_orders_text(assets, &report);
    let agro = assets.get_string(0x2762, report.aggression.retail() as u16 + 4);
    let authority = assets.fill_brackets(
        &assets.get_string(0x2762, 0),
        &[&fleet_authority_text(assets, &report.authority)],
    );
    for (control, text, size, alignment) in [
        (scene.titl, assets.get_string(0x2762, 7), 14, 1),
        (scene.lab1, assets.get_string(0x2762, 8), 10, 3),
        (scene.zone, report.zone_name, 12, 1),
        (scene.lab2, assets.get_string(0x2762, 9), 12, 0),
        (scene.lab3, assets.get_string(0x2762, 0xa), 12, 0),
        (scene.whom, composition, 10, 3),
        (scene.ords, orders, 10, 3),
        (scene.agro, agro, 10, 0),
        (scene.adam, authority, 10, 3),
    ] {
        insert_styled_text(commands, assets, control, text, size, alignment);
    }
    let cancel = scene.canc;
    let force = report.force;
    commands
        .entity(cancel)
        .observe(move |_: On<DialogChoice>, mut commands: Commands| {
            order_from_map(
                &mut commands,
                move |from, world| Some(imperialism_simulation::recall_fleet(from, force, world)),
                show_next,
            );
        });
    bind_close_buttons(commands, root, scene.okay, Some(cancel));
}

fn bind_enemy_fleet_report(
    commands: &mut Commands,
    root: Entity,
    scene: &generated::Mapview9475,
    assets: &RetailTextAssets,
    report: EnemyFleetReport,
) {
    let (first, source) = match &report.source {
        EnemyFleetSource::Observation(authority) => {
            (0x29, intelligence_source_text(assets, authority))
        }
        EnemyFleetSource::Invasion { target_city } => (
            0x2e,
            assets.fill_brackets(&assets.ui_string(0x2762, 0x34), &[target_city]),
        ),
    };
    let composition = ship_composition_text(assets, &report.composition);
    for (control, text, size, alignment) in [
        (scene.titl, assets.get_string(0x2762, first), 14, 1),
        (scene.lab1, assets.get_string(0x2762, first + 1), 10, 3),
        (scene.lab2, assets.get_string(0x2762, first + 2), 10, 3),
        (scene.lab3, assets.get_string(0x2762, first + 3), 12, 0),
        (scene.lab4, assets.get_string(0x2762, first + 4), 10, 3),
        (scene.gpee, report.nation_name, 12, 1),
        (scene.zone, report.zone_name, 12, 1),
        (scene.ship, composition, 10, 3),
        (scene.adam, source, 10, 3),
    ] {
        insert_styled_text(commands, assets, control, text, size, alignment);
    }
    bind_close_buttons(commands, root, scene.okay, None);
}

/// A row always occupies the same slot on its two-column page. Build it once,
/// then turn pages by changing visibility on only the outgoing and incoming rows.
struct RosterBuilder {
    page: Entity,
    count: usize,
    layout: RosterLayout,
}

impl RosterBuilder {
    fn new(scene: &generated::Mapview3500, layout: RosterLayout) -> Self {
        Self {
            page: scene.page,
            count: 0,
            layout,
        }
    }

    fn spawn_row_container(&mut self, commands: &mut Commands) -> Entity {
        let column = self.count / self.layout.rows_per_column;
        let row = self.count % self.layout.rows_per_column;
        self.count += 1;
        commands
            .spawn((
                rect(
                    (column % COLUMNS_PER_PAGE) as f32 * ROSTER_ROW_WIDTH,
                    row as f32 * self.layout.height,
                    ROSTER_ROW_WIDTH,
                    self.layout.height,
                ),
                ChildOf(self.page),
            ))
            .id()
    }

    fn bind(
        self,
        commands: &mut Commands,
        root: Entity,
        scene: &generated::Mapview3500,
        assets: &RetailTextAssets,
    ) {
        for (control, index) in [(scene.okay, 0x22), (scene.lcor, 0x0c), (scene.rcor, 0x0b)] {
            commands
                .entity(control)
                .insert(crate::ui::hover_help::HoverHelpText(
                    assets.ui_string(0x2730, index),
                ));
        }
        bind_close_buttons(commands, root, scene.okay, None);
        bind_paged_rows(
            commands,
            root,
            [scene.lcor, scene.rcor],
            [self.page],
            self.layout.rows_per_column * COLUMNS_PER_PAGE,
        );
    }
}

#[cfg(test)]
fn roster_controls(world: &mut World) -> [Entity; 3] {
    let root = world
        .query_filtered::<Entity, With<crate::ui::widgets::PageIndex>>()
        .single(world)
        .unwrap();
    let scene = crate::ui::test_support::scene_in::<generated::Mapview3500>(world, root);
    [root, scene.page, scene.rcor]
}

/// A roster row builds its own controls, so tests identify one by its width.
#[cfg(test)]
fn row_control(world: &World, row: Entity, width: i32) -> Entity {
    world
        .get::<Children>(row)
        .unwrap()
        .iter()
        .find(|&child| {
            world
                .get::<crate::ui::hover_help::HoverHelpText>(child)
                .is_some()
                && world.get::<Node>(child).unwrap().width == px(width)
        })
        .expect("roster row control")
}

#[cfg(test)]
const UPGRADE_WIDTH: i32 = 19;
#[cfg(test)]
const RENAME_WIDTH: i32 = 128;

#[test]
fn roster_action_requires_a_live_row_and_button() {
    use crate::ui::{UiWindowPlugin, test_support, window::ModalWindow};

    #[derive(Resource, Default)]
    struct Actions(u32);

    let mut app = test_support::scene_app();
    app.add_plugins(UiWindowPlugin)
        .init_resource::<NextState<AppState>>()
        .init_resource::<Actions>();
    let world = app.world_mut();
    let root = world.spawn(ModalWindow).id();
    let row = world.spawn((Node::default(), ChildOf(root))).id();
    let button = world.spawn((Node::default(), ChildOf(row))).id();
    bind_roster_action(
        &mut world.commands(),
        root,
        row,
        button,
        |_: On<ScreenAction>, mut actions: ResMut<Actions>| actions.0 += 1,
    );
    app.update();

    let world = app.world_mut();
    let press = |world: &mut World| {
        world.trigger(Activate { entity: button });
        world.flush();
        world.resource::<Actions>().0
    };
    for target in [button, row] {
        world.entity_mut(target).insert(InteractionDisabled);
        assert_eq!(press(world), 0);
        world.entity_mut(target).remove::<InteractionDisabled>();
    }
    let cover = world.spawn(ModalWindow).id();
    assert_eq!(press(world), 0);
    world.despawn(cover);
    assert_eq!(press(world), 1);
    world
        .resource_mut::<NextState<AppState>>()
        .set(AppState::City);
    assert_eq!(press(world), 1);
}

#[cfg(test)]
#[test]
fn repeated_roster_arrows_never_split_a_two_column_page() {
    use crate::ui::{retail::stub_picture, test_support};

    let mut app = test_support::scene_app();
    app.init_resource::<NextState<AppState>>();
    stub_picture(&mut app, 3500);
    stub_picture(&mut app, 3507);
    let root = app
        .world_mut()
        .spawn_scene(generated::mapview_3500())
        .unwrap()
        .id();
    let capacity = CIVILIAN_LAYOUT.rows_per_column * COLUMNS_PER_PAGE;
    let world = app.world_mut();
    let generated::Mapview3500 {
        page: panel,
        lcor: previous,
        rcor: next,
        ..
    } = test_support::scene(world);
    for _ in 0..2 * capacity {
        world.spawn((Node::default(), ChildOf(panel)));
    }
    bind_paged_rows(
        &mut world.commands(),
        root,
        [previous, next],
        [panel],
        capacity,
    );
    world.flush();
    app.world_mut().entity_mut(root).insert(Visibility::Hidden);
    app.update();
    app.world_mut().trigger(Activate { entity: next });
    assert_eq!(
        app.world().get::<Visibility>(previous),
        Some(&Visibility::Hidden)
    );
    app.world_mut()
        .entity_mut(root)
        .insert(Visibility::Inherited);
    app.update();
    for (button, expected) in [(previous, 0), (next, 1), (next, 1), (previous, 0)] {
        app.world_mut().trigger(Activate { entity: button });
        app.update();
        let world = app.world();
        for (index, entity) in world.get::<Children>(panel).unwrap().iter().enumerate() {
            assert_eq!(
                world.get::<Visibility>(entity) == Some(&Visibility::Inherited),
                index / capacity == expected
            );
        }
        assert_eq!(
            world.get::<Visibility>(previous) == Some(&Visibility::Inherited),
            expected == 1
        );
        assert_eq!(
            world.get::<Visibility>(next) == Some(&Visibility::Inherited),
            expected == 0
        );
    }
}

fn spawn_roster_title(
    commands: &mut Commands,
    dialog: Entity,
    assets: &RetailTextAssets,
    group: u16,
    offset: u16,
) {
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(14, -2));
    let title = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: Val::Px(77.0),
                top: Val::Px(17.0),
                width: Val::Px(128.0),
                height: Val::Px(18.0),
                ..default()
            },
            Text::new(assets.get_string(group, offset)),
            font,
            layout,
            line_height,
            TextColor(assets.palette_color(0x5c)),
            Pickable::IGNORE,
        ))
        .id();
    commands.entity(dialog).add_child(title);
}

fn navy_roster_type_label(assets: &crate::RetailAssetsResource, ship_type: ShipType) -> String {
    match ship_type.navy_roster_status_string() {
        Some(id) => format!("{} ", assets.string(id)),
        None => String::new(),
    }
}

fn army_composition_text(
    assets: &crate::RetailAssetsResource,
    composition: &[(ArmyUnitCategory, i32)],
) -> String {
    join_counted_labels(composition.iter().map(|(category, count)| {
        let name = assets.get_string(0x2726, category.into_usize() as u16);
        (*count, name)
    }))
}

fn ship_composition_text(
    assets: &crate::RetailAssetsResource,
    composition: &[(ShipType, i32)],
) -> String {
    join_counted_labels(composition.iter().map(|(kind, count)| {
        let name = assets.string(if *count < 2 {
            kind.name_string()
        } else {
            kind.plural_name_string()
        });
        (*count, name)
    }))
}

fn join_counted_labels(items: impl Iterator<Item = (i32, String)>) -> String {
    let mut text = String::new();
    for (count, name) in items {
        if !text.is_empty() {
            text.push_str(", ");
        }
        text.push_str(&count.to_string());
        text.push(' ');
        text.push_str(&name);
    }
    text
}

fn friendly_orders_text(
    assets: &crate::RetailAssetsResource,
    report: &FriendlyFleetReport,
) -> String {
    match report.order {
        TaskForceOrder::Sail => assets.fill_brackets(
            &assets.get_string(0x2762, 0xb),
            &[report.target_name.as_deref().unwrap_or("")],
        ),
        TaskForceOrder::Patrol => assets.fill_brackets(
            &assets.get_string(0x2762, 1),
            &[report.target_name.as_deref().unwrap_or(&report.zone_name)],
        ),
        TaskForceOrder::Marines => assets.get_string(0x2762, 2),
        TaskForceOrder::Blockade => assets.fill_brackets(
            &assets.get_string(0x2762, 0x39),
            &[report.target_name.as_deref().unwrap_or("")],
        ),
        _ => assets.get_string(0x2762, 3),
    }
}

fn fleet_authority_text(
    assets: &crate::RetailAssetsResource,
    authority: &FleetAuthority,
) -> String {
    match (&authority.admiral, &authority.ship) {
        (None, None) => assets.get_string(0x2762, 0xd),
        (Some(admiral), Some(ship)) => assets.fill_brackets(
            &assets.get_string(0x2762, 0xe),
            &[&format!("Adm. {admiral}"), ship],
        ),
        (None, Some(ship)) => assets.fill_brackets(&assets.get_string(0x2762, 0xf), &[ship]),
        (Some(admiral), None) => format!("Adm. {admiral}"),
    }
}

fn intelligence_source_text(
    assets: &crate::RetailAssetsResource,
    authority: &FleetAuthority,
) -> String {
    match (&authority.admiral, &authority.ship) {
        (None, None) => assets.get_string(0x2762, 0x10),
        _ => fleet_authority_text(assets, authority),
    }
}

fn insert_styled_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    entity: Entity,
    text: String,
    point_size: i32,
    alignment: i32,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, point_size, alignment));
    commands.entity(entity).insert((
        Text::new(text),
        font,
        layout,
        line_height,
        TextColor(Color::BLACK),
    ));
}

#[cfg(test)]
#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn invasion_marker_uses_the_beachhead_report_and_target_city() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

    let mut parts = test_support::beginning_of_game_parts();
    let zone = OceanZoneId::new(0);
    let nation = NationId::new(2);
    let ship = parts.object_ids.ship();
    parts.navy.insert_ship(
        ship,
        ShipRecord {
            ship_type: ShipType::Frigate,
            location: zone,
            aggression: NavalAggression::Balanced,
            nation,
            name: "Scout".into(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        },
    );
    let force = parts.object_ids.task_force();
    let target = ProvinceId::new(0);
    parts.provinces[target].name = "Haven".into();
    parts
        .navy
        .insert_task_force(
            force,
            TaskForceRecord::from_parts(
                NavalAggression::Balanced,
                TaskForceOrder::Marines,
                TaskForceTarget::Province(target),
                zone,
                nation,
                false,
                None,
                [(ship, true)].into_iter().collect(),
            ),
        )
        .unwrap();
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    let force = test_support::task_force(force, app.world());
    spawn_fleet_report(
        &mut app.world_mut().commands(),
        FleetReportKind::Invasion { zone, force },
    );
    // The complete report is available before the next Update.
    app.world_mut().flush();
    let scene = test_support::scene::<generated::Mapview9475>(app.world_mut());
    for (label, expected) in [
        (scene.titl, "Enemy Beachhead Report"),
        (scene.adam, "Coastwatchers in Haven"),
    ] {
        assert_eq!(app.world().get::<Text>(label).unwrap().0, expected);
    }
    Ok(())
}
