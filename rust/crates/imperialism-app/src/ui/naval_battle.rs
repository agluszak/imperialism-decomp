//! Windows resolves naval combat strategically. Its dormant tactical code has
//! no ship view (decomp/docs/reference/navy_tactical_retail.md). For explicit
//! tactical encounters, reuse the sea battle report art and tactical effects.

use super::input::{ScreenAction, bind_control_action, screen_accepts_input};
use super::retail::absolute_node;
use super::retail::resources::{SHIP_ROSTER_ATLAS, ShipTypeRetailResources};
use super::session::TurnNavigation;
#[cfg(test)]
use super::tactical_viewport::BATTLEFIELD_HEIGHT_PX;
use super::tactical_viewport::{
    BATTLEFIELD_WIDTH_PX, TACTICAL_TILE_ROW_HEIGHT_PX, TACTICAL_TILE_WIDTH_PX, TacticalEdgeScroll,
    TacticalScroll, TacticalViewport, battlefield_click_pixel, battlefield_cursor_pixel, rect_xywh,
};
use super::{GamePreferences, RetailUiAssets, generated};
use crate::AppState;
use crate::media::MusicDirector;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{InteractionDisabled, RelativeCursorPosition};
#[cfg(test)]
use bevy::ui_widgets::Activate;
use imperialism_formats::PictureId;
use imperialism_model::*;
use imperialism_simulation::*;
use std::collections::HashMap;

const BOARD_WIDTH: i32 = (NavyBattle::tile_stride() * 2 + 1) * TACTICAL_TILE_WIDTH_PX / 2;
const BOARD_LEFT: i32 = (BATTLEFIELD_WIDTH_PX - BOARD_WIDTH) / 2;
const FRAME_MS: u128 = 32;

#[derive(Component, Default)]
struct NavalBattleArt {
    ships: Handle<Image>,
    impact: [Handle<Image>; 6],
    ocean: Color,
}

#[derive(Component)]
struct ShipGlide {
    offset: Vec2,
    started: u128,
}

#[derive(Component)]
struct NavalImpact {
    started: u128,
}

fn ship_rect(kind: ShipType) -> Rect {
    let x = f32::from(kind.roster_ship_offset(true));
    Rect::new(x, 0., x + 80., 45.)
}

#[derive(Component)]
struct NavalBattlefield {
    caption: Entity,
    surface: Entity,
    current: Entity,
    target: Entity,
    viewport: TacticalViewport,
}

/// Identity of a visible piece. The battle owns all positions and move costs.
#[derive(Component, Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum NavalPiece {
    Guide(i32),
    Ship(ShipId),
}

fn navy_row_column(tile: i32) -> (i32, i32) {
    let stride = NavyBattle::tile_stride();
    (tile / stride, tile % stride)
}

fn navy_tile_xywh(viewport: &TacticalViewport, tile: i32) -> (i32, i32, i32, i32) {
    let (row, column) = navy_row_column(tile);
    rect_xywh(viewport.cell_rect(row, column))
}

fn navy_unit_xywh(viewport: &TacticalViewport, tile: i32) -> (i32, i32, i32, i32) {
    let (row, column) = navy_row_column(tile);
    rect_xywh(viewport.unit_rect(row, column))
}

fn navy_tile_at_pixel(viewport: &TacticalViewport, point: IVec2) -> Option<i32> {
    let point = point - IVec2::new(BOARD_LEFT, 0);
    let (row, column) = viewport.cell_at(point)?;
    // cell_at clamps to the nearest column for land battles. Here the
    // narrower board has water in both margins that must not issue orders.
    viewport
        .cell_rect(row, column)
        .contains(point)
        .then_some(row * viewport.columns + column)
}

pub(crate) struct NavalBattlePlugin;

impl Plugin for NavalBattlePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::NavalBattle),
            (spawn_naval_battle, bind_naval_battle).chain(),
        )
        .add_systems(
            Update,
            (
                synchronize_interactive_navy_battle,
                scroll_naval_battle.run_if(screen_accepts_input()),
                project_naval_battle.run_if(
                    resource_exists_and_changed::<TurnContinuation>
                        .or_eager(any_match_filter::<Added<NavalBattlefield>>),
                ),
                project_naval_portraits.run_if(
                    resource_exists_and_changed::<TurnContinuation>
                        .or_eager(any_match_filter::<NavalPortraitInput>),
                ),
                animate_naval_battle,
                position_naval_battle,
            )
                .chain()
                .run_if(in_state(AppState::NavalBattle).and_then(resource_exists::<TurnState>)),
        );
    }
}

fn synchronize_interactive_navy_battle(
    mut commands: Commands,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    roster: Res<FleetRoster>,
    owners: Query<&Owner, With<TaskForceId>>,
    continuation: Res<TurnContinuation>,
    mut field: Single<&mut NavalBattlefield>,
    mut captions: Query<&mut Text>,
) {
    if !field.is_added() && navy_battle(&continuation).is_some() {
        return;
    }
    let Some(pending) = pending_naval_battle(&continuation) else {
        return;
    };
    commands.entity(field.surface).despawn_children();
    field.viewport.origin = IVec2::ZERO;
    captions.get_mut(field.caption).expect("caption").0 =
        navy_battle_caption(pending, &nations, &names, &roster, &owners);
    commands.queue(|world: &mut World| {
        let options = world.resource::<GamePreferences>().turn_options();
        let completion = imperialism_simulation::synchronize_navy_battle(options, world);
        show_naval_battle_order(world, None, completion);
    });
}

fn spawn_naval_battle(mut commands: Commands, mut assets: RetailUiAssets) {
    commands.spawn_scene(generated::tactical_3800()).insert((
        NavalBattleArt {
            ships: assets.keyed_picture(SHIP_ROSTER_ATLAS, 0x10),
            // Same six cannon impact frames as the land view.
            impact: std::array::from_fn(|i| {
                assets.keyed_picture(PictureId::new(0xf6e + i as i16), 0x10)
            }),
            ocean: assets.palette_color(0x1a),
        },
        DespawnOnExit(AppState::NavalBattle),
    ));
}

/// Leaves a finished battle, or follows its newly selected ship.
fn show_naval_battle_order(
    world: &mut World,
    previous: Option<i32>,
    completion: Option<TacticalResult>,
) {
    let shown = match completion {
        Some(result) => world
            .run_system_cached_with(finish_naval_battle, result)
            .is_ok(),
        None => world
            .run_system_cached_with(follow_naval_selection, previous)
            .is_ok(),
    };
    assert!(shown, "the battlefield is open");
}

fn follow_naval_selection(
    In(previous): In<Option<i32>>,
    continuation: Res<TurnContinuation>,
    mut field: Single<&mut NavalBattlefield>,
) {
    field.follow_selection(previous, &continuation);
}

fn finish_naval_battle(
    In(result): In<TacticalResult>,
    turn: Res<TurnState>,
    mut navigation: TurnNavigation,
    mut music: ResMut<MusicDirector>,
) {
    music.cue_tactical_result(turn.active_nation, result.winner);
    navigation.present(result.stop);
}

fn order_naval_battle(In(action): In<NavalBattleAction>, world: &mut World) {
    // Auto can initialize an encounter itself. A second activation before
    // the next Update must neither replay a result nor skip the next fight.
    let transition_pending = !matches!(
        world.resource::<NextState<AppState>>(),
        NextState::Unchanged
    );
    let continuation = world.resource::<TurnContinuation>();
    if transition_pending || imperialism_simulation::navy_battle(continuation).is_none() {
        return;
    }
    let previous = selected_tile(continuation);
    let options = world.resource::<GamePreferences>().turn_options();
    let Ok(progress) = imperialism_simulation::apply_navy_action(action, options, world) else {
        return;
    };
    show_naval_battle_order(world, previous, progress.completion);
    world
        .run_system_cached_with(show_ship_damage, progress.damaged_tiles)
        .expect("the battlefield is open");
}

fn show_ship_damage(
    In(tiles): In<Vec<i32>>,
    mut commands: Commands,
    field: Single<&NavalBattlefield>,
    time: Res<Time>,
) {
    for tile in tiles {
        let (x, y, width, height) = navy_unit_xywh(&TacticalViewport::navy(IVec2::ZERO), tile);
        commands.spawn((
            NavalImpact {
                started: time.elapsed().as_millis(),
            },
            ChildOf(field.surface),
            absolute_node(x, y, width, height),
            ImageNode::default(),
            Pickable::IGNORE,
            ZIndex(2),
        ));
    }
}

fn bind_naval_battle(
    mut commands: Commands,
    screen: Single<(&NavalBattleArt, &generated::Tactical3800), Added<generated::Tactical3800>>,
) {
    let (art, scene) = *screen;
    let dialog = scene.main;
    commands
        .entity(dialog)
        .insert(TacticalEdgeScroll::default());
    let caption = scene.curs;
    commands
        .entity(caption)
        .insert((Text::default(), TextColor(Color::WHITE)));
    for (entity, action) in [
        (scene.done, NavalBattleAction::Done),
        (scene.auto, NavalBattleAction::Auto),
        (scene.retr, NavalBattleAction::Retreat),
    ] {
        commands.entity(entity).remove::<InteractionDisabled>();
        bind_control_action(
            &mut commands,
            entity,
            || screen_accepts_input().and_then(resource_exists::<TurnState>),
            move |_: On<ScreenAction>, mut commands: Commands| {
                commands.run_system_cached_with(order_naval_battle, action);
            },
        );
    }
    let viewport = TacticalViewport::navy(IVec2::ZERO);
    let field = scene.dlog;
    let current = scene.curr;
    let target = scene.tpic;
    for portrait in [current, target] {
        commands.entity(portrait).insert((
            ImageNode::new(art.ships.clone()),
            UiTransform::from_scale(Vec2::new(1., 45. / 80.)),
            Visibility::Hidden,
        ));
    }
    let surface = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(BOARD_LEFT),
                width: px(BOARD_WIDTH),
                height: px(viewport.rows * TACTICAL_TILE_ROW_HEIGHT_PX),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(field),
        ))
        .id();
    commands
        .entity(field)
        .insert((
            NavalBattlefield {
                caption,
                surface,
                current,
                target,
                viewport,
            },
            BackgroundColor(art.ocean),
            RelativeCursorPosition::default(),
            Pickable::default(),
        ))
        .observe(
            on_battlefield_click
                .run_if(screen_accepts_input().and_then(resource_exists::<TurnState>)),
        )
        .observe(
            apply_naval_battle_target
                .run_if(screen_accepts_input().and_then(resource_exists::<TurnState>)),
        );
    commands
        .entity(field)
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
}

fn selected_tile(continuation: &TurnContinuation) -> Option<i32> {
    let battle = navy_battle(continuation)?;
    // An undeployed defender's entire band can lie below the initial viewport.
    battle
        .selected_unit()?
        .tile()
        .or_else(|| battle.selected_reachable_tiles().next())
}

impl NavalBattlefield {
    fn follow_selection(&mut self, previous: Option<i32>, continuation: &TurnContinuation) {
        if let Some(tile) = selected_tile(continuation)
            && Some(tile) != previous
        {
            let (row, column) = navy_row_column(tile);
            self.viewport.center_on(row, column);
        }
    }
}

fn position_naval_battle(
    field: Single<&NavalBattlefield, Changed<NavalBattlefield>>,
    mut nodes: Query<&mut Node>,
) {
    nodes
        .get_mut(field.surface)
        .expect("battle surface")
        .map_unchanged(|node| &mut node.top)
        .set_if_neq(px(-field.viewport.origin.y));
}

fn project_naval_battle(
    mut commands: Commands,
    continuation: Res<TurnContinuation>,
    field: Single<&NavalBattlefield>,
    mut pieces: Query<(Entity, &NavalPiece, &mut Node)>,
    mut existing: Local<HashMap<NavalPiece, Entity>>,
    art: Single<&NavalBattleArt>,
    preferences: Res<GamePreferences>,
    time: Res<Time>,
) {
    let Some(battle) = navy_battle(&continuation) else {
        return;
    };
    let surface = field.surface;
    // Reconcile by ship and tile. Scrolling only translates the parent node.
    existing.extend(pieces.iter().map(|(entity, &piece, _)| (piece, entity)));
    let map = TacticalViewport::navy(IVec2::ZERO);
    for tile in battle.selected_reachable_tiles() {
        let guide = NavalPiece::Guide(tile);
        if existing.remove(&guide).is_some() {
            continue;
        }
        let (x, y, width, height) = navy_tile_xywh(&map, tile);
        commands.spawn((
            guide,
            ChildOf(surface),
            absolute_node(x, y, width, height),
            BackgroundColor(Color::srgba(1.0, 1.0, 0.2, 0.35)),
            Pickable::IGNORE,
        ));
    }
    let selected_ship = battle.selected_unit().map(|unit| unit.ship);
    for unit in battle.units() {
        let Some(tile) = unit.tile() else { continue };
        let piece = NavalPiece::Ship(unit.ship);
        let (x, y, width, height) = navy_tile_xywh(&map, tile);
        let border = if selected_ship == Some(unit.ship) {
            UiRect::all(px(2))
        } else {
            UiRect::bottom(px(2))
        };
        if let Some(entity) = existing.remove(&piece) {
            let (_, _, mut projected) = pieces.get_mut(entity).expect("retained ship");
            if projected.left != px(x) || projected.top != px(y) {
                if preferences.tactical_movement_animations_enabled()
                    && let (Val::Px(left), Val::Px(top)) = (projected.left, projected.top)
                {
                    commands.entity(entity).insert(ShipGlide {
                        offset: Vec2::new(left - x as f32, top - y as f32),
                        started: time.elapsed().as_millis(),
                    });
                }
                projected.left = px(x);
                projected.top = px(y);
            }
            projected
                .map_unchanged(|node| &mut node.border)
                .set_if_neq(border);
        } else {
            commands.spawn((
                piece,
                ChildOf(surface),
                Node {
                    border,
                    ..absolute_node(x, y, width, height)
                },
                BorderColor {
                    bottom: match unit.side {
                        BattleSide::Attacker => Color::srgb(0.75, 0.2, 0.15),
                        BattleSide::Defender => Color::srgb(0.15, 0.3, 0.75),
                    },
                    ..BorderColor::all(Color::WHITE)
                },
                ImageNode {
                    image: art.ships.clone(),
                    rect: Some(ship_rect(unit.ship_type)),
                    flip_x: unit.side == BattleSide::Defender,
                    ..default()
                },
                // Later moves can add guides after surviving ships.
                ZIndex(1),
                Pickable::IGNORE,
            ));
        }
    }
    for (_, entity) in existing.drain() {
        commands.entity(entity).despawn();
    }
}

type NavalPortraitInput = (
    With<NavalBattlefield>,
    Or<(Changed<NavalBattlefield>, Changed<RelativeCursorPosition>)>,
);

fn project_naval_portraits(
    continuation: Res<TurnContinuation>,
    field: Single<(&NavalBattlefield, &RelativeCursorPosition)>,
    mut portraits: Query<(&mut ImageNode, &mut Visibility)>,
) {
    let (field, cursor) = field.into_inner();
    let Some(battle) = navy_battle(&continuation) else {
        return;
    };
    let hovered = battlefield_cursor_pixel(cursor)
        .and_then(|point| navy_tile_at_pixel(&field.viewport, point))
        .and_then(|tile| battle.unit_at(tile));
    for (entity, ship) in [
        (field.current, battle.selected_unit()),
        (field.target, hovered),
    ] {
        let (portrait, mut visibility) = portraits.get_mut(entity).expect("ship portrait");
        if let Some(ship) = ship {
            portrait
                .map_unchanged(|node| &mut node.rect)
                .set_if_neq(Some(ship_rect(ship.ship_type)));
            visibility.set_if_neq(Visibility::Inherited);
        } else {
            visibility.set_if_neq(Visibility::Hidden);
        }
    }
}

fn animate_naval_battle(
    mut commands: Commands,
    time: Res<Time>,
    art: Single<&NavalBattleArt>,
    mut glides: Query<(Entity, &ShipGlide, &mut UiTransform)>,
    mut impacts: Query<(Entity, &NavalImpact, &mut ImageNode)>,
) {
    let now = time.elapsed().as_millis();
    for (entity, glide, transform) in &mut glides {
        let frame = (now - glide.started) / FRAME_MS;
        let offset = glide.offset * (1. - frame.min(3) as f32 / 3.);
        transform
            .map_unchanged(|t| &mut t.translation)
            .set_if_neq(Val2::px(offset.x, offset.y));
        if frame >= 3 {
            commands.entity(entity).remove::<ShipGlide>();
        }
    }
    for (entity, impact, image) in &mut impacts {
        let frame = ((now - impact.started) / FRAME_MS) as usize;
        if let Some(handle) = art.impact.get(frame) {
            image
                .map_unchanged(|node| &mut node.image)
                .set_if_neq(handle.clone());
        } else {
            commands.entity(entity).despawn();
        }
    }
}

fn scroll_naval_battle(
    scroll: TacticalScroll,
    mut field: Single<&mut NavalBattlefield>,
    continuation: Res<TurnContinuation>,
) {
    if navy_battle(&continuation).is_none() {
        return;
    }
    let Some(direction) = scroll.step(IVec2::Y) else {
        return;
    };
    let origin = (field.viewport.origin.y + direction * TACTICAL_TILE_ROW_HEIGHT_PX)
        .clamp(0, field.viewport.max_origin_y());
    if field.viewport.origin.y != origin {
        field.viewport.origin.y = origin;
    }
}

fn navy_battle_caption(
    battle: &PendingNavalBattle,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    roster: &FleetRoster,
    owners: &Query<&Owner, With<TaskForceId>>,
) -> String {
    let [attacker, defender] = [battle.attacker, battle.defender].map(|force| {
        roster
            .task_force(force)
            .and_then(|force| owners.get(force).ok())
            .and_then(|owner| nations.get(owner.0, names).map(|name| name.0.as_str()))
            .unwrap_or("")
    });
    format!("{attacker} engages {defender}")
}

fn on_battlefield_click(
    click: On<PointerClick>,
    mut commands: Commands,
    field: Single<&NavalBattlefield>,
    surfaces: Query<&Node>,
) {
    // Use the surface the player clicked, including during a pending pan.
    if let Some(point) = battlefield_click_pixel(&click)
        && let Val::Px(top) = surfaces.get(field.surface).expect("battle surface").top
        && let Some(tile) =
            navy_tile_at_pixel(&TacticalViewport::navy(IVec2::new(0, -top as i32)), point)
    {
        commands.trigger(NavalBattleTarget {
            entity: click.entity,
            tile,
        });
    }
}

#[derive(EntityEvent)]
struct NavalBattleTarget {
    entity: Entity,
    tile: i32,
}

fn apply_naval_battle_target(click: On<NavalBattleTarget>, mut commands: Commands) {
    commands.run_system_cached_with(order_naval_battle, NavalBattleAction::Click(click.tile));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{self, OPTIONS, beginning_of_game_parts};
    use bevy::state::app::StatesPlugin;
    use indexmap::IndexMap;
    use std::time::Duration;

    fn player_naval_battle_state() -> GameSnapshot {
        let mut parts = beginning_of_game_parts();
        let player = parts.turn.active_nation;
        let hostile = NationId::new(1);
        parts.diplomacy.relationships[hostile][player] = DiplomaticRelationship::War;
        parts.diplomacy.relationships[player][hostile] = DiplomaticRelationship::War;
        parts.diplomacy.relationship_turns[hostile][player] = None;
        parts.diplomacy.relationship_turns[player][hostile] = None;

        let location = OceanZoneId::new(0);
        let attacker_ship = parts.object_ids.ship();
        let defender_ship = parts.object_ids.ship();
        let attacker_force = parts.object_ids.task_force();
        let defender_force = parts.object_ids.task_force();
        parts.navy.insert_ship(
            attacker_ship,
            ShipRecord {
                ship_type: ShipType::Frigate,
                location,
                aggression: NavalAggression::Balanced,
                nation: hostile,
                name: String::new(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        parts.navy.insert_ship(
            defender_ship,
            ShipRecord {
                ship_type: ShipType::Frigate,
                location,
                aggression: NavalAggression::Balanced,
                nation: player,
                name: String::new(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        parts
            .navy
            .insert_task_force(
                attacker_force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::Patrol,
                    TaskForceTarget::None,
                    location,
                    hostile,
                    false,
                    None,
                    [(attacker_ship, true)]
                        .into_iter()
                        .collect::<IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        parts
            .navy
            .insert_task_force(
                defender_force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    TaskForceOrder::Blockade,
                    TaskForceTarget::None,
                    location,
                    player,
                    false,
                    None,
                    [(defender_ship, true)]
                        .into_iter()
                        .collect::<IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        parts.turn = TurnState::new(
            parts.turn.scenario_map,
            parts.turn.economic_turn,
            parts.turn.diplomacy_year_term_raw,
            parts.turn.selected_asset_set,
            PhaseCode::COMBAT_MOVES,
            parts.turn.turn_flow_status_flags,
            parts.turn.phase_state_by_decade,
            parts.turn.difficulty,
            player,
        );
        parts.continuation = TurnContinuation::NavalBattle(
            NavyOrdersContinuation::player_encounter(attacker_force, defender_force),
        );

        parts.with_loaded_stacks()
    }

    fn test_app(state: GameSnapshot) -> App {
        let mut app = App::new();
        app.add_plugins(imperialism_simulation::SimulationPlugin);
        state.install(app.world_mut());
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins(MinimalPlugins)
            .add_plugins(StatesPlugin)
            .init_resource::<MusicDirector>()
            .init_resource::<crate::ui::GamePreferences>()
            .insert_state(AppState::NavalBattle)
            .add_systems(
                OnEnter(AppState::NavalBattle),
                (
                    test_support::spawn_plain_tactical,
                    |mut commands: Commands,
                     root: Single<Entity, With<generated::Tactical3800>>| {
                        commands.entity(*root).insert(NavalBattleArt::default());
                    },
                    bind_naval_battle,
                )
                    .chain(),
            )
            .add_systems(
                Update,
                (
                    synchronize_interactive_navy_battle,
                    scroll_naval_battle.run_if(screen_accepts_input()),
                    project_naval_battle,
                    project_naval_portraits,
                    animate_naval_battle,
                    position_naval_battle,
                )
                    .chain()
                    .run_if(in_state(AppState::NavalBattle).and_then(resource_exists::<TurnState>)),
            );
        crate::ui::test_support::enable_visibility(&mut app);
        app
    }

    fn controls(app: &mut App) -> generated::Tactical3800 {
        test_support::scene(app.world_mut())
    }

    fn caption(app: &mut App) -> String {
        let view = app
            .world_mut()
            .query::<&NavalBattlefield>()
            .single(app.world())
            .expect("naval-battle view is bound");
        app.world()
            .get::<Text>(view.caption)
            .expect("naval-battle caption is bound")
            .0
            .clone()
    }

    fn node_left_top(node: &Node) -> (i32, i32) {
        let Val::Px(left) = node.left else {
            panic!("unit node uses pixel left");
        };
        let Val::Px(top) = node.top else {
            panic!("unit node uses pixel top");
        };
        (left as i32, top as i32)
    }

    #[test]
    fn tile_pixel_round_trip_uses_retail_stagger() {
        let map = TacticalViewport::navy(IVec2::new(0, 60));
        let tile = 2 * NavyBattle::tile_stride() + 4;
        let (x, y, width, height) = navy_tile_xywh(&map, tile);
        let center = IVec2::new(BOARD_LEFT + x + width / 2, y + height / 2);
        assert_eq!(navy_tile_at_pixel(&map, center), Some(tile));
        let odd = 3 * NavyBattle::tile_stride() + 4;
        let (ox, oy, ow, oh) = navy_tile_xywh(&map, odd);
        assert_eq!(ox, 4 * TACTICAL_TILE_WIDTH_PX + TACTICAL_TILE_WIDTH_PX / 2);
        assert_eq!(oy, 3 * TACTICAL_TILE_ROW_HEIGHT_PX - 60);
        assert_eq!(
            navy_tile_at_pixel(&map, IVec2::new(BOARD_LEFT + ox + ow / 2, oy + oh / 2)),
            Some(odd)
        );
        assert_eq!(
            navy_tile_at_pixel(&map, IVec2::new(BOARD_LEFT - 1, center.y)),
            None
        );
        assert_eq!(
            navy_tile_at_pixel(&map, IVec2::new(BOARD_LEFT, oy + oh / 2)),
            None
        );
        assert_eq!(
            navy_tile_at_pixel(&map, IVec2::new(BOARD_LEFT + BOARD_WIDTH, center.y)),
            None
        );
    }

    fn tile_click(app: &mut App, tile: i32) -> PointerClick {
        let (entity, field) = app
            .world_mut()
            .query::<(Entity, &NavalBattlefield)>()
            .single(app.world())
            .unwrap();
        let (x, y, width, height) = navy_tile_xywh(&field.viewport, tile);
        let point = IVec2::new(BOARD_LEFT + x + width / 2, y + height / 2);
        let bounds = IVec2::new(BATTLEFIELD_WIDTH_PX, BATTLEFIELD_HEIGHT_PX);
        assert!(
            IRect::from_corners(IVec2::ZERO, bounds).contains(point),
            "tile {tile} is outside the visible field"
        );
        crate::ui::tactical_viewport::click_at_pixel(entity, point)
    }

    fn click_tile(app: &mut App, tile: i32) {
        let click = tile_click(app, tile);
        app.world_mut().trigger(click);
        app.world_mut().flush();
    }

    #[test]
    fn defender_deployment_opens_on_visible_guides() {
        let mut app = test_app(player_naval_battle_state());
        app.update();
        let field = app
            .world_mut()
            .query::<&NavalBattlefield>()
            .single(app.world())
            .unwrap();
        let viewport = field.viewport;
        assert_eq!(viewport.origin.y, viewport.max_origin_y());
        assert_eq!(
            app.world().get::<Node>(field.surface).unwrap().top,
            px(-viewport.origin.y)
        );
        let reachable =
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .unwrap()
                .selected_reachable_tiles()
                .collect::<Vec<_>>();
        assert!(!reachable.is_empty());
        for tile in reachable {
            let (_, y, _, h) = navy_tile_xywh(&viewport, tile);
            assert!(
                y >= 0 && y + h <= BATTLEFIELD_HEIGHT_PX,
                "guide {tile} is offscreen"
            );
        }
    }

    #[test]
    fn naval_battle_projects_units_onto_stride_six_anchors() {
        let state = player_naval_battle_state();
        let probe = &mut state.clone().start();
        ensure_navy_battle(OPTIONS, probe);
        let expected: Vec<_> = navy_battle(probe.resource())
            .expect("interactive battle starts on enter")
            .units()
            .filter_map(|unit| {
                let (x, y, _, _) =
                    navy_tile_xywh(&TacticalViewport::navy(IVec2::ZERO), unit.tile()?);
                Some((x, y))
            })
            .collect();
        assert_eq!(
            navy_battle(probe.resource()).unwrap().stage(),
            NavyBattleStage::Deploying
        );
        assert!(
            expected.is_empty(),
            "player-as-defender starts undeployed; auto-deploy does not run first"
        );
        assert!(
            navy_battle(probe.resource())
                .unwrap()
                .selected_reachable_tiles()
                .any(|tile| tile == 5 * 0x1d),
            "retail DeployTacticalUnitToTile accepts defender rows tile/29 in 5..=6"
        );

        let mut app = test_app(state);
        app.update();
        app.update();

        let mut projected: Vec<_> = app
            .world_mut()
            .query::<(&NavalPiece, &Node)>()
            .iter(app.world())
            .filter(|(piece, _)| matches!(piece, NavalPiece::Ship(_)))
            .map(|(_, node)| node_left_top(node))
            .collect();
        projected.sort();
        let mut expected = expected;
        expected.sort();
        assert_eq!(projected, expected);
        let expected_caption = app.world_mut().access(
            |continuation: Res<TurnContinuation>,
             nations: Res<NationEntities>,
             names: Query<&CountryName>,
             roster: Res<FleetRoster>,
             owners: Query<&Owner, With<TaskForceId>>| {
                let pending = pending_naval_battle(&continuation).expect("pending encounter");
                navy_battle_caption(pending, &nations, &names, &roster, &owners)
            },
        );
        assert_eq!(caption(&mut app), expected_caption);
    }

    #[test]
    fn panning_moves_the_surface_and_keeps_deployment_guides() {
        let mut app = test_app(player_naval_battle_state());
        app.update();
        let dialog = app
            .world_mut()
            .query_filtered::<Entity, With<TacticalEdgeScroll>>()
            .single(app.world())
            .unwrap();
        let (surface, origin) = app
            .world_mut()
            .query::<&NavalBattlefield>()
            .single(app.world())
            .map(|field| (field.surface, field.viewport.origin.y))
            .unwrap();
        let guides: Vec<_> = app
            .world()
            .get::<Children>(surface)
            .unwrap()
            .iter()
            .collect();
        assert!(!guides.is_empty());
        test_support::touch_game(app.world_mut());
        app.update();
        let tick = test_support::game_ticks(app.world_mut());
        let cursor = |x| RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(Vec2::new(x, -0.499)),
        };
        app.world_mut().entity_mut(dialog).insert(cursor(-0.499));
        app.update();
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, px(-origin));
        app.world_mut().entity_mut(dialog).insert(cursor(0.0));
        app.update();
        let top = px(-origin + TACTICAL_TILE_ROW_HEIGHT_PX);
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, top);
        assert_eq!(test_support::game_ticks(app.world_mut()), tick);
        app.world_mut()
            .entity_mut(dialog)
            .insert(RelativeCursorPosition::default());
        // The visible tile immediately before the deployment band is invalid.
        // A rejected click must leave the game and manually panned camera alone.
        let before = GameSnapshot::capture(app.world());
        click_tile(&mut app, 144);
        app.update();
        assert!(GameSnapshot::capture(app.world()) == before);
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, top);
        test_support::touch_game(app.world_mut());
        app.update();
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, top);
        assert_eq!(
            app.world()
                .get::<Children>(surface)
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            guides
        );
    }

    #[test]
    fn deployment_hit_places_the_selected_ship_even_after_the_cursor_leaves() {
        let mut app = test_app(player_naval_battle_state());
        app.update();
        app.update();

        let ship = {
            let session = GameSnapshot::capture(app.world());
            let unit = navy_battle(&session.continuation)
                .unwrap()
                .selected_unit()
                .expect("core selected ship");
            assert!(unit.tile().is_none());
            unit.ship
        };
        let destination =
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .unwrap()
                .selected_reachable_tiles()
                .next()
                .unwrap();
        let click = tile_click(&mut app, destination);
        // A pending recenter has not moved the displayed surface yet.
        let mut field = app.world_mut().query::<&mut NavalBattlefield>();
        field.single_mut(app.world_mut()).unwrap().viewport.origin.y -= TACTICAL_TILE_ROW_HEIGHT_PX;
        app.world_mut().trigger(click);
        app.update();
        let after =
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .and_then(|battle| {
                    battle
                        .units()
                        .find(|unit| unit.ship == ship)
                        .and_then(NavyUnit::tile)
                })
                .expect("ship still in the battle");
        assert_eq!(after, destination);
        let entity = app
            .world_mut()
            .query::<(Entity, &NavalPiece)>()
            .iter(app.world())
            .find_map(|(entity, piece)| (*piece == NavalPiece::Ship(ship)).then_some(entity))
            .expect("deployed ship");
        let (x, y, _, _) = navy_tile_xywh(&TacticalViewport::navy(IVec2::ZERO), destination);
        assert_eq!(
            node_left_top(app.world().get::<Node>(entity).unwrap()),
            (x, y)
        );
        let ticks = |world: &World| {
            let ship = world.entity(entity);
            (
                ship.get_ref::<Node>().unwrap().last_changed(),
                ship.get_ref::<ImageNode>().unwrap().last_changed(),
            )
        };
        let before = ticks(app.world());
        test_support::touch_game(app.world_mut());
        app.update();
        assert_eq!(ticks(app.world()), before);
    }

    #[test]
    fn movement_preference_controls_only_the_visual_glide() -> anyhow::Result<()> {
        for enabled in [true, false] {
            let mut app = test_app(player_naval_battle_state());
            let settings = tempfile::tempdir()?;
            std::fs::write(
                settings.path().join("settings.ini"),
                format!("[Settings]\nPref5={}\n", i16::from(enabled)),
            )?;
            app.insert_resource(GamePreferences::load(settings.path()))
                .insert_resource(bevy::time::TimeUpdateStrategy::ManualDuration(
                    Duration::from_millis(32),
                ));
            app.update();
            let start = 145;
            click_tile(&mut app, start);
            app.update();
            let game = GameSnapshot::capture(app.world());
            let destination = navy_battle(&game.continuation)
                .unwrap()
                .selected_reachable_tiles()
                .next()
                .unwrap();
            let expected = &mut game.clone().start();
            assert_eq!(
                apply_navy_action(NavalBattleAction::Click(destination), OPTIONS, expected),
                Ok(NavyBattleProgress::default())
            );
            click_tile(&mut app, destination);
            app.update();
            let ship = app
                .world_mut()
                .query_filtered::<Entity, (With<ImageNode>, With<NavalPiece>)>()
                .single(app.world())?;
            let position = |app: &App| app.world().get::<UiTransform>(ship).unwrap().translation;
            let map = TacticalViewport::navy(IVec2::ZERO);
            let (x, y, _, _) = navy_tile_xywh(&map, start);
            let (tx, ty, _, _) = navy_tile_xywh(&map, destination);
            assert_eq!(
                node_left_top(app.world().get::<Node>(ship).unwrap()),
                (tx, ty)
            );
            assert_eq!(
                position(&app),
                if enabled {
                    Val2::px(x - tx, y - ty)
                } else {
                    Val2::ZERO
                }
            );
            for _ in 0..3 {
                app.update();
            }
            assert_eq!(position(&app), Val2::ZERO);
            assert!(app.world().get::<ShipGlide>(ship).is_none());
            assert!(GameSnapshot::capture(app.world()) == GameSnapshot::capture(expected));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn frigate_uses_the_report_atlas_and_damage_plays_six_frames() -> anyhow::Result<()> {
        use bevy::time::TimeUpdateStrategy;
        let mut app = crate::ui::test_support::retail_app(AppState::NavalBattle)?;
        crate::ui::insert_game_session_world(app.world_mut(), player_naval_battle_state());
        app.add_plugins(NavalBattlePlugin)
            .insert_resource(TimeUpdateStrategy::ManualDuration(Duration::ZERO));
        app.update();
        let click = tile_click(&mut app, 145);
        let field_entity = click.entity;
        let normalized = click.hit.position.unwrap().truncate();
        app.world_mut().trigger(click);
        app.update();
        // Deployment follows the hit, but the target portrait follows hover.
        let target = app
            .world()
            .get::<NavalBattlefield>(field_entity)
            .unwrap()
            .target;
        assert_eq!(
            app.world().get::<Visibility>(target),
            Some(&Visibility::Hidden)
        );
        app.world_mut()
            .entity_mut(field_entity)
            .insert(RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(normalized),
            });
        app.update();
        let field = app
            .world_mut()
            .query::<&NavalBattlefield>()
            .single(app.world())?;
        let (_surface, current, target) = (field.surface, field.current, field.target);
        let art = app
            .world_mut()
            .query::<&NavalBattleArt>()
            .single(app.world())?;
        let atlas = app
            .world()
            .resource::<Assets<Image>>()
            .get(&art.ships)
            .unwrap();
        assert_eq!(atlas.size(), UVec2::new(1280, 45));
        assert_eq!(atlas.data.as_ref().unwrap()[3], 0);
        let impacts = art.impact.clone();
        let ships = art.ships.clone();
        let ship = app
            .world_mut()
            .query_filtered::<Entity, (With<ImageNode>, With<NavalPiece>)>()
            .single(app.world())?;
        for entity in [ship, current, target] {
            let image = app.world().get::<ImageNode>(entity).unwrap();
            assert_eq!(image.image, ships);
            assert_eq!(image.rect, Some(Rect::new(80., 0., 160., 45.)));
            assert_eq!(
                app.world().get::<Visibility>(entity),
                Some(&Visibility::Inherited)
            );
        }
        let tile =
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .unwrap()
                .selected_unit()
                .unwrap()
                .tile()
                .unwrap();
        app.world_mut()
            .run_system_cached_with(show_ship_damage, vec![tile])
            .unwrap();
        app.update();
        app.insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
            32,
        )));
        let mut effect = app
            .world_mut()
            .query_filtered::<&ImageNode, With<NavalImpact>>();
        for frame in impacts {
            assert_eq!(effect.single(app.world())?.image, frame);
            app.update();
        }
        assert!(effect.iter(app.world()).next().is_none());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn modal_blocks_ship_orders_and_dialog_edge_scrolling() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::NavalBattle)?;
        crate::ui::insert_game_session_world(app.world_mut(), player_naval_battle_state());
        app.add_plugins(NavalBattlePlugin);
        app.update();

        let dialog = app
            .world_mut()
            .query_filtered::<Entity, With<TacticalEdgeScroll>>()
            .single(app.world())
            .unwrap();
        let (surface, origin) = app
            .world_mut()
            .query::<&NavalBattlefield>()
            .single(app.world())
            .map(|field| (field.surface, field.viewport.origin.y))?;
        let tile =
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .unwrap()
                .selected_reachable_tiles()
                .next()
                .unwrap();
        let tick = test_support::game_ticks(app.world_mut());
        let modal = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.world_mut()
            .entity_mut(dialog)
            .insert(RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(0.0, -0.499)),
            });
        click_tile(&mut app, tile);
        let scene = controls(&mut app);
        for entity in [scene.done, scene.retr, scene.auto] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert_eq!(test_support::game_ticks(app.world_mut()), tick);
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, px(-origin));

        app.world_mut().despawn(modal);
        app.update();
        assert_eq!(
            app.world().get::<Node>(surface).unwrap().top,
            px(-origin + TACTICAL_TILE_ROW_HEIGHT_PX)
        );
        click_tile(&mut app, tile);
        assert!(
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .unwrap()
                .units()
                .any(|unit| unit.tile() == Some(tile))
        );
        Ok(())
    }

    #[test]
    fn old_auto_control_cannot_start_a_followup_encounter() {
        let pending = player_naval_battle_state();
        let mut app = test_app(pending.clone());
        app.update();
        let auto = controls(&mut app).auto;

        // Consecutive naval battles reuse the screen. The followup has no
        // live battle until synchronization in Update.
        pending.clone().install(app.world_mut());
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        assert!(GameSnapshot::capture(app.world()) == pending);
        app.update();
        assert!(
            imperialism_simulation::navy_battle(&GameSnapshot::capture(app.world()).continuation)
                .is_some()
        );
    }

    #[test]
    fn repeated_auto_before_transition_resolves_only_the_pending_encounter() {
        let mut app = test_app(player_naval_battle_state());
        app.update();
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::NavalBattle
        );
        let auto = controls(&mut app).auto;
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        // The old button still exists until Bevy applies NextState.
        let after = GameSnapshot::capture(app.world());
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        assert!(GameSnapshot::capture(app.world()) == after);
        app.update();

        let session = GameSnapshot::capture(app.world());
        assert!(
            navy_battle(&session.continuation).is_none(),
            "auto-resolve commits the encounter"
        );
        assert_ne!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::NavalBattle
        );
    }
}
