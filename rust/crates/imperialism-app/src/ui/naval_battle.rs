//! Windows resolves naval combat strategically. Its dormant tactical code has
//! no ship view (decomp/docs/reference/navy_tactical_retail.md). For explicit
//! tactical encounters, reuse the sea battle report art and tactical effects.

use super::generated;
use super::retail::resources::{SHIP_ROSTER_ATLAS, ShipTypeRetailResources};
use super::retail::{RetailTree, absolute_node};
use super::session::{
    GameSession, ScreenAction, TurnNavigation, bind_control_action, screen_accepts_input,
};
#[cfg(test)]
use super::tactical_viewport::BATTLEFIELD_HEIGHT_PX;
use super::tactical_viewport::{
    BATTLEFIELD_WIDTH_PX, TACTICAL_TILE_ROW_HEIGHT_PX, TACTICAL_TILE_WIDTH_PX, TacticalEdgeScroll,
    TacticalScroll, TacticalViewport, battlefield_click_pixel, battlefield_cursor_pixel, rect_xywh,
};
use super::{GamePreferences, RetailUiAssets};
use crate::AppState;
use crate::media::MusicDirector;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui::RelativeCursorPosition;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{PictureId, fourcc};
use std::collections::HashMap;

const BOARD_WIDTH: i32 = (NavyBattle::tile_stride() * 2 + 1) * TACTICAL_TILE_WIDTH_PX / 2;
const BOARD_LEFT: i32 = (BATTLEFIELD_WIDTH_PX - BOARD_WIDTH) / 2;
const FRAME_MS: u128 = 32;

#[derive(Component, Default)]
struct NavalBattleRoot {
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
                project_naval_battle,
                project_naval_portraits,
                animate_naval_battle,
                position_naval_battle,
            )
                .chain()
                .run_if(in_state(AppState::NavalBattle).and_then(resource_exists::<GameSession>)),
        );
    }
}

fn synchronize_interactive_navy_battle(
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
    mut music: ResMut<MusicDirector>,
    mut field: Single<&mut NavalBattlefield>,
    mut captions: Query<&mut Text>,
) {
    if !field.is_added() && session.game.navy_battle().is_some() {
        return;
    }
    let Some(pending) = session.game.pending_naval_battle() else {
        return;
    };
    commands.entity(field.surface).despawn_children();
    field.viewport.origin = IVec2::ZERO;
    captions.get_mut(field.caption).expect("caption").0 =
        navy_battle_caption(&session.game, pending);
    if let Some(result) = session.game.synchronize_navy_battle() {
        finish_naval_battle(&mut session.game, result, &mut navigation, &mut music);
    } else {
        field.follow_selection(&session.game, None);
    }
}

fn spawn_naval_battle(mut commands: Commands, mut assets: RetailUiAssets) {
    commands.spawn_scene(generated::tactical_3800()).insert((
        NavalBattleRoot {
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

fn finish_naval_battle(
    game: &mut GameState,
    result: TacticalResult,
    navigation: &mut TurnNavigation,
    music: &mut MusicDirector,
) {
    music.cue_tactical_result(game.turn().active_nation, result.winner);
    navigation.apply(game, result.stop);
}

#[derive(bevy::ecs::system::SystemParam)]
struct NavalBattleInput<'w, 's> {
    session: ResMut<'w, GameSession>,
    navigation: TurnNavigation<'w, 's>,
    music: ResMut<'w, MusicDirector>,
    commands: Commands<'w, 's>,
    field: Single<'w, 's, &'static mut NavalBattlefield>,
    time: Res<'w, Time>,
}

impl NavalBattleInput<'_, '_> {
    fn apply(&mut self, action: NavalBattleAction) {
        // Auto can initialize an encounter itself. A second activation before
        // the next Update must neither replay a result nor skip the next fight.
        if self.navigation.transition_pending() || self.session.game.navy_battle().is_none() {
            return;
        }
        let previous = selected_tile(&self.session.game);
        // Rejected deployment leaves the board alone. A live click can
        // refresh reachable tiles after a sinking, even on rejection.
        let game = if self
            .session
            .game
            .navy_battle()
            .is_some_and(|b| b.stage() == NavyBattleStage::Deploying)
        {
            &mut self.session.bypass_change_detection().game
        } else {
            &mut self.session.game
        };
        let Ok(progress) = game.apply_navy_action(action) else {
            return;
        };
        self.session.set_changed();
        if let Some(result) = progress.completion {
            finish_naval_battle(
                &mut self.session.game,
                result,
                &mut self.navigation,
                &mut self.music,
            );
        } else {
            self.field.follow_selection(&self.session.game, previous);
        }
        for tile in progress.damaged_tiles {
            show_ship_damage(
                &mut self.commands,
                self.field.surface,
                tile,
                self.time.elapsed().as_millis(),
            );
        }
    }
}

fn show_ship_damage(commands: &mut Commands, surface: Entity, tile: i32, started: u128) {
    let (x, y, width, height) = navy_unit_xywh(&TacticalViewport::navy(IVec2::ZERO), tile);
    commands.spawn((
        NavalImpact { started },
        ChildOf(surface),
        absolute_node(x, y, width, height),
        ImageNode::default(),
        Pickable::IGNORE,
        ZIndex(2),
    ));
}

fn bind_naval_battle(
    mut commands: Commands,
    root: Single<(Entity, &NavalBattleRoot), Added<NavalBattleRoot>>,
    tree: RetailTree,
) {
    let (root, art) = *root;
    let dialog = tree.find(root, fourcc!("main"));
    commands
        .entity(dialog)
        .insert(TacticalEdgeScroll::default());
    let caption = tree.find(root, fourcc!("curs"));
    commands
        .entity(caption)
        .insert((Text::default(), TextColor(Color::WHITE)));
    for (tag, action) in [
        (fourcc!("done"), NavalBattleAction::Done),
        (fourcc!("auto"), NavalBattleAction::Auto),
        (fourcc!("retr"), NavalBattleAction::Retreat),
    ] {
        let entity = tree.find(root, tag);
        commands.entity(entity).remove::<InteractionDisabled>();
        bind_control_action(
            &mut commands,
            entity,
            || screen_accepts_input().and_then(resource_exists::<GameSession>),
            move |_: On<ScreenAction>, mut input: NavalBattleInput| input.apply(action),
        );
    }
    let viewport = TacticalViewport::navy(IVec2::ZERO);
    let field = tree.find(root, fourcc!("DLOG"));
    let current = tree.find(root, fourcc!("curr"));
    let target = tree.find(root, fourcc!("tpic"));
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
                .run_if(screen_accepts_input().and_then(resource_exists::<GameSession>)),
        );
    commands
        .entity(field)
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
}

fn selected_tile(game: &GameState) -> Option<i32> {
    let battle = game.navy_battle()?;
    // An undeployed defender's entire band can lie below the initial viewport.
    battle
        .selected_unit()?
        .tile()
        .or_else(|| battle.selected_reachable_tiles().next())
}

impl NavalBattlefield {
    fn follow_selection(&mut self, game: &GameState, previous: Option<i32>) {
        if let Some(tile) = selected_tile(game)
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
    session: Res<GameSession>,
    field: Single<Ref<NavalBattlefield>>,
    mut pieces: Query<(Entity, &NavalPiece, &mut Node)>,
    mut existing: Local<HashMap<NavalPiece, Entity>>,
    art: Single<&NavalBattleRoot>,
    preferences: Res<GamePreferences>,
    time: Res<Time>,
) {
    if !session.is_changed() && !field.is_added() {
        return;
    }
    let Some(battle) = session.game.navy_battle() else {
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

fn project_naval_portraits(
    session: Res<GameSession>,
    field: Single<(Ref<NavalBattlefield>, Ref<RelativeCursorPosition>)>,
    mut portraits: Query<(&mut ImageNode, &mut Visibility)>,
) {
    let (field, cursor) = field.into_inner();
    if !session.is_changed() && !cursor.is_changed() && !field.is_changed() {
        return;
    }
    let Some(battle) = session.game.navy_battle() else {
        return;
    };
    let hovered = battlefield_cursor_pixel(&cursor)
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
    art: Single<&NavalBattleRoot>,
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
    session: Res<GameSession>,
) {
    if session.game.navy_battle().is_none() {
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

fn navy_battle_caption(state: &GameState, battle: &PendingNavalBattle) -> String {
    let attacker_nation = state.task_force(battle.attacker).map(|force| force.nation);
    let defender_nation = state.task_force(battle.defender).map(|force| force.nation);
    let attacker = attacker_nation
        .and_then(|nation| state.nations().display_name(nation))
        .unwrap_or("");
    let defender = defender_nation
        .and_then(|nation| state.nations().display_name(nation))
        .unwrap_or("");
    format!("{attacker} engages {defender}")
}

fn on_battlefield_click(
    click: On<PointerClick>,
    mut input: NavalBattleInput,
    surfaces: Query<&Node>,
) {
    // Use the surface the player clicked, including during a pending pan.
    if let Some(point) = battlefield_click_pixel(&click)
        && let Val::Px(top) = surfaces
            .get(input.field.surface)
            .expect("battle surface")
            .top
        && let Some(tile) =
            navy_tile_at_pixel(&TacticalViewport::navy(IVec2::new(0, -top as i32)), point)
    {
        input.apply(NavalBattleAction::Click(tile));
    }
}

#[cfg(test)]
mod tests {
    use super::super::retail::RetailTag;
    use super::*;
    use crate::ui::test_support::beginning_of_game_parts;
    use bevy::state::app::StatesPlugin;
    use indexmap::IndexMap;
    use std::time::Duration;

    fn player_naval_battle_state() -> GameState {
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
        parts.ships.insert(
            attacker_ship,
            ShipState {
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
        parts.ships.insert(
            defender_ship,
            ShipState {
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
        parts.task_forces.insert(
            attacker_force,
            TaskForceState::from_parts(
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
        );
        parts.task_forces.insert(
            defender_force,
            TaskForceState::from_parts(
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
        );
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

        GameState::from_parts(parts)
    }

    fn test_app(state: GameState) -> App {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .add_plugins(StatesPlugin)
            .insert_resource(GameSession::new(state))
            .init_resource::<MusicDirector>()
            .init_resource::<crate::ui::GamePreferences>()
            .insert_state(AppState::NavalBattle)
            .add_systems(
                OnEnter(AppState::NavalBattle),
                (spawn_test_naval_battle, bind_naval_battle).chain(),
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
                    .run_if(
                        in_state(AppState::NavalBattle).and_then(resource_exists::<GameSession>),
                    ),
            );
        crate::ui::test_support::enable_visibility(&mut app);
        app
    }

    fn spawn_test_naval_battle(mut commands: Commands) {
        let root = commands
            .spawn((
                NavalBattleRoot::default(),
                Node::default(),
                DespawnOnExit(AppState::NavalBattle),
            ))
            .id();
        commands.spawn((RetailTag(fourcc!("main")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("curs")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("curr")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("tpic")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("done")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("auto")), Node::default(), ChildOf(root)));
        commands.spawn((RetailTag(fourcc!("retr")), Node::default(), ChildOf(root)));
        commands.spawn((
            RetailTag(fourcc!("DLOG")),
            Node {
                position_type: PositionType::Absolute,
                width: px(BATTLEFIELD_WIDTH_PX),
                height: px(BATTLEFIELD_HEIGHT_PX),
                ..default()
            },
            ChildOf(root),
        ));
    }

    fn action_entity(app: &mut App, tag: imperialism_formats::FourCc) -> Entity {
        app.world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find_map(|(entity, bound)| (bound.0 == tag).then_some(entity))
            .expect("naval-battle action is bound")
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
        let reachable = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_battle()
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
        let mut probe = state.clone();
        probe.ensure_navy_battle();
        let expected: Vec<_> = probe
            .navy_battle()
            .expect("interactive battle starts on enter")
            .units()
            .filter_map(|unit| {
                let (x, y, _, _) =
                    navy_tile_xywh(&TacticalViewport::navy(IVec2::ZERO), unit.tile()?);
                Some((x, y))
            })
            .collect();
        assert_eq!(
            probe.navy_battle().unwrap().stage(),
            NavyBattleStage::Deploying
        );
        assert!(
            expected.is_empty(),
            "player-as-defender starts undeployed; auto-deploy does not run first"
        );
        assert!(
            probe
                .navy_battle()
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
        let expected_caption = {
            let session = app.world().resource::<GameSession>();
            let pending = session
                .game
                .pending_naval_battle()
                .expect("pending encounter");
            navy_battle_caption(&session.game, pending)
        };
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
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        let tick = app.world().resource_ref::<GameSession>().last_changed();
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
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
        app.world_mut()
            .entity_mut(dialog)
            .insert(RelativeCursorPosition::default());
        // The visible tile immediately before the deployment band is invalid.
        // A rejected click must leave the session and manually panned camera alone.
        let before = app.world().resource::<GameSession>().game.clone();
        click_tile(&mut app, 144);
        app.update();
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
        assert!(app.world().resource::<GameSession>().game == before);
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, top);
        app.world_mut().resource_mut::<GameSession>().set_changed();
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
            let session = app.world().resource::<GameSession>();
            let unit = session
                .game
                .navy_battle()
                .unwrap()
                .selected_unit()
                .expect("core selected ship");
            assert!(unit.tile().is_none());
            unit.ship
        };
        let destination = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_battle()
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
        let after = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_battle()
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
        app.world_mut().resource_mut::<GameSession>().set_changed();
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
            let game = &app.world().resource::<GameSession>().game;
            let destination = game
                .navy_battle()
                .unwrap()
                .selected_reachable_tiles()
                .next()
                .unwrap();
            let mut expected = game.clone();
            assert_eq!(
                expected.apply_navy_action(NavalBattleAction::Click(destination)),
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
            assert!(app.world().resource::<GameSession>().game == expected);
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
        let (surface, current, target) = (field.surface, field.current, field.target);
        let art = app
            .world_mut()
            .query::<&NavalBattleRoot>()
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
        let tile = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_battle()
            .unwrap()
            .selected_unit()
            .unwrap()
            .tile()
            .unwrap();
        let now = app.world().resource::<Time>().elapsed().as_millis();
        show_ship_damage(&mut app.world_mut().commands(), surface, tile, now);
        app.world_mut().flush();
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
        let tile = app
            .world()
            .resource::<GameSession>()
            .game
            .navy_battle()
            .unwrap()
            .selected_reachable_tiles()
            .next()
            .unwrap();
        let tick = app.world().resource_ref::<GameSession>().last_changed();
        let modal = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.world_mut()
            .entity_mut(dialog)
            .insert(RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(0.0, -0.499)),
            });
        click_tile(&mut app, tile);
        for tag in [fourcc!("done"), fourcc!("retr"), fourcc!("auto")] {
            let entity = action_entity(&mut app, tag);
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            tick
        );
        assert_eq!(app.world().get::<Node>(surface).unwrap().top, px(-origin));

        app.world_mut().despawn(modal);
        app.update();
        assert_eq!(
            app.world().get::<Node>(surface).unwrap().top,
            px(-origin + TACTICAL_TILE_ROW_HEIGHT_PX)
        );
        click_tile(&mut app, tile);
        assert!(
            app.world()
                .resource::<GameSession>()
                .game
                .navy_battle()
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
        let auto = action_entity(&mut app, fourcc!("auto"));

        // Consecutive naval battles reuse the screen. The followup has no
        // live battle until synchronization in Update.
        app.insert_resource(GameSession::new(pending.clone()));
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        assert!(app.world().resource::<GameSession>().game == pending);
        app.update();
        assert!(
            app.world()
                .resource::<GameSession>()
                .game
                .navy_battle()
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
        let auto = action_entity(&mut app, fourcc!("auto"));
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        // The old button still exists until Bevy applies NextState.
        let after = app.world().resource::<GameSession>().game.clone();
        app.world_mut().trigger(Activate { entity: auto });
        app.world_mut().flush();
        assert!(app.world().resource::<GameSession>().game == after);
        app.update();

        let session = app.world().resource::<GameSession>();
        assert!(
            session.game.navy_battle().is_none(),
            "auto-resolve commits the encounter"
        );
        assert_ne!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::NavalBattle
        );
    }
}
