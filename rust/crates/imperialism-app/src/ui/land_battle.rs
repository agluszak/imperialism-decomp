mod animation;
mod deployment;
mod projection;
#[cfg(test)]
mod tests;

use super::RetailUiAssets;
use super::cursor::RequestedCursor;
use super::generated;
use super::hover_help::{HoverHelpText, bind_hover_help_texts};
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::retail::palette::view_mgr_color;
use super::retail::resources::MilitaryUnitKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree, absolute_node};
use super::session::{
    GameSession, ScreenAction, TurnNavigation, enqueue_screen_action, screen_accepts_input,
    screen_control_accepts_input,
};
#[cfg(test)]
use super::tactical_viewport::{BATTLEFIELD_HEIGHT_PX, BATTLEFIELD_WIDTH_PX};
use super::tactical_viewport::{
    TACTICAL_TILE_ROW_HEIGHT_PX, TACTICAL_TILE_WIDTH_PX, TacticalEdgeScroll, TacticalScroll,
    TacticalViewport, battlefield_click_pixel, battlefield_cursor_pixel, rect_xywh,
};
use super::widgets::RetailPictureSwap;
use super::window::{
    DialogChoice, bind_dialog_choice, bind_modal_keys, no_modal, set_window_position,
    spawn_modal_window,
};
use crate::AppState;
use crate::media::MusicDirector;
use animation::{
    advance_tactical_effects, advance_tactical_glides, finish_land_battle_animations,
    hide_gliding_units, play_next_battle_event, queue_land_battle_progress,
};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui::RelativeCursorPosition;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{PictureId, RetailTextStylePreset, SoundId, fourcc};
use projection::{
    animate_land_battle_selection, position_outline, project_land_battle, spawn_hex_outline,
};

const TACTICAL_SURFACE_WIDTH_PX: i32 = 0x5dc;
const TACTICAL_SURFACE_HEIGHT_PX: i32 = 0x1c2;
const TACTICAL_UNIT_CELL_PX: i32 = 0x32;
const FORT_STRIP_WIDTH_PX: i32 = 0x11e;
const TACTICAL_COMPOSITION_PICTURE_BASE: PictureId = PictureId::new(0xf0a);
const TACTICAL_FORT_STRIP_PICTURE: PictureId = PictureId::new(0xf0e);
const TACTICAL_UNIT_ATLAS_PICTURE: PictureId = PictureId::new(0xee2);
const TACTICAL_FORT_ATLAS_BASE: PictureId = PictureId::new(0xee6);
const TACTICAL_NO_FORT_ATLAS_PICTURE: PictureId = PictureId::new(0xee7);
const TACTICAL_EFFECT_ATLAS_PICTURE: PictureId = PictureId::new(0xeeb);
const TACTICAL_EXPERIENCE_STRIP_PICTURE: PictureId = PictureId::new(800);
const TACTICAL_UNIT_STATUS_ATLAS_PICTURE: PictureId = PictureId::new(0x244);
// `TTacArmyView` passes `0x24` to the legacy blitter after selecting palette
// `0x10`. `RetailAssets::indexed_picture` exposes the resulting DIB indices,
// where that keyed magenta is index `0x10` (the 0xee2 atlas confirms this).
const TACTICAL_TRANSPARENT_INDEX: u8 = 0x10;

#[derive(Component)]
struct LandBattleRoot;

#[derive(Component)]
struct LandBattleView {
    help: Entity,
    target: Entity,
    done: Entity,
    auto: Entity,
    retreat: Entity,
    coat: Entity,
    current_portrait: BattlePortrait,
    other_portrait: BattlePortrait,
}

struct BattlePortrait {
    image: Entity,
    experience: Entity,
}

/// The outline and target portrait follow the same hovered hex. Playback
/// and camera changes alone do not invalidate either widget.
#[derive(Component, Default, PartialEq)]
#[require(RequestedCursor)]
struct BattleHover(Option<TacticalHex>);

#[derive(Component)]
#[require(BattleTimeline)]
struct LandBattlefield {
    surface: Entity,
    scenery: Entity,
    pieces: Entity,
    view_origin_x: i32,
}

#[derive(Component)]
#[cfg_attr(test, derive(Default))]
struct LandBattleVisuals {
    backdrop: Handle<Image>,
    fort_strip: Handle<Image>,
    unit_atlas: Handle<Image>,
    fort_atlas: Handle<Image>,
    effect_atlas: Handle<Image>,
    experience_strip: Handle<Image>,
    unit_status_atlas: Handle<Image>,
    selection_color: Color,
    inset_color: Color,
    stat_background: Color,
    strength_color: Color,
    morale_color: Color,
    guide_primary: Color,
    guide_secondary: Color,
}

#[derive(Component)]
struct LandBattleUnit {
    id: ArmyUnitId,
    sprite: Entity,
    strength: Entity,
    morale: Entity,
    flag_border: Entity,
    flag_outline: Entity,
}

#[derive(Component)]
struct LandBattleEffect {
    base_picture: PictureId,
    frame_count: u8,
    frame: u8,
    next_tick: u128,
}

#[derive(Component)]
struct LandBattleGlide {
    unit: ArmyUnitId,
    from: TacticalHex,
    to: TacticalHex,
    frame: u8,
    next_tick: u128,
}

#[derive(Component, Default)]
struct BattleTimeline {
    active: Option<BattlePlayback>,
}

/// One committed action owns its effects and any deferred handoff. Set this
/// directly on the timeline so a second observer cannot replace the action before
/// Bevy flushes the commands that spawn the first effect.
struct BattlePlayback {
    events: std::vec::IntoIter<ArmyBattleEvent>,
    destination: Option<AppState>,
}

fn playback_idle(timeline: Single<&BattleTimeline>) -> bool {
    timeline.active.is_none()
}

fn battle_control_accepts_input(entity: Entity) -> impl SystemCondition<()> {
    screen_control_accepts_input(entity).and_then(playback_idle)
}

fn battle_accepts_input() -> impl SystemCondition<()> {
    screen_accepts_input().and_then(playback_idle)
}

fn land_viewport(column_count: i32, origin_x: i32) -> TacticalViewport {
    TacticalViewport::land(column_count, origin_x)
}

fn hex_cell_xywh(viewport: &TacticalViewport, hex: TacticalHex) -> (i32, i32, i32, i32) {
    rect_xywh(viewport.cell_rect(hex.row(), hex.column()))
}

fn hex_unit_xywh(viewport: &TacticalViewport, hex: TacticalHex) -> (i32, i32, i32, i32) {
    rect_xywh(viewport.unit_rect(hex.row(), hex.column()))
}

fn hex_at_pixel(viewport: &TacticalViewport, point: IVec2) -> Option<TacticalHex> {
    viewport
        .cell_at(point)
        .and_then(|(row, column)| TacticalHex::from_row_column(row, column))
}

fn center_land_origin(current: i32, column_count: i32, selected: TacticalHex) -> i32 {
    let mut viewport = land_viewport(column_count, current);
    viewport.center_on(selected.row(), selected.column());
    viewport.origin.x
}

pub(crate) struct LandBattlePlugin;

impl Plugin for LandBattlePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::LandBattle),
            (spawn_land_battle, bind_land_battle).chain(),
        )
        .add_systems(
            Update,
            (
                synchronize_interactive_army_battle,
                synchronize_land_battle_visuals,
                scroll_land_battle.run_if(battle_accepts_input()),
                position_land_battle,
                track_land_battle_hover.run_if(no_modal),
                project_land_battle,
                project_land_battle_toolbar,
                project_land_battle_portraits,
                animate_land_battle_selection,
                finish_land_battle_animations.run_if(no_modal),
                play_next_battle_event.run_if(no_modal),
                (advance_tactical_glides, advance_tactical_effects),
                hide_gliding_units,
                land_battle_keyboard.run_if(battle_accepts_input()),
            )
                .chain()
                .run_if(in_state(AppState::LandBattle).and_then(resource_exists::<GameSession>)),
        );
    }
}

fn synchronize_interactive_army_battle(
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
    mut music: ResMut<MusicDirector>,
    field: Single<(Entity, &mut LandBattlefield, &mut BattleTimeline)>,
    mut commands: Commands,
) {
    // The core can already be at the next encounter while the previous one's
    // movement and attacks are still playing on this surface.
    let (field, mut view, mut timeline) = field.into_inner();
    if timeline.active.is_some() || session.game.pending_land_battle().is_none() {
        return;
    }
    if session.game.army_battle().is_some() {
        if view.is_added() {
            LandBattlefield::follow_selection(view, &session.game, None);
        }
        return;
    }
    let Some(progress) = session.game.synchronize_army_battle() else {
        return;
    };
    music.cue_land_battle();
    if session.game.army_battle().is_some() {
        commands.entity(field).remove::<LandBattleVisuals>();
        view.view_origin_x = 0;
        LandBattlefield::follow_selection(view, &session.game, None);
    }
    queue_land_battle_progress(
        &mut timeline,
        progress,
        &mut navigation,
        &mut session.game,
        &mut music,
    );
}

fn spawn_land_battle(mut commands: Commands) {
    let root = commands.spawn_scene(generated::tactical_3800()).id();
    commands
        .entity(root)
        .insert((LandBattleRoot, DespawnOnExit(AppState::LandBattle)));
}

fn bind_land_battle(
    mut commands: Commands,
    root: Single<Entity, Added<LandBattleRoot>>,
    tree: RetailTree,
    assets: Res<crate::RetailAssetsResource>,
) {
    let view = bind_land_battle_controls(&mut commands, *root, &tree);
    // HoverHelpBar + recovered curs style come from codegen / Windows deltas.
    bind_hover_help_texts(
        &mut commands,
        *root,
        &tree,
        [
            (fourcc!("help"), assets.ui_string(0x273d, 0x20)),
            (fourcc!("targ"), assets.ui_string(0x273d, 0x21)),
            (fourcc!("auto"), assets.ui_string(0x273d, 0x24)),
            (fourcc!("DLOG"), String::new()),
        ],
    );
    commands.entity(*root).insert(view);
}

fn bind_land_battle_controls(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
) -> LandBattleView {
    commands
        .entity(tree.try_find(root, fourcc!("main")).unwrap_or(root))
        .insert(TacticalEdgeScroll::default());
    let help = tree.find(root, fourcc!("help"));
    let target = tree.find(root, fourcc!("targ"));
    let done = tree.find(root, fourcc!("done"));
    let auto = tree.find(root, fourcc!("auto"));
    let retreat = tree.find(root, fourcc!("retr"));
    // A prior activation can open the retreat dialog or start playback in this flush.
    for button in [help, target, done, auto, retreat] {
        commands
            .entity(button)
            .remove::<InteractionDisabled>()
            .observe(enqueue_screen_action.run_if(battle_accepts_input()));
    }
    let show_help = |_: On<ScreenAction>, mut commands: Commands| {
        super::map_help::spawn(&mut commands, AppState::LandBattle);
    };
    commands
        .entity(help)
        .observe(show_help.run_if(battle_control_accepts_input(help)));
    commands
        .entity(target)
        .observe(cycle_land_battle_target.run_if(battle_control_accepts_input(target)));
    for (entity, control) in [
        (done, ArmyBattleControl::Done),
        (auto, ArmyBattleControl::Auto),
        (retreat, ArmyBattleControl::Retreat),
    ] {
        let activate = move |_: On<ScreenAction>, mut input: LandBattleInput| {
            if control == ArmyBattleControl::Retreat
                && input
                    .session
                    .game
                    .army_battle()
                    .is_some_and(|battle| battle.stage() == ArmyBattleStage::Live)
            {
                let root = spawn_linger_dialog(&mut input.commands, AppState::LandBattle);
                input
                    .commands
                    .run_system_cached_with(bind_land_battle_retreat_prompt, root);
            } else {
                input.apply(control);
            }
        };
        commands
            .entity(entity)
            .observe(activate.run_if(battle_control_accepts_input(entity)));
    }
    let field = tree.find(root, fourcc!("DLOG"));
    let layer = |commands: &mut Commands, parent| {
        commands
            .spawn((
                ChildOf(parent),
                Node {
                    position_type: PositionType::Absolute,
                    width: px(TACTICAL_SURFACE_WIDTH_PX),
                    height: px(TACTICAL_SURFACE_HEIGHT_PX),
                    ..default()
                },
                Pickable::IGNORE,
            ))
            .id()
    };
    let surface = layer(commands, field);
    let scenery = layer(commands, surface);
    let pieces = layer(commands, surface);
    let hover = spawn_hex_outline(commands, surface, Color::WHITE, 5, 0);
    commands
        .entity(hover)
        .insert((BattleHover::default(), Visibility::Hidden));
    commands
        .entity(field)
        .insert((
            LandBattlefield {
                surface,
                scenery,
                pieces,
                view_origin_x: 0,
            },
            RelativeCursorPosition::default(),
            Pickable::default(),
        ))
        .observe(on_battlefield_click.run_if(battle_accepts_input()));
    commands
        .entity(field)
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
    let mut portrait = |image, top: i32| {
        let experience = commands
            .spawn((
                ChildOf(image),
                absolute_node(0, top, 0, 10),
                ImageNode::default(),
                Visibility::Hidden,
                Pickable::IGNORE,
            ))
            .id();
        BattlePortrait { image, experience }
    };
    LandBattleView {
        help,
        target,
        done,
        auto,
        retreat,
        coat: tree.find(root, fourcc!("coat")),
        current_portrait: portrait(tree.find(root, fourcc!("curr")), -10),
        other_portrait: portrait(tree.find(root, fourcc!("tpic")), -11),
    }
}

/// TTacticalBattle::CheckForVictory uses the defender's name even when
/// resolving later stacks has already transferred ownership of the province.
fn bind_land_battle_result(
    In((root, summary)): In<(Entity, ArmyBattleSummary)>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let game = &session.game;
    let player = game.turn().active_nation;
    let won = summary.winner == player;
    let view = tree.view(root);
    // TTacticalAdiosPicture::DoPostCreate centers all three labels and
    // positions the window via TViewMgr::GetTopLeftFor's tactical bounds.
    commands
        .entity(view.find(fourcc!("WIND")))
        .entry::<Node>()
        .and_modify(|mut node| {
            if let (Val::Px(width), Val::Px(height)) = (node.width, node.height) {
                let size = IVec2::new(width as i32, height as i32);
                set_window_position(
                    &mut node,
                    IVec2::new(5, 30) + (IVec2::new(630, 448) - size) / 2,
                );
            }
        });
    let picture = PictureId::new(if won { 0xeed } else { 0xefb }).offset(i16::from(player.get()));
    commands
        .entity(view.find(fourcc!("DLOG")))
        .insert(ImageNode::new(assets.picture(picture)));

    let title = match (player == summary.attacker, won) {
        (true, true) => 3,
        (true, false) => 1,
        (false, true) => 6,
        (false, false) => 4,
    };
    let name = |nation| game.nations().display_name(nation).unwrap_or_default();
    let location = assets.fill_brackets(
        &assets.get_string(0x273d, 7),
        &[
            &game.map().provinces[summary.province].name,
            name(summary.defender),
        ],
    );
    let casualties = |nation, count: usize| {
        let index = match count {
            0 => 0x26,
            1 => 0x25,
            _ => 0x24,
        };
        assets.fill_brackets(
            &assets.get_string(0x273d, index),
            &[name(nation), &count.to_string()],
        )
    };
    let info = format!(
        "{}\n\n{}",
        casualties(summary.attacker, summary.attacker_losses),
        casualties(summary.defender, summary.defender_losses)
    );
    let frame = view.find(fourcc!("info"));
    commands
        .entity(frame)
        .entry::<Node>()
        .and_modify(|mut node| {
            node.align_items = AlignItems::Center;
        });
    let body = commands
        .spawn((
            ChildOf(frame),
            Node {
                width: percent(100),
                ..default()
            },
            Pickable::IGNORE,
        ))
        .id();
    for (field, text, size) in [
        (
            view.find(fourcc!("titl")),
            assets.get_string(0x273d, title),
            12,
        ),
        (view.find(fourcc!("loca")), location, 10),
        (body, info, 10),
    ] {
        let (font, layout, height, _) = assets.text_style(RetailTextStylePreset::built(size, 1));
        commands.entity(field).insert((
            Text::new(text),
            font,
            layout,
            height,
            TextColor(assets.palette_color(0)),
        ));
    }
    let okay = view.find(fourcc!("okay"));
    bind_dialog_choice(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
}

fn bind_land_battle_retreat_prompt(
    In(root): In<Entity>,
    mut commands: Commands,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    let body = assets.ui_string(0x273d, 0x32);
    linger.set_confirmation_body(&mut commands, &assets, body);
    commands
        .entity(linger.okay)
        .observe(on_confirm_land_battle_retreat.run_if(playback_idle));
}

fn on_confirm_land_battle_retreat(_choice: On<DialogChoice>, mut input: LandBattleInput) {
    input.apply(ArmyBattleControl::Retreat);
}

fn synchronize_land_battle_visuals(
    mut commands: Commands,
    session: Res<GameSession>,
    fields: Query<Entity, (With<LandBattlefield>, Without<LandBattleVisuals>)>,
    mut assets: RetailUiAssets,
) {
    let (Ok(field), Some(battle)) = (fields.single(), session.game.army_battle()) else {
        return;
    };
    let composition_class = battle.composition_class();
    let picture = TACTICAL_COMPOSITION_PICTURE_BASE.offset(
        i16::try_from(composition_class).expect("retail tactical composition class fits i16"),
    );
    let visuals = LandBattleVisuals {
        backdrop: assets.picture(picture),
        fort_strip: assets.picture(TACTICAL_FORT_STRIP_PICTURE),
        unit_atlas: assets.keyed_picture(TACTICAL_UNIT_ATLAS_PICTURE, TACTICAL_TRANSPARENT_INDEX),
        fort_atlas: assets.keyed_picture(
            if battle.fort_level() == FortLevel::None {
                TACTICAL_NO_FORT_ATLAS_PICTURE
            } else {
                TACTICAL_FORT_ATLAS_BASE.offset(i16::from(battle.fort_level().retail()))
            },
            TACTICAL_TRANSPARENT_INDEX,
        ),
        effect_atlas: assets
            .keyed_picture(TACTICAL_EFFECT_ATLAS_PICTURE, TACTICAL_TRANSPARENT_INDEX),
        experience_strip: assets.keyed_picture(
            TACTICAL_EXPERIENCE_STRIP_PICTURE,
            TACTICAL_TRANSPARENT_INDEX,
        ),
        unit_status_atlas: assets.picture(TACTICAL_UNIT_STATUS_ATLAS_PICTURE),
        selection_color: assets.palette_color(0x13),
        inset_color: assets.palette_color(0),
        stat_background: assets.palette_color(view_mgr_color(0x33)),
        strength_color: assets.palette_color(view_mgr_color(6)),
        morale_color: assets.palette_color(view_mgr_color(0x34)),
        guide_primary: assets.palette_color(view_mgr_color(0x35)),
        guide_secondary: assets.palette_color(view_mgr_color(0x34)),
    };
    commands.entity(field).insert(visuals);
    if battle.stage() == ArmyBattleStage::Deploying {
        let root = spawn_modal_window(
            &mut commands,
            generated::tactical_3865(),
            AppState::LandBattle,
        );
        commands.run_system_cached_with(deployment::bind_deployment_choice, root);
    }
}

/// Retail `cursorsByHoverState` plus the 0x400/0x403 reachability refinement.
const fn land_battle_cursor_resource_id(action: HoverAction) -> Option<u16> {
    Some(match action {
        HoverAction::None => return None,
        HoverAction::Wait => 0x402,
        HoverAction::Invalid | HoverAction::Done => 0x3f0,
        HoverAction::Deploy => 0x3ec,
        HoverAction::Move => 0x3ed,
        HoverAction::Attack => 0x3fc,
        HoverAction::Dig => 0x3ff,
        HoverAction::Rally => 0x41d,
        HoverAction::Mine => 0x3fe,
        HoverAction::Melee => 0x3fd,
        HoverAction::CanAttack => 0x403,
        HoverAction::Unreachable => 0x400,
        HoverAction::Undeploy => 0x41c,
    })
}

fn selected_position(game: &GameState) -> Option<(ArmyUnitId, TacticalHex)> {
    let unit = game.selected_army_unit()?;
    Some((unit.id, unit.hex?))
}

impl LandBattlefield {
    // Follow a new unit or a move. An unrelated redraw must preserve a manual pan.
    fn follow_selection(
        mut view: Mut<Self>,
        game: &GameState,
        previous: Option<(ArmyUnitId, TacticalHex)>,
    ) {
        if let Some(position) = selected_position(game)
            && Some(position) != previous
            && let Some(battle) = game.army_battle()
        {
            let origin = center_land_origin(view.view_origin_x, battle.column_count(), position.1);
            if origin != view.view_origin_x {
                view.view_origin_x = origin;
            }
        }
    }
}

fn position_land_battle(
    field: Single<&LandBattlefield, Changed<LandBattlefield>>,
    mut nodes: Query<&mut Node>,
) {
    nodes
        .get_mut(field.surface)
        .expect("bound tactical surface")
        .map_unchanged(|node| &mut node.left)
        .set_if_neq(px(-field.view_origin_x));
}

fn track_land_battle_hover(
    session: Res<GameSession>,
    field: Single<(Ref<RelativeCursorPosition>, Ref<LandBattlefield>)>,
    outline: Single<(
        &mut BattleHover,
        &mut Node,
        &mut Visibility,
        &mut RequestedCursor,
    )>,
) {
    let (cursor, field) = field.into_inner();
    let (mut hover, mut node, mut visibility, mut requested) = outline.into_inner();
    if !session.is_changed() && !field.is_changed() && !cursor.is_changed() && !hover.is_added() {
        return;
    }
    let battle = session.game.army_battle();
    let hovered = battle.and_then(|battle| {
        let point = battlefield_cursor_pixel(&cursor)?;
        hex_at_pixel(
            &land_viewport(battle.column_count(), field.view_origin_x),
            point,
        )
    });
    if hover.set_if_neq(BattleHover(hovered)) {
        if let Some(hex) = hovered {
            position_outline(&mut node, hex);
            *visibility = Visibility::Inherited;
        } else {
            *visibility = Visibility::Hidden;
        }
    } else if !session.is_changed() {
        return;
    }
    let resource = battle.zip(hovered).and_then(|(battle, hex)| {
        land_battle_cursor_resource_id(battle.hover_action(hex, session.game.turn().active_nation))
    });
    requested.set_if_neq(resource.map_or(RequestedCursor::Arrow, RequestedCursor::TurnEvent));
}

fn project_land_battle_toolbar(
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&LandBattleView>,
    field: Single<(Ref<LandBattleVisuals>, &mut HoverHelpText), With<LandBattlefield>>,
    mut visibilities: Query<&mut Visibility>,
    mut images: Query<&mut ImageNode>,
    mut assets: RetailUiAssets,
) {
    let (visuals, mut field_help) = field.into_inner();
    if !session.is_changed() && !visuals.is_added() {
        return;
    }
    let Some(battle) = session.game.army_battle() else {
        return;
    };
    let name = session
        .game
        .selected_army_unit()
        .and_then(|unit| session.game.military_unit(unit.id.source()))
        .map_or("", MilitaryUnitState::name);
    if field_help.0 != name {
        name.clone_into(&mut field_help.0);
    }
    let coat = assets.picture(tactical_coat_picture(battle.nation(battle.active_side())));
    images
        .get_mut(view.coat)
        .expect("land battle coat")
        .map_unchanged(|node| &mut node.image)
        .set_if_neq(coat);

    let stage = battle.stage();
    let visibility = if stage == ArmyBattleStage::Deploying {
        Visibility::Hidden
    } else {
        Visibility::Inherited
    };
    let mut stage_changed = visuals.is_added();
    for entity in [view.target, view.auto] {
        let changed = visibilities
            .get_mut(entity)
            .expect("land battle toolbar control")
            .set_if_neq(visibility);
        if changed || visuals.is_added() {
            stage_changed = true;
            if stage == ArmyBattleStage::Deploying {
                commands.entity(entity).insert(InteractionDisabled);
            } else {
                commands.entity(entity).remove::<InteractionDisabled>();
            }
        }
    }
    if !stage_changed {
        return;
    }
    let buttons = match stage {
        ArmyBattleStage::Deploying => [(view.done, 0xed4, 0x2e), (view.retreat, 0xed2, 0x2f)],
        ArmyBattleStage::Live => [(view.done, 0xece, 0x22), (view.retreat, 0xed0, 0x23)],
    };
    for (entity, picture, help_index) in buttons {
        commands.entity(entity).insert((
            RetailPictureSwap::consecutive(&mut assets, PictureId::new(picture)),
            HoverHelpText(assets.ui_string(0x273d, help_index)),
        ));
    }
}

#[derive(bevy::ecs::system::SystemParam)]
struct BattlePortraits<'w, 's> {
    view: Single<'w, 's, &'static LandBattleView>,
    hover: Single<'w, 's, Ref<'static, BattleHover>>,
    visuals: Single<'w, 's, Ref<'static, LandBattleVisuals>>,
    images: Query<
        'w,
        's,
        (
            &'static mut ImageNode,
            &'static mut Visibility,
            &'static mut Node,
        ),
    >,
}

impl BattlePortraits<'_, '_> {
    fn project(
        &mut self,
        session: &Res<GameSession>,
        mut picture: impl FnMut(PictureId) -> Handle<Image>,
    ) {
        let visuals = &self.visuals;
        let refresh = session.is_changed() || visuals.is_added();
        if !refresh && !self.hover.is_changed() {
            return;
        }
        let Some(battle) = session.game.army_battle() else {
            return;
        };
        let mut draw = |portrait: &BattlePortrait, unit: Option<ArmyUnitView>| {
            let [(image, mut visible, _), (mut strip, mut bar_visible, bar)] = self
                .images
                .get_many_mut([portrait.image, portrait.experience])
                .expect("portrait and experience strip are bound together");
            let Some(unit) = unit else {
                visible.set_if_neq(Visibility::Hidden);
                return;
            };
            visible.set_if_neq(Visibility::Inherited);
            let defender = unit.side == BattleSide::Defender;
            image
                .map_unchanged(|n| &mut n.image)
                .set_if_neq(picture(unit.unit_type.tactical_portrait_picture(defender)));
            let experience = session
                .game
                .military_unit(unit.id.source())
                .map_or(0, MilitaryUnitState::experience);
            let width = i32::from(unit.quality) * 11 + i32::from(experience % 100 > 0x31) * 5;
            bar_visible.set_if_neq(if width > 0 {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
            bar.map_unchanged(|node| &mut node.width)
                .set_if_neq(px(width));
            let rect = Some(Rect::new(0.0, 0.0, width as f32, 10.0));
            if strip.image != visuals.experience_strip || strip.rect != rect {
                strip.image = visuals.experience_strip.clone();
                strip.rect = rect;
            }
        };
        if refresh {
            draw(
                &self.view.current_portrait,
                session.game.selected_army_unit(),
            );
        }
        draw(
            &self.view.other_portrait,
            self.hover.0.and_then(|hex| battle.unit_at(hex)),
        );
    }
}

fn project_land_battle_portraits(
    mut portraits: BattlePortraits,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
) {
    portraits.project(&session, |id| assets.picture(id));
}

fn tactical_coat_picture(nation: NationId) -> PictureId {
    PictureId::new(0xea6).offset(i16::from(nation.get()))
}

fn scroll_land_battle(
    scroll: TacticalScroll,
    mut view: Single<&mut LandBattlefield>,
    session: Res<GameSession>,
) {
    if let Some(battle) = session.game.army_battle()
        && let Some(direction) = scroll.step(IVec2::X)
    {
        let origin = tactical_scroll_origin(view.view_origin_x, battle.column_count(), direction);
        if origin != view.view_origin_x {
            view.view_origin_x = origin;
        }
    }
}

fn tactical_scroll_origin(origin: i32, column_count: i32, direction: i32) -> i32 {
    let maximum = land_viewport(column_count, origin).max_origin_x();
    if direction < 0 && origin > 0 {
        origin - TACTICAL_TILE_WIDTH_PX
    } else if direction > 0 && origin < maximum - TACTICAL_TILE_WIDTH_PX {
        origin + TACTICAL_TILE_WIDTH_PX
    } else {
        origin
    }
}

#[derive(bevy::ecs::system::SystemParam)]
struct LandBattleInput<'w, 's> {
    commands: Commands<'w, 's>,
    session: ResMut<'w, GameSession>,
    navigation: TurnNavigation<'w, 's>,
    music: ResMut<'w, MusicDirector>,
    field: Single<'w, 's, &'static mut LandBattlefield>,
    timeline: Single<'w, 's, &'static mut BattleTimeline>,
}

impl LandBattleInput<'_, '_> {
    fn apply(&mut self, control: ArmyBattleControl) {
        self.issue(|game| game.apply_army_control(control));
    }

    fn issue(
        &mut self,
        action: impl FnOnce(&mut GameState) -> Result<ArmyBattleProgress, ArmyActionRejection>,
    ) {
        let previous = selected_position(&self.session.game);
        // A live hit refreshes reachable hexes even if the order is rejected.
        // Only deployment can reject a hit without changing the battle.
        let game = if self
            .session
            .game
            .army_battle()
            .is_some_and(|b| b.stage() == ArmyBattleStage::Deploying)
        {
            &mut self.session.bypass_change_detection().game
        } else {
            &mut self.session.game
        };
        let Ok(progress) = action(game) else {
            return;
        };
        self.session.set_changed();
        LandBattlefield::follow_selection(self.field.reborrow(), &self.session.game, previous);
        queue_land_battle_progress(
            &mut self.timeline,
            progress,
            &mut self.navigation,
            &mut self.session.game,
            &mut self.music,
        );
    }
}

fn on_battlefield_click(
    click: On<PointerClick>,
    mut input: LandBattleInput,
    surfaces: Query<&Node>,
) {
    let Some(point) = battlefield_click_pixel(&click) else {
        return;
    };
    let Some(battle) = input.session.game.army_battle() else {
        return;
    };
    // A previous order can have requested a pan before the displayed surface moves.
    let Val::Px(left) = surfaces
        .get(input.field.surface)
        .expect("battle surface")
        .left
    else {
        return;
    };
    let map = land_viewport(battle.column_count(), -left as i32);
    if let Some(target) = hex_at_pixel(&map, point) {
        input.issue(|game| game.army_action_at(target).map(|(_, progress)| progress));
    }
}

fn cycle_land_battle_target(
    _: On<ScreenAction>,
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut field: Single<&mut LandBattlefield>,
    mut audio: crate::media::RetailAudioAssets,
) {
    let Ok(cycle) = session
        .bypass_change_detection()
        .game
        .cycle_selected_army_target()
    else {
        return;
    };
    session.set_changed();
    if !cycle.has_target {
        audio.play(&mut commands, SoundId::new(0x1b5a));
    }
    if let Some(center) = cycle.center
        && let Some(battle) = session.game.army_battle()
    {
        field.view_origin_x =
            center_land_origin(field.view_origin_x, battle.column_count(), center);
    }
}

fn land_battle_keyboard(
    keys: Res<ButtonInput<KeyCode>>,
    view: Single<&LandBattleView>,
    mut input: LandBattleInput,
) {
    let entity = if keys.just_pressed(KeyCode::Space) {
        Some(view.target)
    } else if keys.just_pressed(KeyCode::KeyD) {
        Some(view.done)
    } else if keys.just_pressed(KeyCode::KeyH) {
        Some(view.help)
    } else {
        None
    };
    if let Some(entity) = entity {
        input.commands.trigger(Activate { entity });
    } else if keys.just_pressed(KeyCode::KeyS) {
        input.apply(ArmyBattleControl::Skip);
    }
}
