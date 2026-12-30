mod animation;
mod projection;
#[cfg(test)]
mod tests;

use super::RetailUiAssets;
use super::cursor::{RequestedCursor, request_arrow_cursor, request_turn_event_cursor};
use super::fill_brackets;
use super::generated;
use super::hover_help::{HoverHelpText, bind_hover_help_texts};
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::retail::{RetailPictureSwap, RetailTree};
use super::retail_palette::view_mgr_color;
use super::retail_resources::MilitaryUnitKindRetailResources;
use super::session::{GameSession, TurnNavigation};
#[cfg(test)]
use super::tactical_viewport::BATTLEFIELD_HEIGHT_PX;
use super::tactical_viewport::{
    BATTLEFIELD_WIDTH_PX, TACTICAL_TILE_ROW_HEIGHT_PX, TACTICAL_TILE_WIDTH_PX, TacticalViewport,
    battlefield_cursor_pixel, rect_xywh,
};
use super::window::{
    bind_modal_keys, dismiss_on_activate, no_modal, set_window_position, spawn_modal_window,
};
use crate::AppState;
use crate::media::MusicDirector;
use animation::{
    advance_tactical_effects, advance_tactical_glides, finish_land_battle_animations,
    hide_gliding_units, play_next_battle_event, queue_land_battle_progress,
};
use bevy::picking::events::PointerClick;
use bevy::picking::pointer::PointerButton;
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
struct LandBattleEdgeScroll;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LandBattleAction {
    Click(TacticalHex),
    ConfirmRetreat,
    Skip,
    Done,
    Auto,
    Retreat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LandBattleStageButton {
    Done,
    Retreat,
}

fn land_battle_stage_button_art(
    button: LandBattleStageButton,
    stage: ArmyBattleStage,
) -> (PictureId, PictureId, u16) {
    match (button, stage) {
        (LandBattleStageButton::Done, ArmyBattleStage::Deploying) => {
            (PictureId::new(0xed4), PictureId::new(0xed5), 0x2e)
        }
        (LandBattleStageButton::Retreat, ArmyBattleStage::Deploying) => {
            (PictureId::new(0xed2), PictureId::new(0xed3), 0x2f)
        }
        (LandBattleStageButton::Done, ArmyBattleStage::Live) => {
            (PictureId::new(0xece), PictureId::new(0xecf), 0x22)
        }
        (LandBattleStageButton::Retreat, ArmyBattleStage::Live) => {
            (PictureId::new(0xed0), PictureId::new(0xed1), 0x23)
        }
    }
}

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

#[derive(Component)]
struct LandBattlefield {
    surface: Entity,
    scenery: Entity,
    pieces: Entity,
    hover: Entity,
    view_origin_x: i32,
    centered_selection: Option<(ArmyUnitId, Option<TacticalHex>)>,
    hovered_hex: Option<TacticalHex>,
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
    selection: Option<[Entity; 2]>,
}

#[derive(Component)]
struct LandBattleRetreatPrompt;

#[derive(Component)]
struct LandBattleResult(ArmyBattleSummary);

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

#[derive(Component)]
struct LandBattleAnimationQueue {
    events: std::vec::IntoIter<ArmyBattleEvent>,
}

#[derive(Component)]
struct LandBattleDestination(AppState);

type LandBattleAnimationBlock = Or<(
    With<LandBattleEffect>,
    With<LandBattleGlide>,
    With<LandBattleAnimationQueue>,
    With<LandBattleDestination>,
)>;

fn land_viewport(column_count: i32, origin_x: i32) -> TacticalViewport {
    TacticalViewport::land(column_count, origin_x)
}

fn hex_cell_xywh(viewport: &TacticalViewport, hex: TacticalHex) -> (i32, i32, i32, i32) {
    rect_xywh(viewport.cell_rect(hex.row(), hex.column()))
}

fn hex_unit_xywh(viewport: &TacticalViewport, hex: TacticalHex) -> (i32, i32, i32, i32) {
    rect_xywh(viewport.unit_rect(hex.row(), hex.column()))
}

fn hex_at_pixel(viewport: &TacticalViewport, x: i32, y: i32) -> Option<TacticalHex> {
    viewport
        .cell_at(IVec2::new(x, y))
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
                bind_land_battle_retreat_prompt,
                synchronize_land_battle_visuals,
                scroll_land_battle.run_if(no_modal),
                position_land_battle,
                track_land_battle_hover.run_if(no_modal),
                project_land_battle,
                project_land_battle_toolbar,
                project_land_battle_portraits,
                animate_land_battle_selection,
                finish_land_battle_animations,
                play_next_battle_event.run_if(no_modal),
                bind_land_battle_result,
                (advance_tactical_glides, advance_tactical_effects),
                hide_gliding_units,
                land_battle_keyboard.run_if(no_modal),
            )
                .chain()
                .run_if(in_state(AppState::LandBattle).and_then(resource_exists::<GameSession>)),
        )
        .add_systems(OnExit(AppState::LandBattle), reset_land_battle_cursor);
    }
}

fn reset_land_battle_cursor(mut requested: ResMut<RequestedCursor>) {
    request_arrow_cursor(&mut requested);
}

fn synchronize_interactive_army_battle(
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
    mut music: ResMut<MusicDirector>,
    field: Single<(Entity, &mut LandBattlefield)>,
    animations: Query<(), LandBattleAnimationBlock>,
    mut commands: Commands,
) {
    // The core can already be at the next encounter while the previous one's
    // movement and attacks are still playing on this surface.
    if !animations.is_empty()
        || session.game.pending_land_battle().is_none()
        || session.game.army_battle().is_some()
    {
        return;
    }
    let Some(progress) = session.game.synchronize_army_battle() else {
        return;
    };
    let (field, mut view) = field.into_inner();
    if session.game.army_battle().is_some() {
        commands.entity(field).remove::<LandBattleVisuals>();
        view.view_origin_x = 0;
        view.centered_selection = None;
    }
    queue_land_battle_progress(
        &mut commands,
        field,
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
            (fourcc!("done"), assets.ui_string(0x273d, 0x22)),
            (fourcc!("retr"), assets.ui_string(0x273d, 0x23)),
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
        .insert((RelativeCursorPosition::default(), LandBattleEdgeScroll));
    let help = tree.find(root, fourcc!("help"));
    let target = tree.find(root, fourcc!("targ"));
    let done = tree.find(root, fourcc!("done"));
    let auto = tree.find(root, fourcc!("auto"));
    let retreat = tree.find(root, fourcc!("retr"));
    commands
        .entity(help)
        .remove::<InteractionDisabled>()
        .observe(
            (|_: On<Activate>,
              mut commands: Commands,
              animations: Query<(), LandBattleAnimationBlock>| {
                if animations.is_empty() {
                    super::map_help::spawn(&mut commands, AppState::LandBattle);
                }
            })
            .run_if(no_modal),
        );
    commands
        .entity(target)
        .remove::<InteractionDisabled>()
        .observe(cycle_land_battle_target.run_if(no_modal));
    for (entity, action) in [
        (done, LandBattleAction::Done),
        (auto, LandBattleAction::Auto),
        (retreat, LandBattleAction::Retreat),
    ] {
        commands
            .entity(entity)
            .remove::<InteractionDisabled>()
            .observe(
                (move |_: On<Activate>, mut input: LandBattleInput| {
                    if input.animations.is_empty() {
                        input.apply(action);
                    }
                })
                .run_if(no_modal),
            );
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
    commands.entity(hover).insert(Visibility::Hidden);
    commands
        .entity(field)
        .insert((
            LandBattlefield {
                surface,
                scenery,
                pieces,
                hover,
                view_origin_x: 0,
                centered_selection: None,
                hovered_hex: None,
            },
            RelativeCursorPosition::default(),
            Pickable::default(),
        ))
        .observe(on_battlefield_click.run_if(no_modal));
    commands
        .entity(field)
        .entry::<Node>()
        .and_modify(|mut node| node.overflow = Overflow::clip());
    let mut portrait = |image, top: i32| {
        let experience = commands
            .spawn((
                ChildOf(image),
                Node {
                    position_type: PositionType::Absolute,
                    left: px(0),
                    top: px(top),
                    width: px(0),
                    height: px(10),
                    ..default()
                },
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
    result: Single<(Entity, &LandBattleResult), Added<LandBattleResult>>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let (root, result) = result.into_inner();
    let summary = result.0;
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
    let location = fill_brackets(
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
        fill_brackets(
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
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
}

fn bind_land_battle_retreat_prompt(
    mut commands: Commands,
    prompts: Query<Entity, Added<LandBattleRetreatPrompt>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
) {
    for root in &prompts {
        let linger = bind_linger_dialog(&mut commands, root, &tree);
        let body = assets.ui_string(0x273d, 0x32);
        linger.set_body(&mut commands, &mut assets, body);
        commands
            .entity(linger.okay)
            .remove::<InteractionDisabled>()
            .observe(on_confirm_land_battle_retreat);
        commands
            .entity(linger.cancel)
            .remove::<InteractionDisabled>();
    }
}

fn on_confirm_land_battle_retreat(_activate: On<Activate>, mut input: LandBattleInput) {
    if input.animations.is_empty() {
        input.apply(LandBattleAction::ConfirmRetreat);
    }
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
        unit_status_atlas: assets.keyed_picture(TACTICAL_UNIT_STATUS_ATLAS_PICTURE, 0),
        selection_color: assets.palette_color(0x13),
        inset_color: assets.palette_color(0),
        stat_background: assets.palette_color(view_mgr_color(0x33)),
        strength_color: assets.palette_color(view_mgr_color(6)),
        morale_color: assets.palette_color(view_mgr_color(0x34)),
        guide_primary: assets.palette_color(view_mgr_color(0x35)),
        guide_secondary: assets.palette_color(view_mgr_color(0x34)),
    };
    commands.entity(field).insert(visuals);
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

fn position_land_battle(
    session: Res<GameSession>,
    mut field: Single<&mut LandBattlefield>,
    mut nodes: Query<&mut Node>,
) {
    if !session.is_changed() && !field.is_changed() {
        return;
    }
    let Some(battle) = session.game.army_battle() else {
        return;
    };
    let selected = session
        .game
        .selected_army_unit()
        .map(|unit| (unit.id, unit.hex));
    if field.centered_selection != selected {
        if let Some((_, Some(hex))) = selected {
            field.view_origin_x =
                center_land_origin(field.view_origin_x, battle.column_count(), hex);
        }
        field.centered_selection = selected;
    }
    let mut surface = nodes
        .get_mut(field.surface)
        .expect("bound tactical surface");
    let left = px(-field.view_origin_x);
    if surface.left != left {
        surface.left = left;
    }
}

fn track_land_battle_hover(
    session: Res<GameSession>,
    field: Single<(&RelativeCursorPosition, &mut LandBattlefield)>,
    mut outlines: Query<(&mut Node, &mut Visibility)>,
    mut requested: ResMut<RequestedCursor>,
) {
    let (cursor, mut field) = field.into_inner();
    let battle = session.game.army_battle();
    let hovered = battle.and_then(|battle| {
        let (x, y) = battlefield_cursor_pixel(cursor)?;
        hex_at_pixel(
            &land_viewport(battle.column_count(), field.view_origin_x),
            x,
            y,
        )
    });
    if field.hovered_hex == hovered && !session.is_changed() && !requested.is_changed() {
        return;
    }
    if field.hovered_hex != hovered {
        field.hovered_hex = hovered;
        let (mut node, mut visibility) =
            outlines.get_mut(field.hover).expect("bound hover outline");
        if let Some(hex) = hovered {
            position_outline(&mut node, hex);
            *visibility = Visibility::Inherited;
        } else {
            *visibility = Visibility::Hidden;
        }
    }
    if let Some(resource) = battle.zip(hovered).and_then(|(battle, hex)| {
        land_battle_cursor_resource_id(battle.hover_action(hex, session.game.turn().active_nation))
    }) {
        request_turn_event_cursor(&mut requested, resource);
    } else {
        request_arrow_cursor(&mut requested);
    }
}

fn project_land_battle_toolbar(
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&LandBattleView>,
    field: Single<(Ref<LandBattleVisuals>, &mut HoverHelpText), With<LandBattlefield>>,
    mut visibilities: Query<&mut Visibility>,
    mut images: Query<&mut ImageNode>,
    mut swaps: Query<&mut RetailPictureSwap>,
    mut helps: Query<&mut HoverHelpText, Without<LandBattlefield>>,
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
    for (entity, button) in [
        (view.done, LandBattleStageButton::Done),
        (view.retreat, LandBattleStageButton::Retreat),
    ] {
        let (idle_id, active_id, help_index) = land_battle_stage_button_art(button, stage);
        let idle = assets.picture(idle_id);
        let active = assets.picture(active_id);
        if let Ok(mut image) = images.get_mut(entity) {
            image.image = idle.clone();
        }
        if let Ok(mut swap) = swaps.get_mut(entity) {
            swap.idle = idle;
            swap.active = active;
        }
        if let Ok(mut help) = helps.get_mut(entity) {
            help.0 = assets.ui_string(0x273d, help_index);
        }
    }
}

#[derive(bevy::ecs::system::SystemParam)]
struct BattlePortraits<'w, 's> {
    view: Single<'w, 's, &'static LandBattleView>,
    field: Single<
        'w,
        's,
        (
            Ref<'static, LandBattlefield>,
            Ref<'static, LandBattleVisuals>,
        ),
    >,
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
        let (field, visuals) = &*self.field;
        let refresh = session.is_changed() || visuals.is_added();
        if !refresh && !field.is_changed() {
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
            field.hovered_hex.and_then(|hex| battle.unit_at(hex)),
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
    time: Res<Time>,
    mut last_scroll_tick: Local<Option<u128>>,
    dialogs: Query<&RelativeCursorPosition, With<LandBattleEdgeScroll>>,
    mut fields: Query<&mut LandBattlefield>,
    session: Res<GameSession>,
    animations: Query<(), LandBattleAnimationBlock>,
) {
    if !animations.is_empty() {
        return;
    }
    let Ok(mut view) = fields.single_mut() else {
        return;
    };
    let Ok(cursor) = dialogs.single() else {
        return;
    };
    let Some(direction) = tactical_edge_scroll_direction(cursor) else {
        return;
    };
    let tick16 = time.elapsed().as_millis() / 16;
    if last_scroll_tick.is_some_and(|last| last + 3 >= tick16) {
        return;
    }
    *last_scroll_tick = Some(tick16);
    let Some(battle) = session.game.army_battle() else {
        return;
    };
    let origin = tactical_scroll_origin(view.view_origin_x, battle.column_count(), direction);
    if origin != view.view_origin_x {
        view.view_origin_x = origin;
    }
}

/// `TAmbitApplication::HandleCursor` checks the centered active 640x480 dialog,
/// not the maximized host window. `TTacticalBattleView::Scroll` accepts only a
/// pure left or right edge mask; corners include a vertical bit and therefore do
/// not pan the horizontal tactical viewport.
fn tactical_edge_scroll_direction(cursor: &RelativeCursorPosition) -> Option<i32> {
    if !cursor.cursor_over() {
        return None;
    }
    let point = cursor.normalized?;
    let horizontal = if point.x <= -0.5 + 4.0 / 640.0 {
        -1
    } else if point.x >= 0.5 - 4.0 / 640.0 {
        1
    } else {
        return None;
    };
    (point.y > -0.5 + 4.0 / 480.0 && point.y < 0.5 - 4.0 / 480.0).then_some(horizontal)
}

fn tactical_scroll_origin(origin: i32, column_count: i32, direction: i32) -> i32 {
    let maximum = ((column_count + 1) * TACTICAL_TILE_WIDTH_PX - BATTLEFIELD_WIDTH_PX).max(0);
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
    field: Single<'w, 's, Entity, With<LandBattlefield>>,
    animations: Query<'w, 's, (), LandBattleAnimationBlock>,
}

impl LandBattleInput<'_, '_> {
    fn apply(&mut self, action: LandBattleAction) {
        let progress = match action {
            LandBattleAction::Click(hex) => self
                .session
                .game
                .army_action_at(hex)
                .map(|(_, progress)| progress),
            LandBattleAction::Done => self.session.game.finish_selected_army_unit_action(),
            LandBattleAction::Auto => self.session.game.auto_play_army_battle_side(),
            LandBattleAction::Skip => self.session.game.skip_selected_army_unit_action(),
            LandBattleAction::Retreat
                if self
                    .session
                    .game
                    .army_battle()
                    .is_some_and(|battle| battle.stage() == ArmyBattleStage::Live) =>
            {
                spawn_linger_dialog(
                    &mut self.commands,
                    LandBattleRetreatPrompt,
                    AppState::LandBattle,
                );
                return;
            }
            LandBattleAction::Retreat | LandBattleAction::ConfirmRetreat => {
                self.session.game.retreat_from_army_battle()
            }
        };
        if let Ok(progress) = progress {
            queue_land_battle_progress(
                &mut self.commands,
                *self.field,
                progress,
                &mut self.navigation,
                &mut self.session.game,
                &mut self.music,
            );
        }
    }
}

fn on_battlefield_click(
    click: On<PointerClick>,
    fields: Query<(&RelativeCursorPosition, &LandBattlefield)>,
    mut input: LandBattleInput,
) {
    if click.button != PointerButton::Primary || !input.animations.is_empty() {
        return;
    }
    let Ok((cursor, view)) = fields.get(click.entity) else {
        return;
    };
    let Some((x, y)) = battlefield_cursor_pixel(cursor) else {
        return;
    };
    let Some(battle) = input.session.game.army_battle() else {
        return;
    };
    let map = land_viewport(battle.column_count(), view.view_origin_x);
    if let Some(target) = hex_at_pixel(&map, x, y) {
        input.apply(LandBattleAction::Click(target));
    }
}

fn cycle_land_battle_target(
    _activate: On<Activate>,
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut field: Single<&mut LandBattlefield>,
    animations: Query<(), LandBattleAnimationBlock>,
    mut audio: crate::media::RetailAudioAssets,
) {
    if !animations.is_empty() {
        return;
    }
    let Ok(cycle) = session.game.cycle_selected_army_target() else {
        return;
    };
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
    if !input.animations.is_empty() {
        return;
    }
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
    }
    if keys.just_pressed(KeyCode::KeyS) {
        input.apply(LandBattleAction::Skip);
    }
}
