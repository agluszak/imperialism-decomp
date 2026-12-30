//! Post-combat `TBattleReportView` / `TBattleDetailBook`.

use super::diplomacy_map::{TileInk, compose_diplomacy_map};
use super::generated;
use super::retail::RetailTree;
use super::retail_raster::IndexedRasterExt;
use super::satellite_preview::nation_owner_palette;
use super::session::{BattleReportPresentation, GameSession, TurnNavigation, screen_accepts_input};
use super::window::{bind_modal_keys, dismiss_on_activate, spawn_modal_window};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{
    BattleReportSideText, BattleReportText, PictureId, RetailTextStylePreset, fourcc,
};

const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const MAP_WIDTH: f32 = 540.0;
const MAP_HEIGHT: f32 = 300.0;
const MARKER_ATLAS: PictureId = PictureId::new(803);
const MARKER_CELL: f32 = 18.0;
const DETAIL_ROW_WIDTH: f32 = 236.0;
const DETAIL_ROW_HEIGHT: f32 = 49.0;
const DETAIL_ROWS_PER_PAGE: usize = 6;
const ARMY_CHECKBOX_ATLAS: i16 = 0xdb8;
const NAVY_CHECKBOX_ATLAS: i16 = 0xdba;
const MERC_CHECKBOX_ATLAS: i16 = 0xdbb;
const EXPERIENCE_STRIP: i16 = 800;
/// Retail's blit selects palette index `0x10` as transparent; `0x24` is the blitter flags.
const KEYED_TRANSPARENT: u8 = 0x10;
const COMMODITY_ICON_BASE: i16 = 700;
const COMMODITY_ICON_WIDTH: f32 = 32.0;
const COMMODITY_ICON_HEIGHT: f32 = 23.0;
const BATTLE_REPORT_ITEM_IDENTITY: u32 = 0x6974_656d;
const BATTLE_REPORT_RUPT_IDENTITY: u32 = 0x7275_7074;
const BATTLE_REPORT_MERC_IDENTITY: u32 = 0x6d65_7263;
const SHIP_ATLAS_OFFSETS: [i16; 14] = [
    0, 0, 0, 0, 0xa0, 0, 0, 0x140, 0x1e0, 0x280, 0, 0x320, 0x3c0, 0x460,
];
const MERCHANT_ATLAS_SLOTS: [i16; 14] = [0, 0, 1, 0, 0, 2, 3, 0, 0, 0, 4, 0, 0, 0];

#[derive(Component)]
struct BattleReportScreen;

#[derive(Component)]
struct BattleReportMarker {
    report: usize,
    sprite: i32,
}

#[derive(Component)]
struct BattleReportView {
    selected: usize,
    result: Entity,
    location: Entity,
    friendly_admiral: Entity,
    enemy_admiral: Entity,
    friendly_ships: Entity,
    enemy_ships: Entity,
    friendly_flag: Entity,
    enemy_flag: Entity,
    previous: Entity,
    next: Entity,
    info: Entity,
}

impl BattleReportView {
    fn has_details(&self, game: &GameState) -> bool {
        game.battle_reports()
            .get(self.selected)
            .is_some_and(|report| {
                report
                    .sides
                    .values()
                    .any(|side| side.nation == game.turn().active_nation)
            })
    }
}

#[derive(Component)]
struct BattleReportDetailView {
    page: usize,
    page_count: usize,
    page_panel: Entity,
    pagf_panel: Entity,
    lcor: Entity,
    rcor: Entity,
    army_atlas: Handle<Image>,
    navy_atlas: Handle<Image>,
    merc_atlas: Handle<Image>,
    experience_strip: Handle<Image>,
}

pub(crate) struct BattleReportPlugin;

impl Plugin for BattleReportPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::BattleReport),
            (spawn_battle_report, bind_battle_report).chain(),
        )
        .add_systems(
            Update,
            (
                render_battle_report,
                super::diplomacy_map::layout_diplomacy_nation_label_entities,
                blink_selected_battle_report_marker,
                (bind_detail, render_detail).chain(),
            )
                .run_if(in_state(AppState::BattleReport).and_then(resource_exists::<GameSession>)),
        );
    }
}

fn spawn_battle_report(mut commands: Commands) {
    let root = commands.spawn_scene(generated::diplo_1351()).id();
    commands
        .entity(root)
        .insert((BattleReportScreen, DespawnOnExit(AppState::BattleReport)));
}

fn bind_battle_report(
    mut commands: Commands,
    root: Single<Entity, Added<BattleReportScreen>>,
    tree: RetailTree,
    mut assets: super::RetailUiAssets,
    mut session: ResMut<GameSession>,
    mut reports: ResMut<BattleReportPresentation>,
) {
    let root = *root;
    let main = tree.find(root, fourcc!("main"));
    spawn_battle_report_map(&mut commands, &mut assets, main, &mut session.game);
    // Every surviving player with reports visits this screen before the
    // newspaper autosave. Reopening the book preserves the original captions.
    if reports.0.is_empty() {
        reports.0 = generate_battle_report_texts(&session.game, &assets);
    }
    let okay = tree.find(root, fourcc!("okay"));
    commands
        .entity(okay)
        .observe(on_battle_report_close.run_if(screen_accepts_input()));
    commands
        .entity(root)
        .insert(super::game_shell::GameNavigation::Report { end: Some(okay) });
    commands
        .entity(tree.find(root, fourcc!("quer")))
        .remove::<InteractionDisabled>()
        .observe(
            (|_: On<Activate>, mut commands: Commands| {
                super::map_help::spawn(&mut commands, AppState::BattleReport);
            })
            .run_if(screen_accepts_input()),
        );
    bind_modal_keys(&mut commands, root, Some(okay), None);
    let info = tree.find(root, fourcc!("info"));
    commands
        .entity(info)
        .observe(on_battle_report_detail.run_if(screen_accepts_input()));
    let previous = tree.find(root, fourcc!("prev"));
    let next = tree.find(root, fourcc!("next"));
    let last = session.game.battle_reports().len().saturating_sub(1);
    for (entity, is_previous) in [(previous, true), (next, false)] {
        commands.entity(entity).observe(
            (move |_: On<Activate>, view: Single<&mut BattleReportView>| {
                let selected = if is_previous {
                    view.selected.saturating_sub(1)
                } else {
                    (view.selected + 1).min(last)
                };
                view.into_inner()
                    .map_unchanged(|view| &mut view.selected)
                    .set_if_neq(selected);
            })
            .run_if(screen_accepts_input()),
        );
    }
    commands.entity(root).insert(BattleReportView {
        selected: 0,
        result: tree.find(root, fourcc!("resu")),
        location: tree.find(root, fourcc!("loca")),
        friendly_admiral: tree.find(root, fourcc!("fadm")),
        enemy_admiral: tree.find(root, fourcc!("eadm")),
        friendly_ships: tree.find(root, fourcc!("fshp")),
        enemy_ships: tree.find(root, fourcc!("eshp")),
        friendly_flag: tree.find(root, fourcc!("fflg")),
        enemy_flag: tree.find(root, fourcc!("eflg")),
        previous,
        next,
        info,
    });
}

/// Projects the selected report's text, flags, and step/info visibility.
fn render_battle_report(
    mut commands: Commands,
    session: Res<GameSession>,
    reports: Res<BattleReportPresentation>,
    view: Single<&BattleReportView, Changed<BattleReportView>>,
    mut assets: super::RetailUiAssets,
    mut texts: Query<&mut Text>,
    mut flags: Query<&mut ImageNode>,
) {
    let reports_game = session.game.battle_reports();
    let Some(report) = reports_game.get(view.selected) else {
        for entity in [
            view.result,
            view.location,
            view.friendly_admiral,
            view.enemy_admiral,
            view.friendly_ships,
            view.enemy_ships,
        ] {
            texts
                .get_mut(entity)
                .expect("bound battle-report text")
                .0
                .clear();
        }
        return;
    };
    let report_text = &reports.0[view.selected];
    let participant = report.displayed_side;
    let other = other_side(participant);
    texts
        .get_mut(view.result)
        .expect("bound battle-report text")
        .0 = battle_report_result_text(&assets, &session.game, report);
    texts
        .get_mut(view.location)
        .expect("bound battle-report text")
        .0 = battle_report_location_text(&assets, &session.game, report);
    texts
        .get_mut(view.friendly_admiral)
        .expect("bound battle-report text")
        .0 = report_text[participant].name.clone();
    texts
        .get_mut(view.enemy_admiral)
        .expect("bound battle-report text")
        .0 = report_text[other].name.clone();
    texts
        .get_mut(view.friendly_ships)
        .expect("bound battle-report text")
        .0 = report_text[participant].overlay.clone();
    texts
        .get_mut(view.enemy_ships)
        .expect("bound battle-report text")
        .0 = report_text[other].overlay.clone();
    for (flag, side) in [(view.friendly_flag, participant), (view.enemy_flag, other)] {
        flags.get_mut(flag).expect("bound battle-report flag").image =
            assets.picture(battle_report_flag_picture(report.sides[side].nation));
    }
    let count = reports_game.len();
    for (entity, visible) in [
        (view.previous, view.selected != 0),
        (view.next, view.selected + 1 < count),
        (view.info, view.has_details(&session.game)),
    ] {
        set_report_control(&mut commands, entity, visible);
    }
}

fn set_report_control(commands: &mut Commands, entity: Entity, visible: bool) {
    if visible {
        commands
            .entity(entity)
            .insert(Visibility::Inherited)
            .remove::<InteractionDisabled>();
    } else {
        commands
            .entity(entity)
            .insert((Visibility::Hidden, InteractionDisabled));
    }
}

fn battle_report_flag_picture(nation: NationId) -> PictureId {
    PictureId::new(0x1130 + i16::from(nation.get()))
}

/// Reports and territory are fixed until the book closes. Only the marker
/// highlight changes as the player pages through this snapshot.
fn spawn_battle_report_map(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    main: Entity,
    state: &mut GameState,
) {
    let marker_atlas = assets.keyed_picture(MARKER_ATLAS, KEYED_TRANSPARENT);
    let map_entity = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(MAP_LEFT),
                top: px(MAP_TOP),
                width: px(MAP_WIDTH),
                height: px(MAP_HEIGHT),
                overflow: Overflow::clip(),
                ..default()
            },
            ChildOf(main),
        ))
        .observe(on_battle_report_map_click.run_if(screen_accepts_input()))
        .id();
    super::diplomacy_map::spawn_diplomacy_nation_labels(
        commands,
        assets,
        map_entity,
        state,
        NationId::all(),
    );
    let picture = compose_diplomacy_map(|tile| {
        state.map()[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .map_or(TileInk::Empty, |id| TileInk::Fill(nation_owner_palette(id)))
    });
    let image = picture.to_keyed_image(assets.default_dib_palette(), 0x10);
    commands
        .entity(map_entity)
        .insert(ImageNode::new(assets.add_image(image)));
    let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
    let geometry = state.map().geometry();
    // Retail walks this one-based list from count down to one. The crowd grid
    // is mutated after every marker. Spawning in that same order also puts
    // the lowest ordinal on top for overlapping picks, as in DoMouseCommand.
    for (index, report) in state.battle_reports().iter().enumerate().rev() {
        let Some(tile) = battle_report_tile(state, report) else {
            continue;
        };
        let tile = battle_report_marker_tile(geometry, tile, &mut crowd);
        let (row, column) = geometry.row_column(tile);
        let point = super::diplomacy_map::diplomacy_tile_pixel(row, column) - IVec2::splat(9);
        let sprite = battle_report_marker_sprite(state, report);
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(point.x),
                top: px(point.y),
                width: px(MARKER_CELL),
                height: px(MARKER_CELL),
                ..default()
            },
            ImageNode {
                image: marker_atlas.clone(),
                rect: Some(marker_rect(sprite)),
                ..default()
            },
            BattleReportMarker {
                report: index,
                sprite,
            },
            ChildOf(map_entity),
            Pickable::default(),
            ZIndex(1),
        ));
    }
}

fn blink_selected_battle_report_marker(
    time: Res<Time>,
    view: Single<Ref<BattleReportView>>,
    mut last_phase: Local<bool>,
    mut markers: Query<(&BattleReportMarker, &mut ImageNode)>,
) {
    // TBattleReportView flips the selected sprite column every 15 idle ticks.
    let phase = (time.elapsed().as_millis() / 250) & 1 == 0;
    if !view.is_changed() && *last_phase == phase {
        return;
    }
    *last_phase = phase;
    for (marker, image) in &mut markers {
        let highlighted = phase && marker.report == view.selected;
        image
            .map_unchanged(|image| &mut image.rect)
            .set_if_neq(Some(marker_rect(marker.sprite + i32::from(highlighted))));
    }
}

fn on_battle_report_map_click(
    click: On<PointerClick>,
    markers: Query<&BattleReportMarker>,
    view: Single<&mut BattleReportView>,
) {
    if click.button == PointerButton::Primary
        && let Ok(marker) = markers.get(click.original_event_target())
    {
        view.into_inner()
            .map_unchanged(|view| &mut view.selected)
            .set_if_neq(marker.report);
    }
}

fn battle_report_location_text(
    assets: &RetailAssetsResource,
    state: &GameState,
    report: &BattleReport,
) -> String {
    match report.location {
        BattleReportLocation::Zone(id) => state
            .ocean()
            .zones
            .get(usize::from(id.get()))
            .map(|zone| zone.zone().display_name.clone())
            .unwrap_or_default(),
        BattleReportLocation::Province(id) => {
            let province = &state.map().provinces[id];
            let owner = province
                .city_tile()
                .and_then(|tile| state.map()[tile].owner_nation)
                .and_then(TileOwnerTag::nation)
                .and_then(|nation| state.nation(nation))
                .map(|nation| nation.display_name.as_str())
                .unwrap_or("");
            assets
                .get_string(0x273d, 7)
                .replace("[1]", &province.name)
                .replace("[2]", owner)
                + " "
        }
    }
}

/// `TBattleReportView::DoPostCreate` marker placement: spiral outward from the
/// report's map cell on a 60×108 crowding grid until a free hex is found, then
/// mark a radius-3 neighborhood around it as crowded. The steps replicate retail
/// `TMapMgr::StepHexRowColByDirectionWithWrapRules`, which wraps columns around
/// the map edges when the map is bounded.
fn battle_report_marker_tile(geometry: MapGeometry, origin: TileId, crowd: &mut [u8]) -> TileId {
    let cell = i32::from(origin.get());
    let (mut row, mut column) = (cell / 108, cell % 108);
    let mut ring_leg = 1;
    let mut leg_step = 0;
    let mut radius = 0;
    let mut found_cell = cell;
    step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, 4);
    step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, ring_leg);
    while radius < 10 {
        if let Some(probe) = crowd_probe(row, column)
            && crowd[probe as usize] == 0
        {
            found_cell = probe;
            break;
        }
        leg_step += 1;
        if leg_step >= radius {
            leg_step = 0;
            ring_leg += 1;
            if ring_leg >= 6 {
                ring_leg = 0;
                radius += 1;
                step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, 4);
            }
        }
        step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, ring_leg);
    }
    (row, column) = (found_cell / 108, found_cell % 108);
    let mut ring = 0;
    let mut mark_leg = 1;
    let mut mark_step = 0;
    let mut mark_leg_len = found_cell % 108;
    step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, 4);
    step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, mark_leg);
    while ring < 3 {
        if let Some(probe) = crowd_probe(row, column) {
            crowd[probe as usize] += 1;
        }
        mark_step += 1;
        if mark_step >= mark_leg_len {
            mark_step = 0;
            mark_leg += 1;
            if mark_leg >= 6 {
                mark_leg = 0;
                mark_leg_len += 1;
                ring += 1;
                step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, 4);
            }
        }
        step_hex_row_col_by_wrap_rules(geometry, &mut row, &mut column, mark_leg);
    }
    crowd[found_cell as usize] += 1;
    TileId::new(u16::try_from(found_cell).expect("battle-report marker tile fits the map"))
}

fn crowd_probe(row: i32, column: i32) -> Option<i32> {
    ((0..STRATEGIC_MAP_HEIGHT as i32).contains(&row)
        && (0..STRATEGIC_MAP_WIDTH as i32).contains(&column))
    .then_some(row * STRATEGIC_MAP_WIDTH as i32 + column)
}

/// Retail `TMapMgr::StepHexRowColByDirectionWithWrapRules` integer row/column
/// stepping, including its out-of-bounds column wrap quirk.
fn step_hex_row_col_by_wrap_rules(
    geometry: MapGeometry,
    row: &mut i32,
    column: &mut i32,
    direction: i32,
) {
    if direction == 4 || (direction > 2 && *row & 1 == 0) {
        let next = *column - 1;
        *column = next;
        if next < 0 && !geometry.wraps_horizontally() {
            *column = STRATEGIC_MAP_WIDTH as i32 - 1;
        }
    } else if direction == 1 || (direction < 3 && *row & 1 != 0) {
        let next = *column + 1;
        *column = next;
        if next >= STRATEGIC_MAP_WIDTH as i32 && !geometry.wraps_horizontally() {
            *column = 0;
        }
    }
    if direction == 5 || direction == 0 {
        *row -= 1;
    } else if direction == 3 || direction == 2 {
        *row += 1;
    }
}

fn battle_report_result_text(
    assets: &RetailAssetsResource,
    state: &GameState,
    report: &BattleReport,
) -> String {
    let (group, index) = battle_report_result_string_index(state, report);
    assets.get_string(group, index)
}

/// `RefreshMapContextSelectionPanelAndInfoLabels`: the `resu` string group and
/// (0-based, pre-`GetString` increment) index recovered from the report kind,
/// the winner/active-nation relation, and land-battle site ownership.
fn battle_report_result_string_index(state: &GameState, report: &BattleReport) -> (u16, u16) {
    let active = state.turn().active_nation;
    let winner = report.participant.unwrap_or(report.displayed_side);
    let relation = if report.sides[winner].nation == active {
        1_i16
    } else if report.sides[other_side(winner)].nation == active {
        -1
    } else {
        0
    };
    match report.kind {
        BattleReportKind::MerchantInterception => (0x273c, (relation + 4) as u16),
        BattleReportKind::SeaBattle => (0x273c, (relation + 7) as u16),
        BattleReportKind::PreemptedLandBattle => (0x273d, (relation + 39) as u16),
        BattleReportKind::UncontestedTakeover => (0x273d, (relation + 42) as u16),
        BattleReportKind::LandBattle => {
            let report_sides_are_same = report.displayed_side == winner;
            let report_participant_is_active = report.sides[winner].nation == active;
            let active_nation_is_other_report_side = relation != 0 && !report_participant_is_active;
            let displayed_participant_is_active =
                report.sides[report.displayed_side].nation == active;
            let mut other_nation = report.sides[BattleReportSideSlot::Left].nation;
            if other_nation == active {
                other_nation = report.sides[BattleReportSideSlot::Right].nation;
            }
            let BattleReportLocation::Province(province) = report.location else {
                unreachable!("land battle reports store a province");
            };
            let active_nation_owns_battle_site = state.capitol_province(active) == Some(province);
            let other_nation_owns_battle_site =
                state.capitol_province(other_nation) == Some(province);
            let index = if active_nation_owns_battle_site && displayed_participant_is_active {
                47
            } else if active_nation_owns_battle_site && active_nation_is_other_report_side {
                48
            } else if report_participant_is_active
                && report_sides_are_same
                && other_nation_owns_battle_site
            {
                47
            } else if report_participant_is_active && report_sides_are_same {
                3
            } else if report_participant_is_active {
                6
            } else if active_nation_is_other_report_side && report_sides_are_same {
                4
            } else if active_nation_is_other_report_side {
                1
            } else if report_sides_are_same {
                2
            } else {
                5
            };
            (0x273d, index)
        }
    }
}

fn battle_report_tile(state: &GameState, report: &BattleReport) -> Option<TileId> {
    match report.location {
        BattleReportLocation::Province(province) => state.map().provinces[province].city_tile(),
        // Retail places Battle Report markers on `TZone::tileOrTerrainId0c`,
        // which projects to `target_tile` (not `active_tile`).
        BattleReportLocation::Zone(zone) => state
            .ocean()
            .zones
            .get(usize::from(zone.get()))
            .and_then(|zone| zone_report_marker_tile(zone.zone().target_tile)),
    }
}

/// Sea-report map markers use the zone's `target_tile` only.
fn zone_report_marker_tile(target_tile: Option<TileId>) -> Option<TileId> {
    target_tile
}

fn battle_report_marker_sprite(state: &GameState, report: &BattleReport) -> i32 {
    let active = state.turn().active_nation;
    let participant = report.participant.unwrap_or(BattleReportSideSlot::Left);
    let other = other_side(participant);
    let base = if report.sides[participant].nation == active {
        0
    } else if report.sides[other].nation == active {
        4
    } else {
        8
    };
    base + i32::from(report.kind == BattleReportKind::MerchantInterception) * 2
}

fn other_side(side: BattleReportSideSlot) -> BattleReportSideSlot {
    match side {
        BattleReportSideSlot::Left => BattleReportSideSlot::Right,
        BattleReportSideSlot::Right => BattleReportSideSlot::Left,
    }
}

fn marker_rect(sprite: i32) -> Rect {
    Rect::from_corners(
        Vec2::new(sprite as f32 * MARKER_CELL, 0.0),
        Vec2::new((sprite + 1) as f32 * MARKER_CELL, MARKER_CELL),
    )
}

fn on_battle_report_close(
    _activate: On<Activate>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if let Some(destination) = session.optional_report_return() {
        navigation.next.set(destination);
        return;
    }
    let stop = session.game.close_post_combat_reports();
    navigation.apply(&mut session.game, stop);
}

fn on_battle_report_detail(
    _activate: On<Activate>,
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&BattleReportView>,
) {
    // The info button may still reflect the prior selection until Update.
    if !view.has_details(&session.game) {
        return;
    }
    let (modal, _window) = spawn_modal_window(&mut commands, generated::diplo_1352());
    commands
        .entity(modal)
        .insert((DetailBookRoot, DespawnOnExit(AppState::BattleReport)));
}

/// Marker on the diplo_1352 detail book so `bind_detail` does not claim other modals.
#[derive(Component)]
struct DetailBookRoot;

fn bind_detail(
    mut commands: Commands,
    root: Single<Entity, Added<DetailBookRoot>>,
    tree: RetailTree,
    mut assets: super::RetailUiAssets,
    session: Res<GameSession>,
    reports: Res<BattleReportPresentation>,
    view: Single<&BattleReportView>,
) {
    let root = *root;
    // The modal owns input, so the selected engagement cannot change under it.
    let report = &session.game.battle_reports()[view.selected];
    let captions = &reports.0[view.selected];
    let page_panel = tree.find(root, fourcc!("page"));
    let pagf_panel = tree.find(root, fourcc!("pagf"));
    let lcor = tree.find(root, fourcc!("lcor"));
    let rcor = tree.find(root, fourcc!("rcor"));
    let okay = tree.find(root, fourcc!("okay"));
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
    for (entity, previous) in [(lcor, true), (rcor, false)] {
        commands.entity(entity).observe(
            move |_: On<Activate>, mut detail: Single<&mut BattleReportDetailView>| {
                if previous && detail.page > 1 {
                    detail.page -= 1;
                } else if !previous && detail.page < detail.page_count {
                    detail.page += 1;
                }
            },
        );
    }
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(14, 1));
    let text_color = assets.palette_color(0x28);
    let shadow_color = assets.palette_color(0xd2);
    for (side, name, flag, base) in [
        (
            BattleReportSideSlot::Left,
            fourcc!("natL"),
            fourcc!("flgL"),
            0x1147,
        ),
        (
            BattleReportSideSlot::Right,
            fourcc!("natR"),
            fourcc!("flgR"),
            0x114e,
        ),
    ] {
        let picture = PictureId::new(base + i16::from(report.sides[side].nation.get()));
        commands
            .entity(tree.find(root, flag))
            .insert(ImageNode::new(assets.picture(picture)));
        commands.entity(tree.find(root, name)).insert((
            Text::new(captions[side].name.clone()),
            font.clone(),
            layout,
            line_height,
            TextColor(text_color),
            TextShadow {
                offset: Vec2::new(1.0, 1.0),
                color: shadow_color,
            },
        ));
    }
    let army_atlas = assets.keyed_picture(PictureId::new(ARMY_CHECKBOX_ATLAS), KEYED_TRANSPARENT);
    let navy_atlas = assets.keyed_picture(PictureId::new(NAVY_CHECKBOX_ATLAS), KEYED_TRANSPARENT);
    let merc_atlas = assets.keyed_picture(PictureId::new(MERC_CHECKBOX_ATLAS), KEYED_TRANSPARENT);
    let experience_strip =
        assets.keyed_picture(PictureId::new(EXPERIENCE_STRIP), KEYED_TRANSPARENT);
    commands.entity(root).insert(BattleReportDetailView {
        page: 1,
        page_count: detail_page_count(report),
        page_panel,
        pagf_panel,
        lcor,
        rcor,
        army_atlas,
        navy_atlas,
        merc_atlas,
        experience_strip,
    });
}

fn detail_page_count(report: &BattleReport) -> usize {
    report
        .sides
        .iter()
        .map(|(_, side)| side.children.len().div_ceil(DETAIL_ROWS_PER_PAGE))
        .max()
        .unwrap_or(1)
        .max(1)
}

fn render_detail(
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&BattleReportView>,
    detail: Single<&BattleReportDetailView, Changed<BattleReportDetailView>>,
    mut assets: super::RetailUiAssets,
) {
    let report = &session.game.battle_reports()[view.selected];
    let page = detail.page;
    let skip = page.saturating_sub(1) * DETAIL_ROWS_PER_PAGE;
    for (panel, side) in [
        (detail.page_panel, BattleReportSideSlot::Left),
        (detail.pagf_panel, BattleReportSideSlot::Right),
    ] {
        commands.entity(panel).despawn_children();
        for (index, row) in report.sides[side]
            .children
            .iter()
            .skip(skip)
            .take(DETAIL_ROWS_PER_PAGE)
            .enumerate()
        {
            spawn_detail_row(
                &mut commands,
                &mut assets,
                &session.game,
                &detail,
                panel,
                index,
                row,
            );
        }
    }
    for (entity, visible) in [
        (detail.lcor, page > 1),
        (detail.rcor, page < detail.page_count),
    ] {
        set_report_control(&mut commands, entity, visible);
    }
}

fn spawn_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    state: &GameState,
    detail: &BattleReportDetailView,
    panel: Entity,
    index: usize,
    row: &BattleReportUnit,
) {
    let container = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0),
                top: px(index as f32 * DETAIL_ROW_HEIGHT),
                width: px(DETAIL_ROW_WIDTH),
                height: px(DETAIL_ROW_HEIGHT),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(panel),
        ))
        .id();
    match row.detail_identity {
        BATTLE_REPORT_ARMY_IDENTITY => {
            spawn_army_detail_row(commands, assets, detail, container, row)
        }
        BATTLE_REPORT_NAVY_IDENTITY => {
            spawn_navy_detail_row(commands, assets, detail, container, row)
        }
        BATTLE_REPORT_MERC_IDENTITY => {
            spawn_merchant_detail_row(commands, assets, detail, container, row)
        }
        BATTLE_REPORT_ITEM_IDENTITY => {
            spawn_item_detail_row(commands, assets, container, row, None)
        }
        BATTLE_REPORT_RUPT_IDENTITY => {
            spawn_item_detail_row(commands, assets, container, row, Some(state))
        }
        _ => spawn_text_only_detail_row(commands, assets, container, &row.name, 0),
    }
}

fn spawn_army_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    detail: &BattleReportDetailView,
    container: Entity,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Military(kind) => i32::from(kind.retail()),
        _ => 0,
    };
    // SetState(1): ON frame sits 64px after the OFF base (resource << 7).
    let offset = (resource << 7) + 64;
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(0),
            width: px(64),
            height: px(49),
            ..default()
        },
        ImageNode {
            image: detail.army_atlas.clone(),
            rect: Some(Rect::from_corners(
                Vec2::new(offset as f32, 0.0),
                Vec2::new(offset as f32 + 64.0, 49.0),
            )),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(12, -1));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0x40),
            top: px(0x10),
            ..default()
        },
        Text::new(row.name.clone()),
        font,
        layout,
        line_height,
        // Windows COLORREF 0x1c474b is 0x00BBGGRR → R=0x4b, G=0x47, B=0x1c.
        TextColor(Color::srgb_u8(0x4b, 0x47, 0x1c)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let level = row.stock_or_required;
    if level < 1 {
        let training = assets.get_string(0x273c, if level == -86 { 0x20 } else { 0x1f });
        let (font, layout, line_height, _) =
            assets.text_style(RetailTextStylePreset::explicit(1, 0, 12, -1));
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0x43),
                top: px(0x1f),
                ..default()
            },
            Text::new(training),
            font,
            layout,
            line_height,
            Pickable::IGNORE,
            ChildOf(container),
        ));
    } else {
        let mut bucket = level / 0x19 + 1;
        if bucket > 0x14 {
            bucket = 0x14;
        }
        let row_y = if bucket < 5 {
            0x1a
        } else if bucket > 0xe {
            10
        } else {
            18
        };
        let width = bucket * 4;
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0x43),
                top: px(0x1f),
                width: px(width),
                height: px(7),
                ..default()
            },
            ImageNode {
                image: detail.experience_strip.clone(),
                rect: Some(Rect::new(
                    0.0,
                    row_y as f32,
                    width as f32,
                    (row_y + 7) as f32,
                )),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(container),
        ));
    }
    let xp = row.strength_bucket;
    let mut bar_width = i32::from(xp) * 0xb;
    if xp % 100 > 0x31 {
        bar_width += 5;
    }
    if bar_width != 0 {
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0x94),
                top: px(0x1f),
                width: px(bar_width),
                height: px(10),
                ..default()
            },
            ImageNode {
                image: detail.experience_strip.clone(),
                rect: Some(Rect::new(0.0, 0.0, bar_width as f32, 10.0)),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(container),
        ));
    }
}

fn spawn_navy_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    detail: &BattleReportDetailView,
    container: Entity,
    row: &BattleReportUnit,
) {
    let ship = match row.kind {
        BattleReportUnitKind::Ship(ship) => ship,
        _ => ShipType::NoShip,
    };
    let retail = usize::from(ship.retail());
    // SetState(1): ON frame sits 80px after the type's atlas base.
    let offset = i32::from(SHIP_ATLAS_OFFSETS.get(retail).copied().unwrap_or(0)) + 80;
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(0),
            width: px(80),
            height: px(45),
            ..default()
        },
        ImageNode {
            image: detail.navy_atlas.clone(),
            rect: Some(Rect::from_corners(
                Vec2::new(offset as f32, 0.0),
                Vec2::new(offset as f32 + 80.0, 45.0),
            )),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let label = format!("{} {}", navy_type_name(assets, ship), row.name);
    // InitializeUiTextStyleDescriptor(2, 0xc, 0x2b6a, 3) → family 3, italic, 12pt.
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 2, 12, -1));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0x50),
            top: px(0x12),
            ..default()
        },
        Text::new(label),
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(0x5c)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let level = row.stock_or_required;
    if level > 0 {
        let divisor = i32::from(ship_capabilities(ship).stock_capacity).max(1);
        let mut bucket = (i32::from(level) * 0x14) / divisor + 1;
        if bucket > 0x14 {
            bucket = 0x14;
        }
        let row_y = if bucket < 5 {
            0x1a
        } else if bucket > 0xe {
            10
        } else {
            18
        };
        let width = bucket * 4;
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0x52),
                top: px(0x1e),
                width: px(width),
                height: px(7),
                ..default()
            },
            ImageNode {
                image: detail.experience_strip.clone(),
                rect: Some(Rect::new(
                    0.0,
                    row_y as f32,
                    width as f32,
                    (row_y + 7) as f32,
                )),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(container),
        ));
    } else {
        let training = assets.get_string(0x273c, 0x1b);
        let (font, layout, line_height, _) =
            assets.text_style(RetailTextStylePreset::explicit(1, 0, 12, -1));
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(0x52),
                top: px(0x1e),
                ..default()
            },
            Text::new(training),
            font,
            layout,
            line_height,
            Pickable::IGNORE,
            ChildOf(container),
        ));
    }
}

fn navy_type_name(assets: &RetailAssetsResource, ship: ShipType) -> String {
    // TNavyBoyView slots 3,4,7,8,9,11,12,13 from group 0x2760; 12 and 13 share index 6.
    let index = match ship.retail() {
        3 => Some(0),
        4 => Some(1),
        7 => Some(2),
        8 => Some(3),
        9 => Some(4),
        11 => Some(5),
        12 | 13 => Some(6),
        _ => None,
    };
    index
        .map(|index| assets.get_string(0x2760, index as u16))
        .unwrap_or_default()
}

fn spawn_merchant_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    detail: &BattleReportDetailView,
    container: Entity,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Resource(kind) => usize::from(kind.retail()),
        BattleReportUnitKind::Ship(ship) => usize::from(ship.retail()),
        _ => 0,
    };
    // SetState(0): OFF / base frame only (no +80 ON offset).
    let offset = i32::from(MERCHANT_ATLAS_SLOTS.get(resource).copied().unwrap_or(0)) * 0x50;
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(0),
            width: px(80),
            height: px(45),
            ..default()
        },
        ImageNode {
            image: detail.merc_atlas.clone(),
            rect: Some(Rect::from_corners(
                Vec2::new(offset as f32, 0.0),
                Vec2::new(offset as f32 + 80.0, 45.0),
            )),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(container),
    ));
    // FormatLocalizedCommodityCountLabelByIndex(count=-1): singular group, no number prefix.
    let commodity = assets.get_string(0x2716, resource as u16);
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 0, 12, -1));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0x50),
            top: px(0x10),
            ..default()
        },
        Text::new(commodity),
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(0x5c)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let (status, palette) = if row.stock_or_required != 0 {
        // Theme 0x2b69 → palette 0xcb.
        (assets.get_string(0x273c, 0x1c), 0xcb)
    } else {
        // Theme 0x2b67 → palette 0.
        (assets.get_string(0x273c, 0x1b), 0)
    };
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(12, -1));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0x50),
            top: px(0x1e),
            ..default()
        },
        Text::new(status),
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(palette)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
}

/// Shared `TItemBoyView` / `TRuptBoyView` row: header + commodity icon strip.
/// When `state` is `Some`, uses the interruptus template with the nation from
/// `strength_bucket`.
fn spawn_item_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    container: Entity,
    row: &BattleReportUnit,
    state: Option<&GameState>,
) {
    let count = row.stock_or_required;
    let resource_type = report_unit_resource_type(row.kind);
    let kind_name = assets.get_string(0x2711, resource_type as u16);
    let count_text = count.to_string();
    let header = if let Some(state) = state {
        let nation_name = state
            .nation(NationId::new(row.strength_bucket as u8))
            .map(|nation| nation.display_name.as_str())
            .unwrap_or("");
        assets.fill_brackets(
            &assets.get_string(0x273c, 0x1e),
            &[&count_text, &kind_name, nation_name],
        )
    } else {
        assets.fill_brackets(&assets.get_string(0x273c, 0x1d), &[&count_text, &kind_name])
    };
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(10, -1));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0x1a),
            top: px(0x0c),
            ..default()
        },
        Text::new(header),
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(0x5c)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
    let icon_count = count.max(0) as usize;
    if icon_count == 0 {
        return;
    }
    let per_row = (0x20_i32).min(i32::from((236 - 0x3a) / count.max(1)));
    let icon = assets.keyed_picture(
        PictureId::new(COMMODITY_ICON_BASE + resource_type),
        KEYED_TRANSPARENT,
    );
    for index in 0..icon_count {
        let left = 0x1a + per_row * index as i32;
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(left),
                top: px(0x19),
                width: px(COMMODITY_ICON_WIDTH),
                height: px(0x17),
                ..default()
            },
            ImageNode {
                image: icon.clone(),
                rect: Some(Rect::from_corners(
                    Vec2::ZERO,
                    Vec2::new(COMMODITY_ICON_WIDTH, COMMODITY_ICON_HEIGHT),
                )),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(container),
        ));
    }
}

fn report_unit_resource_type(kind: BattleReportUnitKind) -> i16 {
    match kind {
        BattleReportUnitKind::Resource(resource) => i16::from(resource.retail()),
        BattleReportUnitKind::Ship(ship) => i16::from(ship.retail()),
        BattleReportUnitKind::Military(military) => i16::from(military.retail()),
    }
}

fn spawn_text_only_detail_row(
    commands: &mut Commands,
    assets: &mut super::RetailUiAssets,
    container: Entity,
    name: &str,
    left: i32,
) {
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(10, 0));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(0x12),
            ..default()
        },
        Text::new(name.to_owned()),
        font,
        layout,
        line_height,
        TextColor(assets.palette_color(0xd2)),
        Pickable::IGNORE,
        ChildOf(container),
    ));
}

fn generate_battle_report_texts(
    game: &GameState,
    assets: &RetailAssetsResource,
) -> Vec<BattleReportText> {
    game.battle_reports()
        .iter()
        .map(|report| {
            BattleReportText::from_array(
                [BattleReportSideSlot::Left, BattleReportSideSlot::Right]
                    .map(|slot| generated_battle_report_side_text(assets, game, report, slot)),
            )
        })
        .collect()
}

fn generated_battle_report_side_text(
    assets: &RetailAssetsResource,
    state: &GameState,
    report: &BattleReport,
    slot: BattleReportSideSlot,
) -> BattleReportSideText {
    let side = &report.sides[slot];
    let nation_name = state
        .nation(side.nation)
        .map(|nation| nation.display_name.as_str())
        .unwrap_or("");
    if report.kind.is_land() {
        let template_index = if slot == BattleReportSideSlot::Left {
            0x10
        } else {
            0x11
        };
        let name = assets.fill_brackets(&assets.get_string(0x273d, template_index), &[nation_name]);
        let overlay = generated_land_overlay(assets, side);
        return BattleReportSideText { name, overlay };
    }
    let name = nation_name.to_owned();
    let overlay = generated_sea_overlay(assets, state, report, side, nation_name);
    BattleReportSideText { name, overlay }
}

fn land_overlay_counts(
    side: &BattleReportSide,
) -> impl Iterator<Item = (MilitaryUnitKind, usize, usize)> {
    let mut counts = MilitaryUnitTable::<(usize, usize)>::default();
    for child in &side.children {
        if let BattleReportUnitKind::Military(kind) = child.kind {
            let (total, inactive) = &mut counts[kind];
            *total += 1;
            *inactive += usize::from(child.stock_or_required <= 0);
        }
    }
    counts
        .into_iter()
        .filter_map(|(kind, (total, inactive))| (total != 0).then_some((kind, total, inactive)))
}

fn generated_land_overlay(assets: &RetailAssetsResource, side: &BattleReportSide) -> String {
    let mut overlay = String::new();
    for (kind, count, inactive_count) in land_overlay_counts(side) {
        if !overlay.is_empty() {
            overlay.push_str(", ");
        }
        let unit_name = assets.get_string(0x2717, u16::from(kind.retail()));
        let fragment = if inactive_count == 0 {
            assets.fill_brackets("[1] [2]", &[&count.to_string(), &unit_name])
        } else {
            let inactive = assets.get_string(0x273d, 0xb);
            assets.fill_brackets(
                "[1] [2] ([3] [4])",
                &[
                    &count.to_string(),
                    &unit_name,
                    &inactive_count.to_string(),
                    &inactive,
                ],
            )
        };
        overlay.push_str(&fragment);
    }
    overlay
}

fn generated_sea_overlay(
    assets: &RetailAssetsResource,
    state: &GameState,
    report: &BattleReport,
    side: &BattleReportSide,
    nation_name: &str,
) -> String {
    let child_count = side.children.len();
    let template = assets.ui_string(0x2762, u16::from(child_count != 1) + 0x11);
    let zone_name = match report.location {
        BattleReportLocation::Zone(id) => state
            .ocean()
            .zones
            .get(usize::from(id.get()))
            .map(|zone| zone.zone().display_name.as_str())
            .unwrap_or(""),
        BattleReportLocation::Province(_) => "",
    };
    let order_kind = assets.ui_string(
        0x2762,
        side.task_force_order
            .map(sea_overlay_order_string_index)
            .unwrap_or(0x13),
    );
    assets.fill_brackets(
        &template,
        &[
            nation_name,
            zone_name,
            &child_count.to_string(),
            &order_kind,
        ],
    )
}

/// String-table index for a sea-side task-force order in group `0x2762`.
fn sea_overlay_order_string_index(order: TaskForceOrder) -> u16 {
    0x13 + order as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::beginning_of_game;
    use bevy::ecs::system::RunSystemOnce;

    #[test]
    fn battle_report_marker_spiral_matches_retail_placement_order() {
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
        assert_eq!(
            battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
            TileId::new(1000)
        );
        assert_eq!(
            battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
            TileId::new(1109)
        );
        let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
        assert_eq!(
            battle_report_marker_tile(geometry, TileId::new(1000), &mut crowd),
            TileId::new(1000)
        );
        assert_eq!(
            battle_report_marker_tile(geometry, TileId::new(1001), &mut crowd),
            TileId::new(1110)
        );
        assert_eq!(
            battle_report_marker_tile(geometry, TileId::new(999), &mut crowd),
            TileId::new(996)
        );
    }

    #[test]
    fn battle_report_result_string_index_follows_retail_decision_tree() {
        let state = beginning_of_game();
        let active = state.turn().active_nation;
        let report = BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::LandBattle,
            location: BattleReportLocation::Province(ProvinceId::new(21)),
            sides: BattleReportSideTable::from_array([
                BattleReportSide {
                    nation: active,
                    children: Vec::new(),
                    task_force_order: None,
                },
                BattleReportSide {
                    nation: NationId::new(0),
                    children: Vec::new(),
                    task_force_order: None,
                },
            ]),
        };
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273d, 47)
        );
        // The enemy's capitol, won by that enemy while the active nation is the
        // displayed other side.
        let report = BattleReport {
            participant: Some(BattleReportSideSlot::Right),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::LandBattle,
            location: BattleReportLocation::Province(ProvinceId::new(80)),
            sides: BattleReportSideTable::from_array([
                BattleReportSide {
                    nation: active,
                    children: Vec::new(),
                    task_force_order: None,
                },
                BattleReportSide {
                    nation: NationId::new(0),
                    children: Vec::new(),
                    task_force_order: None,
                },
            ]),
        };
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273d, 1)
        );
        // Sea-battle strings key off the winner/active relation alone.
        let report = BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::SeaBattle,
            location: BattleReportLocation::Zone(OceanZoneId::new(0)),
            sides: BattleReportSideTable::from_array([
                BattleReportSide {
                    nation: active,
                    children: Vec::new(),
                    task_force_order: None,
                },
                BattleReportSide {
                    nation: NationId::new(0),
                    children: Vec::new(),
                    task_force_order: None,
                },
            ]),
        };
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273c, 8)
        );
    }

    #[test]
    fn land_overlay_counts_preserve_retail_summary_order() {
        let side = BattleReportSide {
            nation: NationId::new(1),
            children: vec![
                BattleReportUnit {
                    kind: BattleReportUnitKind::Military(MilitaryUnitKind::Regulars),
                    stock_or_required: 100,
                    name: "1st Regulars".to_owned(),
                    strength_bucket: 1,
                    detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
                },
                BattleReportUnit {
                    kind: BattleReportUnitKind::Military(MilitaryUnitKind::Regulars),
                    stock_or_required: 0,
                    name: "2nd Regulars".to_owned(),
                    strength_bucket: 1,
                    detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
                },
            ],
            task_force_order: None,
        };
        assert_eq!(
            land_overlay_counts(&side).collect::<Vec<_>>(),
            vec![(MilitaryUnitKind::Regulars, 2, 1)]
        );
    }

    fn land_report(player: NationId, count: usize) -> BattleReport {
        let mut children = Vec::new();
        for index in 0..count {
            children.push(BattleReportUnit {
                kind: BattleReportUnitKind::Military(MilitaryUnitKind::Regulars),
                stock_or_required: 100,
                name: format!("Unit {index}"),
                strength_bucket: 1,
                detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
            });
        }
        BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::LandBattle,
            location: BattleReportLocation::Province(ProvinceId::new(21)),
            sides: BattleReportSideTable::from_array([
                BattleReportSide {
                    nation: player,
                    children,
                    task_force_order: None,
                },
                BattleReportSide {
                    nation: NationId::new(2),
                    children: Vec::new(),
                    task_force_order: None,
                },
            ]),
        }
    }

    #[test]
    fn detail_page_count_uses_six_rows_per_page() {
        assert_eq!(detail_page_count(&land_report(NationId::new(1), 13)), 3);
    }

    fn report_app() -> anyhow::Result<App> {
        use bevy::time::TimeUpdateStrategy;
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let player = parts.turn.active_nation;
        let mut others = NationId::all().filter(|nation| *nation != player);
        let mut foreign = land_report(others.next().unwrap(), 1);
        foreign.sides[BattleReportSideSlot::Right].nation = others.next().unwrap();
        parts.battle_reports = vec![land_report(player, 7), land_report(player, 1), foreign];
        let mut app = crate::ui::test_support::retail_app(AppState::BattleReport)?;
        crate::ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.add_plugins(BattleReportPlugin)
            .insert_resource(TimeUpdateStrategy::ManualDuration(
                std::time::Duration::ZERO,
            ));
        app.update();
        Ok(app)
    }

    fn first_two_markers(app: &mut App) -> [Entity; 2] {
        let mut markers = app.world_mut().query::<(Entity, &BattleReportMarker)>();
        [0, 1].map(|index| {
            markers
                .iter(app.world())
                .find(|(_, marker)| marker.report == index)
                .unwrap()
                .0
        })
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_the_selected_report_blinks_and_idle_markers_stay_unchanged() -> anyhow::Result<()> {
        use bevy::time::TimeUpdateStrategy;
        use std::time::Duration;
        let mut app = report_app()?;
        let [first, second] = first_two_markers(&mut app);
        let view = app
            .world_mut()
            .query::<&BattleReportView>()
            .single(app.world())?;
        let (next, previous) = (view.next, view.previous);
        let changed = |world: &World, entity: Entity| {
            world
                .entity(entity)
                .get_ref::<ImageNode>()
                .unwrap()
                .last_changed()
        };
        let rect = |world: &World, entity: Entity| world.get::<ImageNode>(entity).unwrap().rect;
        let initial = [first, second].map(|entity| changed(app.world(), entity));
        assert_eq!(rect(app.world(), first), Some(marker_rect(1)));
        assert_eq!(rect(app.world(), second), Some(marker_rect(0)));

        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.world_mut().trigger(Activate { entity: previous });
        app.update();
        assert_eq!(
            [first, second].map(|entity| changed(app.world(), entity)),
            initial
        );
        app.world_mut().trigger(Activate { entity: next });
        app.update();
        assert_eq!(rect(app.world(), first), Some(marker_rect(0)));
        assert_eq!(rect(app.world(), second), Some(marker_rect(1)));
        let idle_tick = changed(app.world(), first);
        app.insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
            250,
        )));
        app.update();
        assert_eq!(changed(app.world(), first), idle_tick);
        assert_eq!(rect(app.world(), second), Some(marker_rect(0)));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn report_selection_uses_the_picked_marker_and_respects_the_modal() -> anyhow::Result<()> {
        use bevy::camera::NormalizedRenderTarget;
        use bevy::picking::backend::HitData;
        use bevy::picking::pointer::{Location, PointerId};
        let mut app = report_app()?;
        // PointerTraversal reads Window even when bubbling between UI nodes.
        app.world_mut().register_component::<Window>();
        let [first, second] = first_two_markers(&mut app);
        let map = app.world().get::<ChildOf>(first).unwrap().parent();
        assert_eq!(
            app.world().get::<Children>(map).unwrap().last(),
            Some(&first)
        );
        let mut views = app.world_mut().query::<&BattleReportView>();
        let click = |entity, button| PointerClick {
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
            button,
            hit: HitData::new(Entity::PLACEHOLDER, 0.0, None, None),
            duration: std::time::Duration::ZERO,
            count: 1,
        };
        app.world_mut()
            .trigger(click(second, PointerButton::Secondary));
        assert_eq!(views.single(app.world())?.selected, 0);
        app.world_mut()
            .trigger(click(second, PointerButton::Primary));
        assert_eq!(views.single(app.world())?.selected, 1);
        let info = views.single(app.world())?.info;
        app.world_mut().trigger(Activate { entity: info });
        app.update();
        app.world_mut()
            .trigger(click(first, PointerButton::Primary));
        assert_eq!(views.single(app.world())?.selected, 1);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn detail_eligibility_follows_selection_even_before_the_next_render() -> anyhow::Result<()> {
        let mut app = report_app()?;
        let view = app
            .world_mut()
            .query::<&BattleReportView>()
            .single(app.world())?;
        let (next, info) = (view.next, view.info);
        app.world_mut().trigger(Activate { entity: next });
        app.world_mut().trigger(Activate { entity: next });
        assert!(app.world().get::<InteractionDisabled>(info).is_none());
        app.world_mut().trigger(Activate { entity: info });
        app.update();
        assert!(app.world().get::<InteractionDisabled>(info).is_some());
        assert!(
            app.world_mut()
                .query::<&DetailBookRoot>()
                .iter(app.world())
                .next()
                .is_none()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn detail_book_blocks_summary_navigation_and_close_until_dismissed() -> anyhow::Result<()> {
        let mut app = report_app()?;
        let mut views = app.world_mut().query::<(Entity, &BattleReportView)>();
        let (root, view) = views.single(app.world())?;
        let (next, info) = (view.next, view.info);
        let close = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(root, fourcc!("okay")))
            .unwrap();
        app.world_mut().trigger(Activate { entity: info });
        app.update();
        let mut books = app.world_mut().query::<(Entity, &BattleReportDetailView)>();
        let (modal, book) = books.single(app.world())?;
        let corner = book.rcor;
        let done = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(modal, fourcc!("okay")))
            .unwrap();
        app.world_mut().trigger(Activate { entity: corner });
        app.world_mut().trigger(Activate { entity: next });
        app.world_mut().trigger(Activate { entity: close });
        app.update();
        assert_eq!(views.single(app.world())?.1.selected, 0);
        assert_eq!(books.single(app.world())?.1.page, 2);

        app.world_mut().trigger(Activate { entity: done });
        app.update();
        app.world_mut().trigger(Activate { entity: next });
        assert_eq!(views.single(app.world())?.1.selected, 1);
        app.world_mut().trigger(Activate { entity: close });
        app.world_mut().trigger(Activate { entity: info });
        app.world_mut().flush();
        assert!(
            app.world_mut()
                .query::<&DetailBookRoot>()
                .iter(app.world())
                .next()
                .is_none()
        );
        app.update();
        assert!(app.world().get_entity(root).is_err());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn detail_book_binds_the_first_page_and_retains_headers_when_paging() -> anyhow::Result<()> {
        let mut app = report_app()?;
        let info = app
            .world_mut()
            .query::<&BattleReportView>()
            .single(app.world())?
            .info;
        app.world_mut().trigger(Activate { entity: info });
        app.update();
        let (modal, book) = app
            .world_mut()
            .query::<(Entity, &BattleReportDetailView)>()
            .single(app.world())?;
        let (panel, next) = (book.page_panel, book.rcor);
        let [name, flag] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("natL"), fourcc!("flgL")].map(|tag| tree.find(modal, tag))
            })
            .unwrap();
        let headers = |world: &World| {
            (
                world.entity(name).get_ref::<Text>().unwrap().last_changed(),
                world
                    .entity(flag)
                    .get_ref::<ImageNode>()
                    .unwrap()
                    .last_changed(),
            )
        };
        assert_eq!(app.world().get::<Children>(panel).unwrap().len(), 6);
        assert!(!app.world().get::<Text>(name).unwrap().0.is_empty());
        let before = headers(app.world());
        app.world_mut().trigger(Activate { entity: next });
        app.update();
        let rows = app.world().get::<Children>(panel).unwrap();
        assert_eq!(rows.len(), 1);
        let last_row = rows[0];
        app.world_mut().trigger(Activate { entity: next });
        app.update();
        assert_eq!(app.world().get::<Children>(panel).unwrap()[0], last_row);
        assert_eq!(headers(app.world()), before);
        Ok(())
    }

    #[test]
    fn sea_overlay_order_string_index_uses_task_force_order() {
        assert_eq!(sea_overlay_order_string_index(TaskForceOrder::None), 0x13);
        assert_eq!(sea_overlay_order_string_index(TaskForceOrder::Sail), 0x14);
        assert_eq!(sea_overlay_order_string_index(TaskForceOrder::Patrol), 0x16);
        assert_eq!(
            sea_overlay_order_string_index(TaskForceOrder::Blockade),
            0x19
        );
    }

    #[test]
    fn battle_report_tile_zone_prefers_target_tile() {
        let target = TileId::new(42);
        assert_eq!(zone_report_marker_tile(Some(target)), Some(target));
        assert_eq!(zone_report_marker_tile(None), None);
    }
}
