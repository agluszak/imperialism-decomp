//! Post-combat `TBattleReportView` / `TBattleDetailBook`.

use super::diplomacy_map::{TileInk, compose_diplomacy_map};
use super::generated;
use super::retail::raster::IndexedRasterExt;
use super::retail::resources::{SHIP_ROSTER_ATLAS, ShipTypeRetailResources};
use super::retail::{RetailTextAssets, RetailTree, absolute_node};
use super::satellite_preview::nation_owner_palette;
use super::session::{
    GameSession, ScreenAction, TurnResponse, bind_screen_action, screen_accepts_input,
};
use super::window::{
    bind_modal_keys, dismiss_on_activate, spawn_modal_window, window_accepts_input,
};
use crate::{AppState, RetailAssetsResource};
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_core::*;
use imperialism_formats::{PictureId, RetailTextStylePreset, fourcc};

const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const MAP_WIDTH: f32 = 540.0;
const MAP_HEIGHT: f32 = 300.0;
const MARKER_ATLAS: PictureId = PictureId::new(803);
const MARKER_CELL: f32 = 18.0;
const DETAIL_ROW_WIDTH: i32 = 236;
const DETAIL_ROW_HEIGHT: i32 = 49;
const DETAIL_ROWS_PER_PAGE: usize = 6;
const ARMY_CHECKBOX_ATLAS: i16 = 0xdb8;
const MERC_CHECKBOX_ATLAS: i16 = 0xdbb;
const EXPERIENCE_STRIP: i16 = 800;
/// Retail's blit selects palette index `0x10` as transparent; `0x24` is the blitter flags.
const KEYED_TRANSPARENT: u8 = 0x10;
const COMMODITY_ICON_BASE: i16 = 700;
const COMMODITY_ICON_WIDTH: i32 = 32;
const COMMODITY_ICON_HEIGHT: i32 = 23;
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
) {
    let root = *root;
    let main = tree.find(root, fourcc!("main"));
    spawn_battle_report_map(&mut commands, &mut assets, main, &mut session.game);
    // Every surviving player with reports visits this screen before the
    // newspaper autosave. Reopening the book preserves the original captions.
    session
        .game
        .capture_battle_report_captions(|game, report, side| {
            generate_battle_report_caption(&assets, game, report, side)
        });
    let okay = tree.find(root, fourcc!("okay"));
    bind_screen_action(&mut commands, okay, on_battle_report_close);
    commands
        .entity(root)
        .insert(super::game_shell::GameNavigation::Report { end: Some(okay) });
    let query = tree.find(root, fourcc!("quer"));
    commands.entity(query).remove::<InteractionDisabled>();
    bind_screen_action(
        &mut commands,
        query,
        |_: On<ScreenAction>, mut commands: Commands| {
            super::map_help::spawn(&mut commands, AppState::BattleReport);
        },
    );
    bind_modal_keys(&mut commands, root, Some(okay), None);
    let info = tree.find(root, fourcc!("info"));
    bind_screen_action(&mut commands, info, on_battle_report_detail);
    let previous = tree.find(root, fourcc!("prev"));
    let next = tree.find(root, fourcc!("next"));
    let last = session.game.battle_reports().len().saturating_sub(1);
    for (entity, is_previous) in [(previous, true), (next, false)] {
        bind_screen_action(
            &mut commands,
            entity,
            move |_: On<ScreenAction>, view: Single<&mut BattleReportView>| {
                let selected = if is_previous {
                    view.selected.saturating_sub(1)
                } else {
                    (view.selected + 1).min(last)
                };
                view.into_inner()
                    .map_unchanged(|view| &mut view.selected)
                    .set_if_neq(selected);
            },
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

fn captured_caption(side: &BattleReportSide) -> &BattleReportCaption {
    side.caption
        .as_ref()
        .expect("captions captured on report entry")
}

/// Projects the selected report's text, flags, and step/info visibility.
fn render_battle_report(
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&BattleReportView, Changed<BattleReportView>>,
    mut assets: super::RetailUiAssets,
    mut texts: Query<&mut Text>,
    mut flags: Query<&mut ImageNode>,
) {
    let reports = session.game.battle_reports();
    let Some(report) = reports.get(view.selected) else {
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
    let participant = report.displayed_side;
    let other = other_side(participant);
    let mut set_text = |entity, value| {
        texts.get_mut(entity).expect("bound battle-report text").0 = value;
    };
    let (group, index) = battle_report_result_string_index(&session.game, report);
    set_text(view.result, assets.get_string(group, index));
    set_text(
        view.location,
        battle_report_location_text(&assets, &session.game, report.kind),
    );
    for (name, overlay, flag, slot) in [
        (
            view.friendly_admiral,
            view.friendly_ships,
            view.friendly_flag,
            participant,
        ),
        (view.enemy_admiral, view.enemy_ships, view.enemy_flag, other),
    ] {
        let side = &report.sides[slot];
        let caption = captured_caption(side);
        set_text(name, caption.name.clone());
        set_text(overlay, caption.overlay.clone());
        flags.get_mut(flag).expect("bound battle-report flag").image =
            assets.picture(battle_report_flag_picture(side.nation));
    }
    let count = reports.len();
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
        .observe(select_report_marker.run_if(screen_accepts_input()))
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
        let Some(tile) = battle_report_tile(state, report.kind) else {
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

/// Keep marker picks in the same deferred input order as the summary buttons.
#[derive(EntityEvent)]
struct SelectReportMarker {
    entity: Entity,
    report: usize,
}

fn on_battle_report_map_click(
    click: On<PointerClick>,
    markers: Query<&BattleReportMarker>,
    mut commands: Commands,
) {
    if click.button == PointerButton::Primary
        && let Ok(marker) = markers.get(click.original_event_target())
    {
        commands.trigger(SelectReportMarker {
            entity: click.event_target(),
            report: marker.report,
        });
    }
}

fn select_report_marker(click: On<SelectReportMarker>, view: Single<&mut BattleReportView>) {
    view.into_inner()
        .map_unchanged(|view| &mut view.selected)
        .set_if_neq(click.report);
}

fn battle_report_zone_name(state: &GameState, zone: OceanZoneId) -> &str {
    state
        .ocean()
        .zones
        .get(usize::from(zone.get()))
        .map(|zone| zone.zone().display_name.as_str())
        .unwrap_or_default()
}

fn battle_report_location_text(
    assets: &RetailAssetsResource,
    state: &GameState,
    kind: BattleReportKind,
) -> String {
    match kind {
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            battle_report_zone_name(state, zone).to_owned()
        }
        BattleReportKind::Land(id, _) => {
            let province = &state.map().provinces[id];
            // TBattleReportView uses the current province owner. The retail
            // template has annotated fields such as "[1: provinceName]".
            let owner = province
                .owner()
                .and_then(|nation| state.nations().display_name(nation))
                .map(|name| assets.assets().language().plain_country_name(name))
                .unwrap_or_default();
            assets.fill_brackets(&assets.get_string(0x273d, 7), &[&province.name, owner]) + " "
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

/// `RefreshMapContextSelectionPanelAndInfoLabels`: the `resu` string group and
/// (0-based, pre-`GetString` increment) index recovered from the report kind,
/// the winner/active-nation relation, and land-battle site ownership.
fn battle_report_result_string_index(state: &GameState, report: &BattleReport) -> (u16, u16) {
    let active = state.turn().active_nation;
    let winner = report.participant.unwrap_or(report.displayed_side);
    let other = report.sides[other_side(winner)].nation;
    let relation = if report.sides[winner].nation == active {
        1_i16
    } else if other == active {
        -1
    } else {
        0
    };
    match report.kind {
        BattleReportKind::MerchantInterception(_) => (0x273c, (relation + 4) as u16),
        BattleReportKind::SeaBattle(_) => (0x273c, (relation + 7) as u16),
        BattleReportKind::Land(_, LandBattleOutcome::Preempted) => (0x273d, (relation + 39) as u16),
        BattleReportKind::Land(_, LandBattleOutcome::UncontestedTakeover) => {
            (0x273d, (relation + 42) as u16)
        }
        BattleReportKind::Land(province, LandBattleOutcome::Fought) => {
            let at_home = state.capitol_province(active) == Some(province);
            let index = match (relation, report.displayed_side == winner) {
                _ if at_home && report.sides[report.displayed_side].nation == active => 47,
                (-1, _) if at_home => 48,
                (1, true) if state.capitol_province(other) == Some(province) => 47,
                (1, true) => 3,
                (1, false) => 6,
                (-1, true) => 4,
                (-1, false) => 1,
                (_, true) => 2,
                (_, false) => 5,
            };
            (0x273d, index)
        }
    }
}

fn battle_report_tile(state: &GameState, kind: BattleReportKind) -> Option<TileId> {
    match kind {
        BattleReportKind::Land(province, _) => state.map().provinces[province].city_tile(),
        // Retail places markers on `TZone::tileOrTerrainId0c`, projected to `target_tile`.
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            state
                .ocean()
                .zones
                .get(usize::from(zone.get()))?
                .zone()
                .target_tile
        }
    }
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
    base + i32::from(matches!(
        report.kind,
        BattleReportKind::MerchantInterception(_)
    )) * 2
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

fn on_battle_report_close(_activate: On<ScreenAction>, turn: TurnResponse) {
    turn.close_report(GameState::close_post_combat_reports);
}

fn on_battle_report_detail(
    _activate: On<ScreenAction>,
    mut commands: Commands,
    session: Res<GameSession>,
    view: Single<&BattleReportView>,
) {
    // The info button may still reflect the prior selection until Update.
    if !view.has_details(&session.game) {
        return;
    }
    let (modal, _window) = spawn_modal_window(&mut commands, generated::diplo_1352());
    commands.entity(modal).insert((
        DetailBookRoot {
            report: view.selected,
        },
        DespawnOnExit(AppState::BattleReport),
    ));
}

/// The book stays on the engagement for which it was opened.
#[derive(Component)]
struct DetailBookRoot {
    report: usize,
}

fn bind_detail(
    mut commands: Commands,
    root: Single<(Entity, &DetailBookRoot), Added<DetailBookRoot>>,
    tree: RetailTree,
    mut assets: super::RetailUiAssets,
    session: Res<GameSession>,
) {
    let (root, book) = root.into_inner();
    let report = &session.game.battle_reports()[book.report];
    let page_panel = tree.find(root, fourcc!("page"));
    let pagf_panel = tree.find(root, fourcc!("pagf"));
    let lcor = tree.find(root, fourcc!("lcor"));
    let rcor = tree.find(root, fourcc!("rcor"));
    let okay = tree.find(root, fourcc!("okay"));
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
    for (entity, previous) in [(lcor, true), (rcor, false)] {
        let page =
            move |_: On<Activate>,
                  session: Res<GameSession>,
                  book: Single<(&DetailBookRoot, &mut BattleReportDetailView)>| {
                let (book, mut detail) = book.into_inner();
                let report = &session.game.battle_reports()[book.report];
                if previous && detail.page > 1 {
                    detail.page -= 1;
                } else if !previous && detail.page < detail_page_count(report) {
                    detail.page += 1;
                }
            };
        commands
            .entity(entity)
            .observe(page.run_if(window_accepts_input(root)));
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
            Text::new(captured_caption(&report.sides[side]).name.clone()),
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
    let navy_atlas = assets.keyed_picture(SHIP_ROSTER_ATLAS, KEYED_TRANSPARENT);
    let merc_atlas = assets.keyed_picture(PictureId::new(MERC_CHECKBOX_ATLAS), KEYED_TRANSPARENT);
    let experience_strip =
        assets.keyed_picture(PictureId::new(EXPERIENCE_STRIP), KEYED_TRANSPARENT);
    commands.entity(root).insert(BattleReportDetailView {
        page: 1,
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
    book: Single<(&DetailBookRoot, &BattleReportDetailView), Changed<BattleReportDetailView>>,
    mut assets: super::RetailUiAssets,
) {
    let (book, detail) = book.into_inner();
    let report = &session.game.battle_reports()[book.report];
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
                detail,
                panel,
                index,
                row,
            );
        }
    }
    for (entity, visible) in [
        (detail.lcor, page > 1),
        (detail.rcor, page < detail_page_count(report)),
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
    commands
        .spawn((
            absolute_node(
                0,
                index as i32 * DETAIL_ROW_HEIGHT,
                DETAIL_ROW_WIDTH,
                DETAIL_ROW_HEIGHT,
            ),
            Pickable::IGNORE,
            ChildOf(panel),
        ))
        .with_children(|parent| match row.detail_identity {
            BATTLE_REPORT_ARMY_IDENTITY => spawn_army_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_NAVY_IDENTITY => spawn_navy_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_MERC_IDENTITY => spawn_merchant_detail_row(parent, assets, detail, row),
            BATTLE_REPORT_ITEM_IDENTITY => spawn_item_detail_row(parent, assets, row, None),
            BATTLE_REPORT_RUPT_IDENTITY => spawn_item_detail_row(parent, assets, row, Some(state)),
            _ => spawn_detail_label(
                parent,
                assets,
                (0, 0x12),
                row.name.clone(),
                RetailTextStylePreset::built(10, 0),
                TextColor(assets.palette_color(0xd2)),
            ),
        });
}

fn spawn_detail_label(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    (left, top): (i32, i32),
    label: String,
    style: RetailTextStylePreset,
    color: TextColor,
) {
    let (font, layout, line_height, _) = assets.text_style(style);
    parent.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(top),
            ..default()
        },
        Text::new(label),
        font,
        layout,
        line_height,
        color,
        Pickable::IGNORE,
    ));
}

fn spawn_detail_image(
    parent: &mut ChildSpawnerCommands,
    image: &Handle<Image>,
    (left, top): (i32, i32),
    (x, y, width, height): (i32, i32, i32, i32),
) {
    parent.spawn((
        absolute_node(left, top, width, height),
        ImageNode::new(image.clone()).with_rect(Rect::new(
            x as f32,
            y as f32,
            (x + width) as f32,
            (y + height) as f32,
        )),
        Pickable::IGNORE,
    ));
}

fn stock_bar_source(bucket: i32) -> (i32, i32, i32, i32) {
    let y = match bucket {
        ..5 => 26,
        5..=14 => 18,
        _ => 10,
    };
    (0, y, bucket.min(20) * 4, 7)
}

fn spawn_army_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &BattleReportDetailView,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Military(kind) => i32::from(kind.retail()),
        _ => 0,
    };
    // SetState(1): ON frame sits 64px after the OFF base (resource << 7).
    let offset = (resource << 7) + 64;
    spawn_detail_image(parent, &detail.army_atlas, (0, 0), (offset, 0, 64, 49));
    spawn_detail_label(
        parent,
        assets,
        (0x40, 0x10),
        row.name.clone(),
        RetailTextStylePreset::built(12, -1),
        // Windows COLORREF 0x1c474b is 0x00BBGGRR → R=0x4b, G=0x47, B=0x1c.
        TextColor(Color::srgb_u8(0x4b, 0x47, 0x1c)),
    );
    let level = row.stock_or_required;
    if level < 1 {
        spawn_detail_label(
            parent,
            assets,
            (0x43, 0x1f),
            assets.get_string(0x273c, if level == -86 { 0x20 } else { 0x1f }),
            RetailTextStylePreset::explicit(1, 0, 12, -1),
            TextColor::default(),
        );
    } else {
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x43, 0x1f),
            stock_bar_source(i32::from(level) / 25 + 1),
        );
    }
    let xp = row.strength_bucket;
    let mut bar_width = i32::from(xp) * 0xb;
    if xp % 100 > 0x31 {
        bar_width += 5;
    }
    if bar_width != 0 {
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x94, 0x1f),
            (0, 0, bar_width, 10),
        );
    }
}

fn spawn_navy_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &BattleReportDetailView,
    row: &BattleReportUnit,
) {
    let ship = match row.kind {
        BattleReportUnitKind::Ship(ship) => ship,
        _ => ShipType::NoShip,
    };
    let offset = i32::from(ship.roster_ship_offset(true));
    spawn_detail_image(parent, &detail.navy_atlas, (0, 0), (offset, 0, 80, 45));
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x12),
        format!("{} {}", navy_type_name(assets, ship), row.name),
        // InitializeUiTextStyleDescriptor(2, 0xc, 0x2b6a, 3) → family 3, italic, 12pt.
        RetailTextStylePreset::explicit(3, 2, 12, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    let level = row.stock_or_required;
    if level > 0 {
        let divisor = i32::from(ship_capabilities(ship).stock_capacity).max(1);
        spawn_detail_image(
            parent,
            &detail.experience_strip,
            (0x52, 0x1e),
            stock_bar_source(i32::from(level) * 20 / divisor + 1),
        );
    } else {
        spawn_detail_label(
            parent,
            assets,
            (0x52, 0x1e),
            assets.get_string(0x273c, 0x1b),
            RetailTextStylePreset::explicit(1, 0, 12, -1),
            TextColor::default(),
        );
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
    parent: &mut ChildSpawnerCommands,
    assets: &RetailTextAssets,
    detail: &BattleReportDetailView,
    row: &BattleReportUnit,
) {
    let resource = match row.kind {
        BattleReportUnitKind::Resource(kind) => usize::from(kind.retail()),
        BattleReportUnitKind::Ship(ship) => usize::from(ship.retail()),
        _ => 0,
    };
    // SetState(0): OFF / base frame only (no +80 ON offset).
    let offset = i32::from(MERCHANT_ATLAS_SLOTS.get(resource).copied().unwrap_or(0)) * 0x50;
    spawn_detail_image(parent, &detail.merc_atlas, (0, 0), (offset, 0, 80, 45));
    // FormatLocalizedCommodityCountLabelByIndex(count=-1): singular group, no number prefix.
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x10),
        assets.get_string(0x2716, resource as u16),
        RetailTextStylePreset::explicit(3, 0, 12, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    let (status, palette) = if row.stock_or_required != 0 {
        // Theme 0x2b69 → palette 0xcb.
        (0x1c, 0xcb)
    } else {
        // Theme 0x2b67 → palette 0.
        (0x1b, 0)
    };
    spawn_detail_label(
        parent,
        assets,
        (0x50, 0x1e),
        assets.get_string(0x273c, status),
        RetailTextStylePreset::built(12, -1),
        TextColor(assets.palette_color(palette)),
    );
}

/// Shared `TItemBoyView` / `TRuptBoyView` row: header + commodity icon strip.
/// When `state` is `Some`, uses the interruptus template with the nation from
/// `strength_bucket`.
fn spawn_item_detail_row(
    parent: &mut ChildSpawnerCommands,
    assets: &mut super::RetailUiAssets,
    row: &BattleReportUnit,
    state: Option<&GameState>,
) {
    let count = row.stock_or_required;
    let resource_type = i16::from(row.kind.retail());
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
    spawn_detail_label(
        parent,
        assets,
        (0x1a, 0x0c),
        header,
        RetailTextStylePreset::built(10, -1),
        TextColor(assets.palette_color(0x5c)),
    );
    if count <= 0 {
        return;
    }
    let spacing = COMMODITY_ICON_WIDTH.min((DETAIL_ROW_WIDTH - 0x3a) / i32::from(count));
    let icon = assets.keyed_picture(
        PictureId::new(COMMODITY_ICON_BASE + resource_type),
        KEYED_TRANSPARENT,
    );
    for index in 0..i32::from(count) {
        let left = 0x1a + spacing * index;
        spawn_detail_image(
            parent,
            &icon,
            (left, 0x19),
            (0, 0, COMMODITY_ICON_WIDTH, COMMODITY_ICON_HEIGHT),
        );
    }
}

fn generate_battle_report_caption(
    assets: &RetailAssetsResource,
    state: &GameState,
    report: &BattleReport,
    slot: BattleReportSideSlot,
) -> BattleReportCaption {
    let side = &report.sides[slot];
    let nation_name = state
        .nation(side.nation)
        .map(|nation| nation.display_name.as_str())
        .unwrap_or("");
    match report.kind {
        BattleReportKind::Land(..) => {
            let template_index = 0x10 + u16::from(slot.retail());
            BattleReportCaption {
                name: assets
                    .fill_brackets(&assets.get_string(0x273d, template_index), &[nation_name]),
                overlay: generated_land_overlay(assets, side),
            }
        }
        BattleReportKind::MerchantInterception(_) if slot == BattleReportSideSlot::Right => {
            BattleReportSideText {
                name: nation_name.to_owned(),
                overlay: generated_merchant_overlay(assets, state, side),
            }
        }
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            let zone_name = battle_report_zone_name(state, zone);
            BattleReportCaption {
                name: nation_name.to_owned(),
                overlay: generated_sea_overlay(assets, side, nation_name, zone_name),
            }
        }
    }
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
    land_overlay_counts(side)
        .map(|(kind, total, inactive)| {
            let unit_name = assets.get_string(0x2717, u16::from(kind.retail()));
            if inactive == 0 {
                format!("{total} {unit_name}")
            } else {
                let label = assets.get_string(0x273d, 0xb);
                format!("{total} {unit_name} ({inactive} {label})")
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// TNavyMgr::ResolveNavalInteractions builds the convoy half of the report
/// from the original deal, then lists any merchant and cargo losses separately.
fn generated_merchant_overlay(
    assets: &RetailAssetsResource,
    state: &GameState,
    side: &BattleReportSide,
) -> String {
    let Some((deal, losses)) = side.children.split_first() else {
        return String::new();
    };
    let partner = u8::try_from(deal.strength_bucket)
        .ok()
        .and_then(NationId::try_new)
        .and_then(|nation| state.nations().display_name(nation))
        .unwrap_or_default();
    let commodity = assets.get_string(0x2711, u16::from(deal.kind.retail()));
    let mut text = assets.fill_brackets(
        &assets.get_string(0x273c, 0),
        &[&deal.stock_or_required.to_string(), &commodity, partner],
    );
    let mut counts = ShipTypeTable::<usize>::default();
    let mut captured = false;
    let mut cargo = None;
    for loss in losses {
        match (loss.detail_identity, loss.kind) {
            (BATTLE_REPORT_MERC_IDENTITY, BattleReportUnitKind::Ship(kind)) => {
                counts[kind] += 1;
                captured = loss.stock_or_required != 0;
            }
            (BATTLE_REPORT_ITEM_IDENTITY, _) => cargo = Some(loss.stock_or_required),
            _ => {}
        }
    }
    let ships = counts
        .into_iter()
        .filter(|&(_, count)| count > 0)
        .map(|(kind, count)| {
            let group = if count == 1 { 0x2716 } else { 0x271a };
            let name = assets.get_string(group, u16::from(kind.retail()));
            format!("{count} {name}")
        })
        .collect::<Vec<_>>();
    if !ships.is_empty() {
        let action = assets.get_string(0x273c, if captured { 1 } else { 2 });
        text.push_str(&format!("\n{action} {}", ships.join(", ")));
    }
    if let Some(amount) = cargo {
        let action = assets.get_string(0x273c, 3);
        text.push_str(&format!("\n{action} {amount} {commodity}"));
    }
    text
}

fn generated_sea_overlay(
    assets: &RetailAssetsResource,
    side: &BattleReportSide,
    nation_name: &str,
    zone_name: &str,
) -> String {
    let child_count = side.children.len();
    let template = assets.ui_string(0x2762, u16::from(child_count != 1) + 0x11);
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
    fn stock_bar_source_switches_strips_and_caps_width() {
        assert_eq!(stock_bar_source(4), (0, 26, 16, 7));
        assert_eq!(stock_bar_source(5), (0, 18, 20, 7));
        assert_eq!(stock_bar_source(14), (0, 18, 56, 7));
        assert_eq!(stock_bar_source(15), (0, 10, 60, 7));
        assert_eq!(stock_bar_source(21), (0, 10, 80, 7));
    }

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
        let report = land_report(state.turn().active_nation, NationId::new(0), 0);
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273d, 47)
        );
        // The enemy's capitol, won by that enemy while the active nation is the
        // displayed other side.
        let report = BattleReport {
            participant: Some(BattleReportSideSlot::Right),
            kind: BattleReportKind::Land(ProvinceId::new(80), LandBattleOutcome::Fought),
            ..report
        };
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273d, 1)
        );
        // Sea-battle strings key off the winner/active relation alone.
        let report = BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            kind: BattleReportKind::SeaBattle(OceanZoneId::new(0)),
            ..report
        };
        assert_eq!(
            battle_report_result_string_index(&state, &report),
            (0x273c, 8)
        );
    }

    #[test]
    fn land_overlay_counts_preserve_retail_summary_order() {
        let unit = |kind, stock_or_required| BattleReportUnit {
            kind: BattleReportUnitKind::Military(kind),
            stock_or_required,
            name: String::new(),
            strength_bucket: 1,
            detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
        };
        let side = BattleReportSide {
            nation: NationId::new(1),
            children: vec![
                unit(MilitaryUnitKind::Regulars, 100),
                unit(MilitaryUnitKind::Minutemen, -86),
                unit(MilitaryUnitKind::Regulars, 0),
            ],
            task_force_order: None,
            caption: None,
        };
        assert_eq!(
            land_overlay_counts(&side).collect::<Vec<_>>(),
            vec![
                (MilitaryUnitKind::Minutemen, 1, 1),
                (MilitaryUnitKind::Regulars, 2, 1)
            ]
        );
    }

    fn land_report(player: NationId, opponent: NationId, count: usize) -> BattleReport {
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
            kind: BattleReportKind::Land(ProvinceId::new(21), LandBattleOutcome::Fought),
            sides: BattleReportSideTable::from_array([
                BattleReportSide {
                    nation: player,
                    children,
                    task_force_order: None,
                    caption: None,
                },
                BattleReportSide {
                    nation: opponent,
                    children: Vec::new(),
                    task_force_order: None,
                    caption: None,
                },
            ]),
        }
    }

    #[test]
    fn detail_page_count_uses_six_rows_per_page() {
        assert_eq!(
            detail_page_count(&land_report(NationId::new(1), NationId::new(2), 13)),
            3
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn intercepted_convoys_list_the_partner_and_merchant_and_cargo_losses() -> anyhow::Result<()> {
        let app = crate::ui::test_support::retail_app(AppState::BattleReport)?;
        let assets = app.world().resource::<RetailAssetsResource>();
        let state = beginning_of_game();
        let partner = state.turn().active_nation;
        let mut report = land_report(partner, NationId::new(1), 0);
        report.kind = BattleReportKind::MerchantInterception(OceanZoneId::new(0));
        let convoy = BattleReportSideSlot::Right;
        let row = |kind, amount, tag| BattleReportUnit {
            kind,
            stock_or_required: amount,
            name: String::new(),
            strength_bucket: i16::from(partner.get()),
            detail_identity: tag,
        };
        let resource = BattleReportUnitKind::Resource(ResourceKind::Timber);
        let trader = BattleReportUnitKind::Ship(ShipType::Trader);
        report.sides[convoy].children = vec![
            row(resource, 7, BATTLE_REPORT_RUPT_IDENTITY),
            row(trader, 1, BATTLE_REPORT_MERC_IDENTITY),
            row(trader, 1, BATTLE_REPORT_MERC_IDENTITY),
            row(resource, 4, BATTLE_REPORT_ITEM_IDENTITY),
        ];
        let overlay = generated_battle_report_side_text(assets, &state, &report, convoy).overlay;
        let lines = overlay.lines().collect::<Vec<_>>();
        let timber = assets.get_string(0x2711, u16::from(ResourceKind::Timber.retail()));
        assert_eq!(lines.len(), 3);
        assert!(lines[0].contains(&timber));
        assert!(lines[0].contains(state.nations().display_name(partner).unwrap()));
        assert!(
            lines[1].contains(&assets.get_string(0x271a, u16::from(ShipType::Trader.retail())))
        );
        assert!(lines[2].ends_with(&format!("4 {timber}")));
        Ok(())
    }

    fn report_app() -> anyhow::Result<App> {
        use bevy::time::TimeUpdateStrategy;
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let player = parts.turn.active_nation;
        let mut others = NationId::all().filter(|nation| *nation != player);
        parts.battle_reports = vec![
            land_report(player, NationId::new(2), 7),
            land_report(player, NationId::new(2), 1),
            land_report(others.next().unwrap(), others.next().unwrap(), 1),
        ];
        // The middle report was saved with one deliberately blank side.
        parts.battle_reports[1].sides[BattleReportSideSlot::Left].caption =
            Some(BattleReportCaption::default());
        parts.battle_reports[1].sides[BattleReportSideSlot::Right].caption =
            Some(BattleReportCaption {
                name: "Original opponent".into(),
                overlay: "Imported summary".into(),
            });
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
    fn land_report_resolves_the_province_and_country_in_the_location_caption() -> anyhow::Result<()>
    {
        let mut app = report_app()?;
        let view = app
            .world_mut()
            .query::<&BattleReportView>()
            .single(app.world())?;
        let text = &app.world().get::<Text>(view.location).unwrap().0;
        let game = &app.world().resource::<GameSession>().game;
        let province = &game.map().provinces[ProvinceId::new(21)];
        let name = game
            .nations()
            .display_name(province.owner().unwrap())
            .unwrap();
        let assets = app.world().resource::<RetailAssetsResource>();
        let country = assets.assets().language().plain_country_name(name);
        assert!(
            text.contains(&province.name) && text.contains(country),
            "{text}"
        );
        assert!(!text.contains('['), "{text}");
        Ok(())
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
        app.world_mut().flush();
        assert_eq!(views.single(app.world())?.selected, 0);
        app.world_mut()
            .trigger(click(second, PointerButton::Primary));
        app.world_mut().flush();
        assert_eq!(views.single(app.world())?.selected, 1);
        let info = views.single(app.world())?.info;
        app.world_mut().trigger(Activate { entity: info });
        app.world_mut()
            .trigger(click(first, PointerButton::Primary));
        app.update();
        assert_eq!(views.single(app.world())?.selected, 1);
        app.world_mut()
            .trigger(click(first, PointerButton::Primary));
        app.world_mut().flush();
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
    fn repeated_info_opens_one_book_with_the_selected_captions() -> anyhow::Result<()> {
        let mut app = report_app()?;
        let mut views = app.world_mut().query::<&BattleReportView>();
        let view = views.single(app.world())?;
        let (next, info) = (view.next, view.info);
        // The next button is still enabled on the middle report. Only the
        // earlier Info activation should be able to consume the remaining input.
        for entity in [next, info, info, next] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();

        let view = views.single(app.world())?;
        assert_eq!(view.selected, 1);
        let text = |entity| app.world().get::<Text>(entity).unwrap().0.as_str();
        assert_eq!(text(view.friendly_admiral), "");
        assert_eq!(text(view.friendly_ships), "");
        assert_eq!(text(view.enemy_admiral), "Original opponent");
        assert_eq!(text(view.enemy_ships), "Imported summary");

        let (root, book, detail) = app
            .world_mut()
            .query::<(Entity, &DetailBookRoot, &BattleReportDetailView)>()
            .single(app.world())?;
        assert_eq!(book.report, 1);
        assert_eq!(
            app.world()
                .get::<Children>(detail.page_panel)
                .unwrap()
                .len(),
            1
        );
        let [left, right] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("natL"), fourcc!("natR")].map(|tag| tree.find(root, tag))
            })
            .unwrap();
        assert_eq!(app.world().get::<Text>(left).unwrap().0, "");
        assert_eq!(
            app.world().get::<Text>(right).unwrap().0,
            "Original opponent"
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
        app.world_mut().flush();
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
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        for (index, target_tile) in [Some(target), None].into_iter().enumerate() {
            parts.ocean.zones[index] = ZoneKind::Zone(Zone {
                target_tile,
                active_tile: Some(TileId::new(1)),
                ..default()
            });
        }
        let game = GameState::from_parts(parts);
        let battle = BattleReportKind::SeaBattle(OceanZoneId::new(0));
        let interception = BattleReportKind::MerchantInterception(OceanZoneId::new(1));
        assert_eq!(battle_report_tile(&game, battle), Some(target));
        assert_eq!(battle_report_tile(&game, interception), None);
    }
}
