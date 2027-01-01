use super::*;

const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const MAP_WIDTH: f32 = 540.0;
const MAP_HEIGHT: f32 = 300.0;
const MARKER_ATLAS: PictureId = PictureId::new(803);
const MARKER_CELL: f32 = 18.0;

#[derive(Component)]
pub(super) struct BattleReportMarker {
    pub(super) report: usize,
    sprite: i32,
}

/// Reports and territory are fixed until the book closes. Only the marker
/// highlight changes as the player pages through this snapshot.
pub(super) fn spawn_battle_report_map(
    commands: &mut Commands,
    assets: &mut crate::ui::RetailUiAssets,
    main: Entity,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    anchors: &Query<&OverlayAnchor>,
    battle_reports: &BattleReports,
) {
    let marker_atlas = assets.keyed_picture(MARKER_ATLAS, KEYED_TRANSPARENT);
    let map_entity = commands
        .spawn((
            Node {
                overflow: Overflow::clip(),
                ..absolute_node(MAP_LEFT, MAP_TOP, MAP_WIDTH, MAP_HEIGHT)
            },
            ChildOf(main),
        ))
        .observe(on_battle_report_map_click.run_if(screen_accepts_input()))
        .observe(select_report_marker.run_if(screen_accepts_input()))
        .id();
    crate::ui::diplomacy_map::spawn_diplomacy_nation_labels(
        commands,
        assets,
        map_entity,
        NationId::all(),
        map,
        nations,
        names,
        statuses,
        anchors,
    );
    let picture = compose_diplomacy_map(|tile| {
        map[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .map_or(TileInk::Empty, |id| TileInk::Fill(nation_owner_palette(id)))
    });
    let image = picture.to_keyed_image(assets.default_dib_palette(), 0x10);
    commands
        .entity(map_entity)
        .insert(ImageNode::new(assets.add_image(image)));
    let mut crowd = vec![0u8; STRATEGIC_TILE_COUNT];
    let geometry = map.geometry();
    // Retail walks this one-based list from count down to one. The crowd grid
    // is mutated after every marker. Spawning in that same order also puts
    // the lowest ordinal on top for overlapping picks, as in DoMouseCommand.
    for (index, report) in battle_reports.iter().enumerate().rev() {
        let Some(tile) = battle_report_tile(report.kind, map, ocean) else {
            continue;
        };
        let tile = battle_report_marker_tile(geometry, tile, &mut crowd);
        let (row, column) = geometry.row_column(tile);
        let point = crate::ui::diplomacy_map::diplomacy_tile_pixel(row, column) - IVec2::splat(9);
        let sprite = battle_report_marker_sprite(report, turn);
        commands.spawn((
            absolute_node(point.x, point.y, MARKER_CELL, MARKER_CELL),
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

pub(super) fn blink_selected_battle_report_marker(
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

/// `TBattleReportView::DoPostCreate` marker placement: spiral outward from the
/// report's map cell on a 60×108 crowding grid until a free hex is found, then
/// mark a radius-3 neighborhood around it as crowded. The steps replicate retail
/// `TMapMgr::StepHexRowColByDirectionWithWrapRules`, which wraps columns around
/// the map edges when the map is bounded.
pub(super) fn battle_report_marker_tile(
    geometry: MapGeometry,
    origin: TileId,
    crowd: &mut [u8],
) -> TileId {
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

pub(super) fn battle_report_tile(
    kind: BattleReportKind,
    map: &MapMgr,
    ocean: &Ocean,
) -> Option<TileId> {
    match kind {
        BattleReportKind::Land(province, _) => map.provinces[province].city_tile,
        // Retail places markers on `TZone::tileOrTerrainId0c`, projected to `target_tile`.
        BattleReportKind::SeaBattle(zone) | BattleReportKind::MerchantInterception(zone) => {
            ocean.zones.get(usize::from(zone.get()))?.zone().target_tile
        }
    }
}

fn battle_report_marker_sprite(report: &BattleReport, turn: &TurnState) -> i32 {
    let active = turn.active_nation;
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

pub(super) fn marker_rect(sprite: i32) -> Rect {
    Rect::from_corners(
        Vec2::new(sprite as f32 * MARKER_CELL, 0.0),
        Vec2::new((sprite + 1) as f32 * MARKER_CELL, MARKER_CELL),
    )
}
