//! Recovered `TDiplomacyMapView` nation masks, 540×300 raster, and label layout.
//!
//! Tile fills and hit testing use the 5-pixel diplomacy scale with the odd-row hex
//! offset. Label anchors omit that offset, matching the recovered overlay geometry.
//! Nation names are ordinary Bevy text children positioned by the recovered
//! collision-layout algorithm once Bevy has measured each label.

use super::retail::RetailTextAssets;
use super::retail::raster::{IndexedRasterExt, indexed_picture};
use bevy::prelude::*;
use imperialism_formats::{IndexedPicture, RetailTextStylePreset};
use imperialism_model::*;
use imperialism_simulation::*;

pub const DIPLOMACY_MAP_WIDTH: i32 = 540;
pub const DIPLOMACY_MAP_HEIGHT: i32 = 300;
pub const DIPLOMACY_TILE_SCALE: i32 = 5;
pub const DIPLOMACY_ODD_ROW_OFFSET: i32 = 2;
const OFF_MAP: u8 = 0x10;
const SELECTION_OUTLINE: u8 = 0x13;
const LABEL_HEIGHT: i32 = 12;
const EMPTY_OTHER_WIDTH: i32 = 0x5a;
const LABEL_NUDGE_LIMIT: i32 = 0x14;
const NATION_SLOT_COUNT: usize = NationId::COUNT as usize;

/// Shared by the painter and live hit testing, including clipped odd rows.
pub(super) fn tile_at_pixel(x: i32, y: i32) -> Option<TileId> {
    if !(0..DIPLOMACY_MAP_WIDTH).contains(&x) || !(0..DIPLOMACY_MAP_HEIGHT).contains(&y) {
        return None;
    }
    let row = y / DIPLOMACY_TILE_SCALE;
    let x = x - (row & 1) * DIPLOMACY_ODD_ROW_OFFSET;
    if x < 0 {
        return None;
    }
    MapGeometry::new(MapTopology::Bounded).tile(row as u16, (x / DIPLOMACY_TILE_SCALE) as u16)
}

/// A click can follow a border change before the next image update.
pub(super) fn nation_at_normalized(
    normalized: Vec2,
    map: &MapMgr,
    nations: &NationEntities,
) -> Option<NationId> {
    let x = ((normalized.x + 0.5) * DIPLOMACY_MAP_WIDTH as f32).floor() as i32;
    let y = ((normalized.y + 0.5) * DIPLOMACY_MAP_HEIGHT as f32).floor() as i32;
    let tile = tile_at_pixel(x, y)?;
    let owner = map[tile].owner_nation?.nation()?;
    nations.contains(owner).then_some(owner)
}

pub fn diplomacy_tile_pixel(row: u16, column: u16) -> IVec2 {
    IVec2::new(
        i32::from(column) * DIPLOMACY_TILE_SCALE + i32::from(row & 1) * DIPLOMACY_ODD_ROW_OFFSET,
        i32::from(row) * DIPLOMACY_TILE_SCALE,
    )
}

fn diplomacy_label_anchor(row: u16, column: u16) -> IVec2 {
    IVec2::new(
        i32::from(column) * DIPLOMACY_TILE_SCALE,
        i32::from(row) * DIPLOMACY_TILE_SCALE - 6,
    )
}

/// Labels keep their original width until Bevy has measured every name.
#[derive(Component)]
pub(super) struct DiplomacyNationLabel {
    nation: NationId,
    anchor: IVec2,
}

/// TDiplomacyMapView::DrawNames and ResolveUiThemeColor. Colonies use the
/// ruling power's ink, while independent minors reverse the major colors.
fn label_colors(nation: NationId, status: CountryStatus) -> (u8, u8) {
    const COLONY_INK: [u8; 7] = [1, 0xcb, 0xc9, 0x1b, 0x30, 0xc8, 0xe3];
    match status {
        CountryStatus::ProtectorateOf(_) => (0, 0x2a),
        _ if MajorNationId::from_nation(nation).is_some() => (0x13, 0xd2),
        CountryStatus::ColonyOf(owner) => {
            let ink = COLONY_INK
                .get(usize::from(owner.get()))
                .copied()
                .unwrap_or(0xd2);
            (ink, 0x13)
        }
        CountryStatus::Independent => (0xd2, 0x13),
    }
}

/// Retail keeps the first anchor it computes for each country in the save.
pub(super) fn prepare_map_labels(
    map: Res<MapMgr>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    mut anchors: Query<&mut OverlayAnchor>,
) {
    remember_overlay_anchors(&map, &nations, &homes, &mut anchors);
}

pub fn spawn_diplomacy_nation_labels(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    map: Entity,
    labelled: impl IntoIterator<Item = NationId>,
    map_state: &MapMgr,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    anchors: &Query<&OverlayAnchor>,
) {
    let (font, layout, line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 0, 10, 1));
    for nation in labelled {
        let Some(status) = nations.get(nation, statuses).copied() else {
            continue;
        };
        let Some(anchor) = nations.get(nation, anchors).and_then(|anchor| anchor.0) else {
            continue;
        };
        let Some(name) = nations
            .get(nation, names)
            .map(|name| name.0.as_str())
            .map(|name| assets.assets().language().plain_country_name(name))
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let (ink, shadow) = label_colors(nation, status);
        let (row, column) = map_state.geometry().row_column(anchor);
        let point = diplomacy_label_anchor(row, column);
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(point.x),
                top: px(point.y),
                ..default()
            },
            Text::new(name),
            font.clone(),
            layout,
            line_height,
            TextColor(assets.palette_color(ink)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(shadow),
            },
            Pickable::IGNORE,
            DiplomacyNationLabel {
                nation,
                anchor: point,
            },
            ChildOf(map),
        ));
    }
}

/// Apply the collision layout once, after text measurement. Only the text and
/// its positioned node remain for the rest of the screen's lifetime.
pub fn layout_diplomacy_nation_label_entities(
    mut commands: Commands,
    labels: Query<(Entity, &DiplomacyNationLabel, &ComputedNode)>,
    mut nodes: Query<&mut Node>,
) {
    if labels.is_empty() {
        return;
    }
    let mut measured = NationTable::default();
    for (entity, label, computed) in &labels {
        let width = computed.size.x.round() as i32;
        if width <= 0 {
            return;
        }
        measured[label.nation] = Some((entity, label.anchor, width));
    }

    // DrawNames visits nation slots in order, regardless of Bevy's query order.
    // Collisions use the original bounds, even if the final node is clamped.
    let mut bounds = NationTable::<IRect>::default();
    for nation in NationId::all() {
        let Some((entity, anchor, width)) = measured[nation] else {
            continue;
        };
        // Retail writes the width before resolving y. Unvisited slots still
        // use the empty width at (0, 0), including missing nations.
        bounds[nation].max.x = width;
        let x = anchor.x - width / 2;
        let y = resolve_label_y(x, anchor.y, width, &bounds);
        bounds[nation] = IRect::new(x, y, x + width, y + LABEL_HEIGHT);
        let rect = clamp_rect_preserving_size(
            bounds[nation],
            IRect::new(0, 0, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
        );
        let mut node = nodes.get_mut(entity).expect("bound label node");
        node.left = px(rect.min.x);
        node.top = px(rect.min.y);
        node.width = px(rect.width());
        node.height = px(rect.height());
        commands.entity(entity).remove::<DiplomacyNationLabel>();
    }
}

/// TDiplomacyMapView::CreateDrawGeometries unions only live country regions.
/// A tile can retain an eliminated owner's tag after its nation slot clears.
pub(super) fn diplomacy_map_owners<'a>(
    map: &'a MapMgr,
    nations: &NationEntities,
) -> impl Fn(TileId) -> Option<NationId> + use<'a> {
    let present = NationTable::from_fn(|nation| nations.contains(nation));
    move |tile| {
        map[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .filter(|&nation| present[nation])
    }
}

/// The projected tile color and whether to outline it. Equal colors from
/// different countries are indistinguishable unless one of them is framed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TileInk {
    Empty,
    Fill(u8),
    Framed(u8),
}

/// Merge adjacent tiles with equal paint into one clipped strip. Each tile
/// is queried once, including at a change of owner or the end of a row.
pub(super) fn map_bands<T: Eq + Copy>(
    paint: impl Fn(TileId) -> Option<T>,
) -> impl Iterator<Item = (T, IRect)> {
    let map = MapGeometry::new(MapTopology::Bounded);
    let mut tiles = TileId::all().map(move |id| (id, paint(id))).peekable();
    std::iter::from_fn(move || {
        let (first, color) = tiles.find_map(|(id, paint)| Some((id, paint?)))?;
        let (row, column) = map.row_column(first);
        let start = diplomacy_tile_pixel(row, column);
        let mut end = start + IVec2::splat(DIPLOMACY_TILE_SCALE);
        while tiles
            .next_if(|&(id, other)| other == Some(color) && map.row_column(id).0 == row)
            .is_some()
        {
            end.x += DIPLOMACY_TILE_SCALE;
        }
        end.x = end.x.min(DIPLOMACY_MAP_WIDTH);
        Some((color, IRect::from_corners(start, end)))
    })
}

pub(super) fn compose_diplomacy_map(ink: impl Fn(TileId) -> TileInk) -> IndexedPicture {
    paint_bands(map_bands(|tile| Some(ink(tile))), |tile| {
        matches!(ink(tile), TileInk::Framed(_))
    })
}

pub(super) fn paint_bands(
    bands: impl Iterator<Item = (TileInk, IRect)>,
    framed: impl Fn(TileId) -> bool,
) -> IndexedPicture {
    let mut picture = indexed_picture(DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT, OFF_MAP);
    for (color, bounds) in bands {
        let (TileInk::Fill(index) | TileInk::Framed(index)) = color else {
            continue;
        };
        picture.fill_rect(bounds, index);
        if matches!(color, TileInk::Framed(_)) {
            for y in bounds.min.y..bounds.max.y {
                for x in bounds.min.x..bounds.max.x {
                    if is_edge(bounds, x, y, &framed) {
                        picture.put(IVec2::new(x, y), SELECTION_OUTLINE);
                    }
                }
            }
        }
    }
    picture
}

/// Within a solid strip only a pixel on its perimeter can have a neighbor
/// outside the region. Above and below may be offset by the odd-row shift.
pub(super) fn is_edge(bounds: IRect, x: i32, y: i32, inside: impl Fn(TileId) -> bool) -> bool {
    let outside = |x, y| !tile_at_pixel(x, y).is_some_and(&inside);
    (x == bounds.min.x && outside(x - 1, y))
        || (x + 1 == bounds.max.x && outside(x + 1, y))
        || (y == bounds.min.y && outside(x, y - 1))
        || (y + 1 == bounds.max.y && outside(x, y + 1))
}

fn resolve_label_y(
    label_x: i32,
    mut label_y: i32,
    text_width: i32,
    bounds: &NationTable<IRect>,
) -> i32 {
    let mut attempts = 0;
    let mut placed_slot = 0_u8;
    while usize::from(placed_slot) < NATION_SLOT_COUNT {
        let other = bounds[NationId::new(placed_slot)];
        let other_width = match other.width() {
            0 => EMPTY_OTHER_WIDTH,
            width => width,
        };
        let IVec2 {
            x: other_x,
            y: other_y,
        } = other.min;
        if label_y >= other_y
            && label_y <= other_y + 10
            && label_x >= other_x
            && label_x <= other_width + other_x
        {
            label_y += 1;
            attempts += 1;
            if attempts < LABEL_NUDGE_LIMIT {
                placed_slot = 0;
                continue;
            }
            placed_slot += 1;
            continue;
        }
        if label_y >= other_y - 10
            && label_y <= other_y
            && label_x >= other_x - text_width
            && label_x <= other_x
        {
            label_y -= 1;
            attempts += 1;
            if attempts < LABEL_NUDGE_LIMIT {
                placed_slot = 0;
                continue;
            }
        }
        placed_slot += 1;
    }
    label_y
}

fn clamp_rect_preserving_size(rect: IRect, bounds: IRect) -> IRect {
    let width = rect.width();
    let height = rect.height();
    let mut x = rect.min.x;
    let mut y = rect.min.y;
    if x < bounds.min.x {
        x = bounds.min.x;
    }
    if y < bounds.min.y {
        y = bounds.min.y;
    }
    if x + width > bounds.max.x {
        x = bounds.max.x - width;
    }
    if y + height > bounds.max.y {
        y = bounds.max.y - height;
    }
    IRect::new(x, y, x + width, y + height)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn odd_rows_shift_hit_pixels_but_not_label_anchors() {
        assert_eq!(diplomacy_tile_pixel(0, 2), IVec2::new(10, 0));
        assert_eq!(diplomacy_tile_pixel(1, 2), IVec2::new(12, 5));
        assert_eq!(diplomacy_label_anchor(1, 2), IVec2::new(10, -1));
    }

    #[test]
    fn eliminated_owner_is_neither_painted_nor_clickable_and_survivors_keep_their_slots() {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let eliminated = NationId::new(1);
        let survivor = MajorNationId::new(4);
        let minor = MinorNationId::new(7);
        parts.nations = NationRecords::new(
            indexmap::indexmap! { survivor => parts.nations.major(survivor).clone() },
            indexmap::indexmap! { minor => parts.nations.minor(minor).unwrap().clone() },
        );
        for (tile, owner) in TileId::all().zip([eliminated, survivor.nation(), minor.nation()]) {
            parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        }
        let game = parts.with_loaded_stacks();
        let world = &game.clone().start();
        let owners = diplomacy_map_owners(&game.map, world.resource());
        let picture = compose_diplomacy_map(|tile| {
            owners(tile).map_or(TileInk::Empty, |_| TileInk::Fill(0x16))
        });
        let hit = |x: f32| {
            nation_at_normalized(
                Vec2::new(x / DIPLOMACY_MAP_WIDTH as f32 - 0.5, -0.5),
                &game.map,
                world.resource(),
            )
        };
        assert_eq!(picture.pixels[0], OFF_MAP);
        assert_eq!(hit(0.5), None);
        assert_eq!(hit(5.5), Some(survivor.nation()));
        assert_eq!(hit(10.5), Some(minor.nation()));
    }

    #[test]
    fn compose_fills_owned_tiles_and_hit_tests_the_odd_row_offset() {
        let owned = MapGeometry::new(MapTopology::Bounded).tile(1, 2).unwrap();
        let picture = compose_diplomacy_map(|tile| {
            if tile == owned {
                TileInk::Fill(0x16)
            } else {
                TileInk::Empty
            }
        });
        assert_eq!(picture.width, DIPLOMACY_MAP_WIDTH as u32);
        assert_eq!(picture.height, DIPLOMACY_MAP_HEIGHT as u32);
        let origin = diplomacy_tile_pixel(1, 2);
        assert_eq!(
            picture.pixels[(origin.y * DIPLOMACY_MAP_WIDTH + origin.x) as usize],
            0x16
        );
        assert_eq!(tile_at_pixel(origin.x, origin.y), Some(owned));
        assert_ne!(tile_at_pixel(10, 5), Some(owned));
    }

    #[test]
    fn hit_testing_and_repainting_match_the_clipped_tile_rectangles() {
        let owner = |tile: TileId| NationId::try_new((tile.get() % 24) as u8);
        let mut expected = indexed_picture(DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT, u8::MAX);
        for tile in TileId::all() {
            let (row, column) = MapGeometry::new(MapTopology::Bounded).row_column(tile);
            let origin = diplomacy_tile_pixel(row, column);
            let Some(nation) = owner(tile) else { continue };
            expected.fill_rect(
                IRect::from_corners(origin, origin + IVec2::splat(5)),
                nation.get(),
            );
        }
        let painted = compose_diplomacy_map(|tile| {
            owner(tile).map_or(TileInk::Empty, |nation| TileInk::Fill(0x40 + nation.get()))
        });
        for y in 0..DIPLOMACY_MAP_HEIGHT {
            for x in 0..DIPLOMACY_MAP_WIDTH {
                let i = (y * DIPLOMACY_MAP_WIDTH + x) as usize;
                let nation = NationId::try_new(expected.pixels[i]);
                assert_eq!(tile_at_pixel(x, y).and_then(owner), nation);
                assert_eq!(
                    painted.pixels[i],
                    nation.map_or(OFF_MAP, |n| 0x40 + n.get())
                );
            }
        }
        assert_eq!(tile_at_pixel(DIPLOMACY_MAP_WIDTH, 5), None);
    }

    #[test]
    fn strips_preserve_the_clipped_region_outline_across_row_offsets_and_gaps() {
        let map = MapGeometry::new(MapTopology::Bounded);
        let inside = |tile| {
            let (row, column) = map.row_column(tile);
            row < 3 && !(row == 1 && column == 2)
        };
        let reads = std::cell::Cell::new(0);
        let bands: Vec<_> = map_bands(|tile| {
            reads.set(reads.get() + 1);
            inside(tile).then_some(TileInk::Framed(0x24))
        })
        .collect();
        assert_eq!(reads.get(), STRATEGIC_TILE_COUNT);
        let rects: Vec<_> = bands.iter().map(|(_, rect)| *rect).collect();
        assert_eq!(
            rects,
            [
                IRect::new(0, 0, 540, 5),
                IRect::new(2, 5, 12, 10),
                IRect::new(17, 5, 540, 10),
                IRect::new(0, 10, 540, 15),
            ]
        );
        let picture = paint_bands(bands.into_iter(), inside);
        let owned = |x, y| tile_at_pixel(x, y).is_some_and(inside);
        for y in 0..16 {
            for x in 0..DIPLOMACY_MAP_WIDTH {
                let expected = if !owned(x, y) {
                    OFF_MAP
                } else if owned(x - 1, y) && owned(x + 1, y) && owned(x, y - 1) && owned(x, y + 1) {
                    0x24
                } else {
                    SELECTION_OUTLINE
                };
                assert_eq!(
                    picture.pixels[(y * DIPLOMACY_MAP_WIDTH + x) as usize],
                    expected,
                    "pixel ({x}, {y})"
                );
            }
        }
    }

    #[test]
    fn selected_nation_gets_a_one_pixel_outline() {
        let owned = MapGeometry::new(MapTopology::Bounded).tile(4, 4).unwrap();
        let picture = compose_diplomacy_map(|tile| {
            if tile == owned {
                TileInk::Framed(0x24)
            } else {
                TileInk::Empty
            }
        });
        let origin = diplomacy_tile_pixel(4, 4);
        assert_eq!(tile_at_pixel(origin.x, origin.y), Some(owned));
        assert_eq!(
            picture.pixels[(origin.y * DIPLOMACY_MAP_WIDTH + origin.x) as usize],
            SELECTION_OUTLINE
        );
        let interior = origin + IVec2::new(2, 2);
        assert_eq!(
            picture.pixels[(interior.y * DIPLOMACY_MAP_WIDTH + interior.x) as usize],
            0x24
        );
    }

    #[test]
    fn label_ink_reflects_country_status() {
        let major = NationId::new(4);
        let minor = NationId::new(8);
        assert_eq!(
            label_colors(major, CountryStatus::Independent),
            (0x13, 0xd2)
        );
        assert_eq!(
            label_colors(minor, CountryStatus::Independent),
            (0xd2, 0x13)
        );
        assert_eq!(
            label_colors(minor, CountryStatus::ColonyOf(major)),
            (0x30, 0x13)
        );
        assert_eq!(
            label_colors(minor, CountryStatus::ProtectorateOf(major)),
            (0, 0x2a)
        );
    }

    #[test]
    fn labels_wait_for_measurement_and_resolve_overlap_in_nation_order() {
        let mut app = App::new();
        app.add_systems(Update, layout_diplomacy_nation_label_entities);
        let mut label = |id, width| {
            app.world_mut()
                .spawn((
                    Node::default(),
                    ComputedNode {
                        size: Vec2::new(width, 12.0),
                        ..default()
                    },
                    DiplomacyNationLabel {
                        nation: NationId::new(id),
                        anchor: diplomacy_label_anchor(10, 10),
                    },
                ))
                .id()
        };
        let second = label(1, 5.0);
        let first = label(0, 0.0);
        app.update();
        assert!(app.world().get::<DiplomacyNationLabel>(second).is_some());
        app.world_mut()
            .get_mut::<ComputedNode>(first)
            .unwrap()
            .size
            .x = 6.0;
        app.update();
        for (entity, x, y) in [(first, 47, 44), (second, 48, 55)] {
            let node = app.world().get::<Node>(entity).unwrap();
            assert_eq!((node.left, node.top), (px(x), px(y)));
            assert!(app.world().get::<DiplomacyNationLabel>(entity).is_none());
        }
    }
}
