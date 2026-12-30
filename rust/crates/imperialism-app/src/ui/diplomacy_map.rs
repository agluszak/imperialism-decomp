//! Recovered `TDiplomacyMapView` nation masks, 540×300 raster, and label layout.
//!
//! Tile fills and hit testing use the 5-pixel diplomacy scale with the odd-row hex
//! offset. Label anchors omit that offset, matching the recovered overlay geometry.
//! Nation names are ordinary Bevy text children positioned by the recovered
//! collision-layout algorithm once Bevy has measured each label.

use super::retail::RetailTextAssets;
use super::retail_raster::{IndexedRasterExt, indexed_picture};
use bevy::prelude::*;
use imperialism_core::*;
use imperialism_formats::{IndexedPicture, RetailTextStylePreset};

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

/// One hit region per tile. The same geometry drives drawing and picking,
/// including clipped tiles along the right edge of odd rows.
pub(super) struct DiplomacyMapGeometry {
    owners: Box<[Option<NationId>]>,
}

impl DiplomacyMapGeometry {
    pub(super) fn new(owner_at: impl Fn(TileId) -> Option<NationId>) -> Self {
        Self {
            owners: TileId::all().map(owner_at).collect(),
        }
    }

    pub(super) fn matches(&self, owner_at: impl Fn(TileId) -> Option<NationId>) -> bool {
        self.owners.iter().copied().eq(TileId::all().map(owner_at))
    }

    pub fn nation_at_pixel(&self, x: i32, y: i32) -> Option<NationId> {
        if !(0..DIPLOMACY_MAP_WIDTH).contains(&x) || !(0..DIPLOMACY_MAP_HEIGHT).contains(&y) {
            return None;
        }
        let row = y / DIPLOMACY_TILE_SCALE;
        let x = x - (row & 1) * DIPLOMACY_ODD_ROW_OFFSET;
        if x < 0 {
            return None;
        }
        let tile = MapGeometry::new(MapTopology::Bounded)
            .tile(row as u16, (x / DIPLOMACY_TILE_SCALE) as u16)?;
        self.owners[usize::from(tile.get())]
    }

    pub fn nation_at_normalized(&self, normalized: Vec2) -> Option<NationId> {
        let x = ((normalized.x + 0.5) * DIPLOMACY_MAP_WIDTH as f32).floor() as i32;
        let y = ((normalized.y + 0.5) * DIPLOMACY_MAP_HEIGHT as f32).floor() as i32;
        self.nation_at_pixel(x, y)
    }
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

/// A nation-name label placed on the diplomacy map by the recovered collision
/// layout. `rect` is the label's absolute position/size in map pixels.
#[derive(Clone, Copy, Debug)]
pub struct PlacedDiplomacyLabel {
    pub nation: NationId,
    pub rect: IRect,
}

/// Recovered `TDiplomacyMapView::DrawNames` collision layout. Keeps the retail
/// 23-entry width/x/y tables internally (indexed by `NationId`) and returns each
/// country's placement; callers hand in semantic identities, never row/column
/// DTOs.
fn layout_diplomacy_labels(
    labels: impl IntoIterator<Item = (NationId, TileId)>,
    geometry: MapGeometry,
    widths: &NationTable<i32>,
) -> Vec<PlacedDiplomacyLabel> {
    let mut xs = NationTable::default();
    let mut ys = NationTable::default();
    let mut placed_widths = NationTable::default();
    let mut placed = Vec::new();
    let mut labels = labels.into_iter().collect::<Vec<_>>();
    labels.sort_by_key(|(nation, _)| nation.get());
    for (nation, tile) in labels {
        let (row, column) = geometry.row_column(tile);
        let width = widths[nation];
        // Retail writes this slot immediately before laying it out. Future
        // slots intentionally remain zero (and use the special 0x5a width in
        // collision checks).
        placed_widths[nation] = width;
        let anchor = diplomacy_label_anchor(row, column);
        let x = anchor.x - width / 2;
        let y = resolve_label_y(x, anchor.y, width, &placed_widths, &xs, &ys);
        xs[nation] = x;
        ys[nation] = y;
        let rect = clamp_rect_preserving_size(
            IRect::new(x, y, x + width, y + LABEL_HEIGHT),
            IRect::new(0, 0, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
        );
        placed.push(PlacedDiplomacyLabel { nation, rect });
    }
    placed
}

/// Labels keep their original width until Bevy has measured every name.
#[derive(Component)]
pub struct DiplomacyNationLabel {
    nation: NationId,
    anchor: TileId,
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

pub fn spawn_diplomacy_nation_labels(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    map: Entity,
    game: &mut GameState,
    nations: impl IntoIterator<Item = NationId>,
) {
    let (font, layout, line_height, _) = assets.text_style(RetailTextStylePreset::built(10, 1));
    for nation in nations {
        let Some(status) = game.nations().country_status(nation) else {
            continue;
        };
        let Some(anchor) = game.overlay_anchor_for_nation(nation) else {
            continue;
        };
        let Some(name) = game
            .nations()
            .display_name(nation)
            .map(|name| assets.assets().language().plain_country_name(name))
            .filter(|name| !name.is_empty())
        else {
            continue;
        };
        let (ink, shadow) = label_colors(nation, status);
        let (row, column) = game.map().geometry().row_column(anchor);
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
            DiplomacyNationLabel { nation, anchor },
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
    let mut widths = NationTable::default();
    let mut entities = NationTable::default();
    for (entity, label, computed) in &labels {
        let width = computed.size.x.round() as i32;
        if width <= 0 {
            return;
        }
        widths[label.nation] = width;
        entities[label.nation] = Some(entity);
    }
    let items = labels
        .iter()
        .map(|(_, label, _)| (label.nation, label.anchor));
    let geometry = MapGeometry::new(MapTopology::Bounded);
    for label in layout_diplomacy_labels(items, geometry, &widths) {
        let entity = entities[label.nation].expect("measured label");
        let mut node = nodes.get_mut(entity).expect("bound label node");
        let rect = label.rect;
        node.left = px(rect.min.x);
        node.top = px(rect.min.y);
        node.width = px(rect.width());
        node.height = px(rect.height());
        commands.entity(entity).remove::<DiplomacyNationLabel>();
    }
}

/// TDiplomacyMapView::CreateDrawGeometries unions only live country regions.
/// A tile can retain an eliminated owner's tag after its nation slot clears.
pub(super) fn diplomacy_map_owners(game: &GameState) -> impl Fn(TileId) -> Option<NationId> + '_ {
    let present = NationTable::from_fn(|nation| game.nations().common(nation).is_some());
    move |tile| {
        game.map()[tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
            .filter(|&nation| present[nation])
    }
}

pub fn compose_diplomacy_map(
    owner_at: impl Fn(TileId) -> Option<NationId>,
    fill: impl Fn(NationId) -> u8,
    selected: Option<NationId>,
) -> (IndexedPicture, DiplomacyMapGeometry) {
    let geometry = DiplomacyMapGeometry::new(owner_at);
    let picture = geometry.paint(fill, selected);
    (picture, geometry)
}

impl DiplomacyMapGeometry {
    pub(super) fn paint(
        &self,
        fill: impl Fn(NationId) -> u8,
        selected: Option<NationId>,
    ) -> IndexedPicture {
        let mut picture = indexed_picture(DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT, OFF_MAP);
        let map = MapGeometry::new(MapTopology::Bounded);
        for (tile, &owner) in TileId::all().zip(&self.owners) {
            let Some(nation) = owner else { continue };
            let (row, column) = map.row_column(tile);
            let origin = diplomacy_tile_pixel(row, column);
            let bounds = IRect::from_corners(origin, origin + IVec2::splat(DIPLOMACY_TILE_SCALE));
            picture.fill_rect(bounds, fill(nation));
            if selected != Some(nation) {
                continue;
            }
            // Only selected tiles need the one-pixel inner outline.
            for y in bounds.min.y..bounds.max.y {
                for x in bounds.min.x..bounds.max.x.min(DIPLOMACY_MAP_WIDTH) {
                    if [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)]
                        .into_iter()
                        .any(|(nx, ny)| self.nation_at_pixel(nx, ny) != selected)
                    {
                        picture.put(IVec2::new(x, y), SELECTION_OUTLINE);
                    }
                }
            }
        }
        picture
    }
}

fn resolve_label_y(
    label_x: i32,
    mut label_y: i32,
    text_width: i32,
    widths: &NationTable<i32>,
    xs: &NationTable<i32>,
    ys: &NationTable<i32>,
) -> i32 {
    let mut attempts = 0;
    let mut placed_slot = 0_u8;
    while usize::from(placed_slot) < NATION_SLOT_COUNT {
        let mut other_width = widths[NationId::new(placed_slot)];
        if other_width == 0 {
            other_width = EMPTY_OTHER_WIDTH;
        }
        let other_y = ys[NationId::new(placed_slot)];
        let other_x = xs[NationId::new(placed_slot)];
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
        parts.nations = Nations::new(
            indexmap::indexmap! { survivor => parts.nations.major(survivor).clone() },
            indexmap::indexmap! { minor => parts.nations.minor(minor).unwrap().clone() },
        );
        for (tile, owner) in TileId::all().zip([eliminated, survivor.nation(), minor.nation()]) {
            parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        }
        let game = GameState::from_parts(parts);
        let (picture, geometry) =
            compose_diplomacy_map(diplomacy_map_owners(&game), |_| 0x16, Some(eliminated));
        assert_eq!(picture.pixels[0], OFF_MAP);
        assert_eq!(geometry.nation_at_pixel(0, 0), None);
        assert_eq!(geometry.nation_at_pixel(5, 0), Some(survivor.nation()));
        assert_eq!(geometry.nation_at_pixel(10, 0), Some(minor.nation()));
    }

    #[test]
    fn compose_fills_owned_tiles_and_hit_tests_the_odd_row_offset() {
        let owner = NationId::new(0);
        let (picture, geometry) = compose_diplomacy_map(
            |tile| {
                let (row, column) = MapGeometry::new(MapTopology::Bounded).row_column(tile);
                (row == 1 && column == 2).then_some(owner)
            },
            |_| 0x16,
            None,
        );
        assert_eq!(picture.width, DIPLOMACY_MAP_WIDTH as u32);
        assert_eq!(picture.height, DIPLOMACY_MAP_HEIGHT as u32);
        let origin = diplomacy_tile_pixel(1, 2);
        assert_eq!(
            picture.pixels[(origin.y * DIPLOMACY_MAP_WIDTH + origin.x) as usize],
            0x16
        );
        assert_eq!(geometry.nation_at_pixel(origin.x, origin.y), Some(owner));
        assert_eq!(geometry.nation_at_pixel(10, 5), None);
    }

    #[test]
    fn hit_testing_and_repainting_match_the_clipped_tile_rectangles() {
        let owner = |tile: TileId| NationId::try_new((tile.get() % 24) as u8);
        let geometry = DiplomacyMapGeometry::new(owner);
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
        let painted = geometry.paint(|nation| 0x40 + nation.get(), None);
        for y in 0..DIPLOMACY_MAP_HEIGHT {
            for x in 0..DIPLOMACY_MAP_WIDTH {
                let i = (y * DIPLOMACY_MAP_WIDTH + x) as usize;
                let nation = NationId::try_new(expected.pixels[i]);
                assert_eq!(geometry.nation_at_pixel(x, y), nation);
                assert_eq!(
                    painted.pixels[i],
                    nation.map_or(OFF_MAP, |n| 0x40 + n.get())
                );
            }
        }
        assert_eq!(geometry.nation_at_pixel(DIPLOMACY_MAP_WIDTH, 5), None);
        assert!(geometry.matches(owner));
        assert!(!geometry.matches(|_| None));
    }

    #[test]
    fn selected_nation_gets_a_one_pixel_outline() {
        let owner = NationId::new(3);
        let (picture, geometry) = compose_diplomacy_map(
            |tile| {
                let (row, column) = MapGeometry::new(MapTopology::Bounded).row_column(tile);
                (row == 4 && column == 4).then_some(owner)
            },
            |_| 0x24,
            Some(owner),
        );
        let origin = diplomacy_tile_pixel(4, 4);
        assert_eq!(geometry.nation_at_pixel(origin.x, origin.y), Some(owner));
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
    fn overlapping_labels_slide_until_they_clear() {
        let geometry = MapGeometry::new(MapTopology::Bounded);
        let nation = NationId::new(0);
        let other = NationId::new(1);
        let tile = geometry.tile(10, 10).expect("test tile in bounds");
        let labels = [(nation, tile), (other, tile)];
        let mut widths = NationTable::default();
        widths[nation] = 6;
        widths[other] = 5;
        let placed = layout_diplomacy_labels(labels, geometry, &widths);
        assert_eq!(placed.len(), 2);
        assert_ne!(placed[0].rect.min.y, placed[1].rect.min.y);
        assert_eq!(placed[0].nation, nation);
        assert_eq!(placed[1].nation, other);
    }
}
