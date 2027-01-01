//! Council of Governors country textures and vote markers in retail draw order.

use super::diplomacy_map::{
    DIPLOMACY_MAP_HEIGHT, DIPLOMACY_MAP_WIDTH, diplomacy_map_owners, diplomacy_tile_pixel, is_edge,
    map_bands, spawn_diplomacy_nation_labels,
};
use super::retail::palette::view_mgr_color;
use super::retail::raster::{IndexedRasterExt, indexed_picture};
use super::retail::{RetailUiAssets, absolute_node};
use bevy::prelude::*;
use imperialism_formats::{IndexedPicture, PictureId};
use imperialism_model::{
    CountryName, CountryStatus, DiplomacyState, MajorNationId, MajorNationTable, MapMgr,
    NationEntities, NationId, NationTable, OverlayAnchor, ProvinceEntities, ProvinceId, TileId,
    TurnState,
};
use imperialism_simulation::ProvinceOwners;

const TRANSPARENT: u8 = 0x10;
const WHITE: u8 = 0x13;
const FLAG_WIDTH: i32 = 9;
const FLAG_HEIGHT: i32 = 6;
// One pixel on all sides for the frame plus the right/bottom drop shadow.
const MARKER_WIDTH: i32 = FLAG_WIDTH + 3;
const MARKER_HEIGHT: i32 = FLAG_HEIGHT + 3;

/// Only unsettled votes need to be updated. The ballot owns the side and tier.
#[derive(Component)]
pub(super) struct BallotFlag(ProvinceId);

fn vote_appearance(
    side: MajorNationId,
    tier: Option<i16>,
    visible_tier: Option<i16>,
) -> (Visibility, Rect) {
    let (visibility, highlighted) = match (visible_tier, tier) {
        (Some(current), Some(tier)) if tier > current => (Visibility::Hidden, false),
        (Some(current), Some(tier)) if tier == current => (Visibility::Inherited, true),
        _ => (Visibility::Inherited, false),
    };
    let origin = marker_origin(side, highlighted);
    let size = IVec2::new(MARKER_WIDTH, MARKER_HEIGHT);
    (
        visibility,
        Rect::from_corners(origin.as_vec2(), (origin + size).as_vec2()),
    )
}

pub(super) fn update_council_vote_flags(
    In(tier): In<Option<i16>>,
    mut commands: Commands,
    diplomacy: Res<DiplomacyState>,
    mut flags: Query<(Entity, &BallotFlag, &mut Visibility, &mut ImageNode)>,
) {
    let Some(current) = tier else { return };
    let ballot = &*diplomacy;
    for (entity, flag, mut visibility, image) in &mut flags {
        let tier = ballot.council_vote_tiers[flag.0];
        if tier.is_some_and(|tier| tier > current) {
            continue;
        }
        let side = ballot.influence_sides[flag.0].expect("voting province");
        let (next, rect) = vote_appearance(side, tier, Some(current));
        visibility.set_if_neq(next);
        image
            .map_unchanged(|node| &mut node.rect)
            .set_if_neq(Some(rect));
        if tier.is_none_or(|tier| tier < current) {
            commands.entity(entity).remove::<BallotFlag>();
        }
    }
}

pub(super) fn spawn_council_map(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    parent: Entity,
    visible_tier: Option<i16>,
    turn: &TurnState,
    map_state: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    statuses: &Query<&CountryStatus>,
    anchors: &Query<&OverlayAnchor>,
) {
    let (countries, origins) = {
        let owner = diplomacy_map_owners(map_state, nations);
        let bands: Vec<_> = map_bands(&owner).collect();
        country_picture(&bands, owner, turn.active_nation, |id| {
            assets.indexed_picture(id)
        })
    };
    let image =
        assets.add_image(countries.to_keyed_image(assets.default_dib_palette(), TRANSPARENT));
    let map = commands
        .spawn((
            absolute_node(49, 45, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
            ImageNode::new(image),
            Pickable::IGNORE,
            ChildOf(parent),
        ))
        .id();
    let countries = NationId::all().filter(|&nation| origins[nation].is_some());
    spawn_diplomacy_nation_labels(
        commands, assets, map, countries, map_state, nations, names, statuses, anchors,
    );

    spawn_vote_flags(
        commands,
        assets,
        map,
        visible_tier,
        map_state,
        provinces,
        owners,
        diplomacy,
    );
}

// DrawVoteNuggets follows DrawNames on both the live ballot and the
// diplomacy screen. Preserve province order even for overlapping flags.
pub(super) fn spawn_vote_flags(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    map: Entity,
    visible_tier: Option<i16>,
    map_state: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    diplomacy_state: &DiplomacyState,
) {
    if !diplomacy_state
        .influence_sides
        .as_array()
        .iter()
        .any(Option::is_some)
    {
        return;
    }
    let flags = vote_flag_atlas(&assets.indexed_picture(PictureId::new(0x244)));
    let image = assets.add_image(flags.to_keyed_image(assets.default_dib_palette(), TRANSPARENT));
    let diplomacy = diplomacy_state;
    for province in ProvinceId::all() {
        let Some(side) = diplomacy.influence_sides[province] else {
            continue;
        };
        let city = map_state.provinces[province].city_tile;
        let (Some(_), Some(city)) = (provinces.read(province, owners).0, city) else {
            continue;
        };
        let tier = diplomacy.council_vote_tiers[province];
        let (visibility, rect) = vote_appearance(side, tier, visible_tier);
        let (row, column) = map_state.geometry().row_column(city);
        let origin = vote_marker_position(diplomacy_tile_pixel(row, column));
        let mut flag = commands.spawn((
            absolute_node(origin.x, origin.y, MARKER_WIDTH, MARKER_HEIGHT),
            ImageNode {
                image: image.clone(),
                rect: Some(rect),
                ..default()
            },
            visibility,
            Pickable::IGNORE,
            ChildOf(map),
        ));
        if let (Some(tier), Some(current)) = (tier, visible_tier)
            && tier >= current
        {
            flag.insert(BallotFlag(province));
        }
    }
}

pub(super) fn country_picture(
    bands: &[(NationId, IRect)],
    owner: impl Fn(TileId) -> Option<NationId>,
    active: NationId,
    mut load: impl FnMut(PictureId) -> IndexedPicture,
) -> (IndexedPicture, NationTable<Option<IVec2>>) {
    let mut picture = indexed_picture(DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT, TRANSPARENT);
    let mut origins = NationTable::<Option<IVec2>>::default();
    for &(country, bounds) in bands {
        origins[country] = Some(origins[country].map_or(bounds.min, |min| min.min(bounds.min)));
    }

    let mut majors = MajorNationTable::<Option<IndexedPicture>>::default();
    let mut minor = None;
    for &(country, bounds) in bands {
        let texture = match MajorNationId::from_nation(country) {
            Some(id) => {
                majors[id].get_or_insert_with(|| load(PictureId::new(600 + i16::from(id.get()))))
            }
            None => minor.get_or_insert_with(|| load(PictureId::new(699))),
        };
        let start = origins[country].expect("nonempty country mask");
        let border = if country == active {
            WHITE
        } else {
            view_mgr_color(0x3f)
        };
        for y in bounds.min.y..bounds.max.y {
            for x in bounds.min.x..bounds.max.x {
                let color = if is_edge(bounds, x, y, |tile| owner(tile) == Some(country)) {
                    border
                } else {
                    // FillRegionWithPict reads a bottom-up DIB from the bounding box origin.
                    let row = texture.height as usize - 1 - (y - start.y) as usize;
                    texture.pixels[row * texture.width as usize + (x - start.x) as usize]
                };
                picture.put(IVec2::new(x, y), color);
            }
        }
    }
    (picture, origins)
}

fn vote_marker_position(center: IVec2) -> IVec2 {
    center - IVec2::new(FLAG_WIDTH / 2 + 1, FLAG_HEIGHT / 2 + 1)
}

fn marker_origin(side: MajorNationId, highlighted: bool) -> IVec2 {
    IVec2::new(
        i32::from(side.get()) * MARKER_WIDTH,
        if highlighted { MARKER_HEIGHT } else { 0 },
    )
}

// TDiplomacyMapView::DrawVoteNuggets uses the same keyed flag and shadow
// for every province voting for a given major. Only the frame color changes.
fn vote_flag_atlas(flags: &IndexedPicture) -> IndexedPicture {
    let mut atlas = indexed_picture(
        i32::from(MajorNationId::COUNT) * MARKER_WIDTH,
        2 * MARKER_HEIGHT,
        TRANSPARENT,
    );
    for side in MajorNationId::all() {
        let x = i32::from(side.get()) * FLAG_WIDTH;
        let source = IRect::new(x, 0, x + FLAG_WIDTH, FLAG_HEIGHT);
        for (highlighted, color) in [(false, WHITE), (true, view_mgr_color(6))] {
            let origin = marker_origin(side, highlighted);
            atlas.blit_keyed(flags, source, origin + IVec2::ONE, TRANSPARENT);
            let frame =
                IRect::from_corners(origin, origin + IVec2::new(FLAG_WIDTH + 2, FLAG_HEIGHT + 2));
            atlas.frame_rect(frame, color);
            atlas.line_to_gdi(IVec2::new(frame.max.x, frame.min.y), frame.max, 0, 1);
            atlas.line_to_gdi(frame.max, IVec2::new(frame.min.x, frame.max.y), 0, 1);
        }
    }
    atlas
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn country_masks_sample_bottom_up_and_frame_only_the_active_country_in_white() {
        let major = NationId::new(3);
        let minor = NationId::new(8);
        let owner = |tile: TileId| match tile.get() {
            1 => Some(major),
            2 => Some(minor),
            _ => None,
        };
        let mut loaded = Vec::new();
        let (picture, origins) =
            country_picture(&map_bands(owner).collect::<Vec<_>>(), owner, major, |id| {
                loaded.push(id.get());
                let mut texture = indexed_picture(5, 5, 7);
                texture.put(IVec2::new(1, 3), (id.get() - 600) as u8);
                texture
            });
        assert_eq!(loaded, [603, 699]);
        assert_eq!(origins[major], Some(IVec2::new(5, 0)));
        assert_eq!(origins[minor], Some(IVec2::new(10, 0)));
        let row = &picture.pixels[DIPLOMACY_MAP_WIDTH as usize..];
        assert_eq!(row[4], TRANSPARENT);
        assert_eq!(row[5], WHITE);
        assert_eq!(row[6], 3);
        assert_eq!(row[9], WHITE);
        assert_eq!(row[10], view_mgr_color(0x3f));
        assert_eq!(row[11], 99);
    }

    #[test]
    fn vote_uses_candidate_flag_and_frames_after_keyed_blit() {
        let mut flags = indexed_picture(72, 6, 42);
        flags.put(IVec2::new(18, 0), 9);
        flags.put(IVec2::new(19, 0), TRANSPARENT);
        let votes = vote_flag_atlas(&flags);
        let origin = vote_marker_position(diplomacy_tile_pixel(1, 1));
        assert_eq!(origin, IVec2::new(2, 1));
        let pixel = |x: usize, y: usize| votes.pixels[y * votes.width as usize + 24 + x];
        assert_eq!(pixel(1, 1), 9);
        assert_eq!(pixel(2, 1), TRANSPARENT);
        assert_eq!(pixel(9, 6), 42);
        assert_eq!(pixel(0, 0), WHITE);
        assert_eq!(pixel(10, 7), WHITE);
        assert_eq!(pixel(11, 8), 0);
        assert_eq!(pixel(0, 9), view_mgr_color(6));
        assert_eq!(pixel(1, 10), 9);
        assert_eq!(pixel(11, 17), 0);
    }

    #[test]
    fn vote_reveals_at_its_tier_and_settles_on_the_next_tick_or_results_screen() {
        let vote = |current| vote_appearance(MajorNationId::new(2), Some(5), current);
        let normal = Rect::new(24., 0., 36., 9.);
        let highlight = Rect::new(24., 9., 36., 18.);
        assert_eq!(vote(Some(4)), (Visibility::Hidden, normal));
        assert_eq!(vote(Some(5)), (Visibility::Inherited, highlight));
        assert_eq!(vote(Some(6)), (Visibility::Inherited, normal));
        assert_eq!(vote(None), (Visibility::Inherited, normal));
    }
}
