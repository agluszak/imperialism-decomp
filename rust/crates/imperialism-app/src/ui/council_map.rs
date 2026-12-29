//! Council of Governors country textures and vote markers in retail draw order.

use super::council::CouncilTicker;
use super::diplomacy_map::{
    DIPLOMACY_MAP_HEIGHT, DIPLOMACY_MAP_WIDTH, compose_diplomacy_map, diplomacy_tile_pixel,
    spawn_diplomacy_nation_labels,
};
use super::retail::RetailUiAssets;
use super::retail_palette::view_mgr_color;
use super::retail_raster::{IndexedRasterExt, indexed_picture};
use bevy::prelude::*;
use imperialism_core::{
    GameState, MajorNationId, MajorNationTable, NationId, NationTable, ProvinceId, TileId,
    TileOwnerTag,
};
use imperialism_formats::{IndexedPicture, PictureId};

const TRANSPARENT: u8 = 0x10;
const WHITE: u8 = 0x13;
const FLAG_WIDTH: i32 = 9;
const FLAG_HEIGHT: i32 = 6;
// One pixel on all sides for the frame plus the right/bottom drop shadow.
const MARKER_WIDTH: i32 = FLAG_WIDTH + 3;
const MARKER_HEIGHT: i32 = FLAG_HEIGHT + 3;

#[derive(Component)]
pub(super) struct CouncilVoteFlag {
    side: MajorNationId,
    tier: Option<i16>,
}

impl CouncilVoteFlag {
    fn appearance(&self, visible_tier: Option<i16>) -> (Visibility, Rect) {
        let (visibility, highlighted) = match (visible_tier, self.tier) {
            (Some(current), Some(tier)) if tier > current => (Visibility::Hidden, false),
            (Some(current), Some(tier)) if tier == current => (Visibility::Inherited, true),
            _ => (Visibility::Inherited, false),
        };
        let origin = marker_origin(self.side, highlighted);
        let size = IVec2::new(MARKER_WIDTH, MARKER_HEIGHT);
        (
            visibility,
            Rect::from_corners(origin.as_vec2(), (origin + size).as_vec2()),
        )
    }
}

pub(super) fn update_council_vote_flags(
    ticker: Option<Single<&CouncilTicker, Changed<CouncilTicker>>>,
    mut flags: Query<(&CouncilVoteFlag, &mut Visibility, &mut ImageNode)>,
) {
    let Some(ticker) = ticker else { return };
    for (flag, mut visibility, mut image) in &mut flags {
        let (next, rect) = flag.appearance(Some(ticker.tier));
        visibility.set_if_neq(next);
        if image.rect != Some(rect) {
            image.rect = Some(rect);
        }
    }
}

pub(super) fn spawn_council_map(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    parent: Entity,
    game: &mut GameState,
    visible_tier: Option<i16>,
) {
    let mut present = NationTable::default();
    for (nation, _) in game.nations().common_states() {
        present[nation] = true;
    }
    let (countries, origins) = country_picture(
        |tile| {
            game.map()[tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
                .filter(|&nation| present[nation])
        },
        game.turn().active_nation,
        |id| assets.indexed_picture(id),
    );
    let image =
        assets.add_image(countries.to_keyed_image(assets.default_dib_palette(), TRANSPARENT));
    let map = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(49),
                top: px(45),
                width: px(DIPLOMACY_MAP_WIDTH),
                height: px(DIPLOMACY_MAP_HEIGHT),
                ..default()
            },
            ImageNode::new(image),
            Pickable::IGNORE,
            ChildOf(parent),
        ))
        .id();
    let countries = NationId::all().filter(|&nation| origins[nation].is_some());
    spawn_diplomacy_nation_labels(commands, assets, map, game, countries);

    // DrawVoteNuggets follows DrawNames. Keep province order even for overlapping flags.
    let flags = vote_flag_atlas(&assets.indexed_picture(PictureId::new(0x244)));
    let image = assets.add_image(flags.to_keyed_image(assets.default_dib_palette(), TRANSPARENT));
    let diplomacy = game.diplomacy();
    for province in ProvinceId::all() {
        let Some(side) = diplomacy.influence_sides[province] else {
            continue;
        };
        let region = &game.map().provinces[province];
        let (Some(_), Some(city)) = (region.owner(), region.city_tile()) else {
            continue;
        };
        let flag = CouncilVoteFlag {
            side,
            tier: diplomacy.council_vote_tiers[province],
        };
        let (visibility, rect) = flag.appearance(visible_tier);
        let (row, column) = game.map().geometry().row_column(city);
        let origin = vote_marker_position(diplomacy_tile_pixel(row, column));
        commands.spawn((
            Node {
                position_type: PositionType::Absolute,
                left: px(origin.x),
                top: px(origin.y),
                width: px(MARKER_WIDTH),
                height: px(MARKER_HEIGHT),
                ..default()
            },
            ImageNode {
                image: image.clone(),
                rect: Some(rect),
                ..default()
            },
            visibility,
            flag,
            Pickable::IGNORE,
            ChildOf(map),
        ));
    }
}

fn country_picture(
    owner: impl Fn(TileId) -> Option<NationId>,
    active: NationId,
    load: impl Fn(PictureId) -> IndexedPicture,
) -> (IndexedPicture, NationTable<Option<IVec2>>) {
    let (mut picture, geometry) =
        compose_diplomacy_map(owner, |_| view_mgr_color(0x3f), Some(active));
    let mut origins = NationTable::<Option<IVec2>>::default();
    for y in 0..DIPLOMACY_MAP_HEIGHT {
        for x in 0..DIPLOMACY_MAP_WIDTH {
            if let Some(country) = geometry.nation_at_pixel(x, y) {
                let point = IVec2::new(x, y);
                origins[country] = Some(origins[country].map_or(point, |min| min.min(point)));
            }
        }
    }

    let majors =
        MajorNationTable::from_fn(|nation| load(PictureId::new(600 + i16::from(nation.get()))));
    let minor = load(PictureId::new(699));
    for y in 0..DIPLOMACY_MAP_HEIGHT {
        for x in 0..DIPLOMACY_MAP_WIDTH {
            let Some(country) = geometry.nation_at_pixel(x, y) else {
                continue;
            };
            // BuildOverlayHitMask leaves a one-pixel inner outline. The existing
            // diplomacy raster already frames the active nation in white.
            if [(x - 1, y), (x + 1, y), (x, y - 1), (x, y + 1)]
                .into_iter()
                .any(|(x, y)| geometry.nation_at_pixel(x, y) != Some(country))
            {
                continue;
            }
            let texture = MajorNationId::from_nation(country).map_or(&minor, |id| &majors[id]);
            // FillRegionWithPict starts at the country's bounding box and reads
            // the bottom-up DIB from byte zero. IndexedPicture is top-down.
            let point = IVec2::new(x, y);
            let offset = point - origins[country].expect("nonempty country mask");
            let row = texture.height as usize - 1 - offset.y as usize;
            picture.put(
                point,
                texture.pixels[row * texture.width as usize + offset.x as usize],
            );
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
        let (picture, origins) = country_picture(
            |tile| match tile.get() {
                1 => Some(major),
                2 => Some(minor),
                _ => None,
            },
            major,
            |id| {
                let mut texture = indexed_picture(5, 5, 7);
                texture.put(IVec2::new(1, 3), (id.get() - 600) as u8);
                texture
            },
        );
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
        let vote = CouncilVoteFlag {
            side: MajorNationId::new(2),
            tier: Some(5),
        };
        let normal = Rect::new(24., 0., 36., 9.);
        let highlight = Rect::new(24., 9., 36., 18.);
        assert_eq!(vote.appearance(Some(4)), (Visibility::Hidden, normal));
        assert_eq!(vote.appearance(Some(5)), (Visibility::Inherited, highlight));
        assert_eq!(vote.appearance(Some(6)), (Visibility::Inherited, normal));
        assert_eq!(vote.appearance(None), (Visibility::Inherited, normal));
    }
}
