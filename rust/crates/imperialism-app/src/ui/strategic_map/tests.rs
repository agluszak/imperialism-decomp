use super::borders::{CITY_BORDER_PALETTE, compose_strategic_borders};
use super::overlays::{
    ACTIVITY_OVERLAY_DESTINATION, ACTIVITY_OVERLAY_HEIGHT, ACTIVITY_OVERLAY_WIDTH,
    IMPROVEMENT_PICTURE_IDS, RESOURCE_ICON_HEIGHT, RESOURCE_ICON_WIDTH, RESOURCE_OVERLAY_HEIGHT,
    RESOURCE_OVERLAY_WIDTH, SURVEY_FEEDBACK_DESTINATION, SURVEY_FEEDBACK_SOURCE_X,
};
use super::terrain::{BASE_WATER_OFFSETS, frame_for_offset};
use super::*;

pub(super) fn map_root(app: &mut App) -> Entity {
    app.world_mut()
        .query_filtered::<Entity, With<MapSelection>>()
        .single(app.world())
        .unwrap()
}

use crate::ui::retail::palette::major_nation_palette;
use crate::ui::test_support::{
    beginning_map_view_origin, beginning_of_game_parts_with, strategic_map_beginning_context,
};
use bevy::picking::pointer::PointerButton;
use imperialism_core::{
    GameSnapshot, MapMgr, MapTopology, NationId, STRATEGIC_TILE_COUNT, TerrainKind, TileId,
    TileOwnerTag, TileRendering, TileState,
};

pub(super) fn render_terrain(
    state: &GameSnapshot,
    origin: TileId,
    show_cities: bool,
    art: &StrategicTerrainArt,
) -> IndexedPicture {
    let mut picture = ViewportPixels::default();
    let view = TerrainView {
        origin,
        selected: None,
        show_cities,
    };
    state.read(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         nations: Res<Nations>,
         civilian_units: Res<CivilianUnits>| {
            view.paint(
                art,
                &mut picture.0,
                &turn,
                &map,
                &provinces,
                &nations,
                &civilian_units,
            )
        },
    );
    picture.0
}

fn fixture_parts() -> GameSnapshot {
    beginning_of_game_parts_with(strategic_map_beginning_context())
}

pub(super) fn press_top_left_tile(app: &mut App, button: PointerButton) {
    use bevy::picking::backend::HitData;
    use bevy::picking::events::{Pointer, PointerPress};
    use bevy::picking::pointer::{Location, PointerId};
    let world = app.world_mut();
    let entity = world
        .query_filtered::<Entity, With<StrategicBaseTerrainCanvas>>()
        .single(world)
        .unwrap();
    let position = Vec2::splat(32.0);
    // The pointer may have left this tile before the observer runs.
    world
        .entity_mut(entity)
        .insert(RelativeCursorPosition::default());
    let hit = position / Vec2::new(512.0, 448.0) - Vec2::splat(0.5);
    let target = bevy::camera::NormalizedRenderTarget::None {
        width: 512,
        height: 448,
    };
    world.trigger(PointerPress {
        entity,
        pointer: Pointer::new(PointerId::Mouse, Location { target, position }),
        button,
        hit: HitData::new(Entity::PLACEHOLDER, 0.0, Some(hit.extend(0.0)), None),
        count: 1,
    });
}

/// The idle engineer can inspect the completed order of the second.
pub(super) fn two_engineers() -> (GameSnapshot, CivilianUnitId, TileId, TileId) {
    let mut parts = crate::ui::test_support::beginning_of_game_parts();
    let nation = parts.turn.active_nation;
    let origin = parts.map.geometry().tile(10, 10).unwrap();
    let hovered = parts.map.geometry().tile(12, 12).unwrap();
    parts.map[hovered].action = None;
    parts.map[hovered].per_tile_visited = 0;
    parts.civilian_units.clear();
    let selected = CivilianUnitId::from_serialized(999);
    for (id, tile, order) in [
        (selected, origin, CivilianWorkOrder::Idle),
        (
            CivilianUnitId::from_serialized(1000),
            hovered,
            CivilianWorkOrder::Done,
        ),
    ] {
        parts.civilian_units.insert(
            id,
            CivilianUnitState::new(
                nation,
                CivilianUnitKind::Engineer,
                CivilianLocation::OnMap(tile),
                order,
                nation,
                0,
                false,
            )
            .unwrap(),
        );
    }
    (parts.with_loaded_stacks(), selected, origin, hovered)
}

fn solid_frame(index: u8) -> IndexedPicture {
    IndexedPicture {
        width: TILE_SIZE as u32,
        height: TILE_SIZE as u32,
        pixels: vec![index; (TILE_SIZE * TILE_SIZE) as usize],
    }
}

fn synthetic_terrain_pictures() -> Vec<IndexedPicture> {
    (0..51).map(|index| solid_frame(index as u8)).collect()
}

fn synthetic_river_masks() -> Vec<IndexedPicture> {
    (0..RIVER_MASK_PICTURE_COUNT)
        .map(|index| IndexedPicture {
            width: TILE_SIZE as u32,
            height: TILE_SIZE as u32,
            // Non-transparent river ink uses a distinct high index.
            pixels: vec![0x80 | index as u8; (TILE_SIZE * TILE_SIZE) as usize],
        })
        .collect()
}

fn synthetic_improvement_pictures() -> Vec<IndexedPicture> {
    (0..IMPROVEMENT_PICTURE_IDS.len())
        .map(|index| solid_frame(0x90 + index as u8))
        .collect()
}

fn synthetic_resource_icons() -> IndexedPicture {
    let width = (ResourceKind::LENGTH as i32 * RESOURCE_ICON_WIDTH) as u32;
    IndexedPicture {
        width,
        height: RESOURCE_ICON_HEIGHT as u32,
        pixels: (0..width as usize * RESOURCE_ICON_HEIGHT as usize)
            .map(|index| 0xa0 + (index as u8 % ResourceKind::LENGTH as u8))
            .collect(),
    }
}

fn synthetic_resource_overlays() -> IndexedPicture {
    let width = 24 * RESOURCE_OVERLAY_WIDTH as u32;
    IndexedPicture {
        width,
        height: RESOURCE_OVERLAY_HEIGHT as u32,
        pixels: vec![0xb0; width as usize * RESOURCE_OVERLAY_HEIGHT as usize],
    }
}

fn synthetic_order_markers() -> IndexedPicture {
    let width = 12 * TILE_SIZE as u32;
    IndexedPicture {
        width,
        height: TILE_SIZE as u32,
        pixels: (0..width as usize * TILE_SIZE as usize)
            .map(|index| 0xc0 + (index % width as usize / TILE_SIZE as usize) as u8)
            .collect(),
    }
}

fn synthetic_sprites() -> StrategicTerrainArt {
    StrategicTerrainArt {
        terrain: synthetic_terrain_pictures(),
        river_masks: synthetic_river_masks(),
        improvements: synthetic_improvement_pictures(),
        resource_icons: synthetic_resource_icons(),
        resource_overlays: synthetic_resource_overlays(),
        survey_feedback: synthetic_resource_overlays(),
        order_markers: synthetic_order_markers(),
    }
}

fn fixture_state() -> GameSnapshot {
    fixture_parts().with_loaded_stacks()
}

fn compose_tile(state: &GameSnapshot, tile: TileId, art: &StrategicTerrainArt) -> IndexedPicture {
    state.read(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         nations: Res<Nations>,
         civilian_units: Res<CivilianUnits>| {
            compose_strategic_tile(
                tile,
                tile,
                None,
                art,
                &turn,
                &map,
                &provinces,
                &nations,
                &civilian_units,
            )
        },
    )
}

#[test]
fn engineer_same_tile_hover_frames_the_tile_and_construction_neighbors() {
    let mut parts = fixture_parts();
    let active = parts.turn.active_nation;
    let view_origin = beginning_map_view_origin();
    let (row, column) = parts.map.geometry().row_column(view_origin);
    let hovered = parts
        .map
        .geometry()
        .tile(row + 2, column + 2)
        .expect("interior visible tile");
    parts.map[hovered].owner_nation = Some(TileOwnerTag::from_nation(active));
    parts.map[hovered].terrain = TerrainKind::Plains;
    parts.map[hovered].region = None;
    parts.map[hovered].province = None;
    for neighbor in parts
        .map
        .geometry()
        .neighbors(hovered)
        .into_iter()
        .flatten()
    {
        parts.map[neighbor].terrain = TerrainKind::Water;
        parts.map[neighbor].region = None;
    }
    let engineer = CivilianUnitId::from_serialized(9_999);
    parts.civilian_units.insert(
        engineer,
        CivilianUnitState::new(
            active,
            CivilianUnitKind::Engineer,
            CivilianLocation::OnMap(hovered),
            CivilianWorkOrder::Idle,
            active,
            0,
            false,
        )
        .unwrap(),
    );
    let mut state = parts.with_loaded_stacks();
    activate_civilian_selection(engineer, &mut state.civilian_units);
    assert_eq!(
        state.read(
            |map: Res<MapMgr>,
             provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>| civilian_tile_action(
                engineer,
                hovered,
                &map,
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &civilian_units
            )
        ),
        CivilianTileAction::EngineerSameTile
    );

    let mut surface = indexed_picture(VIEWPORT_WIDTH as i32, VIEWPORT_HEIGHT as i32, 0xff);
    let highlight = TileHighlight::for_action(
        hovered,
        state.read(
            |map: Res<MapMgr>,
             provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             civilian_units: Res<CivilianUnits>| {
                civilian_tile_action(
                    engineer,
                    hovered,
                    &map,
                    &provinces,
                    &technology,
                    &diplomacy,
                    &nations,
                    &civilian_units,
                )
            },
        ),
        &state.turn,
        &state.map,
    )
    .unwrap();
    let projection = DetailedMapProjection::new(state.map.geometry(), view_origin);
    highlight.draw(&projection, &mut surface);
    let viewport = surface.pixels;

    let hover_origin = DetailedMapProjection::new(state.map.geometry(), view_origin)
        .tile_origin(hovered)
        .unwrap();
    let (hover_x, hover_y) = (hover_origin.x, hover_origin.y);
    assert_eq!(
        viewport[hover_y as usize * VIEWPORT_WIDTH + hover_x as usize],
        MAP_SELECTION_PALETTE_INDEX,
        "the hovered tile must be framed"
    );
    assert!(
        viewport.iter().enumerate().any(|(index, &pixel)| {
            let x = (index % VIEWPORT_WIDTH) as i32;
            let y = (index / VIEWPORT_WIDTH) as i32;
            pixel == 0x20
                && !((hover_x..hover_x + TILE_SIZE).contains(&x)
                    && (hover_y..hover_y + TILE_SIZE).contains(&y))
        }),
        "the hover frame must include the retail construction-neighbor outline"
    );

    let mut outline = ViewportPixels::default();
    highlight.draw(&projection, &mut outline.0);
    let overlay = outline.0.to_keyed_image(&DibPalette::default(), 0);
    let pixels = overlay.data.as_ref().expect("selection overlay pixels");
    let frame = (hover_y as usize * VIEWPORT_WIDTH + hover_x as usize) * 4;
    let center = ((hover_y + TILE_SIZE / 2) as usize * VIEWPORT_WIDTH
        + (hover_x + TILE_SIZE / 2) as usize)
        * 4;
    assert_eq!(pixels[frame + 3], 0xff, "the retail frame must be opaque");
    assert_eq!(
        pixels[center + 3],
        0,
        "the overlay must leave the already-rendered unit visible"
    );
}

struct MapFixture {
    parts: GameSnapshot,
    origin: TileId,
}

impl MapFixture {
    fn new() -> Self {
        let parts = fixture_parts();
        let origin = beginning_map_view_origin();
        Self { parts, origin }
    }

    fn edit(&mut self, edit: impl FnOnce(&mut MapMgr, TileId)) {
        edit(&mut self.parts.map, self.origin);
    }

    fn state(&self) -> GameSnapshot {
        self.parts.clone().with_loaded_stacks()
    }
}

#[test]
fn water_coast_corners_pull_distinct_frame_inks() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Water;
        map[origin].rendering = TileRendering::from_retail(0, 0, 0, 0b0000_0011).unwrap();
    });
    let state = fixture.state();

    let mut pixels = solid_frame(0);
    terrain::paint_base(
        state.map[origin],
        uses_bounded_seam_frame(origin, origin, &state.map),
        &art,
        &mut pixels,
    );
    let base_ink = frame_for_offset(BASE_WATER_OFFSETS[0]) as u8;
    assert!(pixels.pixels.contains(&base_ink));
    assert!(pixels.pixels.iter().any(|&pixel| pixel >= 22));
}

#[test]
fn river_masks_replace_opaque_destination_indexes() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Plains;
        map[origin].gate = 0;
        map[origin].rendering = TileRendering::from_retail(0, 0x0b, 0, 0).unwrap();
    });
    let state = fixture.state();

    let mut pixels = solid_frame(0);
    terrain::paint_base(
        state.map[origin],
        uses_bounded_seam_frame(origin, origin, &state.map),
        &art,
        &mut pixels,
    );
    assert!(pixels.pixels.iter().all(|&pixel| pixel == 0x80));
}

#[test]
fn bounded_seam_tiles_use_the_dedicated_seam_frame() {
    let art = synthetic_sprites();
    let tiles = vec![TileState::default(); STRATEGIC_TILE_COUNT];
    let world = MapMgr::new(MapTopology::Bounded, tiles);
    let origin = world.geometry().tile(10, 51).unwrap();
    let seam = world.geometry().tile(10, 0).unwrap();
    let mut parts = fixture_parts();
    parts.map = world;
    let state = parts.with_loaded_stacks();

    let mut pixels = solid_frame(0);
    terrain::paint_base(
        state.map[seam],
        uses_bounded_seam_frame(origin, seam, &state.map),
        &art,
        &mut pixels,
    );
    assert!(
        pixels
            .pixels
            .iter()
            .all(|&pixel| pixel == frame_for_offset(0xc80) as u8)
    );
}

#[test]
fn city_site_selection_draws_retail_frame_and_neighbor_outline() {
    let mut fixture = MapFixture::new();
    let nation = MajorNationId::new(6);
    let owner = TileOwnerTag::from_nation(nation.nation());
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].owner_nation = Some(owner);
        map[origin].terrain = TerrainKind::Plains;
        let neighbors = map.geometry().neighbors(origin);
        for neighbor in neighbors.into_iter().flatten() {
            map[neighbor].owner_nation = Some(owner);
            map[neighbor].terrain = TerrainKind::Plains;
        }
    });
    let state = fixture.state();

    let art = synthetic_sprites();
    let mut surface = render_terrain(&state, origin, true, &art);
    let before = surface.pixels.clone();
    TileHighlight::with_neighbors(origin, nation.nation(), false, &state.map).draw(
        &DetailedMapProjection::new(state.map.geometry(), origin),
        &mut surface,
    );
    let indices = surface.pixels;
    assert_ne!(indices, before);
    let projected_origin = DetailedMapProjection::new(state.map.geometry(), origin)
        .tile_origin(origin)
        .unwrap();
    let (x, y) = (projected_origin.x, projected_origin.y);
    let top_left = (y * VIEWPORT_WIDTH as i32 + x) as usize;
    assert_eq!(indices[top_left], MAP_SELECTION_PALETTE_INDEX);
}

#[test]
fn completed_rails_use_the_later_mask_family_than_pending_rails() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Plains;
        map[origin].gate = 0;
        map[origin].rendering = TileRendering::default();
        map[origin].transport_links = TileTransportLinks::EAST;
        map[origin].pending_rail_links = TileTransportLinks::empty();
        map[origin].flags = TileFlags::empty();
        map[origin].edge_resources = [None, None];
    });

    let completed = compose_tile(&fixture.state(), origin, &art);
    assert!(completed.pixels.contains(&(0x80 | 0x19)));

    fixture.edit(|map, origin| {
        map[origin].transport_links = TileTransportLinks::empty();
        map[origin].pending_rail_links = TileTransportLinks::EAST;
    });
    let pending = compose_tile(&fixture.state(), origin, &art);
    assert!(pending.pixels.contains(&(0x80 | 0x1f)));
}

#[test]
fn prospectable_resources_use_extractive_overlay_or_undeveloped_icon() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    let nation = MajorNationId::from_nation(fixture.state().turn.active_nation).unwrap();
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Hills;
        map[origin].gate = 2;
        map[origin].flags = TileFlags::empty();
        map[origin].edge_resources = [Some(ResourceKind::Coal), None];
        map[origin].development.extractive = DevelopmentLevel::ZERO;
        map[origin].development.surface = DevelopmentLevel::ZERO;
        map[origin].development.resource_visible_to_majors[nation] = true;
    });

    let undeveloped = compose_tile(&fixture.state(), origin, &art);
    assert!(
        undeveloped
            .pixels
            .iter()
            .any(|&pixel| (0xa0..0xb0).contains(&pixel))
    );

    fixture.edit(|map, origin| {
        map[origin].development.extractive = DevelopmentLevel::new(1);
    });
    let developed = compose_tile(&fixture.state(), origin, &art);
    assert!(developed.pixels.contains(&0xb0));
}

#[test]
fn city_tiles_blit_the_capital_improvement_ink() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Plains;
        map[origin].gate = 1;
        map[origin].flags = TileFlags::from_bits_retain(1);
        map[origin].former_owner_nation = Some(TileOwnerTag::from_nation(NationId::new(6)));
        map[origin].edge_resources = [None, None];
    });

    let pixels = compose_tile(&fixture.state(), origin, &art);
    assert!(pixels.pixels.contains(&0x90));
}

#[test]
fn nation_borders_use_the_owner_palette() {
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Plains;
        map[origin].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(6)));
        map[origin].owner_border_mask = 1;
        map[origin].city_border_mask = 0;
    });

    let mut surface = indexed_picture(TILE_SIZE, TILE_SIZE, 1);
    compose_strategic_borders(origin, &mut surface, &fixture.state().map);
    let pixels = surface.pixels;
    assert!(
        pixels.contains(&major_nation_palette(MajorNationId::new(6))),
        "major nation 6 must stroke with retail palette 0x2e"
    );
    assert!(
        !pixels.contains(&major_nation_palette(MajorNationId::new(0))),
        "a nation-6 border must not use another major's palette"
    );
}

#[test]
fn beginning_of_game_viewport_paints_settlements_borders_and_resources() {
    let state = fixture_state();
    let focus = first_idle_civilian_tile(state.turn.active_nation, &state.civilian_units)
        .expect("opening save has an idle civilian");
    let view_origin = state.map.viewport_origin_centered_on(focus);

    let art = synthetic_sprites();
    let indices = render_terrain(&state, view_origin, true, &art).pixels;
    assert!(
        (0x90..=0x93)
            .chain(0x9c..=0x9d)
            .any(|ink| indices.contains(&ink)),
        "town and capital markers should copy atlas66c improvement ink"
    );
    assert!(
        indices.contains(&0x98),
        "the opening capital fort should copy atlas66c fort ink"
    );
    assert!(
        indices.contains(&CITY_BORDER_PALETTE)
            || MajorNationId::all().any(|nation| indices.contains(&major_nation_palette(nation))),
        "ownership borders should copy nation or city palette ink"
    );
    assert!(
        indices.iter().any(|&pixel| (0xa0..0xb1).contains(&pixel)),
        "visible resource indicators should copy picture 750/751 ink"
    );
}

#[test]
fn city_site_mode_suppresses_city_art_but_keeps_fortifications() {
    let state = fixture_state();
    let focus = first_idle_civilian_tile(state.turn.active_nation, &state.civilian_units)
        .expect("opening save has an idle civilian");
    let view_origin = state.map.viewport_origin_centered_on(focus);
    let art = synthetic_sprites();

    let strategic = render_terrain(&state, view_origin, true, &art);
    let city_site = render_terrain(&state, view_origin, false, &art);

    assert!(
        (0x90..=0x93)
            .chain(0x9b..=0x9c)
            .any(|ink| strategic.pixels.contains(&ink))
    );
    assert!(
        !(0x90..=0x93)
            .chain(0x9b..=0x9c)
            .any(|ink| city_site.pixels.contains(&ink))
    );
    assert!(city_site.pixels.contains(&0x98));
}

#[test]
fn strategic_activity_overlay_uses_the_secondary_owner_frame_on_minor_land() {
    let art = synthetic_sprites();
    let secondary = MajorNationId::new(2);
    let source_x = (i32::from(secondary.get()) + 0x1b) * ACTIVITY_OVERLAY_WIDTH;
    let mut overlays = indexed_picture(
        source_x + ACTIVITY_OVERLAY_WIDTH,
        ACTIVITY_OVERLAY_HEIGHT,
        0x10,
    );
    overlays.fill_rect(
        IRect::new(
            source_x,
            0,
            source_x + ACTIVITY_OVERLAY_WIDTH,
            ACTIVITY_OVERLAY_HEIGHT,
        ),
        0xd2,
    );
    let art = StrategicTerrainArt {
        resource_overlays: overlays,
        ..art
    };
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Plains;
        map[origin].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(7)));
        map[origin].secondary_owner_nation = Some(secondary);
        map[origin].flags = TileFlags::empty();
        map[origin].edge_resources = [None, None];
    });

    let picture = compose_tile(&fixture.state(), origin, &art);
    let activity = ACTIVITY_OVERLAY_DESTINATION;
    assert_eq!(
        picture.pixels[(activity.y * TILE_SIZE + activity.x) as usize],
        0xd2
    );

    fixture.edit(|map, origin| {
        map[origin].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
    });
    let picture = compose_tile(&fixture.state(), origin, &art);
    assert_ne!(
        picture.pixels[(activity.y * TILE_SIZE + activity.x) as usize],
        0xd2,
        "retail draws the occupation frame only when the primary owner is not a great power"
    );

    fixture.edit(|map, origin| {
        map[origin].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(7)));
        map[origin].flags = TileFlags::from_bits_retain(1);
        map[origin].gate = 1;
    });
    let picture = compose_tile(&fixture.state(), origin, &art);
    assert_ne!(
        picture.pixels[(activity.y * TILE_SIZE + activity.x) as usize],
        0xd2,
        "retail does not draw the occupation frame over a city"
    );
}

#[test]
fn per_tile_marker_precedes_the_pending_river_mouth_point() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, origin| {
        map[origin].terrain = TerrainKind::Water;
        map[origin].per_tile_visited = 2;
        map.pending_river_mouth_tile = Some(origin);
    });

    let marked = compose_tile(&fixture.state(), origin, &art);
    let center = (TILE_SIZE / 2 * TILE_SIZE + TILE_SIZE / 2) as usize;
    assert_eq!(marked.pixels[center], 0xc1);

    fixture.edit(|map, origin| map[origin].per_tile_visited = 0);
    let pending = compose_tile(&fixture.state(), origin, &art);
    assert_eq!(pending.pixels[center], 3);
}

#[test]
fn selected_survey_feedback_precedes_the_order_marker() {
    let mut parts = fixture_parts();
    let active = parts.turn.active_nation;
    let view_origin = beginning_map_view_origin();
    let tile = view_origin;
    let surveyor = CivilianUnitId::from_serialized(9_998);
    parts.map[tile].flags = TileFlags::empty();
    parts.map[tile].edge_resources = [None, None];
    let active_major = MajorNationId::from_nation(active).unwrap();
    parts.map[tile].development.resource_visible_to_majors[active_major] = true;
    parts.civilian_units.insert(
        surveyor,
        CivilianUnitState::new(
            active,
            CivilianUnitKind::Prospector,
            CivilianLocation::OnMap(tile),
            CivilianWorkOrder::Idle,
            active,
            0,
            false,
        )
        .unwrap(),
    );
    let mut atlas = indexed_picture(SURVEY_FEEDBACK_SOURCE_X + 0x14, 0x14, 0x10);
    atlas.fill_rect(
        IRect::new(
            SURVEY_FEEDBACK_SOURCE_X,
            0,
            SURVEY_FEEDBACK_SOURCE_X + 0x14,
            0x14,
        ),
        0xe1,
    );
    let art = synthetic_sprites();
    let art = StrategicTerrainArt {
        survey_feedback: atlas,
        ..art
    };

    let state = parts.clone().with_loaded_stacks();
    let surface = state.read(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         nations: Res<Nations>,
         civilian_units: Res<CivilianUnits>| {
            compose_strategic_tile(
                view_origin,
                tile,
                Some(surveyor),
                &art,
                &turn,
                &map,
                &provinces,
                &nations,
                &civilian_units,
            )
        },
    );
    let feedback = SURVEY_FEEDBACK_DESTINATION;
    assert_eq!(
        surface.pixels[(feedback.y * TILE_SIZE + feedback.x) as usize],
        0xe1
    );

    parts.map[tile].per_tile_visited = 2;
    let marked = parts.with_loaded_stacks();
    let surface = marked.read(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         nations: Res<Nations>,
         civilian_units: Res<CivilianUnits>| {
            compose_strategic_tile(
                view_origin,
                tile,
                Some(surveyor),
                &art,
                &turn,
                &map,
                &provinces,
                &nations,
                &civilian_units,
            )
        },
    );
    assert_eq!(
        surface.pixels[(feedback.y * TILE_SIZE + feedback.x) as usize],
        0xc1,
        "retail blits perTileVisitedFlag0f after survey feedback"
    );
}

#[test]
fn the_map_projection_reflects_live_markers_and_river_outlets() {
    let art = synthetic_sprites();
    let mut fixture = MapFixture::new();
    let origin = fixture.origin;
    fixture.edit(|map, tile| {
        map[tile].terrain = TerrainKind::Water;
        map[tile].per_tile_visited = 0;
        map.pending_river_mouth_tile = None;
    });
    let render = |fixture: &MapFixture| render_terrain(&fixture.state(), origin, true, &art).pixels;
    let initial = render(&fixture);
    fixture.edit(|map, tile| map[tile].per_tile_visited = 2);
    let marker = render(&fixture);
    assert!(marker != initial);
    fixture.edit(|map, tile| {
        map[tile].per_tile_visited = 0;
        map.pending_river_mouth_tile = Some(tile);
    });
    let outlet = render(&fixture);
    assert!(outlet != marker && outlet != initial);
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn only_a_change_that_shows_on_the_map_sends_a_new_picture() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};

    let mut app = test_support::retail_app(crate::AppState::StrategicMap)?;
    insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
    app.add_plugins(StrategicMapPlugin);
    app.world_mut()
        .spawn((bevy::window::PrimaryWindow, Window::default()));
    app.update();
    let detailed = *app.world().resource::<StrategicView>();
    for view in [detailed, StrategicView::Overview(Default::default())] {
        app.insert_resource(view);
        app.update();
        app.update();
        let mut sends_picture = |change: &dyn Fn(&mut GameSnapshot)| {
            let before = app.world().resource_ref::<Assets<Image>>().last_changed();
            let mut parts = test_support::beginning_of_game_parts();
            change(&mut parts);
            parts.with_loaded_stacks().install(app.world_mut());
            app.update();
            app.world().resource_ref::<Assets<Image>>().last_changed() != before
        };
        assert!(!sends_picture(&|parts| parts.turn.economic_turn += 1));
        let survey = |parts: &mut GameSnapshot| {
            for tile in TileId::all() {
                parts.map[tile].per_tile_visited = 1;
            }
        };
        assert!(sends_picture(&survey));
        assert!(!sends_picture(&survey));
        assert!(sends_picture(&|_| ()));
    }
    Ok(())
}
