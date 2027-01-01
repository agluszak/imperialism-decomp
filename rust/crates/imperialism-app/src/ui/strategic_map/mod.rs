use super::retail::absolute_node;
use super::retail::raster::{IndexedRasterExt, ShownPicture, draw_map_image, indexed_picture};
use crate::RetailAssetsResource;
use bevy::ecs::{schedule::ScheduleConfigs, system::ScheduleSystem};
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

mod army_toolbar;
mod borders;
mod civilian_toolbar;
mod map_click;
mod map_interaction;
mod map_keys;
mod map_modals;
mod map_projection;
mod map_search;
mod minimap;
mod navy_toolbar;
mod ocean_raster;
mod ocean_view;
mod overlays;
mod shell;
mod terrain;
mod terrain_help;
mod toolbar;
mod units;

use borders::compose_strategic_borders;
pub(super) use map_click::completion_sound;
use map_click::on_strategic_map_click;
#[cfg(test)]
pub(super) use map_interaction::show_next_cycle;
pub(crate) use map_interaction::{MapEdges, StrategicView};
pub(super) use map_interaction::{MapInteraction, MapSelection};
use map_keys::register as register_map_keys;
use map_modals::register as register_map_modals;
use map_projection::DetailedMapProjection;
use minimap::{MiniMap, bind_minimap, sync_minimap};
use ocean_view::bind_ocean_view;
use overlays::{
    IMPROVEMENT_PICTURE_IDS, compose_strategic_improvements, compose_strategic_railways,
    unlinked_towns,
};
pub(crate) use shell::StrategicMapPlugin;
use terrain::uses_bounded_seam_frame;
pub(super) use units::StrategicUnitSprites;
use units::{animate_civilian_work, animate_strategic_selection, sync_strategic_units};

pub(super) const VIEWPORT_WIDTH: usize = 512;
pub(super) const VIEWPORT_HEIGHT: usize = 448;
pub(super) const TILE_SIZE: i32 = 64;
pub(super) const VIEWPORT_TILE_SPAN: i32 = 9;
const MAP_SELECTION_PALETTE_INDEX: u8 = 0x20;
const TERRAIN_ATLAS_FRAME_COUNT: usize = 51;
pub(super) const RIVER_MASK_PICTURE_COUNT: usize = 36;
pub(super) const RIVER_MASK_TRANSPARENT_INDEX: u8 = 0x10;

/// Both capital placement and map orders resolve the tile under the
/// pointer before deferring the selection to the active canvas.
#[derive(EntityEvent)]
pub(super) struct SelectMapTile {
    pub(super) entity: Entity,
    pub(super) tile: TileId,
}

/// The same tile and eligible neighbors drive the detail outline and ocean frames.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct TileHighlight {
    tile: TileId,
    neighbors: [Option<TileId>; 6],
}

impl TileHighlight {
    fn for_action(
        tile: TileId,
        action: CivilianTileAction,
        turn: &TurnState,
        map: &MapMgr,
    ) -> Option<Self> {
        match action {
            CivilianTileAction::None
            | CivilianTileAction::Blocked
            | CivilianTileAction::SelectUnit(_) => None,
            CivilianTileAction::EngineerSameTile if map[tile].region.is_none() => {
                Some(Self::with_neighbors(tile, turn.active_nation, true, map))
            }
            _ => Some(Self {
                tile,
                neighbors: [None; 6],
            }),
        }
    }

    fn with_neighbors(
        tile: TileId,
        nation: NationId,
        exclude_regions: bool,
        map_state: &MapMgr,
    ) -> Self {
        let owner = TileOwnerTag::from_nation(nation);
        let map = map_state;
        let neighbors = map.geometry().neighbors(tile).map(|neighbor| {
            neighbor.filter(|&neighbor| {
                let t = map[neighbor];
                (!exclude_regions || t.region.is_none())
                    && (t.terrain == TerrainKind::Water || t.owner_nation == Some(owner))
            })
        });
        Self { tile, neighbors }
    }

    fn draw(&self, projection: &DetailedMapProjection, surface: &mut IndexedPicture) {
        let Some(origin) = projection.tile_origin(self.tile) else {
            return;
        };
        surface.frame_rect(
            IRect::from_corners(origin, origin + IVec2::splat(TILE_SIZE)),
            MAP_SELECTION_PALETTE_INDEX,
        );
        draw_city_site_neighbor_outline(projection, self.neighbors, surface);
    }
}

#[derive(Component, Default, PartialEq)]
pub(super) struct MapHover(Option<TileHighlight>);

impl MapHover {
    pub(super) fn city_site(nation: MajorNationId, tile: Option<TileId>, map: &MapMgr) -> Self {
        Self(tile.map(|tile| TileHighlight::with_neighbors(tile, nation.nation(), false, map)))
    }
}

#[derive(Component, Default)]
pub(crate) struct StrategicBaseTerrainCanvas {
    shown: ShownPicture,
}

/// Indexed art shared across strategic-map entries, city placement, and terrain help.
#[derive(Resource)]
pub(super) struct StrategicTerrainArt {
    terrain: Vec<IndexedPicture>,
    river_masks: Vec<IndexedPicture>,
    improvements: Vec<IndexedPicture>,
    resource_icons: IndexedPicture,
    resource_overlays: IndexedPicture,
    survey_feedback: IndexedPicture,
    order_markers: IndexedPicture,
}

/// The placement outline sits below the unit sprites, the order outline above them.
pub(super) fn bind_map_layers(
    commands: &mut Commands,
    map: Entity,
    toolbar: Entity,
    outline_order: ZIndex,
) {
    commands.init_resource::<StrategicTerrainArt>();
    commands.init_resource::<StrategicUnitSprites>();
    commands.entity(map).insert((
        RelativeCursorPosition::default(),
        StrategicBaseTerrainCanvas::default(),
    ));
    units::bind_strategic_units(commands, map);
    commands.spawn((
        absolute_node(0, 0, VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
        outline_order,
        Visibility::Hidden,
        Pickable::IGNORE,
        MapHover::default(),
        ChildOf(map),
    ));
    bind_minimap(commands, toolbar);
}

pub(super) fn project_map_layers() -> ScheduleConfigs<ScheduleSystem> {
    (
        sync_strategic_base_terrain.run_if(
            resource_exists_and_changed::<StrategicView>
                .or_eager(resource_exists_and_changed::<TurnState>)
                .or_eager(resource_exists_and_changed::<MapMgr>)
                .or_eager(
                    any_match_filter::<
                        Or<(
                            Changed<Development>,
                            Changed<Fortification>,
                            Changed<TownState>,
                            Changed<MapSelection>,
                            Added<StrategicBaseTerrainCanvas>,
                        )>,
                    >,
                ),
        ),
        sync_strategic_units.run_if(
            resource_exists_and_changed::<StrategicView>
                .or_eager(resource_exists_and_changed::<TurnState>)
                .or_eager(resource_exists_and_changed::<MapMgr>)
                .or_eager(resource_exists_and_changed::<Ocean>)
                .or_eager(resource_exists_and_changed::<TechnologyState>)
                .or_eager(armies_changed())
                .or_eager(civilians_changed())
                .or_eager(any_match_filter::<Changed<Fortification>>)
                // The focused fleet decides which zone marker is highlighted.
                .or_eager(any_match_filter::<Changed<SeaZone>>)
                .or_eager(any_match_filter::<Changed<MapSelection>>)
                .or_eager(any_match_filter::<Added<StrategicBaseTerrainCanvas>>),
        ),
        sync_minimap.run_if(
            resource_exists_and_changed::<StrategicView>
                .or_eager(resource_exists_and_changed::<MapMgr>)
                .or_eager(any_match_filter::<Changed<MiniMap>>),
        ),
    )
        .into_configs()
}

/// Units joined, left or moved, took other orders or other weapons.
fn armies_changed() -> impl SystemCondition<()> {
    any_match_filter::<
        Or<(
            Changed<StationedIn>,
            Changed<MilitaryOrder>,
            Changed<MilitaryUnitKind>,
        )>,
    >
        .or_eager(any_component_removed::<StationedIn>)
}

/// Civilians were hired, left or moved, or took other orders.
fn civilians_changed() -> impl SystemCondition<()> {
    any_match_filter::<
        Or<(
            Changed<CivilianLocation>,
            Changed<StackDepth>,
            Changed<CivilianWorkOrder>,
        )>,
    >
        .or_eager(any_component_removed::<CivilianLocation>)
}

impl FromWorld for StrategicTerrainArt {
    fn from_world(world: &mut World) -> Self {
        let assets = world.resource::<RetailAssetsResource>();
        Self {
            terrain: (0..TERRAIN_ATLAS_FRAME_COUNT)
                .map(|frame| load_tile_picture(assets, strategic_terrain_picture_id(frame)))
                .collect(),
            river_masks: (0..RIVER_MASK_PICTURE_COUNT)
                .map(|mask| load_tile_picture(assets, river_mask_picture_id(mask)))
                .collect(),
            improvements: IMPROVEMENT_PICTURE_IDS
                .into_iter()
                .map(|id| load_tile_picture(assets, id))
                .collect(),
            resource_icons: assets.indexed_picture(PictureId::new(750)),
            resource_overlays: assets.indexed_picture(PictureId::new(751)),
            survey_feedback: assets.indexed_picture(PictureId::new(801)),
            order_markers: assets.indexed_picture(PictureId::new(806)),
        }
    }
}

/// Only these presentation inputs affect the detailed terrain layer.
#[derive(Clone, Copy)]
struct TerrainView {
    origin: TileId,
    selected: Option<CivilianUnitKind>,
    show_cities: bool,
}

fn sync_strategic_base_terrain(
    mut commands: Commands,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    towns: Query<(&Development, &Fortification)>,
    town_links: Query<(&TownTile, &TownState)>,
    kinds: Query<&CivilianUnitKind>,
    camera: Res<StrategicView>,
    selection: Option<Single<&MapSelection>>,
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    art: Res<StrategicTerrainArt>,
    canvas: Single<(Entity, &mut StrategicBaseTerrainCanvas, Option<&ImageNode>)>,
    mut scratch: Local<ViewportPixels>,
) {
    let (entity, mut canvas, image) = canvas.into_inner();
    let StrategicView::Detailed { origin } = *camera else {
        return;
    };
    // City placement shares these layers but has no order selection.
    let view = TerrainView {
        origin,
        show_cities: selection.is_some(),
        selected: selection
            .and_then(|selection| selection.civilian())
            .and_then(|unit| kinds.get(unit).ok().copied()),
    };
    let unlinked = unlinked_towns(&map, &town_links);
    view.paint(
        &art,
        &mut scratch.0,
        &turn,
        &map,
        &provinces,
        &towns,
        &unlinked,
    );
    if !canvas.shown.replace(&scratch.0) {
        return;
    }
    draw_map_image(
        &mut commands,
        &mut images,
        entity,
        image,
        &scratch.0,
        retail.default_dib_palette(),
        None,
    );
}

pub(super) struct ViewportPixels(IndexedPicture);

impl Default for ViewportPixels {
    fn default() -> Self {
        Self(indexed_picture(
            VIEWPORT_WIDTH as i32,
            VIEWPORT_HEIGHT as i32,
            0,
        ))
    }
}

pub(super) fn sync_strategic_selection(
    mut commands: Commands,
    map: Res<MapMgr>,
    camera: Res<StrategicView>,
    retail: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    overlay: Single<(Entity, Ref<MapHover>, Option<&ImageNode>, &mut Visibility)>,
    mut scratch: Local<ViewportPixels>,
) {
    let StrategicView::Detailed { origin } = *camera else {
        return;
    };
    let (entity, hover, image, mut visibility) = overlay.into_inner();
    if !hover.is_changed() && !camera.is_changed() {
        return;
    }
    let Some(highlight) = hover.0 else {
        visibility.set_if_neq(Visibility::Hidden);
        return;
    };
    scratch.0.pixels.fill(0);
    highlight.draw(
        &DetailedMapProjection::new(map.geometry(), origin),
        &mut scratch.0,
    );
    draw_map_image(
        &mut commands,
        &mut images,
        entity,
        image,
        &scratch.0,
        retail.default_dib_palette(),
        Some(0),
    );
    visibility.set_if_neq(Visibility::Inherited);
}

fn strategic_terrain_picture_id(frame: usize) -> PictureId {
    match frame {
        0..=41 => PictureId::new(10_000).offset(frame as i16),
        42..=45 => PictureId::new(10_094).offset((frame - 42) as i16),
        46..=49 => PictureId::new(10_100).offset((frame - 46) as i16),
        50 => PictureId::new(10_110),
        _ => panic!("strategic terrain atlas frame {frame} is out of range"),
    }
}

fn load_tile_picture(assets: &RetailAssetsResource, picture_id: PictureId) -> IndexedPicture {
    let picture = assets.indexed_picture(picture_id);
    assert_eq!(
        (picture.width, picture.height),
        (TILE_SIZE as u32, TILE_SIZE as u32),
        "retail strategic map picture {picture_id} must be 64x64"
    );
    picture
}

fn river_mask_picture_id(mask: usize) -> PictureId {
    match mask {
        0..=15 => PictureId::new(10_048).offset(mask as i16),
        16..=23 => PictureId::new(10_086).offset((mask - 16) as i16),
        24..=29 => PictureId::new(10_042).offset((mask - 24) as i16),
        30..=35 => PictureId::new(10_080).offset((mask - 30) as i16),
        _ => panic!("strategic river mask {mask} is out of range"),
    }
}

impl TerrainView {
    fn paint(
        self,
        art: &StrategicTerrainArt,
        picture: &mut IndexedPicture,
        turn: &TurnState,
        map: &MapMgr,
        provinces: &ProvinceEntities,
        towns: &Query<(&Development, &Fortification)>,
        unlinked_towns: &[TileId],
    ) {
        picture.pixels.fill(0);
        let projection = DetailedMapProjection::new(map.geometry(), self.origin);
        // Each base tile fully overwrites the scratch pixels before any overlay.
        let mut tile = indexed_picture(TILE_SIZE, TILE_SIZE, 0);
        for projected in projection.visible_tiles() {
            if projected.origin.y >= VIEWPORT_HEIGHT as i32 {
                continue;
            }
            self.paint_tile(
                projected.tile,
                art,
                &mut tile,
                turn,
                map,
                provinces,
                towns,
                unlinked_towns,
            );
            picture.copy_at(&tile, projected.origin);
        }
    }

    fn paint_tile(
        self,
        tile: TileId,
        art: &StrategicTerrainArt,
        picture: &mut IndexedPicture,
        turn: &TurnState,
        map: &MapMgr,
        provinces: &ProvinceEntities,
        towns: &Query<(&Development, &Fortification)>,
        unlinked_towns: &[TileId],
    ) {
        let seam = uses_bounded_seam_frame(self.origin, tile, map);
        terrain::paint_base(map[tile], seam, art, picture);
        if !seam {
            compose_strategic_borders(tile, picture, map);
        }
        compose_strategic_railways(&map[tile], &art.river_masks, picture);
        let (stage, fort_level) = map[tile]
            .province
            .and_then(|province| towns.get(provinces[province]).ok())
            .map_or_else(Default::default, |(development, fort)| {
                (development.stage, fort.0)
            });
        compose_strategic_improvements(
            tile,
            self.show_cities,
            art,
            picture,
            turn,
            map,
            stage,
            fort_level,
            unlinked_towns,
        );
        overlays::compose_strategic_survey_feedback(
            tile,
            self.selected,
            &art.survey_feedback,
            picture,
            turn,
            map,
        );
        overlays::compose_strategic_activity_overlay(tile, &art.resource_overlays, picture, map);
        overlays::compose_strategic_order_overlay(tile, art, picture, map);
    }
}

fn compose_strategic_tile(
    origin: TileId,
    tile: TileId,
    selected: Option<CivilianUnitKind>,
    art: &StrategicTerrainArt,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    towns: &Query<(&Development, &Fortification)>,
    unlinked_towns: &[TileId],
) -> IndexedPicture {
    let mut surface = indexed_picture(TILE_SIZE, TILE_SIZE, 0);
    TerrainView {
        origin,
        selected,
        show_cities: true,
    }
    .paint_tile(
        tile,
        art,
        &mut surface,
        turn,
        map,
        provinces,
        towns,
        unlinked_towns,
    );
    surface
}

fn draw_city_site_neighbor_outline(
    projection: &DetailedMapProjection,
    neighbors: [Option<TileId>; 6],
    viewport: &mut IndexedPicture,
) {
    const OUTLINE_COLOR: u8 = MAP_SELECTION_PALETTE_INDEX;
    for (index, neighbor) in neighbors.iter().copied().enumerate() {
        let Some(neighbor) = neighbor else {
            continue;
        };
        let Some(origin) = projection.tile_origin(neighbor) else {
            continue;
        };
        let (x, y) = (origin.x, origin.y);
        match index {
            0 => {
                draw_line(viewport, (x, y), (x + 63, y), OUTLINE_COLOR);
                draw_line(viewport, (x + 63, y), (x + 63, y + 63), OUTLINE_COLOR);
                if neighbors[5].is_none() {
                    draw_line(viewport, (x, y), (x, y + 63), OUTLINE_COLOR);
                }
                if neighbors[1].is_none() {
                    draw_line(viewport, (x + 32, y), (x + 32, y + 63), OUTLINE_COLOR);
                }
            }
            1 => {
                draw_line(viewport, (x + 32, y), (x + 63, y), OUTLINE_COLOR);
                draw_line(viewport, (x + 63, y), (x + 63, y + 63), OUTLINE_COLOR);
                draw_line(viewport, (x + 63, y + 63), (x + 32, y + 63), OUTLINE_COLOR);
                if neighbors[0].is_none() {
                    draw_line(viewport, (x, y), (x + 32, y), OUTLINE_COLOR);
                }
                if neighbors[2].is_none() {
                    draw_line(viewport, (x, y + 63), (x + 32, y + 63), OUTLINE_COLOR);
                }
            }
            2 => {
                draw_line(viewport, (x, y + 63), (x + 63, y + 63), OUTLINE_COLOR);
                draw_line(viewport, (x + 63, y + 63), (x + 63, y), OUTLINE_COLOR);
                if neighbors[3].is_none() {
                    draw_line(viewport, (x, y), (x, y + 63), OUTLINE_COLOR);
                }
                if neighbors[1].is_none() {
                    draw_line(viewport, (x + 32, y), (x + 63, y), OUTLINE_COLOR);
                }
            }
            3 => {
                draw_line(viewport, (x + 63, y + 63), (x, y + 63), OUTLINE_COLOR);
                draw_line(viewport, (x, y + 63), (x, y), OUTLINE_COLOR);
                if neighbors[2].is_none() {
                    draw_line(viewport, (x + 63, y), (x + 63, y + 63), OUTLINE_COLOR);
                }
                if neighbors[4].is_none() {
                    draw_line(viewport, (x, y), (x + 32, y), OUTLINE_COLOR);
                }
            }
            4 => {
                draw_line(viewport, (x + 32, y), (x, y), OUTLINE_COLOR);
                draw_line(viewport, (x, y), (x, y + 63), OUTLINE_COLOR);
                draw_line(viewport, (x, y + 63), (x + 32, y + 63), OUTLINE_COLOR);
                if neighbors[5].is_none() {
                    draw_line(viewport, (x + 32, y), (x + 63, y), OUTLINE_COLOR);
                }
                if neighbors[3].is_none() {
                    draw_line(viewport, (x + 32, y + 63), (x + 63, y + 63), OUTLINE_COLOR);
                }
            }
            5 => {
                draw_line(viewport, (x, y + 63), (x, y), OUTLINE_COLOR);
                draw_line(viewport, (x, y), (x + 63, y), OUTLINE_COLOR);
                if neighbors[0].is_none() {
                    draw_line(viewport, (x + 63, y), (x + 63, y + 63), OUTLINE_COLOR);
                }
                if neighbors[4].is_none() {
                    draw_line(viewport, (x, y + 63), (x + 32, y + 63), OUTLINE_COLOR);
                }
            }
            _ => unreachable!("strategic tile has six neighbors"),
        }
    }
}

fn draw_line(surface: &mut IndexedPicture, start: (i32, i32), end: (i32, i32), color: u8) {
    surface.line_to_gdi(start.into(), end.into(), color, 1);
}

fn viewport_point(normalized: Vec2) -> IVec2 {
    IVec2::new(
        ((normalized.x + 0.5) * VIEWPORT_WIDTH as f32).floor() as i32,
        ((normalized.y + 0.5) * VIEWPORT_HEIGHT as f32).floor() as i32,
    )
}

impl StrategicView {
    pub(in crate::ui) fn tile_at(self, normalized: Vec2, map: &MapMgr) -> Option<TileId> {
        let geometry = map.geometry();
        let point = viewport_point(normalized);
        match self {
            Self::Detailed { origin } => {
                DetailedMapProjection::new(geometry, origin).tile_at(point)
            }
            Self::Overview(viewport) => {
                map_projection::OceanProjection::new(geometry, &viewport).tile_at(point)
            }
        }
    }
}

#[cfg(test)]
mod tests;
