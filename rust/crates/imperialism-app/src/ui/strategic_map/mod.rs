use super::RetailUiAssets;
use super::retail::RetailTree;
use super::retail::raster::{IndexedRasterExt, draw_map_image, indexed_picture};
use super::session::GameSession;
use crate::{AppState, RetailAssetsResource};
use bevy::ecs::{schedule::ScheduleConfigs, system::ScheduleSystem};
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_core::*;
use imperialism_formats::*;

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
pub(crate) use map_interaction::{
    MapEdges, StrategicMapSession, StrategicSelection, StrategicView,
};
use map_keys::register as register_map_keys;
use map_modals::register as register_map_modals;
use map_projection::DetailedMapProjection;
use minimap::{MiniMap, bind_minimap, sync_minimap};
use ocean_view::{OceanMapCanvas, bind_ocean_view};
use overlays::{
    IMPROVEMENT_PICTURE_IDS, compose_strategic_improvements, compose_strategic_railways,
};
pub(crate) use shell::StrategicMapPlugin;
use terrain::{compose_strategic_base_tile, uses_bounded_seam_frame};
pub(super) use units::StrategicUnitSprites;
use units::{animate_civilian_work, animate_strategic_selection, sync_strategic_units};

const MAP_TAG: FourCc = fourcc!("DLOG");
pub(super) const VIEWPORT_WIDTH: usize = 512;
pub(super) const VIEWPORT_HEIGHT: usize = 448;
pub(super) const TILE_SIZE: i32 = 64;
pub(super) const VIEWPORT_TILE_SPAN: i32 = 9;
const MAP_SELECTION_PALETTE_INDEX: u8 = 0x20;
const TERRAIN_ATLAS_FRAME_COUNT: usize = 51;
pub(super) const RIVER_MASK_PICTURE_COUNT: usize = 36;
pub(super) const RIVER_MASK_TRANSPARENT_INDEX: u8 = 0x10;

/// Shared by the detailed tile and ocean overview. The two views draw
/// the engineer's eligible neighbors differently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct CivilianHighlight {
    tile: TileId,
    neighbors: [Option<TileId>; 6],
}

impl CivilianHighlight {
    fn for_action(game: &GameState, tile: TileId, action: CivilianTileAction) -> Option<Self> {
        if matches!(
            action,
            CivilianTileAction::None
                | CivilianTileAction::Blocked
                | CivilianTileAction::SelectUnit(_)
        ) {
            return None;
        }
        let neighbors = if action == CivilianTileAction::EngineerSameTile
            && game.map()[tile].region.is_none()
        {
            let owner = TileOwnerTag::from_nation(game.turn().active_nation);
            game.map().geometry().neighbors(tile).map(|neighbor| {
                neighbor.filter(|&neighbor| {
                    let neighbor = game.map()[neighbor];
                    neighbor.region.is_none()
                        && (neighbor.terrain == TerrainKind::Water
                            || neighbor.owner_nation == Some(owner))
                })
            })
        } else {
            [None; 6]
        };
        Some(Self { tile, neighbors })
    }
}

#[derive(Component, Default, PartialEq)]
pub(super) struct MapHover(Option<CivilianHighlight>);

#[derive(Component)]
pub(crate) struct StrategicBaseTerrainCanvas;

/// Indexed art shared across strategic-map entries, city placement, and terrain help.
#[derive(Resource)]
pub(super) struct StrategicTerrainArt {
    terrain_pictures: Vec<IndexedPicture>,
    river_masks: Vec<IndexedPicture>,
    improvement_pictures: Vec<IndexedPicture>,
    resource_icons: IndexedPicture,
    resource_overlays: IndexedPicture,
    survey_feedback: IndexedPicture,
    order_markers: IndexedPicture,
}

#[derive(Clone, Copy)]
pub(super) struct StrategicMapSprites<'a> {
    pub(super) terrain: &'a [IndexedPicture],
    pub(super) river_masks: &'a [IndexedPicture],
    pub(super) improvements: &'a [IndexedPicture],
    pub(super) resource_icons: &'a IndexedPicture,
    pub(super) resource_overlays: &'a IndexedPicture,
    pub(super) survey_feedback: &'a IndexedPicture,
    pub(super) order_markers: &'a IndexedPicture,
}

/// Capital placement and orders share the detailed canvas, unit layer and minimap.
/// The first Update projects the initial camera through the same path as a pan.
pub(super) fn bind_map_layers(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    session: &GameSession,
    camera: &StrategicMapSession,
) -> Entity {
    commands.init_resource::<StrategicTerrainArt>();
    commands.init_resource::<StrategicUnitSprites>();
    let map = tree.find(root, MAP_TAG);
    commands.entity(map).insert((
        RelativeCursorPosition::default(),
        StrategicBaseTerrainCanvas,
    ));
    units::bind_strategic_units(commands, map);
    bind_strategic_selection(commands, map, assets);
    bind_minimap(
        commands,
        root,
        tree,
        assets,
        session,
        camera.view.detailed_origin(&session.game),
    );
    map
}

pub(super) fn project_map_layers() -> ScheduleConfigs<ScheduleSystem> {
    (
        (sync_strategic_base_terrain, sync_strategic_units).run_if(
            map_inputs_changed.or_eager(any_match_filter::<Added<StrategicBaseTerrainCanvas>>),
        ),
        sync_minimap.run_if(map_inputs_changed.or_eager(any_match_filter::<Changed<MiniMap>>)),
    )
        .into_configs()
}

// Nested conditions can run outside the owning screen, before a game is installed.
fn map_inputs_changed(
    map: Option<Res<StrategicMapSession>>,
    session: Option<Res<GameSession>>,
) -> bool {
    map.is_some_and(|map| map.is_changed()) || session.is_some_and(|session| session.is_changed())
}

fn bind_strategic_selection(commands: &mut Commands, map: Entity, assets: &mut RetailUiAssets) {
    let image = assets.add_image(empty_selection().to_keyed_image(assets.default_dib_palette(), 0));
    commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(0),
            width: px(VIEWPORT_WIDTH),
            height: px(VIEWPORT_HEIGHT),
            ..default()
        },
        ImageNode::new(image),
        ZIndex(3),
        Pickable::IGNORE,
        MapHover::default(),
        ChildOf(map),
    ));
}

impl FromWorld for StrategicTerrainArt {
    fn from_world(world: &mut World) -> Self {
        let assets = world.resource::<RetailAssetsResource>();
        Self {
            terrain_pictures: (0..TERRAIN_ATLAS_FRAME_COUNT)
                .map(|frame| load_tile_picture(assets, strategic_terrain_picture_id(frame)))
                .collect(),
            river_masks: (0..RIVER_MASK_PICTURE_COUNT)
                .map(|mask| load_tile_picture(assets, river_mask_picture_id(mask)))
                .collect(),
            improvement_pictures: IMPROVEMENT_PICTURE_IDS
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

impl StrategicTerrainArt {
    fn sprites(&self) -> StrategicMapSprites<'_> {
        StrategicMapSprites {
            terrain: &self.terrain_pictures,
            river_masks: &self.river_masks,
            improvements: &self.improvement_pictures,
            resource_icons: &self.resource_icons,
            resource_overlays: &self.resource_overlays,
            survey_feedback: &self.survey_feedback,
            order_markers: &self.order_markers,
        }
    }
}

fn sync_strategic_base_terrain(
    mut commands: Commands,
    screen: Res<State<AppState>>,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    retail_assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    art: Res<StrategicTerrainArt>,
    canvas: Single<(Entity, Ref<StrategicBaseTerrainCanvas>, Option<&ImageNode>)>,
    mut last_view: Local<Option<(TileId, Option<CivilianUnitId>)>>,
) {
    let StrategicView::Detailed { origin } = map.view else {
        *last_view = None;
        return;
    };
    // Army and fleet selection only affect the overlaid units.
    let (entity, canvas, image) = canvas.into_inner();
    let view = (origin, map.selection.civilian());
    if last_view.replace(view) == Some(view) && !session.is_changed() && !canvas.is_added() {
        return;
    }
    let picture = if *screen.get() == AppState::CitySite {
        compose_strategic_map_picture_with_city_overlay(
            &session.game,
            origin,
            None,
            false,
            art.sprites(),
        )
    } else {
        compose_strategic_map_picture(
            &session.game,
            origin,
            map.selection.civilian(),
            art.sprites(),
        )
    };
    draw_map_image(
        &mut commands,
        &mut images,
        entity,
        image,
        picture.to_image(retail_assets.default_dib_palette()),
    );
}

fn sync_strategic_selection(
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    retail_assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    overlays: Query<(Ref<MapHover>, &ImageNode), Without<OceanMapCanvas>>,
) {
    let StrategicView::Detailed { origin } = map.view else {
        return;
    };
    for (overlay, image_node) in &overlays {
        if overlay.is_added() && overlay.0.is_none() {
            continue;
        }
        if !overlay.is_changed() && (!map.is_changed() || overlay.0.is_none()) {
            continue;
        }
        if let Some(mut image) = images.get_mut(&image_node.image) {
            *image = compose_strategic_selection(
                &session.game,
                origin,
                overlay.0,
                retail_assets.default_dib_palette(),
            );
        }
    }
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

pub(super) fn empty_selection() -> IndexedPicture {
    indexed_picture(VIEWPORT_WIDTH as i32, VIEWPORT_HEIGHT as i32, 0)
}

fn compose_strategic_selection(
    state: &GameState,
    view_origin: TileId,
    highlight: Option<CivilianHighlight>,
    palette: &DibPalette,
) -> Image {
    let mut picture = empty_selection();
    if let Some(highlight) = highlight {
        draw_civilian_hover_highlight(state, view_origin, highlight, &mut picture);
    }
    picture.to_keyed_image(palette, 0)
}

/// TMapDialog::RenderStrategicTileSelectionAndNeighborHighlights.
fn draw_civilian_hover_highlight(
    state: &GameState,
    view_origin: TileId,
    highlight: CivilianHighlight,
    surface: &mut IndexedPicture,
) {
    let projection = DetailedMapProjection::new(state.map().geometry(), view_origin);
    let Some(origin) = projection.tile_origin(highlight.tile) else {
        return;
    };
    draw_frame(surface, origin.x, origin.y, MAP_SELECTION_PALETTE_INDEX);
    draw_city_site_neighbor_outline(&projection, highlight.neighbors, surface);
}

pub(super) fn compose_strategic_map_picture(
    state: &GameState,
    view_origin: TileId,
    selected_civilian: Option<CivilianUnitId>,
    sprites: StrategicMapSprites<'_>,
) -> IndexedPicture {
    compose_strategic_map_picture_with_city_overlay(
        state,
        view_origin,
        selected_civilian,
        true,
        sprites,
    )
}

fn compose_strategic_map_picture_with_city_overlay(
    state: &GameState,
    view_origin: TileId,
    selected_civilian: Option<CivilianUnitId>,
    city_overlay_visible: bool,
    sprites: StrategicMapSprites<'_>,
) -> IndexedPicture {
    let mut picture = indexed_picture(VIEWPORT_WIDTH as i32, VIEWPORT_HEIGHT as i32, 0);
    let projection = DetailedMapProjection::new(state.map().geometry(), view_origin);
    for projected in projection.visible_tiles() {
        let tile_picture = compose_strategic_tile_with_city_overlay(
            state,
            view_origin,
            projected.tile,
            selected_civilian,
            city_overlay_visible,
            sprites,
        );
        picture.copy_at(&tile_picture, projected.origin);
    }
    picture
}

pub(super) fn draw_city_site_selection(
    state: &GameState,
    view_origin: TileId,
    nation: MajorNationId,
    tile: TileId,
    surface: &mut IndexedPicture,
) {
    let projection = DetailedMapProjection::new(state.map().geometry(), view_origin);
    let Some(origin) = projection.tile_origin(tile) else {
        return;
    };
    draw_frame(surface, origin.x, origin.y, MAP_SELECTION_PALETTE_INDEX);

    let active_owner = TileOwnerTag::from_nation(nation.nation());
    let neighbors = state.map().geometry().neighbors(tile).map(|neighbor| {
        neighbor.filter(|&neighbor| {
            let neighbor = state.map()[neighbor];
            neighbor.terrain == TerrainKind::Water || neighbor.owner_nation == Some(active_owner)
        })
    });
    draw_city_site_neighbor_outline(&projection, neighbors, surface);
}

fn draw_frame(surface: &mut IndexedPicture, x: i32, y: i32, color: u8) {
    surface.frame_rect(IRect::new(x, y, x + TILE_SIZE, y + TILE_SIZE), color);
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

pub(super) fn compose_strategic_tile(
    state: &GameState,
    view_origin: TileId,
    tile: TileId,
    selected_civilian: Option<CivilianUnitId>,
    sprites: StrategicMapSprites<'_>,
) -> IndexedPicture {
    compose_strategic_tile_with_city_overlay(
        state,
        view_origin,
        tile,
        selected_civilian,
        true,
        sprites,
    )
}

fn compose_strategic_tile_with_city_overlay(
    state: &GameState,
    view_origin: TileId,
    tile: TileId,
    selected_civilian: Option<CivilianUnitId>,
    city_overlay_visible: bool,
    sprites: StrategicMapSprites<'_>,
) -> IndexedPicture {
    let tile_state = state.map()[tile];
    let wrapped_seam = uses_bounded_seam_frame(state, view_origin, tile);
    let mut picture = compose_strategic_base_tile(
        state,
        view_origin,
        tile,
        sprites.terrain,
        sprites.river_masks,
    );

    if !wrapped_seam {
        compose_strategic_borders(state, tile, &mut picture);
    }
    compose_strategic_railways(&tile_state, sprites.river_masks, &mut picture);
    compose_strategic_improvements(state, tile, city_overlay_visible, sprites, &mut picture);
    overlays::compose_strategic_survey_feedback(
        state,
        tile,
        selected_civilian,
        sprites.survey_feedback,
        &mut picture,
    );
    overlays::compose_strategic_activity_overlay(
        state,
        tile,
        sprites.resource_overlays,
        &mut picture,
    );
    overlays::compose_strategic_order_overlay(state, tile, sprites, &mut picture);
    picture
}

fn viewport_point(normalized: Vec2) -> IVec2 {
    IVec2::new(
        ((normalized.x + 0.5) * VIEWPORT_WIDTH as f32).floor() as i32,
        ((normalized.y + 0.5) * VIEWPORT_HEIGHT as f32).floor() as i32,
    )
}

fn strategic_tile_at_position(
    state: &GameState,
    view_origin: TileId,
    normalized: Vec2,
) -> Option<TileId> {
    DetailedMapProjection::new(state.map().geometry(), view_origin)
        .tile_at(viewport_point(normalized))
}

pub(crate) fn strategic_base_terrain_tile_at_cursor(
    state: &GameState,
    view_origin: TileId,
    cursor: &RelativeCursorPosition,
) -> Option<TileId> {
    cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|position| strategic_tile_at_position(state, view_origin, position))
}

#[cfg(test)]
mod tests;
