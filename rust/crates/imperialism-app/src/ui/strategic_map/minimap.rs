//! In-game toolbar mini-map: `TMiniMapView::Draw` / `TrackMouse` plus the
//! `TMacViewMgr` owner-color atlas.

use super::super::GameSession;
use super::super::retail::absolute_node;
use super::super::retail::raster::{IndexedRasterExt, draw_map_image, indexed_picture};
use super::StrategicView;
use crate::RetailAssetsResource;
use crate::ui::input::screen_accepts_input;
use crate::ui::retail::palette::view_mgr_color;
use bevy::picking::backend::HitData;
use bevy::picking::events::{PointerClick, PointerDrag, PointerDragEnd, PointerPress};
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;
use imperialism_core::*;
use imperialism_formats::*;

const FRAME_X: i32 = 4;
const FRAME_Y: i32 = 0x31;
const FRAME_WIDTH: i32 = 0x71;
const FRAME_HEIGHT: i32 = 0x41;
const MAP_COLUMNS: i32 = STRATEGIC_MAP_WIDTH as i32;
const MAP_ROWS: i32 = STRATEGIC_MAP_HEIGHT as i32;
const ATLAS_WIDTH: usize = STRATEGIC_MAP_WIDTH as usize * 2;
const ATLAS_HEIGHT: usize = STRATEGIC_MAP_HEIGHT as usize * 2;
const ATLAS_SEAM: i32 = ATLAS_WIDTH as i32 - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ViewportMarker {
    half_width: i32,
    half_height: i32,
}

const DETAILED_MARKER: ViewportMarker = ViewportMarker {
    half_width: 9,
    half_height: 8,
};
const OCEAN_MARKER: ViewportMarker = ViewportMarker {
    half_width: 0x20,
    half_height: 0x1c,
};
#[cfg(test)]
const MARKER_WIDTH: i32 = DETAILED_MARKER.half_width;
#[cfg(test)]
const MARKER_HEIGHT: i32 = DETAILED_MARKER.half_height;
const MARKER_PALETTE: u8 = 0x13;
#[cfg(test)]
const WHITE_RGBA: [u8; 4] = [0xff, 0xff, 0xff, 0xff];

/// The drag drives change detection independently of the pixels it produces.
#[derive(Component, Default)]
#[require(MiniMapSurface)]
pub(super) struct MiniMap {
    drag_pixel: Option<(i32, i32)>,
}

#[derive(Component)]
pub(super) struct MiniMapSurface {
    // TMacViewMgr::GenerateMiniMap paints the world once. TMiniMapView::Draw
    // samples this atlas without painting the viewport marker into it.
    // The unsmoothed input is one palette index per tile. The atlas's edge
    // filter can overwrite all four pixels of a tile, so compare inputs here.
    colors: Box<[u8]>,
    atlas: IndexedPicture,
    frame: IndexedPicture,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MiniMapWindow {
    source_column: i32,
    source_row: i32,
    vertical_clip_offset: i32,
}

pub(super) fn bind_minimap(commands: &mut Commands, toolbar: Entity) {
    commands
        .spawn((
            MiniMap::default(),
            Node {
                overflow: Overflow::clip(),
                ..absolute_node(FRAME_X, FRAME_Y, FRAME_WIDTH, FRAME_HEIGHT)
            },
            RelativeCursorPosition::default(),
            Pickable::default(),
            ChildOf(toolbar),
        ))
        .observe(queue_press.run_if(screen_accepts_input()))
        .observe(queue_drag)
        .observe(queue_click)
        .observe(queue_drag_end)
        .observe(track_minimap.run_if(screen_accepts_input()))
        .observe(cancel_minimap.run_if(not(screen_accepts_input())));
}

/// One step of dragging the viewport marker, queued with the other inputs of
/// the screen. The pixel is where the pointer was at the time.
#[derive(EntityEvent)]
struct MiniMapGesture {
    entity: Entity,
    pixel: Option<(i32, i32)>,
    step: GestureStep,
}

#[derive(Clone, Copy)]
enum GestureStep {
    Press,
    Move,
    Release,
}

type MiniMapCanvas<'a> = (
    Entity,
    Ref<'a, MiniMap>,
    &'a mut MiniMapSurface,
    Option<&'a ImageNode>,
);

pub(super) fn sync_minimap(
    mut commands: Commands,
    session: Res<GameSession>,
    map: Res<StrategicView>,
    mut images: ResMut<Assets<Image>>,
    retail_assets: Res<RetailAssetsResource>,
    mut minimaps: Query<MiniMapCanvas<'_>>,
) {
    let game = session.game();
    for (entity, input, mut surface, node) in &mut minimaps {
        // A new canvas samples the live view (including ocean zoom) on its
        // first update. Panning only samples the existing ownership atlas.
        let repainted = (surface.is_added() || session.is_changed()) && surface.refresh_atlas(game);
        if !repainted && !input.is_changed() && !map.is_changed() {
            continue;
        }
        let picture = surface.draw(game, *map, input.drag_pixel);
        draw_map_image(
            &mut commands,
            &mut images,
            entity,
            node,
            picture,
            retail_assets.default_dib_palette(),
            None,
        );
    }
}

fn queue_press(press: On<PointerPress>, mut commands: Commands) {
    if press.button == PointerButton::Primary {
        commands.trigger(MiniMapGesture {
            entity: press.entity,
            pixel: hit_pixel(&press.hit),
            step: GestureStep::Press,
        });
    }
}

fn queue_drag(
    drag: On<PointerDrag>,
    cursors: Query<&RelativeCursorPosition>,
    mut commands: Commands,
) {
    if drag.button == PointerButton::Primary
        && let Ok(cursor) = cursors.get(drag.entity)
        && cursor.cursor_over()
    {
        commands.trigger(MiniMapGesture {
            entity: drag.entity,
            pixel: cursor.normalized.map(minimap_pixel),
            step: GestureStep::Move,
        });
    }
}

fn queue_click(click: On<PointerClick>, mut commands: Commands) {
    if click.button == PointerButton::Primary {
        commands.trigger(MiniMapGesture {
            entity: click.entity,
            pixel: hit_pixel(&click.hit),
            step: GestureStep::Release,
        });
    }
}

/// DragEnd has no hit when the pointer leaves the minimap.
fn queue_drag_end(
    drag: On<PointerDragEnd>,
    cursors: Query<&RelativeCursorPosition>,
    mut commands: Commands,
) {
    if drag.button == PointerButton::Primary {
        commands.trigger(MiniMapGesture {
            entity: drag.entity,
            pixel: cursors
                .get(drag.entity)
                .ok()
                .and_then(|cursor| cursor.normalized)
                .map(minimap_pixel),
            step: GestureStep::Release,
        });
    }
}

fn track_minimap(
    gesture: On<MiniMapGesture>,
    session: Res<GameSession>,
    mut map: ResMut<StrategicView>,
    mut minimaps: Query<&mut MiniMap>,
) {
    let Ok(mut minimap) = minimaps.get_mut(gesture.entity) else {
        return;
    };
    match (gesture.step, minimap.drag_pixel) {
        (GestureStep::Press, _) => minimap.drag_pixel = gesture.pixel,
        (GestureStep::Move, Some(last)) => {
            if let Some(pixel) = gesture.pixel
                && pixel != last
            {
                minimap.drag_pixel = Some(pixel);
            }
        }
        (GestureStep::Release, Some(last)) => {
            minimap.drag_pixel = None;
            let pixel = gesture.pixel.unwrap_or(last);
            let (window, marker) = active_minimap_view(session.game(), *map);
            let (column, row) =
                minimap_release_cell(pixel, window.source_column, window.source_row, marker);
            let mut view = *map;
            view.set_upper_left(session.game(), IVec2::new(column, row));
            map.set_if_neq(view);
        }
        // A drag released over its own target emits both Click and DragEnd.
        // The first one has already ended the drag.
        (GestureStep::Move | GestureStep::Release, None) => {}
    }
}

/// A dialog or another screen has taken over since the press.
fn cancel_minimap(gesture: On<MiniMapGesture>, mut minimaps: Query<&mut MiniMap>) {
    if let Ok(mut minimap) = minimaps.get_mut(gesture.entity)
        && minimap.drag_pixel.is_some()
    {
        minimap.drag_pixel = None;
    }
}

fn hit_pixel(hit: &HitData) -> Option<(i32, i32)> {
    hit.position.map(|point| minimap_pixel(point.truncate()))
}

impl Default for MiniMapSurface {
    fn default() -> Self {
        Self {
            colors: vec![0; STRATEGIC_TILE_COUNT].into_boxed_slice(),
            atlas: indexed_picture(ATLAS_WIDTH as i32, ATLAS_HEIGHT as i32, 0),
            frame: indexed_picture(FRAME_WIDTH, FRAME_HEIGHT, 0),
        }
    }
}

impl MiniMapSurface {
    fn refresh_atlas(&mut self, game: &GameState) -> bool {
        let mut changed = false;
        for (pixel, color) in self.colors.iter_mut().zip(minimap_colors(game)) {
            if *pixel != color {
                *pixel = color;
                changed = true;
            }
        }
        if !changed {
            return false;
        }
        // Each tile expands to a 2x2 square. At a corner, only the horizontal
        // and vertical neighbors outside that square can differ from its color.
        let (rows, _) = self.atlas.pixels.as_chunks_mut::<ATLAS_WIDTH>();
        for (y, row) in rows.iter_mut().enumerate() {
            for (x, pixel) in row.iter_mut().enumerate() {
                let index = y / 2 * MAP_COLUMNS as usize + x / 2;
                let center = self.colors[index];
                *pixel = center;
                if (2..114).contains(&y) && (1..ATLAS_WIDTH - 1).contains(&x) {
                    let vertical = if y % 2 == 0 {
                        index - MAP_COLUMNS as usize
                    } else {
                        index + MAP_COLUMNS as usize
                    };
                    if self.colors[vertical] != center {
                        *pixel = self.colors[if x % 2 == 0 { index - 1 } else { index + 1 }];
                    }
                }
            }
        }
        true
    }

    fn draw(
        &mut self,
        game: &GameState,
        view: StrategicView,
        drag_pixel: Option<(i32, i32)>,
    ) -> &IndexedPicture {
        let (window, marker) = active_minimap_view(game, view);
        blit_minimap_window(&self.atlas, window, game.map().topology, &mut self.frame);
        let (x, y) = viewport_marker(window, drag_pixel, marker);
        self.frame.frame_rect(
            IRect::new(
                x,
                y,
                x + marker.half_width * 2 + 1,
                y + marker.half_height * 2 + 1,
            ),
            MARKER_PALETTE,
        );
        &self.frame
    }
}

fn active_minimap_view(game: &GameState, view: StrategicView) -> (MiniMapWindow, ViewportMarker) {
    let (origin, marker) = match view {
        StrategicView::Detailed { origin } => (origin, DETAILED_MARKER),
        StrategicView::Overview(ocean) => {
            let origin = game
                .map()
                .geometry()
                .tile(ocean.origin.y as u16, ocean.origin.x as u16)
                .expect("retail ocean origin is inside the map");
            (origin, OCEAN_MARKER)
        }
    };
    (minimap_window(origin, marker), marker)
}

fn minimap_pixel(position: Vec2) -> (i32, i32) {
    (
        ((position.x + 0.5) * FRAME_WIDTH as f32).floor() as i32,
        ((position.y + 0.5) * FRAME_HEIGHT as f32).floor() as i32,
    )
}

fn minimap_colors(game: &GameState) -> impl Iterator<Item = u8> + '_ {
    let fill = view_mgr_color(0x32);
    TileId::all()
        .map(move |tile| atlas_owner_palette(game.map()[tile].owner_nation).unwrap_or(fill))
}

fn atlas_owner_palette(owner: Option<TileOwnerTag>) -> Option<u8> {
    let owner_code = match owner {
        None => -1,
        Some(tag) => i16::from(tag.get()),
    };
    if owner_code >= 0x17 {
        return None;
    }
    let color_code = if owner_code == 0 { 0x3e } else { owner_code };
    Some(view_mgr_color(color_code))
}

fn minimap_window(origin: TileId, marker: ViewportMarker) -> MiniMapWindow {
    let index = i32::from(origin.get());
    let mut source_column = index % MAP_COLUMNS;
    let mut source_row = index / MAP_COLUMNS;
    source_column -= (FRAME_WIDTH / 2 - marker.half_width) / 2 + 1;
    source_row -= (FRAME_HEIGHT / 2 - marker.half_height) / 2 + 1;
    let mut vertical_clip_offset = 0;
    if source_column < 0 {
        source_column += MAP_COLUMNS;
    }
    if source_row < 0 {
        vertical_clip_offset = source_row * 2;
        source_row = 0;
    } else {
        let visible_rows = (FRAME_HEIGHT + 1) / 2;
        if source_row + visible_rows > MAP_ROWS {
            vertical_clip_offset = (source_row + visible_rows) * 2 - ATLAS_HEIGHT as i32;
            source_row = MAP_ROWS - visible_rows;
        }
    }
    MiniMapWindow {
        source_column,
        source_row,
        vertical_clip_offset,
    }
}

fn blit_minimap_window(
    atlas: &IndexedPicture,
    window: MiniMapWindow,
    topology: MapTopology,
    destination: &mut IndexedPicture,
) {
    let left = window.source_column * 2;
    let top = window.source_row * 2;
    let first = (ATLAS_SEAM - left).min(FRAME_WIDTH);
    // Retail splits the window at column 215. On bounded maps the shorter
    // span is blank. Both paths overwrite the previous frame, marker included.
    for (source, x, width) in [(left, 0, first), (0, first, FRAME_WIDTH - first)] {
        if width == 0 {
            continue;
        }
        if !topology.wraps_horizontally() && width <= FRAME_WIDTH / 2 {
            destination.fill_rect(IRect::new(x, 0, x + width, FRAME_HEIGHT), 0);
        } else {
            destination.copy_rect(
                atlas,
                IRect::new(source, top, source + width, top + FRAME_HEIGHT),
                IVec2::new(x, 0),
            );
        }
    }
}

fn viewport_marker(
    window: MiniMapWindow,
    drag_pixel: Option<(i32, i32)>,
    marker: ViewportMarker,
) -> (i32, i32) {
    if let Some((x, y)) = drag_pixel {
        return (x - marker.half_width, y - marker.half_height);
    }
    (
        FRAME_WIDTH / 2 - marker.half_width,
        FRAME_HEIGHT / 2 - marker.half_height + window.vertical_clip_offset,
    )
}

fn minimap_release_cell(
    pixel: (i32, i32),
    scroll_column: i32,
    scroll_row: i32,
    marker: ViewportMarker,
) -> (i32, i32) {
    let mut column = pixel.0 / 2 + scroll_column - marker.half_width / 2;
    let row = pixel.1 / 2 + scroll_row - marker.half_height / 2;
    if column < 0 {
        column += MAP_COLUMNS;
    } else if column >= MAP_COLUMNS {
        column -= MAP_COLUMNS;
    }
    (column, row.clamp(0, MAP_ROWS))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{
        beginning_of_game_parts_with, beginning_of_game_with, strategic_map_beginning_context,
    };

    fn fixture_state() -> GameState {
        beginning_of_game_with(strategic_map_beginning_context())
    }

    fn minimap_surface(game: &GameState) -> MiniMapSurface {
        let mut surface = MiniMapSurface::default();
        surface.refresh_atlas(game);
        surface
    }

    fn bind_test_minimap(world: &mut World) -> Entity {
        let toolbar = world.spawn(Node::default()).id();
        bind_minimap(&mut world.commands(), toolbar);
        world.flush();
        world
            .query_filtered::<Entity, With<MiniMap>>()
            .single(world)
            .unwrap()
    }

    #[test]
    fn click_and_drag_end_consume_one_release_and_ignore_other_buttons() {
        let mut world = World::new();
        world.init_resource::<NextState<crate::AppState>>();
        let game = fixture_state();
        let origin = TileId::new(20 * 108 + 40);
        let target = game.map().viewport_origin_from_upper_left(42, 23);
        world.insert_resource(GameSession::new(game));
        world.insert_resource(StrategicView::Detailed { origin });
        let entity = bind_test_minimap(&mut world);
        let position = Vec2::new(60.5, 40.5);
        // A later cursor position must not replace the original release hit.
        world.entity_mut(entity).insert(RelativeCursorPosition {
            normalized: Some(Vec2::ZERO),
            cursor_over: true,
        });
        let click = crate::ui::test_support::primary_click(
            entity,
            position / Vec2::new(113., 65.) - Vec2::splat(0.5),
        );
        world.trigger(PointerPress {
            entity,
            pointer: click.pointer.clone(),
            button: PointerButton::Primary,
            hit: click.hit.clone(),
            count: 1,
        });
        let drag_end = PointerDragEnd {
            entity,
            pointer: click.pointer.clone(),
            button: PointerButton::Primary,
            distance: Vec2::ONE,
        };
        world.trigger(PointerDragEnd {
            button: PointerButton::Secondary,
            ..drag_end.clone()
        });
        world.flush();
        let view = |world: &World| *world.resource::<StrategicView>();
        assert_eq!(view(&world), StrategicView::Detailed { origin });
        world.trigger(click);
        world.flush();
        assert_eq!(view(&world), StrategicView::Detailed { origin: target });
        world.trigger(drag_end);
        world.flush();
        assert_eq!(view(&world), StrategicView::Detailed { origin: target });
    }

    #[test]
    fn queued_gestures_use_their_own_positions_and_the_state_they_find() {
        let mut world = World::new();
        world.init_resource::<NextState<crate::AppState>>();
        let game = fixture_state();
        let origin = TileId::new(20 * 108 + 40);
        world.insert_resource(GameSession::new(game));
        world.insert_resource(StrategicView::Detailed { origin });
        let entity = bind_test_minimap(&mut world);
        let gesture = |world: &mut World, position: Vec2, leaves: bool| {
            let click = crate::ui::test_support::primary_click(
                entity,
                position / Vec2::new(113., 65.) - Vec2::splat(0.5),
            );
            world.trigger(PointerPress {
                entity,
                pointer: click.pointer.clone(),
                button: PointerButton::Primary,
                hit: click.hit.clone(),
                count: 1,
            });
            if leaves {
                *world.get_mut::<RelativeCursorPosition>(entity).unwrap() =
                    RelativeCursorPosition {
                        normalized: click.hit.position.map(Vec3::truncate),
                        cursor_over: false,
                    };
                world.trigger(PointerDragEnd {
                    entity,
                    pointer: click.pointer.clone(),
                    button: PointerButton::Primary,
                    distance: Vec2::ONE,
                });
            } else {
                world.trigger(click);
            }
        };
        let view = |world: &World| *world.resource::<StrategicView>();
        let first = Vec2::new(60.5, 40.5);
        let second = Vec2::new(40.5, 20.5);
        for leaves in [false, true] {
            let start = view(&world);
            for position in [first, second] {
                gesture(&mut world, position, leaves);
                world.flush();
            }
            let expected = view(&world);
            assert_ne!(expected, start);

            *world.resource_mut::<StrategicView>() = start;
            gesture(&mut world, first, leaves);
            gesture(&mut world, second, leaves);
            assert_eq!(view(&world), start);
            world.flush();
            assert_eq!(view(&world), expected);
        }

        // An earlier input opens another screen before the release runs.
        let before = view(&world);
        gesture(&mut world, first, false);
        world.insert_resource(NextState::Pending(crate::AppState::City));
        world.flush();
        assert_eq!(view(&world), before);
        assert_eq!(world.get::<MiniMap>(entity).unwrap().drag_pixel, None);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn first_frame_uses_live_zoom_and_panning_reuses_both_pixel_buffers() -> anyhow::Result<()> {
        let mut app = App::new();
        let game = fixture_state();
        let mut map = StrategicView::Detailed {
            origin: TileId::new(20 * 108 + 40),
        };
        map.toggle_zoom(&game);
        let archives = crate::ui::test_support::retail_archives()?;
        let expected = minimap_surface(&game)
            .draw(&game, map, None)
            .to_image(archives.default_dib_palette());
        app.insert_resource(GameSession::new(game))
            .insert_resource(map)
            .insert_resource(archives)
            .init_resource::<Assets<Image>>()
            .add_systems(Update, sync_minimap);
        let entity = bind_test_minimap(app.world_mut());
        app.update();
        let image = app.world().get::<ImageNode>(entity).unwrap().image.clone();
        let pixels = |app: &App| {
            let frame = &app.world().get::<MiniMapSurface>(entity).unwrap().frame;
            let rgba = &app
                .world()
                .resource::<Assets<Image>>()
                .get(&image)
                .unwrap()
                .data;
            (
                frame.pixels.as_ptr(),
                rgba.as_ref().unwrap().as_ptr(),
                *rgba == expected.data,
            )
        };
        let (indexed, rgba, matches) = pixels(&app);
        assert!(matches);
        let painted = app.world().resource_ref::<Assets<Image>>().last_changed();
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(
            app.world().resource_ref::<Assets<Image>>().last_changed(),
            painted
        );
        map.scroll(
            app.world().resource::<GameSession>().game(),
            super::super::MapEdges::RIGHT,
        );
        app.insert_resource(map);
        app.update();
        assert_eq!(app.world().get::<ImageNode>(entity).unwrap().image, image);
        assert_eq!(pixels(&app), (indexed, rgba, false));
        Ok(())
    }

    fn pixel(image: &Image, x: i32, y: i32) -> [u8; 4] {
        let start = ((y * FRAME_WIDTH + x) as usize) * 4;
        image
            .data
            .as_ref()
            .expect("composed minimap keeps CPU pixels")[start..start + 4]
            .try_into()
            .unwrap()
    }

    #[test]
    fn dragging_in_both_views_keeps_the_atlas_free_of_marker_pixels() {
        let game = fixture_state();
        let mut minimap = minimap_surface(&game);
        let palette = nation_preview_palette();
        let mut view = StrategicView::Detailed {
            origin: TileId::new(20 * 108 + 40),
        };
        for marker in [DETAILED_MARKER, OCEAN_MARKER] {
            let resting = minimap.draw(&game, view, None).to_image(&palette);
            let dragged = minimap.draw(&game, view, Some((0, 0))).to_image(&palette);
            // Only the bottom and right sides of the box intersect the frame.
            assert_eq!(pixel(&dragged, marker.half_width, 0), WHITE_RGBA);
            assert_eq!(pixel(&dragged, 0, marker.half_height), WHITE_RGBA);
            assert_ne!(pixel(&dragged, 0, 0), WHITE_RGBA);
            assert_eq!(
                minimap.draw(&game, view, None).to_image(&palette).data,
                resting.data
            );
            view.toggle_zoom(&game);
        }
        assert!(!minimap.atlas.pixels.contains(&MARKER_PALETTE));
    }

    #[test]
    fn both_sides_of_the_seam_replace_every_pixel_of_a_reused_frame() {
        let atlas = indexed_picture(ATLAS_WIDTH as i32, ATLAS_HEIGHT as i32, 7);
        let mut frame = indexed_picture(FRAME_WIDTH, FRAME_HEIGHT, MARKER_PALETTE);
        for source_column in [0, 60, 90] {
            let window = MiniMapWindow {
                source_column,
                source_row: 0,
                vertical_clip_offset: 0,
            };
            for topology in [MapTopology::Bounded, MapTopology::Wrapping] {
                frame.pixels.fill(MARKER_PALETTE);
                blit_minimap_window(&atlas, window, topology, &mut frame);
                for (i, &color) in frame.pixels.iter().enumerate() {
                    let x = i % FRAME_WIDTH as usize;
                    let blank = topology == MapTopology::Bounded
                        && match source_column {
                            60 => x >= 95,
                            90 => x < 35,
                            _ => false,
                        };
                    assert_eq!(color, if blank { 0 } else { 7 });
                }
            }
        }
    }

    #[test]
    fn land_map_window_follows_retail_source_offset_and_north_clip() {
        let origin = TileId::new(0);
        let window = minimap_window(origin, DETAILED_MARKER);
        assert_eq!(
            window,
            MiniMapWindow {
                source_column: 84,
                source_row: 0,
                vertical_clip_offset: -26,
            }
        );
        assert_eq!(viewport_marker(window, None, DETAILED_MARKER), (47, -2));
    }

    #[test]
    fn interior_origin_keeps_the_marker_centered() {
        let origin = TileId::new(20 * 108 + 40);
        let window = minimap_window(origin, DETAILED_MARKER);
        assert_eq!(
            window,
            MiniMapWindow {
                source_column: 16,
                source_row: 7,
                vertical_clip_offset: 0,
            }
        );
        assert_eq!(viewport_marker(window, None, DETAILED_MARKER), (47, 24));
        assert_eq!(
            viewport_marker(window, Some((60, 40)), DETAILED_MARKER),
            (51, 32)
        );
    }

    #[test]
    fn ocean_marker_uses_retail_dimensions_and_release_offset() {
        let origin = TileId::new(20 * 108 + 40);
        let window = minimap_window(origin, OCEAN_MARKER);
        assert_eq!(
            window,
            MiniMapWindow {
                source_column: 27,
                source_row: 17,
                vertical_clip_offset: 0,
            }
        );
        assert_eq!(viewport_marker(window, None, OCEAN_MARKER), (24, 4));
        assert_eq!(
            minimap_release_cell((60, 40), 27, 17, OCEAN_MARKER),
            (41, 23)
        );
    }

    #[test]
    fn interior_compose_draws_the_white_viewport_rect() {
        let state = fixture_state();
        let mut view_origin = TileId::new(20 * 108 + 40);
        let palette = nation_preview_palette();
        let view = StrategicView::Detailed {
            origin: view_origin,
        };
        let (window, _) = active_minimap_view(&state, view);
        let image = minimap_surface(&state)
            .draw(&state, view, None)
            .to_image(&palette);
        assert_eq!(viewport_marker(window, None, DETAILED_MARKER), (47, 24));
        let sample = |x, y| pixel(&image, x, y);
        assert_eq!(sample(47, 24), WHITE_RGBA);
        assert_eq!(sample(47 + MARKER_WIDTH * 2, 24), WHITE_RGBA);
        assert_eq!(sample(47, 24 + MARKER_HEIGHT * 2), WHITE_RGBA);
        assert_eq!(
            sample(47 + MARKER_WIDTH * 2, 24 + MARKER_HEIGHT * 2),
            WHITE_RGBA
        );
        assert_ne!(sample(48, 25), WHITE_RGBA);

        let (column, row) = minimap_release_cell(
            (60, 40),
            window.source_column,
            window.source_row,
            DETAILED_MARKER,
        );
        view_origin = state.map().viewport_origin_from_upper_left(column, row);
        let window = minimap_window(view_origin, DETAILED_MARKER);
        assert_eq!(
            viewport_marker(window, None, DETAILED_MARKER).0,
            FRAME_WIDTH / 2 - MARKER_WIDTH
        );
    }

    #[test]
    fn click_converts_through_scroll_and_marker_half_size() {
        assert_eq!(
            minimap_release_cell((60, 40), 16, 7, DETAILED_MARKER),
            (42, 23)
        );
        assert_eq!(
            minimap_release_cell((0, 0), 0, 0, DETAILED_MARKER),
            (104, 0)
        );
        assert_eq!(
            minimap_release_cell((112, 64), 100, 50, DETAILED_MARKER),
            (44, 60)
        );
    }

    #[test]
    fn owner_zero_uses_the_retail_0x3e_palette_and_sea_zones_keep_fill() {
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        for row in 9..=11 {
            for column in 9..=11 {
                let tile = parts.map.geometry().tile(row, column).unwrap();
                parts.map[tile].owner_nation = Some(TileOwnerTag::new(0));
            }
        }
        let sea = parts.map.geometry().tile(10, 40).unwrap();
        parts.map[sea].owner_nation = Some(TileOwnerTag::new(0x17));
        let state = GameState::from_parts(parts);
        let atlas = minimap_surface(&state).atlas;
        assert_eq!(atlas.pixels[20 * ATLAS_WIDTH + 20], view_mgr_color(0x3e));
        assert_eq!(atlas.pixels[20 * ATLAS_WIDTH + 80], view_mgr_color(0x32));
        assert_eq!(atlas_owner_palette(Some(TileOwnerTag::new(0))), Some(0x15));
        assert_eq!(atlas_owner_palette(Some(TileOwnerTag::new(0x17))), None);
        assert_eq!(atlas_owner_palette(None), Some(0xff));
        assert_eq!(view_mgr_color(0x3e), 0x15);
        assert_eq!(view_mgr_color(0x32), 0x1a);
        assert_eq!(view_mgr_color(0), 0x16);
        assert_eq!(view_mgr_color(-1), 0xff);
        assert_eq!(view_mgr_color(6), 0x2e);
    }

    #[test]
    fn unrelated_orders_leave_the_palette_unchanged_and_ownership_changes_repaint_in_place() {
        let game = fixture_state();
        let mut minimap = minimap_surface(&game);
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        parts.civilian_units.clear();
        assert!(!minimap.refresh_atlas(&GameState::from_parts(parts)));
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let tile = TileId::new(0);
        parts.map[tile].owner_nation = if parts.map[tile].owner_nation.is_some() {
            None
        } else {
            Some(TileOwnerTag::new(0))
        };
        let changed = GameState::from_parts(parts);
        let buffer = minimap.atlas.pixels.as_ptr();
        assert!(minimap.refresh_atlas(&changed));
        assert_eq!(minimap.atlas.pixels.as_ptr(), buffer);
        assert!(!minimap.refresh_atlas(&changed));
        assert_eq!(minimap.atlas.pixels[0], minimap.colors[0]);
    }

    #[test]
    fn compact_source_matches_the_expanded_retail_edge_filter_at_every_pixel() {
        let minimap = minimap_surface(&fixture_state());
        let pixel = |x: usize, y: usize| minimap.colors[y / 2 * MAP_COLUMNS as usize + x / 2];
        for y in 0..ATLAS_HEIGHT {
            for x in 0..ATLAS_WIDTH {
                let center = pixel(x, y);
                let expected = if (2..114).contains(&y)
                    && (1..215).contains(&x)
                    && (pixel(x, y - 1) != center || pixel(x, y + 1) != center)
                    && (pixel(x - 1, y) != center || pixel(x + 1, y) != center)
                {
                    if pixel(x - 1, y) != center {
                        pixel(x - 1, y)
                    } else {
                        pixel(x + 1, y)
                    }
                } else {
                    center
                };
                assert_eq!(
                    minimap.atlas.pixels[y * ATLAS_WIDTH + x],
                    expected,
                    "pixel {x},{y}"
                );
            }
        }
    }

    #[test]
    fn beginning_of_game_atlas_paints_nations_and_ocean_fill() {
        let state = fixture_state();
        let mut minimap = minimap_surface(&state);
        let atlas = &minimap.atlas;
        assert!(atlas.pixels.contains(&view_mgr_color(0x32)));
        assert!(atlas.pixels.iter().any(|&pixel| {
            [
                view_mgr_color(0x3e),
                view_mgr_color(1),
                view_mgr_color(2),
                view_mgr_color(3),
                view_mgr_color(4),
                view_mgr_color(5),
                view_mgr_color(6),
            ]
            .contains(&pixel)
        }));
        let view_origin = TileId::new(1);
        let window = minimap_window(view_origin, DETAILED_MARKER);
        let mut surface = indexed_picture(FRAME_WIDTH, FRAME_HEIGHT, 0);
        blit_minimap_window(atlas, window, state.map().topology, &mut surface);
        let (mx, my) = viewport_marker(window, None, DETAILED_MARKER);
        assert!((0..FRAME_WIDTH).contains(&(mx + MARKER_WIDTH * 2)));
        assert!((0..FRAME_HEIGHT).contains(&(my + MARKER_HEIGHT * 2)) || my < 0);
        let image = minimap
            .draw(
                &state,
                StrategicView::Detailed {
                    origin: view_origin,
                },
                None,
            )
            .to_image(&nation_preview_palette());
        let sample = |x, y| pixel(&image, x, y);
        let marker_x = mx.clamp(0, FRAME_WIDTH - 1);
        let marker_y = my.clamp(0, FRAME_HEIGHT - 1);
        assert_eq!(sample(marker_x, marker_y), WHITE_RGBA);
        assert_eq!(
            sample(
                (mx + MARKER_WIDTH * 2).clamp(0, FRAME_WIDTH - 1),
                (my + MARKER_HEIGHT * 2).clamp(0, FRAME_HEIGHT - 1)
            ),
            WHITE_RGBA
        );
    }

    fn nation_preview_palette() -> DibPalette {
        let mut palette = DibPalette::default();
        for index in 0..=255_u8 {
            palette[index] = Rgb::new(index, index / 2, 255 - index);
        }
        palette[view_mgr_color(0x32)] = Rgb::new(0x1a, 0x2c, 0x4a);
        palette[view_mgr_color(0x3e)] = Rgb::new(0x57, 0x8b, 0xa6);
        palette[view_mgr_color(1)] = Rgb::new(0xc4, 0x3a, 0x2a);
        palette[view_mgr_color(2)] = Rgb::new(0x2a, 0x6e, 0xc4);
        palette[view_mgr_color(3)] = Rgb::new(0xc4, 0x8a, 0x2a);
        palette[view_mgr_color(4)] = Rgb::new(0xc4, 0xc4, 0x2a);
        palette[view_mgr_color(5)] = Rgb::new(0x8b, 0x3a, 0x8b);
        palette[view_mgr_color(6)] = Rgb::new(0x2a, 0xc4, 0xa6);
        palette[MARKER_PALETTE] = Rgb::new(0xff, 0xff, 0xff);
        palette
    }
}
