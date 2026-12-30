//! Bevy projection for the retail `DOOG` alternate strategic view.

use super::map_interaction::{OceanViewport, StrategicMapSession, StrategicView};
use super::map_projection::{OCEAN_CELL_SIZE, OceanProjection};
use super::ocean_raster::{OceanRenderAssets, compose_ocean_raster};
use super::{
    MAP_SELECTION_PALETTE_INDEX, MapHover, StrategicBaseTerrainCanvas, VIEWPORT_HEIGHT,
    VIEWPORT_WIDTH, viewport_point,
};
use crate::ui::GameSession;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::retail::{RetailTextAssets, RetailTree};
use bevy::prelude::*;
use bevy::text::LineHeight;
use bevy::ui::RelativeCursorPosition;
use imperialism_core::*;
use imperialism_formats::*;

const LAND_POS: Vec2 = Vec2::new(5.0, 0x1b as f32);

#[derive(Component)]
pub(super) struct OceanMapCanvas {
    labels: Vec<OceanLabel>,
    // The target tile and up to six engineer neighbors.
    frames: [Entity; 7],
}

struct OceanLabel {
    entity: Entity,
    tile: TileId,
    offset: Vec2,
}

pub(super) fn bind_ocean_view(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    root: Entity,
    tree: &RetailTree,
    session: &GameSession,
) -> Entity {
    let ocean = tree.find(root, fourcc!("DOOG"));
    // The retail order is terrain, hover outlines, then captions. Only the
    // outlines need clipping for the half-cells along the viewport edges.
    let frames = spawn_hover_frames(
        commands,
        ocean,
        assets.palette_color(MAP_SELECTION_PALETTE_INDEX),
    );
    let labels = spawn_ocean_labels(commands, assets, ocean, session);
    commands.entity(ocean).insert((
        OceanMapCanvas { labels, frames },
        MapHover::default(),
        Visibility::Hidden,
        RelativeCursorPosition::default(),
        Node {
            position_type: PositionType::Absolute,
            left: px(LAND_POS.x),
            top: px(LAND_POS.y),
            width: px(VIEWPORT_WIDTH),
            height: px(VIEWPORT_HEIGHT),
            ..default()
        },
    ));
    ocean
}

fn spawn_hover_frames(commands: &mut Commands, ocean: Entity, color: Color) -> [Entity; 7] {
    let clip = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                width: percent(100),
                height: percent(100),
                overflow: Overflow::clip(),
                ..default()
            },
            Pickable::IGNORE,
            ChildOf(ocean),
        ))
        .id();
    std::array::from_fn(|_| {
        commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    width: px(OCEAN_CELL_SIZE),
                    height: px(OCEAN_CELL_SIZE),
                    border: UiRect::all(px(1)),
                    ..default()
                },
                BorderColor::all(color),
                Visibility::Hidden,
                Pickable::IGNORE,
                ChildOf(clip),
            ))
            .id()
    })
}

pub(super) fn sync_ocean_view_frames(
    map: Res<StrategicMapSession>,
    mut land: Single<&mut Visibility, (With<StrategicBaseTerrainCanvas>, Without<OceanMapCanvas>)>,
    mut sea: Single<&mut Visibility, With<OceanMapCanvas>>,
) {
    let (land_visibility, sea_visibility) = if map.view.is_overview() {
        (Visibility::Hidden, Visibility::Inherited)
    } else {
        (Visibility::Inherited, Visibility::Hidden)
    };
    land.set_if_neq(land_visibility);
    sea.set_if_neq(sea_visibility);
}

type OceanCanvas<'a> = (
    Entity,
    Ref<'a, OceanMapCanvas>,
    Ref<'a, MapHover>,
    Option<&'a ImageNode>,
);

pub(super) fn sync_ocean_canvas(
    mut commands: Commands,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    retail: Res<crate::RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    mut art: Local<Option<OceanRenderAssets>>,
    mut last_view: Local<Option<(OceanViewport, MapGeometry)>>,
    canvas: Single<OceanCanvas<'_>>,
    mut widgets: Query<(&mut Node, &mut Visibility)>,
) {
    // Scenario picture libraries supply the active-nation ship frames.
    if retail.is_changed() {
        *art = None;
    }
    let StrategicView::Overview(ocean) = map.view else {
        return;
    };
    let (entity, canvas, hover, image) = canvas.into_inner();
    let geometry = session.game.map().geometry();
    let moved =
        last_view.replace((ocean, geometry)) != Some((ocean, geometry)) || canvas.is_added();
    if !moved && !session.is_changed() && !hover.is_changed() {
        return;
    }
    let projection = OceanProjection::new(geometry, &ocean);
    // Hover and tool selection do not affect the raster. Decode the overview
    // art and allocate its image only when the player first zooms out.
    if moved || session.is_changed() {
        let art = art.get_or_insert_with(|| OceanRenderAssets::load(&retail));
        let picture = compose_ocean_raster(&session.game, &projection, art);
        let frame = picture.to_image(retail.default_dib_palette());
        if let Some(node) = image {
            *images.get_mut(&node.image).expect("bound overview image") = frame;
        } else {
            commands
                .entity(entity)
                .insert(ImageNode::new(images.add(frame)));
        }
    }
    if moved {
        for label in &canvas.labels {
            label.place(&projection, &mut widgets);
        }
    }
    if moved || hover.is_changed() {
        let tiles = hover.0.into_iter().flat_map(|highlight| {
            std::iter::once(highlight.tile).chain(highlight.neighbors.into_iter().flatten())
        });
        let mut positions = tiles.filter_map(|tile| projection.tile_origin(tile));
        for &frame in &canvas.frames {
            place_ocean_widget(
                &mut widgets,
                frame,
                positions.next().map(|pos| pos.as_vec2()),
            );
        }
    }
}

impl OceanLabel {
    fn place(
        &self,
        projection: &OceanProjection,
        widgets: &mut Query<(&mut Node, &mut Visibility)>,
    ) {
        let at = projection
            .tile_center(self.tile)
            .map(|center| center + self.offset - Vec2::new(150.0, 0.0));
        place_ocean_widget(widgets, self.entity, at);
    }
}

fn place_ocean_widget(
    widgets: &mut Query<(&mut Node, &mut Visibility)>,
    entity: Entity,
    at: Option<Vec2>,
) {
    let (mut node, mut visibility) = widgets.get_mut(entity).expect("bound overview widget");
    let Some(at) = at else {
        visibility.set_if_neq(Visibility::Hidden);
        return;
    };
    visibility.set_if_neq(Visibility::Inherited);
    if node.left != px(at.x) || node.top != px(at.y) {
        node.left = px(at.x);
        node.top = px(at.y);
    }
}

fn spawn_ocean_labels(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    canvas: Entity,
    session: &GameSession,
) -> Vec<OceanLabel> {
    let (zone_font, zone_layout, zone_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 2, 12, 1));
    let (nation_font, nation_layout, nation_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 1, 12, 1));
    let mut labels = Vec::new();

    commands.entity(canvas).with_children(|parent| {
        for zone in session.game.ocean().zones.iter().rev() {
            let Some(tile) = zone.zone().target_tile else {
                continue;
            };
            let color = if matches!(zone, ZoneKind::PortZone(_)) {
                assets.palette_color(0)
            } else {
                assets.palette_color(0x13)
            };
            labels.push(spawn_ocean_label(
                parent,
                tile,
                &zone.zone().display_name,
                Vec2::new(0.0, 2.0),
                color,
                Color::NONE,
                &zone_font,
                &zone_layout,
                zone_line_height,
            ));
        }

        // Retail draws the nation name once in the main color with a +1,+1
        // shadow copy; model it as a single Text + TextShadow entity.
        for (_, common) in session.game.nations().common_states() {
            let Some(tile) = common.overlay_anchor_tile else {
                continue;
            };
            labels.push(spawn_ocean_label(
                parent,
                tile,
                assets
                    .assets()
                    .language()
                    .plain_country_name(&common.display_name),
                Vec2::new(0.0, -14.0),
                assets.palette_color(0),
                assets.palette_color(0x13),
                &nation_font,
                &nation_layout,
                nation_line_height,
            ));
        }
    });
    labels
}

#[allow(clippy::too_many_arguments)]
fn spawn_ocean_label(
    parent: &mut ChildSpawnerCommands,
    tile: TileId,
    text: &str,
    offset: Vec2,
    color: Color,
    shadow_color: Color,
    font: &TextFont,
    layout: &TextLayout,
    line_height: LineHeight,
) -> OceanLabel {
    let entity = parent
        .spawn((
            Pickable::IGNORE,
            Visibility::Hidden,
            Text::new(text),
            font.clone(),
            *layout,
            line_height,
            TextColor(color),
            TextShadow {
                offset: Vec2::ONE,
                color: shadow_color,
            },
            Node {
                position_type: PositionType::Absolute,
                width: Val::Px(300.0),
                ..default()
            },
        ))
        .id();
    OceanLabel {
        entity,
        tile,
        offset,
    }
}

pub(crate) fn ocean_tile_at_cursor(
    state: &GameState,
    cursor: &RelativeCursorPosition,
    ocean: &OceanViewport,
) -> Option<TileId> {
    cursor
        .normalized
        .filter(|_| cursor.cursor_over())
        .and_then(|position| {
            OceanProjection::new(state.map().geometry(), ocean).tile_at(viewport_point(position))
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{
        beginning_of_game_parts_with, beginning_of_game_with, strategic_map_beginning_context,
    };

    fn bind_test_label(app: &mut App, tile: TileId) -> Entity {
        let entity = app
            .world_mut()
            .spawn((Node::default(), Visibility::Hidden))
            .id();
        let label = OceanLabel {
            entity,
            tile,
            offset: Vec2::ZERO,
        };
        app.add_systems(
            Update,
            move |session: Res<GameSession>,
                  map: Res<StrategicMapSession>,
                  mut widgets: Query<(&mut Node, &mut Visibility)>| {
                if let StrategicView::Overview(ocean) = map.view {
                    label.place(
                        &OceanProjection::new(session.game.map().geometry(), &ocean),
                        &mut widgets,
                    );
                }
            },
        );
        entity
    }

    #[test]
    fn zoom_uses_the_visible_cursor_sample_for_the_first_frame_in_both_directions() {
        use super::super::{
            StrategicSelection, map_click::sync_strategic_map_cursor, tests::two_engineers,
        };
        use crate::ui::cursor::RequestedCursor;

        let (game, selected, origin, target) = two_engineers();
        let detailed = StrategicView::Detailed { origin };
        let overview = OceanViewport::default();
        let geometry = game.map().geometry();
        let sea_point = OceanProjection::new(geometry, &overview)
            .tile_center(target)
            .unwrap();
        let cursor = |point: Vec2| RelativeCursorPosition {
            normalized: Some(
                point / Vec2::new(VIEWPORT_WIDTH as f32, VIEWPORT_HEIGHT as f32) - Vec2::splat(0.5),
            ),
            cursor_over: true,
        };
        let mut app = App::new();
        crate::ui::test_support::enable_visibility(&mut app);
        let root = app.world_mut().spawn(Visibility::Inherited).id();
        app.insert_resource(GameSession::new(game))
            .insert_resource(StrategicMapSession {
                selection: StrategicSelection::Civilian(Some(selected)),
                view: detailed,
            })
            .init_resource::<RequestedCursor>()
            .add_systems(
                Update,
                (sync_strategic_map_cursor, sync_ocean_view_frames).chain(),
            );
        let land = app
            .world_mut()
            .spawn((
                ChildOf(root),
                StrategicBaseTerrainCanvas,
                Visibility::Inherited,
                cursor(sea_point),
            ))
            .id();
        let overlay = app.world_mut().spawn(MapHover::default()).id();
        let sea = app
            .world_mut()
            .spawn((
                ChildOf(root),
                OceanMapCanvas {
                    labels: Vec::new(),
                    frames: [Entity::PLACEHOLDER; 7],
                },
                RelativeCursorPosition::default(),
                MapHover::default(),
                Visibility::Hidden,
            ))
            .id();

        app.update();
        assert_eq!(
            app.world().get::<Visibility>(land),
            Some(&Visibility::Inherited)
        );
        assert_eq!(
            app.world().get::<Visibility>(sea),
            Some(&Visibility::Hidden)
        );

        app.world_mut().resource_mut::<StrategicMapSession>().view =
            StrategicView::Overview(overview);
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(land),
            Some(&Visibility::Hidden)
        );
        assert_eq!(
            app.world().get::<Visibility>(sea),
            Some(&Visibility::Inherited)
        );

        let assert_hover = |app: &App, entity| {
            assert_eq!(
                app.world().get::<MapHover>(entity).unwrap().0.unwrap().tile,
                target
            );
            assert_eq!(
                *app.world().resource::<RequestedCursor>(),
                RequestedCursor::TurnEvent(1011)
            );
        };
        assert_hover(&app, sea);
        assert!(app.world().get::<InheritedVisibility>(sea).unwrap().get());

        // Only the overview received the latest mouse movement.
        app.world_mut()
            .entity_mut(sea)
            .insert(cursor(Vec2::splat(160.0)));
        app.world_mut().resource_mut::<StrategicMapSession>().view = detailed;
        app.update();
        assert_hover(&app, overlay);
        assert!(app.world().get::<InheritedVisibility>(land).unwrap().get());

        app.world_mut().entity_mut(root).insert(Visibility::Hidden);
        app.update();
        for canvas in [land, sea] {
            assert!(
                !app.world()
                    .get::<InheritedVisibility>(canvas)
                    .unwrap()
                    .get()
            );
        }
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn overview_hover_moves_only_the_frame_and_reuses_the_image() -> anyhow::Result<()> {
        use super::super::{StrategicMapPlugin, StrategicSelection};
        use crate::AppState;
        use crate::ui::{insert_game_session_world, test_support};
        use bevy::window::PrimaryWindow;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let (game, selected, _, target) = super::super::tests::two_engineers();
        let geometry = game.map().geometry();
        insert_game_session_world(app.world_mut(), game);
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();
        let ocean = app
            .world_mut()
            .query_filtered::<Entity, With<OceanMapCanvas>>()
            .single(app.world())?;
        assert!(app.world().get::<ImageNode>(ocean).is_none());
        let view = OceanViewport::default();
        *app.world_mut().resource_mut::<StrategicMapSession>() = StrategicMapSession {
            view: StrategicView::Overview(view),
            selection: StrategicSelection::Civilian(Some(selected)),
        };
        app.update();
        let canvas = app.world().get::<OceanMapCanvas>(ocean).unwrap();
        let frame = canvas.frames[0];
        let labels = canvas
            .labels
            .iter()
            .map(|label| label.entity)
            .collect::<Vec<_>>();
        assert!(!labels.is_empty());
        let image = app.world().get::<ImageNode>(ocean).unwrap().image.clone();
        let image_tick = |app: &App| app.world().resource_ref::<Assets<Image>>().last_changed();
        let widget_ticks = |app: &App, entity: Entity| {
            let item = app.world().entity(entity);
            (
                item.get_ref::<Node>().unwrap().last_changed(),
                item.get_ref::<Visibility>().unwrap().last_changed(),
            )
        };
        let label_ticks = |app: &App| {
            labels
                .iter()
                .map(|&entity| widget_ticks(app, entity))
                .collect::<Vec<_>>()
        };
        let first = (image_tick(&app), label_ticks(&app));
        let projection = OceanProjection::new(geometry, &view);
        let point = projection.tile_center(target).unwrap();
        *app.world_mut()
            .get_mut::<RelativeCursorPosition>(ocean)
            .unwrap() = RelativeCursorPosition {
            normalized: Some(
                point / Vec2::new(VIEWPORT_WIDTH as f32, VIEWPORT_HEIGHT as f32) - Vec2::splat(0.5),
            ),
            cursor_over: true,
        };
        app.update();
        let node = app.world().get::<Node>(frame).unwrap();
        let origin = projection.tile_origin(target).unwrap();
        assert_eq!((node.left, node.top), (px(origin.x), px(origin.y)));
        assert_eq!(
            app.world().get::<Visibility>(frame),
            Some(&Visibility::Inherited)
        );
        let hovered = widget_ticks(&app, frame);
        app.update();
        assert_eq!(widget_ticks(&app, frame), hovered);
        assert_eq!((image_tick(&app), label_ticks(&app)), first);
        app.world_mut()
            .resource_mut::<StrategicMapSession>()
            .selection = StrategicSelection::None;
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(frame),
            Some(&Visibility::Hidden)
        );
        assert_eq!((image_tick(&app), label_ticks(&app)), first);
        app.world_mut().resource_mut::<StrategicMapSession>().view =
            StrategicView::Overview(OceanViewport {
                origin: IVec2::new(4, 0),
            });
        app.update();
        assert_eq!(app.world().get::<ImageNode>(ocean).unwrap().image, image);
        assert_ne!(image_tick(&app), first.0);
        assert_ne!(label_ticks(&app), first.1);
        Ok(())
    }

    #[test]
    fn bounded_overview_rejects_the_wrapped_right_cell() {
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let tiles = TileId::all()
            .map(|tile| parts.map[tile])
            .collect::<Vec<_>>();
        parts.map = MapMgr::from_parts(MapTopology::Bounded, tiles, parts.map.provinces.clone());
        let state = GameState::from_parts(parts);

        assert_eq!(
            OceanProjection::new(
                state.map().geometry(),
                &OceanViewport {
                    origin: IVec2::new(76, 0),
                },
            )
            .tile_at(viewport_point(Vec2::new(0.499, -0.49))),
            None
        );
    }

    #[test]
    fn ocean_labels_persist_when_the_viewport_moves() {
        let session = GameSession::new(beginning_of_game_with(strategic_map_beginning_context()));
        let tile = session.game.map().geometry().tile(10, 10).unwrap();
        let mut app = App::new();
        app.insert_resource(session);
        app.insert_resource(StrategicMapSession {
            view: StrategicView::Overview(default()),
            ..default()
        });
        let label = bind_test_label(&mut app, tile);
        app.update();
        let first_left = app.world().get::<Node>(label).unwrap().left;
        app.world_mut().resource_mut::<StrategicMapSession>().view =
            StrategicView::Overview(OceanViewport {
                origin: IVec2::new(4, 0),
            });
        app.update();

        assert!(app.world().get_entity(label).is_ok());
        assert_ne!(app.world().get::<Node>(label).unwrap().left, first_left);
        assert_eq!(
            app.world().get::<Visibility>(label),
            Some(&Visibility::Inherited)
        );
    }

    #[test]
    fn nation_ocean_label_keeps_its_bind_time_overlay_anchor() {
        let nation = NationId::new(0);
        let mut first_parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let owner = TileOwnerTag::from_nation(nation);
        let owned = TileId::all()
            .filter(|&tile| first_parts.map[tile].owner_nation == Some(owner))
            .collect::<Vec<_>>();
        let first_tile = owned[owned.len() / 2];
        let mut ocean = OceanViewport::default();
        ocean.center_on(first_tile, &first_parts.map.geometry());
        let second_tile = owned
            .iter()
            .copied()
            .find(|&tile| {
                tile != first_tile
                    && OceanProjection::new(first_parts.map.geometry(), &ocean)
                        .tile_center(tile)
                        .is_some()
            })
            .expect("nation 0 owns another tile in the same ocean view");

        keep_only_owned_tile(&mut first_parts.map, owner, first_tile);
        let mut first = GameSession::new(GameState::from_parts(first_parts));
        assert_eq!(
            first.game.overlay_anchor_for_nation(nation),
            Some(first_tile)
        );

        let mut second_parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        keep_only_owned_tile(&mut second_parts.map, owner, second_tile);
        let mut second = GameSession::new(GameState::from_parts(second_parts));
        assert_eq!(
            second.game.overlay_anchor_for_nation(nation),
            Some(second_tile)
        );

        let mut app = App::new();
        app.insert_resource(first);
        app.insert_resource(StrategicMapSession {
            view: StrategicView::Overview(ocean),
            ..default()
        });
        let label = bind_test_label(&mut app, first_tile);
        app.update();
        let first_left = app.world().get::<Node>(label).unwrap().left;
        assert_eq!(
            app.world().get::<Visibility>(label),
            Some(&Visibility::Inherited)
        );

        app.insert_resource(second);
        app.update();
        assert_eq!(app.world().get::<Node>(label).unwrap().left, first_left);
        assert_eq!(
            app.world().get::<Visibility>(label),
            Some(&Visibility::Inherited)
        );
    }

    fn keep_only_owned_tile(map: &mut MapMgr, owner: TileOwnerTag, keep: TileId) {
        for tile in TileId::all() {
            if map[tile].owner_nation == Some(owner) && tile != keep {
                map[tile].owner_nation = None;
            }
        }
    }
}
