//! Bevy projection for the retail `DOOG` alternate strategic view.

use super::map_projection::{OCEAN_CELL_SIZE, OceanProjection};
use super::ocean_raster::{OceanRaster, OceanRenderAssets};
use super::{
    MAP_SELECTION_PALETTE_INDEX, MapHover, StrategicBaseTerrainCanvas, StrategicView,
    VIEWPORT_HEIGHT, VIEWPORT_WIDTH,
};
use crate::ui::retail::raster::{ShownPicture, draw_map_image};
use crate::ui::retail::{RetailTextAssets, absolute_node};
use bevy::prelude::*;
use bevy::text::LineHeight;
use bevy::ui::RelativeCursorPosition;
use imperialism_formats::*;
use imperialism_model::*;
use std::collections::HashSet;

const LAND_POS: Vec2 = Vec2::new(5.0, 0x1b as f32);

#[derive(Component)]
pub(super) struct OceanMapCanvas {
    last_view: Option<OceanProjection>,
    shown: ShownPicture,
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
    ocean: Entity,
    ocean_state: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    anchors: &Query<&OverlayAnchor>,
) {
    // The retail order is terrain, hover outlines, then captions. Only the
    // outlines need clipping for the half-cells along the viewport edges.
    let frames = spawn_hover_frames(
        commands,
        ocean,
        assets.palette_color(MAP_SELECTION_PALETTE_INDEX),
    );
    let labels = spawn_ocean_labels(
        commands,
        assets,
        ocean,
        ocean_state,
        nations,
        names,
        anchors,
    );
    commands.entity(ocean).insert((
        OceanMapCanvas {
            labels,
            frames,
            last_view: None,
            shown: ShownPicture::default(),
        },
        Visibility::Hidden,
        RelativeCursorPosition::default(),
        absolute_node(LAND_POS.x, LAND_POS.y, VIEWPORT_WIDTH, VIEWPORT_HEIGHT),
    ));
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
    map: Res<StrategicView>,
    mut land: Single<&mut Visibility, (With<StrategicBaseTerrainCanvas>, Without<OceanMapCanvas>)>,
    mut sea: Single<&mut Visibility, With<OceanMapCanvas>>,
) {
    let (land_visibility, sea_visibility) = if map.is_overview() {
        (Visibility::Hidden, Visibility::Inherited)
    } else {
        (Visibility::Inherited, Visibility::Hidden)
    };
    land.set_if_neq(land_visibility);
    sea.set_if_neq(sea_visibility);
}

type OceanCanvas<'a> = (Entity, &'a mut OceanMapCanvas, Option<&'a ImageNode>);

pub(super) fn sync_ocean_canvas(
    mut commands: Commands,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    ocean_state: Res<Ocean>,
    technology: Res<TechnologyState>,
    provinces: Res<ProvinceEntities>,
    stations: Query<&StationedIn>,
    locations: Query<&CivilianLocation>,
    map: Res<StrategicView>,
    retail: Res<crate::RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    mut art: Local<Option<OceanRenderAssets>>,
    mut raster: Local<OceanRaster>,
    canvas: Single<OceanCanvas<'_>>,
    hover: Single<Ref<MapHover>>,
    mut widgets: Query<(&mut Node, &mut Visibility)>,
) {
    // Scenario picture libraries supply the active-nation ship frames.
    if retail.is_changed() {
        *art = None;
    }
    let StrategicView::Overview(ocean) = *map else {
        return;
    };
    let (entity, mut canvas, image) = canvas.into_inner();
    let hover = hover.into_inner();
    let projection = OceanProjection::new(map_state.geometry(), &ocean);
    let moved = canvas.last_view != Some(projection);
    let garrisoned: HashSet<_> = stations.iter().map(|station| station.0).collect();
    let garrisons = ProvinceTable::from_fn(|province| garrisoned.contains(&provinces[province]));
    let regarrisoned = raster.garrisons != garrisons;
    raster.garrisons = garrisons;
    let civilians = locations.iter().filter_map(|place| place.tile()).collect();
    let resettled = raster.civilians != civilians;
    raster.civilians = civilians;
    // Hover and tool selection do not affect the raster. Decode the overview
    // art and allocate its image only when the player first zooms out.
    if moved
        || regarrisoned
        || resettled
        || (turn.is_changed()
            || map_state.is_changed()
            || ocean_state.is_changed()
            || technology.is_changed())
        || retail.is_changed()
    {
        let art = art.get_or_insert_with(|| OceanRenderAssets::load(&retail));
        let picture = raster.paint(
            &projection,
            art,
            &turn,
            &map_state,
            &ocean_state,
            &technology,
        );
        if canvas.shown.replace(picture) || retail.is_changed() {
            draw_map_image(
                &mut commands,
                &mut images,
                entity,
                image,
                picture,
                retail.default_dib_palette(),
                None,
            );
        }
    }
    if moved {
        canvas.last_view = Some(projection);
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
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
    anchors: &Query<&OverlayAnchor>,
) -> Vec<OceanLabel> {
    let (zone_font, zone_layout, zone_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(3, 2, 12, 1));
    let (nation_font, nation_layout, nation_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 1, 12, 1));
    let mut labels = Vec::new();

    commands.entity(canvas).with_children(|parent| {
        for zone in ocean.zones.iter().rev() {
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
        for nation in nations.ids() {
            let Some(tile) = nations.read(nation, anchors).0 else {
                continue;
            };
            labels.push(spawn_ocean_label(
                parent,
                tile,
                assets
                    .assets()
                    .language()
                    .plain_country_name(&nations.read(nation, names).0),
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

#[cfg(test)]
mod tests {
    use super::super::map_interaction::OceanViewport;
    use super::super::{MapSelection, viewport_point};
    use super::*;
    use crate::ui::test_support::{
        beginning_of_game_parts_with, beginning_of_game_with, strategic_map_beginning_context,
    };
    use imperialism_simulation::WorldAccess;
    use imperialism_simulation::{StartGame, StrategicSelection};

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
            move |map_state: Res<MapMgr>,
                  map: Res<StrategicView>,
                  mut widgets: Query<(&mut Node, &mut Visibility)>| {
                if let StrategicView::Overview(ocean) = *map {
                    label.place(
                        &OceanProjection::new(map_state.geometry(), &ocean),
                        &mut widgets,
                    );
                }
            },
        );
        entity
    }

    #[test]
    fn zoom_uses_the_visible_cursor_sample_for_the_first_frame_in_both_directions() {
        use super::super::{map_click::sync_strategic_map_cursor, tests::two_engineers};
        use crate::ui::cursor::RequestedCursor;
        use crate::ui::test_support::civilian;

        let (game, selected, origin, target) = two_engineers();
        let detailed = StrategicView::Detailed { origin };
        let overview = OceanViewport::default();
        let geometry = game.map.geometry();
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
        game.install(app.world_mut());
        let selected = civilian(selected, app.world_mut());
        let root = app.world_mut().spawn(Visibility::Inherited).id();
        app.world_mut()
            .entity_mut(root)
            .insert(MapSelection(StrategicSelection::Civilian(Some(selected))));
        app.insert_resource(detailed).add_systems(
            Update,
            (sync_strategic_map_cursor, sync_ocean_view_frames).chain(),
        );
        let land = app
            .world_mut()
            .spawn((
                ChildOf(root),
                StrategicBaseTerrainCanvas::default(),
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
                    last_view: None,
                    shown: ShownPicture::default(),
                    frames: [Entity::PLACEHOLDER; 7],
                },
                RelativeCursorPosition::default(),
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

        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(overview);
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
                *app.world().get::<RequestedCursor>(root).unwrap(),
                RequestedCursor::TurnEvent(1011)
            );
        };
        assert_hover(&app, overlay);
        assert!(app.world().get::<InheritedVisibility>(sea).unwrap().get());

        // Only the overview received the latest mouse movement.
        app.world_mut()
            .entity_mut(sea)
            .insert(cursor(Vec2::splat(160.0)));
        *app.world_mut().resource_mut::<StrategicView>() = detailed;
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
        use super::super::StrategicMapPlugin;
        use crate::AppState;
        use crate::ui::test_support::civilian;
        use crate::ui::{insert_game_session_world, test_support};
        use bevy::window::PrimaryWindow;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let (game, selected, _, target) = super::super::tests::two_engineers();
        let geometry = game.map.geometry();
        insert_game_session_world(app.world_mut(), game);
        let selected = civilian(selected, app.world_mut());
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
        let root = super::super::tests::map_root(&mut app);
        app.world_mut()
            .entity_mut(root)
            .insert(MapSelection(StrategicSelection::Civilian(Some(selected))));
        app.insert_resource(StrategicView::Overview(view));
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
        let pixel_buffer = |app: &App| {
            app.world()
                .resource::<Assets<Image>>()
                .get(&image)
                .unwrap()
                .data
                .as_ref()
                .unwrap()
                .as_ptr()
        };
        let initial_buffer = pixel_buffer(&app);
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
        app.world_mut().get_mut::<MapSelection>(root).unwrap().0 = StrategicSelection::None;
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(frame),
            Some(&Visibility::Hidden)
        );
        assert_eq!((image_tick(&app), label_ticks(&app)), first);
        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(OceanViewport {
            origin: IVec2::new(4, 0),
        });
        app.update();
        assert_eq!(app.world().get::<ImageNode>(ocean).unwrap().image, image);
        assert_eq!(pixel_buffer(&app), initial_buffer);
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
        let state = parts.with_loaded_stacks();

        assert_eq!(
            OceanProjection::new(
                state.map.geometry(),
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
        let session = beginning_of_game_with(strategic_map_beginning_context());
        let tile = session.map.geometry().tile(10, 10).unwrap();
        let mut app = App::new();
        session.install(app.world_mut());
        app.insert_resource(StrategicView::Overview(default()));
        let label = bind_test_label(&mut app, tile);
        app.update();
        let first_left = app.world().get::<Node>(label).unwrap().left;
        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(OceanViewport {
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

    fn overlay_anchor_for_nation(nation: NationId, world: &mut World) -> Option<TileId> {
        world.access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut anchors: Query<&mut OverlayAnchor>| {
                imperialism_simulation::overlay_anchor_for_nation(
                    nation,
                    &map,
                    &nations,
                    &homes,
                    &mut anchors,
                )
            },
        )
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
        let first = first_parts.with_loaded_stacks();
        assert_eq!(
            overlay_anchor_for_nation(nation, &mut first.clone().start()),
            Some(first_tile)
        );

        let mut second_parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        keep_only_owned_tile(&mut second_parts.map, owner, second_tile);
        let second = second_parts.with_loaded_stacks();
        assert_eq!(
            overlay_anchor_for_nation(nation, &mut second.clone().start()),
            Some(second_tile)
        );

        let mut app = App::new();
        first.install(app.world_mut());
        app.insert_resource(StrategicView::Overview(ocean));
        let label = bind_test_label(&mut app, first_tile);
        app.update();
        let first_left = app.world().get::<Node>(label).unwrap().left;
        assert_eq!(
            app.world().get::<Visibility>(label),
            Some(&Visibility::Inherited)
        );

        second.install(app.world_mut());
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
