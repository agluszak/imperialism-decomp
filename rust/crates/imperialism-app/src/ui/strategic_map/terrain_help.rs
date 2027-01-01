//! TTerrainHelpPicture and the separate MapView 9465 inspection dialog.

use super::terrain::{frame_for_offset, unadorned_terrain_offset};
use super::{MapSelection, StrategicTerrainArt, StrategicView, compose_strategic_tile};
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::generated;
use crate::ui::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use crate::ui::retail::palette::view_mgr_color;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::retail::{RetailTextAssets, RetailUiAssets, SceneParts};
use crate::ui::widgets::set_control_visible;
use crate::ui::window::{
    CaptionedWindowParts, bind_captioned_close, bind_modal_keys, dismiss_on_activate, open_dialog,
    set_window_position,
};
use bevy::prelude::*;
use bevy::ui_widgets::Button;
use imperialism_formats::{RetailTextStylePreset, SoundId};
use imperialism_model::*;
use imperialism_simulation::*;

const TOPIC_COUNT: usize = 12;

fn topic_buttons(scene: &generated::Linger3005) -> [Entity; TOPIC_COUNT] {
    [
        scene.i00a, scene.i00b, scene.i00c, scene.i00d, scene.i00e, scene.i00f, scene.i00g,
        scene.i00h, scene.i00i, scene.i00j, scene.i00k, scene.i00l,
    ]
}

#[derive(Event)]
pub(super) struct InspectTile(pub TileId);

#[derive(Component)]
struct TerrainHelp {
    tile: TileId,
    topics: Vec<u16>,
}

#[derive(Component, Default)]
struct SelectedTopic(usize);

pub(super) fn register(app: &mut App) {
    app.add_observer(inspect_tile.run_if(screen_accepts_input()))
        .add_systems(
            Update,
            (bind_terrain, render_terrain, highlight_topic)
                .chain()
                .run_if(in_state(AppState::StrategicMap)),
        );
}

/// TViewMgr::HandleGlobalMapNationContextSelection / THelpMgr::OpenTerrainHelpWindow.
/// Reuse the movable window (and its position) on every subsequent inspection.
fn inspect_tile(
    event: On<InspectTile>,
    mut commands: Commands,
    map: Res<MapMgr>,
    civilians: Query<(&CivilianUnitKind, &CivilianLocation)>,
    windows: Query<Entity, With<TerrainHelp>>,
) {
    let tile = event.0;

    if map.pending_river_mouth_tile == Some(tile) {
        open_dialog(
            &mut commands,
            AppState::StrategicMap,
            generated::mapview_9465(),
            bind_info,
            |root| root,
        );
        return;
    }
    let civilians = civilians
        .iter()
        .filter(|(_, location)| location.tile() == Some(tile))
        .map(|(&kind, _)| kind);
    let topics = terrain_topics(map[tile], civilians);
    let root = windows.single().unwrap_or_else(|_| {
        commands
            .spawn_scene(generated::linger_3005())
            .insert(DespawnOnExit(AppState::StrategicMap))
            .id()
    });
    commands.entity(root).insert(TerrainHelp { tile, topics });
}

fn bind_info(
    In(root): In<Entity>,
    scenes: SceneParts<generated::Mapview9465>,
    mut commands: Commands,
) {
    let okay = scenes.of(root).blank;
    bind_modal_keys(&mut commands, root, Some(okay), Some(okay));
    dismiss_on_activate(&mut commands, okay, root);
}

/// TTerrainHelpPicture::BuildMapTileActionContextMenu (0x00504e90).
/// The label and description string lists share one-based indices. Preserve
/// duplicate topics, but show only one entry per civilian profession.
fn terrain_topics(
    tile: TileState,
    civilians: impl IntoIterator<Item = CivilianUnitKind>,
) -> Vec<u16> {
    let mut ids = Vec::with_capacity(TOPIC_COUNT);
    if tile.flags.contains(TileFlags::BASE_TRANSPORT) {
        ids.push(17);
    }
    ids.push(u16::try_from(i16::from(tile.gate) + 1).unwrap_or_default());
    if tile.river().is_some() {
        ids.push(22);
    }
    if tile.owner_border_mask != 0 {
        ids.push(if tile.terrain == TerrainKind::Water {
            50
        } else {
            19
        });
    }
    if tile.city_border_mask != 0 && tile.city_border_mask != tile.owner_border_mask {
        ids.push(18);
    }
    if tile.flags.intersects(TileFlags::PORT | TileFlags::DEPOT) {
        ids.push(20);
    }
    if tile.flags.contains(TileFlags::CITY_MARKER) {
        ids.push(29);
    }
    if tile.development.surface != DevelopmentLevel::ZERO
        || tile.development.extractive != DevelopmentLevel::ZERO
    {
        ids.push(match tile.gate {
            2 | 5 | 6 => 26,
            3 | 7 => 29,
            10..=12 => 27,
            13 => 24,
            _ => 23,
        });
    }
    if tile.secondary_owner_nation.is_some() {
        ids.push(28);
    }
    let mut present = CivilianUnitTable::default();
    for kind in civilians {
        present[kind] = true;
    }
    for (kind, is_present) in present {
        if is_present {
            ids.push(33 + u16::from(kind.retail()));
        }
    }
    if tile.per_tile_visited > 0 {
        ids.push(42);
    }
    match tile.action.map(TileAction::retail) {
        Some(action @ 2..=6) => ids.push(41 + action as u16),
        Some(14) => ids.push(48),
        Some(16 | 17) => ids.push(49),
        _ => {}
    }
    ids.truncate(TOPIC_COUNT);
    ids
}

fn location_title(
    tile: TileId,
    assets: &crate::RetailAssetsResource,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    titles: &Query<(&ProvinceName, &ProvinceOwner)>,
    ocean: &Ocean,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    let record = map[tile];
    if record.terrain == TerrainKind::Water {
        return zone_for_sea_tile(tile, map, ocean)
            .map(|id| {
                ocean.zones[usize::from(id.get())]
                    .zone()
                    .display_name
                    .clone()
            })
            .unwrap_or_default();
    }
    let Some(province) = record.province else {
        return String::new();
    };
    let (name, owner) = titles
        .get(provinces[province])
        .expect("a province has all its components");
    let Some(owner) = owner.0 else {
        return name.0.clone();
    };
    let template = if MajorNationId::from_nation(owner).is_some() {
        0x1d
    } else {
        0x1e
    };
    let mut title = assets.fill_brackets(
        &assets.get_string(0x2755, template),
        &[
            &name.0,
            nations
                .get(owner, names)
                .map(|name| name.0.as_str())
                .unwrap_or_default(),
        ],
    );
    if let Some(former) = map.provinces[province].former_owner
        && former != owner
        && let Some(name) = nations.get(former, names).map(|name| name.0.as_str())
    {
        title.push('\n');
        title.push_str(&assets.fill_brackets(&assets.get_string(0x2755, 0x1f), &[name]));
    }
    title
}

fn bind_terrain(
    window: Single<(Entity, &CaptionedWindowParts, &mut Node), Added<TerrainHelp>>,
    scenes: SceneParts<generated::Linger3005>,
    assets: RetailTextAssets,
    mut commands: Commands,
) {
    let (root, parts, mut node) = window.into_inner();
    let scene = scenes.of(root);
    // TViewMgr::GetTopLeftFor centers on the map area at (5, 22).
    if let (Val::Px(width), Val::Px(height)) = (node.width, node.height) {
        let origin = IVec2::new(5, 22);
        let area = IVec2::new(super::VIEWPORT_WIDTH as i32, super::VIEWPORT_HEIGHT as i32);
        let size = IVec2::new(width as i32, height as i32);
        set_window_position(&mut node, origin + (area - size) / 2);
    }
    bind_captioned_close(&mut commands, parts, root);
    for (index, entity) in topic_buttons(scene).into_iter().enumerate() {
        let justify = if index > 6 { -1 } else { -2 };
        let (font, layout, height, underline) =
            assets.text_style(RetailTextStylePreset::explicit(3, 4, 12, justify));
        let mut button = commands.entity(entity);
        button.insert((Button, Pickable::default(), font, layout, height));
        if underline {
            button.insert(Underline);
        }
        let select = move |_: On<ScreenAction>,
                           mut windows: Query<&mut SelectedTopic>,
                           mut audio: RetailAudioAssets,
                           mut commands: Commands| {
            if let Ok(mut selected) = windows.get_mut(root) {
                if selected.0 != index {
                    selected.0 = index;
                }
                audio.play(&mut commands, SoundId::new(0x1b58));
            }
        };
        bind_screen_action(&mut commands, entity, select);
    }
    for (control, family, justify) in [(scene.titl, 1, 1), (scene.item, 1, 1), (scene.info, 3, 0)] {
        let (font, layout, height, _) =
            assets.text_style(RetailTextStylePreset::explicit(family, 0, 12, justify));
        commands.entity(control).insert((
            Text::default(),
            font,
            layout,
            height,
            TextColor(Color::BLACK),
            Pickable::IGNORE,
        ));
    }
    commands.entity(root).insert(SelectedTopic::default());
}

fn render_terrain(
    window: Single<(Entity, &TerrainHelp, &mut SelectedTopic), Changed<TerrainHelp>>,
    scenes: SceneParts<generated::Linger3005>,
    art: Res<StrategicTerrainArt>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    towns: Query<(&Development, &Fortification)>,
    town_links: Query<(&TownTile, &TownState)>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    (titles, names, kinds): (
        Query<(&ProvinceName, &ProvinceOwner)>,
        Query<&CountryName>,
        Query<&CivilianUnitKind>,
    ),
    camera: Res<StrategicView>,
    selection: Single<&MapSelection>,
    mut assets: RetailUiAssets,
    mut commands: Commands,
) {
    let (root, help, mut selected) = window.into_inner();
    let scene = scenes.of(root);

    // A new tile always refreshes the description, even if topic zero was selected.
    selected.0 = 0;
    for (index, entity) in topic_buttons(scene).into_iter().enumerate() {
        let id = help.topics.get(index).copied().unwrap_or_default();
        set_control_visible(&mut commands, entity, id != 0);
        if id != 0 {
            commands
                .entity(entity)
                .insert(Text::new(assets.ui_string(0x2755, id)));
        }
    }
    commands.entity(scene.titl).insert(Text::new(location_title(
        help.tile, &assets, &map, &provinces, &titles, &ocean, &nations, &names,
    )));

    // TLonelyTileView::Draw (0x00505b60). Only the first preview in
    // detailed mode uses the composed map tile instead of the raw sprite.
    let bare = &art.terrain[frame_for_offset(unadorned_terrain_offset(map[help.tile]))];
    let image = bare.to_image(assets.default_dib_palette());
    let right = assets.add_image(image);
    let left = match *camera {
        StrategicView::Overview(_) => right.clone(),
        StrategicView::Detailed { origin } => {
            let picture = compose_strategic_tile(
                origin,
                help.tile,
                selection
                    .civilian()
                    .and_then(|unit| kinds.get(unit).ok().copied()),
                &art,
                &turn,
                &map,
                &provinces,
                &towns,
                &super::unlinked_towns(&map, &town_links),
            );
            let image = picture.to_image(assets.default_dib_palette());
            assets.add_image(image)
        }
    };
    commands.entity(scene.tile).insert(ImageNode::new(left));
    commands.entity(scene.til2).insert(ImageNode::new(right));
}

fn highlight_topic(
    window: Single<(Entity, &TerrainHelp, &SelectedTopic), Changed<SelectedTopic>>,
    scenes: SceneParts<generated::Linger3005>,
    assets: Res<crate::RetailAssetsResource>,
    mut colors: Query<&mut TextColor>,
    mut texts: Query<&mut Text>,
) {
    let (root, help, &SelectedTopic(selected)) = window.into_inner();
    let scene = scenes.of(root);
    let id = help.topics[selected];
    for (index, entity) in topic_buttons(scene).into_iter().enumerate() {
        let color = view_mgr_color(if index == selected { 0x2b69 } else { 0x2b6d });
        colors
            .get_mut(entity)
            .expect("bound topic")
            .set_if_neq(TextColor(assets.palette_color(color)));
    }
    for (entity, group) in [(scene.item, 0x2755), (scene.info, 0x2756)] {
        let text = if id == 0 {
            String::new()
        } else {
            assets.ui_string(group, id)
        };
        texts
            .get_mut(entity)
            .expect("bound topic text")
            .set_if_neq(Text::new(text));
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::press_top_left_tile;
    use super::*;
    use crate::ui::{self, test_support};
    use bevy::ui_widgets::Activate;

    use bevy::picking::pointer::PointerButton;

    #[test]
    fn developed_tile_topics_match_retail_for_all_gate_values() {
        let improvements = [
            23, 23, 26, 29, 23, 26, 26, 29, 23, 23, 27, 27, 27, 24, 23, 23,
        ];
        for (gate, expected) in improvements.into_iter().enumerate() {
            let tile = TileState {
                gate: gate as i8,
                development: TileDevelopment {
                    surface: DevelopmentLevel::new(1),
                    ..default()
                },
                ..default()
            };
            assert_eq!(terrain_topics(tile, []), [gate as u16 + 1, expected]);
        }
    }

    #[test]
    fn water_borders_and_fleet_topics_match_retail_for_all_action_frames() {
        let topics = [0, 0, 43, 44, 45, 46, 47, 0, 0, 0, 0, 0, 0, 0, 48, 0, 49, 49];
        for (action, expected) in topics.into_iter().enumerate() {
            let tile = TileState {
                terrain: TerrainKind::Water,
                city_border_mask: 2,
                owner_border_mask: 2,
                per_tile_visited: -1,
                action: TileAction::try_from_retail(action as i16),
                ..default()
            };
            let mut ids = vec![1, 50];
            if expected != 0 {
                ids.push(expected);
            }
            assert_eq!(terrain_topics(tile, []), ids, "action {action}");
        }
    }

    #[test]
    fn full_menu_keeps_repeated_topics_and_sorts_distinct_professions() {
        let mut tile = TileState {
            flags: TileFlags::PLACED_CITY_STATE,
            rendering: TileRendering {
                river_sprite: RiverSprite::from_retail(0xb),
                ..default()
            },
            city_border_mask: 4,
            owner_border_mask: 2,
            secondary_owner_nation: Some(MajorNationId::new(0)),
            per_tile_visited: 1,
            gate: 2,
            development: TileDevelopment {
                extractive: DevelopmentLevel::new(1),
                ..default()
            },
            ..default()
        };
        assert_eq!(
            terrain_topics(tile, []),
            [17, 3, 22, 19, 18, 20, 29, 26, 28, 42]
        );
        use CivilianUnitKind::{Driller, Miner};
        let stack = [Driller, Miner, Miner];
        assert_eq!(
            terrain_topics(tile, stack),
            [17, 3, 22, 19, 18, 20, 29, 26, 28, 33, 41, 42]
        );
        tile.development = TileDevelopment {
            surface: DevelopmentLevel::new(1),
            ..default()
        };
        tile.gate = 7;
        assert_eq!(
            terrain_topics(tile, stack),
            [17, 8, 22, 19, 18, 20, 29, 29, 28, 33, 41, 42]
        );
        tile.action = TileAction::try_from_retail(3);
        assert_eq!(
            terrain_topics(tile, stack),
            [17, 8, 22, 19, 18, 20, 29, 29, 28, 33, 41, 42]
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn inspecting_twice_reuses_the_help_window_and_resets_the_topic() -> anyhow::Result<()> {
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        let tile = parts.map.geometry().tile(30, 50).unwrap();
        let other = parts.map.geometry().tile(30, 51).unwrap();
        let special = parts.map.geometry().tile(30, 52).unwrap();
        let province = ProvinceId::all()
            .find(|&id| parts.provinces[id].owner.is_some())
            .unwrap();
        parts.provinces[province].name = "North Shore".into();
        let zone_name = parts.ocean.zones[0].zone().display_name.clone();
        parts.map.pending_river_mouth_tile = Some(special);
        parts.map[tile] = TileState {
            province: Some(province),
            gate: 1,
            flags: TileFlags::BASE_TRANSPORT,
            ..default()
        };
        parts.map[other] = TileState {
            terrain: TerrainKind::Water,
            owner_nation: Some(TileOwnerTag::new(0x17)),
            ..default()
        };
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(ui::StrategicMapPlugin);
        app.update();
        let map_root = super::super::tests::map_root(&mut app);
        let selected = app.world().get::<MapSelection>(map_root).unwrap().0;
        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Detailed { origin: tile };
        press_top_left_tile(&mut app, PointerButton::Secondary);
        app.update();

        let root = app
            .world_mut()
            .query_filtered::<Entity, With<TerrainHelp>>()
            .single(app.world())?;
        let generated::Linger3005 {
            i00a: first,
            i00b: second,
            i00c: third,
            titl: title,
            item: caption,
            info,
            tile: left,
            til2: right,
            ..
        } = test_support::scene(app.world_mut());
        let color_tick = |app: &App| {
            app.world()
                .entity(third)
                .get_ref::<TextColor>()
                .unwrap()
                .last_changed()
        };
        let initial_tick = color_tick(&app);
        let text = |app: &App, entity| app.world().get::<Text>(entity).unwrap().0.clone();
        let position =
            |app: &App| ui::window::window_position(app.world().get::<Node>(root).unwrap());
        assert_eq!(position(&app), IVec2::new(66, 96));
        let dragged = IVec2::new(45, 50);
        set_window_position(&mut app.world_mut().get_mut::<Node>(root).unwrap(), dragged);
        assert!(text(&app, title).contains("North Shore"));
        let initial = text(&app, info);
        assert!(!initial.is_empty());
        assert_eq!(text(&app, caption), text(&app, first));
        assert_ne!(
            app.world().get::<ImageNode>(left).unwrap().image,
            app.world().get::<ImageNode>(right).unwrap().image
        );
        app.world_mut().trigger(Activate { entity: second });
        app.update();
        assert_eq!(text(&app, caption), text(&app, second));
        assert_ne!(text(&app, info), initial);
        assert_eq!(color_tick(&app), initial_tick);

        *app.world_mut().resource_mut::<StrategicView>() = StrategicView::Overview(default());
        app.world_mut().trigger(InspectTile(other));
        app.update();
        assert_eq!(app.world().get::<TerrainHelp>(root).unwrap().tile, other);
        assert_eq!(position(&app), dragged);
        assert_eq!(text(&app, title), zone_name);
        assert_eq!(text(&app, caption), text(&app, first));
        assert_eq!(
            app.world().get::<Visibility>(second),
            Some(&Visibility::Hidden)
        );
        assert_eq!(
            app.world().get::<ImageNode>(left).unwrap().image,
            app.world().get::<ImageNode>(right).unwrap().image
        );
        assert_eq!(
            app.world().get::<MapSelection>(map_root).unwrap().0,
            selected
        );

        app.world_mut().trigger(Activate { entity: second });
        app.update();
        assert_eq!(app.world().get::<SelectedTopic>(root).unwrap().0, 0);
        assert_eq!(text(&app, caption), text(&app, first));

        app.world_mut().trigger(InspectTile(special));
        app.update();
        let modal = app
            .world_mut()
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(app.world())?;
        let okay = test_support::scene::<generated::Mapview9465>(app.world_mut()).blank;
        app.world_mut().trigger(Activate { entity: okay });
        app.update();
        assert!(app.world().get_entity(modal).is_err());
        let close = app.world().get::<CaptionedWindowParts>(root).unwrap().close;
        app.world_mut().trigger(Activate { entity: close });
        app.update();
        assert!(app.world().get_entity(root).is_err());
        Ok(())
    }
}
