//! TTerrainHelpPicture and the separate MapView 9465 inspection dialog.

use super::map_interaction::{StrategicMapSession, StrategicView};
use super::terrain::{frame_for_offset, unadorned_terrain_offset};
use super::{StrategicTerrainArt, compose_strategic_tile};
use crate::AppState;
use crate::media::RetailAudioAssets;
use crate::ui::retail::palette::view_mgr_color;
use crate::ui::retail::raster::IndexedRasterExt;
use crate::ui::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use crate::ui::session::screen_control_accepts_input;
use crate::ui::window::{
    CaptionedWindowParts, bind_captioned_close, bind_modal_keys, dismiss_on_activate,
    set_window_position, spawn_modal_window,
};
use crate::ui::{GameSession, generated};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::{Activate, Button};
use imperialism_core::*;
use imperialism_formats::{FourCc, RetailTextStylePreset, SoundId, fourcc};

const TOPIC_TAGS: [FourCc; 12] = [
    fourcc!("i00a"),
    fourcc!("i00b"),
    fourcc!("i00c"),
    fourcc!("i00d"),
    fourcc!("i00e"),
    fourcc!("i00f"),
    fourcc!("i00g"),
    fourcc!("i00h"),
    fourcc!("i00i"),
    fourcc!("i00j"),
    fourcc!("i00k"),
    fourcc!("i00l"),
];

#[derive(Event)]
pub(super) struct InspectTile(pub TileId);

#[derive(Component)]
struct TerrainInfo;

#[derive(Component)]
struct TerrainHelp {
    tile: TileId,
    topics: Vec<u16>,
}

#[derive(Component)]
struct TerrainHelpView {
    topics: [Entity; TOPIC_TAGS.len()],
    title: Entity,
    caption: Entity,
    info: Entity,
    left: Entity,
    right: Entity,
    selected: usize,
}

pub(super) fn register(app: &mut App) {
    app.add_observer(inspect_tile).add_systems(
        Update,
        (
            bind_info,
            (bind_terrain, render_terrain, highlight_topic).chain(),
        )
            .run_if(in_state(AppState::StrategicMap)),
    );
}

/// TViewMgr::HandleGlobalMapNationContextSelection / THelpMgr::OpenTerrainHelpWindow.
/// Reuse the movable window (and its position) on every subsequent inspection.
fn inspect_tile(
    event: On<InspectTile>,
    mut commands: Commands,
    session: Res<GameSession>,
    windows: Query<Entity, With<TerrainHelp>>,
) {
    let tile = event.0;
    let game = &session.game;
    if game.map().pending_river_mouth_tile == Some(tile) {
        spawn_modal_window(
            &mut commands,
            generated::mapview_9465(),
            TerrainInfo,
            AppState::StrategicMap,
        );
        return;
    }
    let civilians = game
        .civilian_units()
        .filter_map(|(_, unit)| (unit.location().tile() == Some(tile)).then_some(unit.unit_type()));
    let topics = terrain_topics(game.map()[tile], civilians);
    let root = windows.single().unwrap_or_else(|_| {
        commands
            .spawn_scene(generated::linger_3005())
            .insert(DespawnOnExit(AppState::StrategicMap))
            .id()
    });
    commands.entity(root).insert(TerrainHelp { tile, topics });
}

fn bind_info(root: Single<Entity, Added<TerrainInfo>>, tree: RetailTree, mut commands: Commands) {
    let okay = tree.find(*root, fourcc!("    "));
    bind_modal_keys(&mut commands, *root, Some(okay), Some(okay));
    dismiss_on_activate(&mut commands, okay, *root);
}

/// TTerrainHelpPicture::BuildMapTileActionContextMenu (0x00504e90).
/// The label and description string lists share one-based indices. Preserve
/// duplicate topics, but show only one entry per civilian profession.
fn terrain_topics(
    tile: TileState,
    civilians: impl IntoIterator<Item = CivilianUnitKind>,
) -> Vec<u16> {
    let mut ids = Vec::with_capacity(TOPIC_TAGS.len());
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
    ids.truncate(TOPIC_TAGS.len());
    ids
}

fn location_title(game: &GameState, tile: TileId, assets: &crate::RetailAssetsResource) -> String {
    let record = game.map()[tile];
    if record.terrain == TerrainKind::Water {
        return game
            .zone_for_sea_tile(tile)
            .map(|id| {
                game.ocean().zones[usize::from(id.get())]
                    .zone()
                    .display_name
                    .clone()
            })
            .unwrap_or_default();
    }
    let Some(province) = record.province else {
        return String::new();
    };
    let province = &game.map().provinces[province];
    let Some(owner) = province.owner() else {
        return province.name.clone();
    };
    let template = if MajorNationId::from_nation(owner).is_some() {
        0x1d
    } else {
        0x1e
    };
    let mut title = assets.fill_brackets(
        &assets.get_string(0x2755, template),
        &[
            &province.name,
            game.nations().display_name(owner).unwrap_or_default(),
        ],
    );
    if let Some(former) = province.former_owner()
        && former != owner
        && let Some(name) = game.nations().display_name(former)
    {
        title.push('\n');
        title.push_str(&assets.fill_brackets(&assets.get_string(0x2755, 0x1f), &[name]));
    }
    title
}

fn bind_terrain(
    window: Single<(Entity, &CaptionedWindowParts, &mut Node), Added<TerrainHelp>>,
    tree: RetailTree,
    assets: RetailTextAssets,
    mut commands: Commands,
) {
    let (root, parts, mut node) = window.into_inner();
    // TViewMgr::GetTopLeftFor centers on the map area at (5, 22).
    if let (Val::Px(width), Val::Px(height)) = (node.width, node.height) {
        let origin = IVec2::new(5, 22);
        let area = IVec2::new(super::VIEWPORT_WIDTH as i32, super::VIEWPORT_HEIGHT as i32);
        let size = IVec2::new(width as i32, height as i32);
        set_window_position(&mut node, origin + (area - size) / 2);
    }
    bind_captioned_close(&mut commands, parts, root);
    let view = tree.view(root);
    let topics = TOPIC_TAGS.map(|tag| view.find(tag));
    for (index, entity) in topics.into_iter().enumerate() {
        let justify = if index > 6 { -1 } else { -2 };
        let (font, layout, height, underline) =
            assets.text_style(RetailTextStylePreset::explicit(3, 4, 12, justify));
        let mut button = commands.entity(entity);
        button.insert((Button, Pickable::default(), font, layout, height));
        if underline {
            button.insert(Underline);
        }
        let select = move |_: On<Activate>,
                           mut windows: Query<&mut TerrainHelpView>,
                           mut audio: RetailAudioAssets,
                           mut commands: Commands| {
            if let Ok(mut view) = windows.get_mut(root) {
                if view.selected != index {
                    view.selected = index;
                }
                audio.play(&mut commands, SoundId::new(0x1b58));
            }
        };
        button.observe(select.run_if(screen_control_accepts_input(entity)));
    }
    let [title, caption, info] = [
        (fourcc!("titl"), 1, 1),
        (fourcc!("item"), 1, 1),
        (fourcc!("info"), 3, 0),
    ]
    .map(|(tag, family, justify)| {
        let (font, layout, height, _) =
            assets.text_style(RetailTextStylePreset::explicit(family, 0, 12, justify));
        commands
            .entity(view.find(tag))
            .insert((
                Text::default(),
                font,
                layout,
                height,
                TextColor(Color::BLACK),
                Pickable::IGNORE,
            ))
            .id()
    });
    commands.entity(root).insert(TerrainHelpView {
        topics,
        title,
        caption,
        info,
        left: view.find(fourcc!("tile")),
        right: view.find(fourcc!("til2")),
        selected: 0,
    });
}

fn render_terrain(
    window: Single<(&TerrainHelp, &mut TerrainHelpView), Changed<TerrainHelp>>,
    art: Res<StrategicTerrainArt>,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    mut assets: RetailUiAssets,
    mut commands: Commands,
) {
    let (help, mut view) = window.into_inner();
    let game = &session.game;
    // A new tile always refreshes the description, even if topic zero was selected.
    view.selected = 0;
    for (index, entity) in view.topics.into_iter().enumerate() {
        let mut button = commands.entity(entity);
        match help.topics.get(index) {
            None | Some(0) => {
                button.insert((Visibility::Hidden, InteractionDisabled));
            }
            Some(&id) => {
                button
                    .insert((
                        Visibility::Inherited,
                        Text::new(assets.ui_string(0x2755, id)),
                    ))
                    .remove::<InteractionDisabled>();
            }
        }
    }
    commands
        .entity(view.title)
        .insert(Text::new(location_title(game, help.tile, &assets)));

    // TLonelyTileView::Draw (0x00505b60). Only the first preview in
    // detailed mode uses the composed map tile instead of the raw sprite.
    let sprites = art.sprites();
    let bare = &sprites.terrain[frame_for_offset(unadorned_terrain_offset(game.map()[help.tile]))];
    let image = bare.to_image(assets.default_dib_palette());
    let right = assets.add_image(image);
    let left = match map.view {
        StrategicView::Overview(_) => right.clone(),
        StrategicView::Detailed { origin } => {
            let picture =
                compose_strategic_tile(game, origin, help.tile, map.selection.civilian(), sprites);
            let image = picture.to_image(assets.default_dib_palette());
            assets.add_image(image)
        }
    };
    commands.entity(view.left).insert(ImageNode::new(left));
    commands.entity(view.right).insert(ImageNode::new(right));
}

fn highlight_topic(
    window: Single<(&TerrainHelp, &TerrainHelpView), Changed<TerrainHelpView>>,
    assets: Res<crate::RetailAssetsResource>,
    mut colors: Query<&mut TextColor>,
    mut texts: Query<&mut Text>,
) {
    let (help, view) = window.into_inner();
    let id = help.topics[view.selected];
    for (index, entity) in view.topics.into_iter().enumerate() {
        let color = view_mgr_color(if index == view.selected {
            0x2b69
        } else {
            0x2b6d
        });
        colors
            .get_mut(entity)
            .expect("bound topic")
            .set_if_neq(TextColor(assets.palette_color(color)));
    }
    for (entity, group) in [(view.caption, 0x2755), (view.info, 0x2756)] {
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
    use bevy::ecs::system::RunSystemOnce;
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
            .find(|&id| parts.map.provinces[id].owner().is_some())
            .unwrap();
        parts.map.provinces[province].name = "North Shore".into();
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
        ui::insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(ui::StrategicMapPlugin);
        app.update();
        let selected = app.world().resource::<StrategicMapSession>().selection;
        app.world_mut().resource_mut::<StrategicMapSession>().view =
            StrategicView::Detailed { origin: tile };
        press_top_left_tile(&mut app, PointerButton::Secondary);
        app.update();

        let root = app
            .world_mut()
            .query_filtered::<Entity, With<TerrainHelp>>()
            .single(app.world())?;
        let [first, second, third, title, caption, info, left, right] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [
                    TOPIC_TAGS[0],
                    TOPIC_TAGS[1],
                    TOPIC_TAGS[2],
                    fourcc!("titl"),
                    fourcc!("item"),
                    fourcc!("info"),
                    fourcc!("tile"),
                    fourcc!("til2"),
                ]
                .map(|tag| tree.find(root, tag))
            })
            .unwrap();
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

        app.world_mut().resource_mut::<StrategicMapSession>().view =
            StrategicView::Overview(default());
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
            app.world().resource::<StrategicMapSession>().selection,
            selected
        );

        app.world_mut().trigger(Activate { entity: second });
        app.update();
        assert_eq!(
            app.world().get::<TerrainHelpView>(root).unwrap().selected,
            0
        );
        assert_eq!(text(&app, caption), text(&app, first));

        app.world_mut().trigger(InspectTile(special));
        app.update();
        let modal = app
            .world_mut()
            .query_filtered::<Entity, With<TerrainInfo>>()
            .single(app.world())?;
        let okay = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| tree.find(modal, fourcc!("    ")))
            .unwrap();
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
