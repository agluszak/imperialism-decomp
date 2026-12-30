use super::toolbar::{UnitRowParts, bind_toolbars, sync_toolbars};
use super::{
    MapEdges, MapInteraction, MapSelection, StrategicView, animate_civilian_work,
    animate_strategic_selection, bind_map_layers, bind_ocean_view, on_strategic_map_click,
    project_map_layers, register_map_keys, register_map_modals, sync_strategic_selection,
    view_or_game_changed,
};
use crate::AppState;
use crate::ui::GameSession;
use crate::ui::RetailUiAssets;
use crate::ui::game_shell::{bind_game_status_display, bind_management_control, bind_map_nav};
use crate::ui::generated;
use crate::ui::hover_help::HoverHelpText;
use crate::ui::linger::spawn_text_notice;
use crate::ui::retail::RetailTree;
use crate::ui::session::screen_accepts_input;
use crate::ui::session::{ScreenAction, TurnResponse, bind_screen_action};
use crate::ui::widgets::RetailPictureSwap;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use bevy::window::PrimaryWindow;
use imperialism_core::{ManagementScreen, TurnState};
use imperialism_formats::{PictureId, fourcc};

pub(crate) struct StrategicMapPlugin;

impl Plugin for StrategicMapPlugin {
    fn build(&self, app: &mut App) {
        super::terrain_help::register(app);
        register_map_keys(app);
        register_map_modals(app);
        app.add_systems(
            OnEnter(AppState::StrategicMap),
            (
                spawn_strategic_map,
                enter_strategic_map_view,
                bind_strategic_map,
            )
                .chain(),
        )
        .add_systems(
            Update,
            (
                scroll_strategic_map.run_if(screen_accepts_input()),
                // Project the same camera in the terrain, labels and cursor.
                (
                    super::map_click::sync_strategic_map_cursor
                        .before(super::ocean_view::sync_ocean_view_frames)
                        .run_if(screen_accepts_input()),
                    project_map_layers(),
                    super::ocean_view::sync_ocean_view_frames.run_if(
                        resource_exists_and_changed::<StrategicView>
                            .or_eager(any_match_filter::<Added<MapSelection>>),
                    ),
                    sync_toolbars.run_if(
                        any_match_filter::<Changed<MapSelection>>
                            .or_eager(resource_exists_and_changed::<GameSession>),
                    ),
                ),
                // The hover projections consume the current cursor. Animations
                // see all unit spawns/removals from this frame's projection.
                (
                    (
                        sync_strategic_selection,
                        super::ocean_view::sync_ocean_canvas.run_if(
                            |map: Option<Res<StrategicView>>| {
                                map.is_some_and(|map| map.is_overview())
                            },
                        ),
                    )
                        .run_if(
                            view_or_game_changed
                                .or_eager(any_match_filter::<Changed<super::MapHover>>),
                        ),
                    animate_strategic_selection
                        .run_if(any_with_component::<super::units::StrategicSelectionAnimation>),
                    animate_civilian_work
                        .run_if(any_with_component::<super::units::CivilianWorkAnimation>),
                ),
            )
                .chain()
                .run_if(in_state(AppState::StrategicMap)),
        );
    }
}

fn scroll_strategic_map(
    time: Res<Time>,
    mut last_scroll_tick: Local<Option<u128>>,
    window: Single<&Window, With<PrimaryWindow>>,
    session: Res<GameSession>,
    mut map: ResMut<StrategicView>,
) {
    let Some(cursor) = window.cursor_position() else {
        return;
    };
    let edges = strategic_edge_scroll_mask(cursor, Vec2::new(window.width(), window.height()));
    if edges.is_empty() {
        return;
    }
    let tick16 = time.elapsed().as_millis() / 16;
    if last_scroll_tick.is_some_and(|last| last + 3 >= tick16) {
        return;
    }
    *last_scroll_tick = Some(tick16);
    let mut view = *map;
    view.scroll(&session.game, edges);
    map.set_if_neq(view);
}

fn strategic_edge_scroll_mask(position: Vec2, dialog_size: Vec2) -> MapEdges {
    const EDGE_PIXELS: f32 = 4.0;

    let x = position.x;
    let y = position.y;
    if x <= -200.0 || y <= -200.0 || x >= dialog_size.x + 200.0 || y >= dialog_size.y + 200.0 {
        return MapEdges::empty();
    }
    let mut edges = MapEdges::empty();
    if x <= EDGE_PIXELS {
        edges |= MapEdges::LEFT;
    } else if x >= dialog_size.x - EDGE_PIXELS {
        edges |= MapEdges::RIGHT;
    }
    if y <= EDGE_PIXELS {
        edges |= MapEdges::TOP;
    } else if y >= dialog_size.y - EDGE_PIXELS {
        edges |= MapEdges::BOTTOM;
    }
    edges
}

fn spawn_strategic_map(mut commands: Commands) {
    let root = commands.spawn_scene(generated::mapview_2013()).id();
    commands.entity(root).insert((
        MapSelection::default(),
        DespawnOnExit(AppState::StrategicMap),
    ));
}

fn enter_strategic_map_view(
    mut commands: Commands,
    mut session: ResMut<GameSession>,
    mut map: MapInteraction,
) {
    let origin = map.view.detailed_origin(&session.game);
    let result = session.game.enter_terrain_map();
    map.view.set_if_neq(StrategicView::Detailed { origin });
    map.show_selection(&session.game, &mut commands, result);
}

fn bind_strategic_map(
    mut commands: Commands,
    root: Single<Entity, Added<MapSelection>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    unit_rows: UnitRowParts,
) {
    bind_map_nav(&mut commands, *root, &tree, |i| {
        assets.get_string(0x2730, i)
    });
    bind_map_management_controls(
        &mut commands,
        &mut assets,
        *root,
        &tree,
        session.game.turn(),
    );
    let end = tree.find(*root, fourcc!("DONE"));
    commands
        .entity(end)
        .insert(HoverHelpText(assets.get_string(0x2730, 0x11)))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, end, on_end_turn);
    commands
        .entity(tree.find(*root, fourcc!("send")))
        .insert(Visibility::Hidden);
    let land = bind_map_layers(&mut commands, *root, &tree, ZIndex(3));
    let ocean = bind_ocean_view(&mut commands, &assets, *root, &tree, &session);
    for canvas in [land, ocean] {
        commands
            .entity(canvas)
            .observe(on_strategic_map_click.run_if(screen_accepts_input()))
            .observe(super::map_click::select_map_tile.run_if(screen_accepts_input()));
    }
    bind_toolbars(&mut commands, *root, &tree, &mut assets, &unit_rows);
    bind_game_status_display(&mut commands, &assets, *root, &tree);
    let zoom = tree.find(*root, fourcc!("ZmOt"));
    commands
        .entity(zoom)
        .insert(HoverHelpText(String::new()))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, zoom, on_ocean_toggle);
}

fn on_end_turn(
    _: On<ScreenAction>,
    turn: TurnResponse,
    preferences: Res<crate::ui::GamePreferences>,
) {
    turn.answer(|game| {
        game.set_turn_music_enabled(preferences.music_volume() != 0);
        game.finish_player_orders(preferences.turn_alerts_enabled())
    });
}

fn on_ocean_toggle(
    _: On<ScreenAction>,
    keys: Res<ButtonInput<KeyCode>>,
    mut commands: Commands,
    assets: Res<crate::RetailAssetsResource>,
    session: Res<GameSession>,
    mut map: ResMut<StrategicView>,
) {
    if keys.pressed(KeyCode::ControlLeft) || keys.pressed(KeyCode::ControlRight) {
        let tag = session.game.map().scenario_tag.as_str();
        let mut body = String::new();
        if !tag.is_empty() {
            body = assets.fill_brackets(&assets.get_string(0x273f, 1), &[tag]);
        }
        if let Some(version) = assets.assets().file_version() {
            if !body.is_empty() {
                body.push_str("\n\n");
            }
            body.push_str(&format_version(version));
        }
        if !body.is_empty() {
            spawn_text_notice(
                &mut commands,
                AppState::StrategicMap,
                Some("Imperialism"),
                body,
            );
        }
        return;
    }
    map.toggle_zoom(&session.game);
}

// TAssetMgr::FormatVersionStringFromVersionResource omits trailing zeros.
fn format_version([major, minor, build, revision]: [u16; 4]) -> String {
    match (build, revision) {
        (0, 0) => format!("(v. {major}.{minor})"),
        (_, 0) => format!("(v. {major}.{minor}.{build})"),
        _ => format!("(v. {major}.{minor}.{build}.{revision})"),
    }
}

fn bind_map_management_controls(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    root: Entity,
    tree: &RetailTree,
    turn: &TurnState,
) {
    use ManagementScreen::*;
    let toolbar = tree.find(root, fourcc!("tool"));
    for (tag, screen, visited, unvisited) in [
        (fourcc!("dipl"), Diplomacy, 0x24d9, 0x24e1),
        (fourcc!("trad"), Trade, 0x24db, 0x24e3),
        (fourcc!("city"), City, 0x24dd, 0x24e5),
        (fourcc!("tran"), Transport, 0x24df, 0x24e7),
        (fourcc!("mmap"), Technology, 0x419, 0x24d7),
    ] {
        let idle_id = PictureId::new(if turn.visited(screen) {
            visited
        } else {
            unvisited
        });
        let control = tree.find(toolbar, tag);
        bind_management_control(commands, control, screen, |i| assets.get_string(0x2730, i));
        commands
            .entity(control)
            .insert(RetailPictureSwap::consecutive(assets, idle_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{insert_game_session_world, test_support::beginning_of_game};
    use bevy::ecs::system::RunSystemOnce;
    use imperialism_core::NationId;

    #[test]
    fn map_entry_skips_unavailable_civilians_and_centers_the_first_army() {
        use imperialism_core::*;
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        parts.civilian_units.clear();
        let nation = parts.turn.active_nation;
        let province = ProvinceId::all()
            .find(|&id| {
                let city = &parts.map.provinces[id];
                city.owner() == Some(nation) && city.city_tile().is_some()
            })
            .unwrap();
        let id = MilitaryUnitId::from_serialized(parts.unit_ids.current() + 1);
        parts.military_units.insert(
            id,
            MilitaryUnitState::new(
                nation,
                MilitaryUnitKind::Regulars,
                Some(province),
                MilitaryOrder::at(MilitaryOrderCode::Latr, Some(province)),
                nation,
                0,
                true,
                String::new(),
                400,
                MilitaryEra::First,
                0,
                0,
            ),
        );
        let game = GameState::from_parts(parts);
        let city = game.map().provinces[province].city_tile().unwrap();
        let origin = game.map().viewport_origin_centered_on(city);
        let mut world = World::new();
        insert_game_session_world(&mut world, game);
        let root = world.spawn(MapSelection::default()).id();
        world.run_system_once(enter_strategic_map_view).unwrap();
        let map = world.resource::<StrategicView>();
        let game = &world.resource::<GameSession>().game;
        assert_eq!(
            world.get::<MapSelection>(root).unwrap().0,
            StrategicSelection::Army(province)
        );
        assert_eq!(map.detailed_origin(game), origin);
        assert_eq!(
            game.find_next_selectable_army_province(game.turn().active_nation, None),
            Some(province)
        );
    }

    #[test]
    fn edge_scroll_changes_the_camera_without_marking_gameplay_changed() {
        let mut world = World::new();
        insert_game_session_world(&mut world, beginning_of_game());
        world.init_resource::<Time>();
        let mut window = Window::default();
        window.set_cursor_position(Some(Vec2::new(window.width() - 1.0, 100.0)));
        world.spawn((window, PrimaryWindow));
        let before = *world.resource::<StrategicView>();
        world.clear_trackers();

        world.run_system_once(scroll_strategic_map).unwrap();

        assert_ne!(*world.resource::<StrategicView>(), before);
        assert!(!world.is_resource_changed::<GameSession>());
    }

    #[test]
    fn version_keeps_zero_components_before_the_last_nonzero_field() {
        assert_eq!(format_version([1, 0, 0, 0]), "(v. 1.0)");
        assert_eq!(format_version([1, 1, 2, 0]), "(v. 1.1.2)");
        assert_eq!(format_version([1, 1, 0, 5]), "(v. 1.1.0.5)");
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn control_zoom_reports_the_scenario_and_executable_version_without_changing_map_scale()
    -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, test_support};
        use bevy::ecs::system::RunSystemOnce;

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        parts.map.scenario_tag = "ATLANTIC".to_owned();
        insert_game_session_world(
            app.world_mut(),
            imperialism_core::GameState::from_parts(parts),
        );
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();
        let world = app.world_mut();
        let [zoom, flag, query, end, trade, treasury] = world
            .run_system_once(
                |tree: RetailTree, root: Single<Entity, With<MapSelection>>| {
                    [
                        fourcc!("ZmOt"),
                        fourcc!("Flag"),
                        fourcc!("quer"),
                        fourcc!("DONE"),
                        fourcc!("trad"),
                        fourcc!("trea"),
                    ]
                    .map(|tag| tree.find(*root, tag))
                },
            )
            .unwrap();
        let assets = world.resource::<crate::RetailAssetsResource>();
        for (entity, hint) in [
            (flag, 0),
            (query, 2),
            (end, 0x11),
            (trade, 0x13),
            (treasury, 9),
        ] {
            assert_eq!(
                world.get::<HoverHelpText>(entity).unwrap().0,
                assets.get_string(0x2730, hint)
            );
        }
        let scenario = assets.fill_brackets(&assets.get_string(0x273f, 1), &["ATLANTIC"]);
        let version = format_version(assets.assets().file_version().unwrap());
        let before = world.resource::<StrategicView>().is_overview();
        world
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(KeyCode::ControlLeft);
        world.trigger(Activate { entity: zoom });
        world.flush();
        assert_eq!(world.resource::<StrategicView>().is_overview(), before);
        let notice = world
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>()
            .single(world)?;
        let body = test_support::linger_body(world, notice);
        let title = world
            .run_system_once(move |tree: RetailTree| tree.find(notice, fourcc!("titl")))
            .unwrap();
        assert_eq!(world.get::<Text>(title).unwrap().0, "Imperialism");
        assert_eq!(
            world.get::<Text>(body).unwrap().0,
            format!("{scenario}\n\n{version}")
        );
        Ok(())
    }

    fn end_turn_control(world: &mut World) -> Entity {
        let entity = world
            .spawn((
                DespawnOnExit(AppState::StrategicMap),
                Visibility::Inherited,
                InheritedVisibility::VISIBLE,
            ))
            .id();
        bind_screen_action(&mut world.commands(), entity, on_end_turn);
        world.flush();
        entity
    }

    #[test]
    fn end_turn_only_accepts_one_activation_before_the_screen_changes() {
        let mut app = App::new();
        app.insert_resource(State::new(AppState::StrategicMap))
            .init_resource::<NextState<AppState>>()
            .init_resource::<crate::ui::GamePreferences>();
        crate::ui::insert_game_session_world(
            app.world_mut(),
            crate::ui::test_support::beginning_of_game(),
        );
        let entity = end_turn_control(app.world_mut());
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        assert!(matches!(
            app.world().resource::<NextState<AppState>>(),
            NextState::Pending(_)
        ));
        let after = app.world().resource::<GameSession>().game.clone();
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        assert_eq!(app.world().resource::<GameSession>().game, after);
    }

    #[test]
    fn double_activation_cannot_skip_alerts_before_the_first_dialog_opens() {
        use crate::ui::{GamePreferences, test_support};
        use imperialism_core::{GameState, TurnStop};

        let mut parts = test_support::beginning_of_game_parts();
        parts.turn.economic_turn = 3;
        parts.turn.turn_flow_status_flags = 0;
        parts.diplomacy.last_diplomatic_effort_turn = 0;
        let mut expected = GameState::from_parts(parts);
        expected.resume_retail_save_on_strategic_map();
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .insert_state(AppState::StrategicMap)
            .init_resource::<GamePreferences>();
        crate::ui::insert_game_session_world(app.world_mut(), expected.clone());
        let end = end_turn_control(app.world_mut());
        app.update();
        assert!(matches!(
            expected.finish_player_orders(true),
            TurnStop::TurnAlerts(_)
        ));
        for _ in 0..2 {
            app.world_mut().trigger(Activate { entity: end });
        }
        app.update();
        assert!(app.world().resource::<GameSession>().game == expected);
        assert!(app.world().get_entity(end).is_ok());
        // The message queue takes over the guard after the transition.
        app.world_mut().trigger(Activate { entity: end });
        assert!(app.world().resource::<GameSession>().game == expected);
    }

    #[test]
    fn loaded_report_captions_survive_a_resave_and_expire_with_their_reports() {
        use crate::ui::{GamePreferences, test_support};
        use imperialism_core::{
            BattleReport, BattleReportCaption, BattleReportKind, BattleReportSide,
            BattleReportSideSlot, BattleReportSideTable, GameState, LandBattleOutcome, ProvinceId,
        };

        let mut parts = test_support::beginning_of_game_parts();
        parts.battle_reports = vec![BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::Land(ProvinceId::new(21), LandBattleOutcome::Fought),
            sides: BattleReportSideTable::from_array([0, 1].map(|id| BattleReportSide {
                nation: NationId::new(id),
                children: vec![],
                task_force_order: None,
                caption: Some(BattleReportCaption {
                    name: if id == 0 { "Old left" } else { "Old right" }.into(),
                    overlay: "Imported".into(),
                }),
            })),
        }];
        let game = GameState::from_parts(parts);
        let bytes = imperialism_formats::write_game_state(
            &game,
            test_support::beginning_map_view_origin(),
            &default(),
            &default(),
            default(),
            "Battle",
            imperialism_formats::SaveSlot::Autosave,
        );
        let loaded =
            imperialism_formats::load_game_from_bytes(&bytes, test_support::beginning_context())
                .unwrap();
        assert_eq!(loaded.game.battle_reports(), game.battle_reports());

        let mut app = App::new();
        app.insert_resource(State::new(AppState::StrategicMap))
            .init_resource::<NextState<AppState>>()
            .init_resource::<GamePreferences>()
            .insert_resource(crate::ui::GameCatalog(game.game_data().clone()));
        crate::ui::restore_game(app.world_mut(), loaded);
        let entity = end_turn_control(app.world_mut());
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        assert!(
            app.world()
                .resource::<GameSession>()
                .game
                .battle_reports()
                .is_empty()
        );
    }

    #[test]
    fn strategic_scroll_uses_retail_dialog_edges_not_map_child_edges() {
        let dialog = Vec2::new(640.0, 480.0);
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(5.0, 5.0), dialog),
            MapEdges::empty()
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(4.0, 240.0), dialog),
            MapEdges::LEFT
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(636.0, 240.0), dialog),
            MapEdges::RIGHT
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(320.0, 4.0), dialog),
            MapEdges::TOP
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(320.0, 476.0), dialog),
            MapEdges::BOTTOM
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(-199.0, -199.0), dialog),
            MapEdges::TOP | MapEdges::LEFT
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(-200.0, 240.0), dialog),
            MapEdges::empty()
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(840.0, 240.0), dialog),
            MapEdges::empty()
        );

        // The map child ends at x=517 beneath the right toolbar. Retail tests
        // the enclosing 640-pixel dialog, so toolbar hover is not an edge.
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(520.0, 120.0), dialog),
            MapEdges::empty()
        );
        assert_eq!(
            strategic_edge_scroll_mask(Vec2::new(620.0, 120.0), dialog),
            MapEdges::empty()
        );
    }
}
