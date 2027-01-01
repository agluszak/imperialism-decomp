use super::toolbar::{UnitRowParts, bind_toolbars, sync_toolbars};
use super::{
    MapEdges, MapSelection, StrategicView, animate_civilian_work, animate_strategic_selection,
    armies_changed, bind_map_layers, bind_ocean_view, civilians_changed, on_strategic_map_click,
    project_map_layers, register_map_keys, register_map_modals, sync_strategic_selection,
};
use crate::AppState;
use crate::ui::game_shell::{bind_game_status_display, bind_management_control, bind_map_nav};
use crate::ui::hover_help::HoverHelpText;
use crate::ui::input::{ScreenAction, bind_screen_action, screen_accepts_input};
use crate::ui::linger::spawn_text_notice;
use crate::ui::session::TurnResponse;
use crate::ui::strategic_map::map_interaction::show_next_cycle;
use crate::ui::widgets::RetailPictureSwap;
use crate::ui::{RetailUiAssets, generated};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use bevy::window::PrimaryWindow;
use imperialism_formats::PictureId;
use imperialism_model::{
    CountryName, CountryStatus, DiplomacyState, FleetMembers, Fortification, Holdings, JoinsOrder,
    ManagementScreen, MapMgr, NationEntities, NavalAggression, Ocean, OverlayAnchor,
    TechnologyState, TownState, TurnState,
};
use imperialism_simulation::TurnAnswer;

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
                imperialism_simulation::remember_overlay_anchors,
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
                        resource_exists_and_changed::<TurnState>
                            .or_eager(resource_exists_and_changed::<MapMgr>)
                            .or_eager(resource_exists_and_changed::<TechnologyState>)
                            .or_eager(resource_exists_and_changed::<DiplomacyState>)
                            .or_eager(
                                any_match_filter::<
                                    Or<(
                                        Changed<Holdings>,
                                        Changed<Fortification>,
                                        Changed<TownState>,
                                        Changed<MapSelection>,
                                        Changed<FleetMembers>,
                                        Changed<JoinsOrder>,
                                        Changed<NavalAggression>,
                                    )>,
                                >,
                            )
                            .or_eager(armies_changed())
                            .or_eager(civilians_changed()),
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
                            resource_exists_and_changed::<StrategicView>
                                .or_eager(resource_exists_and_changed::<TurnState>)
                                .or_eager(resource_exists_and_changed::<MapMgr>)
                                .or_eager(resource_exists_and_changed::<Ocean>)
                                .or_eager(resource_exists_and_changed::<TechnologyState>)
                                .or_eager(armies_changed())
                                .or_eager(civilians_changed())
                                .or_eager(any_match_filter::<Changed<super::MapHover>>),
                        ),
                    animate_strategic_selection
                        .run_if(any_with_component::<super::units::StrategicSelectionAnimation>),
                    (animate_civilian_work, super::units::show_civilian_work)
                        .chain()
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
    map_state: Res<MapMgr>,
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
    view.scroll(edges, &map_state);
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

fn enter_strategic_map_view(world: &mut World) {
    let origin = world
        .resource::<StrategicView>()
        .detailed_origin(world.resource::<MapMgr>());
    let cycle = imperialism_simulation::enter_terrain_map(world);
    world
        .resource_mut::<StrategicView>()
        .set_if_neq(StrategicView::Detailed { origin });
    world
        .run_system_cached_with(show_next_cycle, cycle)
        .expect("the map is open");
}

fn bind_strategic_map(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Mapview2013), Added<generated::Mapview2013>>,
    mut assets: RetailUiAssets,
    turn: Res<TurnState>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    _statuses: Query<&CountryStatus>,
    names: Query<&CountryName>,
    anchors: Query<&OverlayAnchor>,
    unit_rows: UnitRowParts,
) {
    let (root, scene) = *scene;
    bind_map_nav(&mut commands, root, scene.flag, scene.quer, |i| {
        assets.get_string(0x2730, i)
    });
    bind_map_management_controls(&mut commands, &mut assets, scene, &turn);
    let end = scene.done;
    commands
        .entity(end)
        .insert(HoverHelpText(assets.get_string(0x2730, 0x11)))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, end, on_end_turn);
    commands.entity(scene.send).insert(Visibility::Hidden);
    bind_map_layers(&mut commands, scene.dlog, scene.tool, ZIndex(3));
    bind_ocean_view(
        &mut commands,
        &assets,
        scene.doog,
        &ocean,
        &nations,
        &names,
        &anchors,
    );
    for canvas in [scene.dlog, scene.doog] {
        commands
            .entity(canvas)
            .observe(on_strategic_map_click.run_if(screen_accepts_input()))
            .observe(super::map_click::select_map_tile.run_if(screen_accepts_input()));
    }
    bind_toolbars(&mut commands, root, scene, &mut assets, &unit_rows);
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    let zoom = scene.zmot;
    commands
        .entity(zoom)
        .insert(HoverHelpText(String::new()))
        .remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, zoom, on_ocean_toggle);
}

fn on_end_turn(_: On<ScreenAction>, turn: TurnResponse) {
    turn.answer(TurnAnswer::EndOrders);
}

fn on_ocean_toggle(
    press: On<ScreenAction>,
    mut commands: Commands,
    assets: Res<crate::RetailAssetsResource>,
    map_state: Res<MapMgr>,
    mut map: ResMut<StrategicView>,
) {
    if press.ctrl {
        let tag = map_state.scenario_tag.as_str();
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
    map.toggle_zoom(&map_state);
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
    scene: &generated::Mapview2013,
    turn: &TurnState,
) {
    use ManagementScreen::*;
    for (control, screen, visited, unvisited) in [
        (scene.dipl, Diplomacy, 0x24d9, 0x24e1),
        (scene.trad, Trade, 0x24db, 0x24e3),
        (scene.city, City, 0x24dd, 0x24e5),
        (scene.tran, Transport, 0x24df, 0x24e7),
        (scene.mmap, Technology, 0x419, 0x24d7),
    ] {
        let idle_id = PictureId::new(if turn.visited(screen) {
            visited
        } else {
            unvisited
        });
        bind_management_control(commands, control, screen, |i| assets.get_string(0x2730, i));
        commands
            .entity(control)
            .insert(RetailPictureSwap::consecutive(assets, idle_id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::OPTIONS;
    use crate::ui::{insert_game_session_world, test_support::beginning_of_game};
    use bevy::ecs::system::RunSystemOnce;
    use imperialism_model::{GameSnapshot, NationId, resume_retail_save_on_strategic_map};
    use imperialism_simulation::StartGame;
    use imperialism_simulation::answer;

    #[test]
    fn map_entry_skips_unavailable_civilians_and_centers_the_first_army() {
        use imperialism_model::*;
        use imperialism_simulation::*;
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        parts.civilian_units.clear();
        let nation = parts.turn.active_nation;
        let province = ProvinceId::all()
            .find(|&id| {
                parts.provinces[id].owner == Some(nation)
                    && parts.map.provinces[id].city_tile.is_some()
            })
            .unwrap();
        let id = MilitaryUnitId::from_serialized(parts.unit_ids.current() + 1);
        parts.military_units.insert(
            id,
            MilitaryUnitRecord {
                nation,
                unit_type: MilitaryUnitKind::Regulars,
                stationed_province: Some(province),
                order: MilitaryOrderRecord::at(MilitaryOrderCode::Latr, Some(province)),
                roster_id: 0,
                registered: true,
                name: String::new(),
                strength: 400,
                era: MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
        );
        let game = parts.with_loaded_stacks();
        let city = game.map.provinces[province].city_tile.unwrap();
        let origin = game.map.viewport_origin_centered_on(city);
        let mut world = World::new();
        insert_game_session_world(&mut world, game);
        let root = world.spawn(MapSelection::default()).id();
        world.run_system_once(enter_strategic_map_view).unwrap();
        assert_eq!(
            world.get::<MapSelection>(root).unwrap().0,
            StrategicSelection::Army(province)
        );
        let map = world.resource::<StrategicView>();
        assert_eq!(map.detailed_origin(world.resource()), origin);
        assert_eq!(
            world.access(
                |turn: Res<TurnState>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 units: StandingOrders| {
                    find_next_selectable_army_province(
                        turn.active_nation,
                        None,
                        &provinces,
                        &owners,
                        &nations,
                        &statuses,
                        &units,
                    )
                }
            ),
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
        let ticks = crate::ui::test_support::game_ticks(&mut world);

        world.run_system_once(scroll_strategic_map).unwrap();

        assert_ne!(*world.resource::<StrategicView>(), before);
        assert_eq!(crate::ui::test_support::game_ticks(&mut world), ticks);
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

        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        let mut parts = test_support::beginning_of_game_parts();
        parts.map.scenario_tag = "ATLANTIC".to_owned();
        insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();
        let world = app.world_mut();
        let generated::Mapview2013 {
            zmot: zoom,
            flag,
            quer: query,
            done: end,
            trad: trade,
            trea: treasury,
            ..
        } = test_support::scene(world);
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
        let title = test_support::scene::<generated::Linger2020>(world).titl;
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
        app.add_plugins(imperialism_simulation::SimulationPlugin);
        app.init_resource::<ButtonInput<KeyCode>>();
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
        let after = GameSnapshot::capture(app.world());
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        assert_eq!(GameSnapshot::capture(app.world()), after);
    }

    #[test]
    fn double_activation_cannot_skip_alerts_before_the_first_dialog_opens() {
        use crate::ui::{GamePreferences, test_support};
        use imperialism_model::{GameSnapshot, TurnStop};

        let mut parts = test_support::beginning_of_game_parts();
        parts.turn.economic_turn = 3;
        parts.turn.turn_flow_status_flags = 0;
        parts.diplomacy.last_diplomatic_effort_turn = 0;
        let mut expected = parts.with_loaded_stacks();
        resume_retail_save_on_strategic_map(&mut expected.turn);
        let mut app = App::new();
        app.add_plugins(imperialism_simulation::SimulationPlugin);
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
            .insert_state(AppState::StrategicMap)
            .init_resource::<GamePreferences>();
        crate::ui::insert_game_session_world(app.world_mut(), expected.clone());
        let end = end_turn_control(app.world_mut());
        app.update();
        let expected = &mut expected.start();
        assert!(matches!(
            answer(TurnAnswer::EndOrders, OPTIONS, expected).unwrap(),
            TurnStop::TurnAlerts(_)
        ));
        for _ in 0..2 {
            app.world_mut().trigger(Activate { entity: end });
        }
        app.update();
        assert!(GameSnapshot::capture(app.world()) == GameSnapshot::capture(expected));
        assert!(app.world().get_entity(end).is_ok());
        // The message queue takes over the guard after the transition.
        app.world_mut().trigger(Activate { entity: end });
        assert!(GameSnapshot::capture(app.world()) == GameSnapshot::capture(expected));
    }

    #[test]
    fn loaded_report_captions_survive_a_resave_and_expire_with_their_reports() {
        use crate::ui::{GamePreferences, test_support};
        use imperialism_model::{
            BattleReport, BattleReportCaption, BattleReportKind, BattleReportSide,
            BattleReportSideSlot, BattleReportSideTable, GameSnapshot, LandBattleOutcome,
            ProvinceId,
        };

        let mut parts = test_support::beginning_of_game_parts();
        parts.battle_reports.push(BattleReport {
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
        });
        let game = parts.with_loaded_stacks();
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
        assert_eq!(&loaded.game.battle_reports, &game.battle_reports);

        let mut app = App::new();
        app.add_plugins(imperialism_simulation::SimulationPlugin);
        app.init_resource::<ButtonInput<KeyCode>>();
        app.insert_resource(State::new(AppState::StrategicMap))
            .init_resource::<NextState<AppState>>()
            .init_resource::<GamePreferences>()
            .insert_resource(crate::ui::GameCatalog(game.data.clone()));
        app.world_mut()
            .run_system_cached_with(crate::ui::restore_game, loaded)
            .unwrap();
        let entity = end_turn_control(app.world_mut());
        app.world_mut().trigger(Activate { entity });
        app.world_mut().flush();
        assert!(GameSnapshot::capture(app.world()).battle_reports.is_empty());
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
