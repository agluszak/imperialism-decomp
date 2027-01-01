use crate::ui::{self, generated, test_support, window::ModalWindow};
use bevy::ecs::system::RunSystemOnce;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_model::{
    CivilianUnitKind, GameSnapshot, MajorNationId, ManagementScreen, MinorNationId, NationEntities,
    PhaseCode, ResourceKind, ShipType, TileId, TurnContinuation, TurnStartEvent, TurnState,
};
use imperialism_simulation::StartGame;
use imperialism_simulation::{advance_turn, pending_land_sales};
use indexmap::IndexMap;

use super::*;
use imperialism_model::{CountryName, NationRecords};
use imperialism_simulation::{NationAccess, WorldAccess};

fn entry(unit: ProducedUnit, count: i16) -> TurnSummary {
    TurnSummary {
        turn_tick: 4,
        count,
        unit,
    }
}

fn lookup(group: u16, offset: u16) -> String {
    match (group, offset) {
        (0x2749, 9) => "New units",
        (0x2716, 3) => "Frigate",
        (0x271a, 1) => "Traders",
        (0x2718, 3) => "Forester",
        (0x2748, 3) => "Foresters",
        (0x2717, 1) => "Skirmishers",
        (0x2747, 0) => "regiment of [1:Hussars]",
        (0x2747, 1) => "regiments of [1:Hussars]",
        (0x2744, 0) => "General",
        (0x2744, 2) => "Admiral",
        (0x2739, 1) => "Merchant capacity [1:]",
        _ => panic!("unexpected string {group:x}, offset {offset}"),
    }
    .into()
}

#[test]
fn report_filters_history_without_reordering_and_uses_total_capacity() {
    let history = [
        entry(ProducedUnit::Merchant(ShipType::Trader), 2),
        TurnSummary {
            turn_tick: 3,
            ..entry(ProducedUnit::Admiral, 1)
        },
        entry(ProducedUnit::Warship(ShipType::Frigate), 1),
        entry(ProducedUnit::CivilianRecruit(CivilianUnitKind::Forester), 3),
        entry(
            ProducedUnit::MilitaryRecruit(MilitaryUnitKind::Skirmishers),
            2,
        ),
        TurnSummary {
            turn_tick: 5,
            ..entry(ProducedUnit::Admiral, 1)
        },
    ];
    assert_eq!(
        production_report(&history, 4, 12, &Default::default(), lookup).as_deref(),
        Some(
            "New units\n      2 Traders\n      1 Frigate\n      3 Foresters\n      2 regiments of Skirmishers\n\nMerchant capacity 12"
        )
    );
}

#[test]
fn generals_and_admirals_have_their_own_titles() {
    let history = [
        entry(ProducedUnit::Admiral, 1),
        entry(
            ProducedUnit::MilitaryRecruit(MilitaryUnitKind::GeneralEra2),
            1,
        ),
        entry(
            ProducedUnit::MilitaryRecruit(MilitaryUnitKind::Skirmishers),
            1,
        ),
        entry(ProducedUnit::CivilianRecruit(CivilianUnitKind::Forester), 1),
    ];
    assert_eq!(
        production_report(&history, 4, 8, &Default::default(), lookup).as_deref(),
        Some(
            "New units\n      1 Admiral\n      1 General\n      1 regiment of Skirmishers\n      1 Forester"
        )
    );
}

#[test]
fn no_previous_turn_orders_produce_no_message() {
    assert_eq!(
        production_report(
            &[entry(ProducedUnit::Admiral, 1)],
            3,
            0,
            &Default::default(),
            lookup
        ),
        None
    );
    assert_eq!(
        production_report(&[], 3, 0, &Default::default(), lookup),
        None
    );
}

fn news_parts(tick: i32) -> (GameSnapshot, MajorNationId) {
    turn_parts(
        tick,
        PhaseCode::RETURN_TO_MAP,
        TurnContinuation::Newspaper { advice: Vec::new() },
    )
}

fn turn_parts(
    tick: i32,
    phase: PhaseCode,
    continuation: TurnContinuation,
) -> (GameSnapshot, MajorNationId) {
    let mut parts = test_support::beginning_of_game_parts();
    let turn = parts.turn;
    parts.turn = TurnState::new(
        turn.scenario_map,
        tick,
        turn.diplomacy_year_term_raw,
        turn.selected_asset_set,
        phase,
        turn.turn_flow_status_flags,
        turn.phase_state_by_decade,
        turn.difficulty,
        turn.active_nation,
    );
    parts.continuation = continuation;
    let nation = MajorNationId::from_nation(turn.active_nation).unwrap();
    (parts, nation)
}

fn notice(app: &mut App) -> generated::Linger2020 {
    test_support::scene(app.world_mut())
}

fn title_text(app: &mut App) -> String {
    let title = notice(app).titl;
    app.world().get::<Text>(title).unwrap().0.clone()
}

fn body_text(app: &mut App) -> String {
    let info = notice(app).info;
    let world = app.world();
    assert!(world.get::<bevy::ui_widgets::ScrollArea>(info).is_some());
    let body = world.get::<Children>(info).unwrap()[0];
    world.get::<Text>(body).unwrap().0.clone()
}

fn activate(app: &mut App, entity: Entity) {
    app.world_mut().trigger(Activate { entity });
    app.update();
}

fn dismiss(app: &mut App) {
    let okay = notice(app).okay;
    activate(app, okay);
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn forced_sale_reports_are_dismissed_in_order_before_the_deal_book() -> anyhow::Result<()> {
    let notices = VecDeque::from([
        DebtNotice::ForcedSale,
        DebtNotice::Sale {
            proceeds: 1_234,
            sold: vec![(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)],
        },
    ]);
    let (parts, _) = turn_parts(
        4,
        PhaseCode::DEAL_BOOK,
        TurnContinuation::DebtNotices(notices),
    );
    let mut app = test_support::retail_app(AppState::DebtNotice)?;
    let assets = app.world().resource::<RetailAssetsResource>().clone();
    ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    app.add_plugins(TurnMessagesPlugin);
    app.update();

    assert_eq!(body_text(&mut app), assets.get_string(0x274b, 1));
    assert!(title_text(&mut app).contains(&assets.get_string(0x2749, 2)));
    dismiss(&mut app);
    assert_eq!(
        body_text(&mut app),
        format!(
            "{}$1,234: \n3 {}, 1 {}",
            assets.get_string(0x274b, 0),
            assets.string(ResourceKind::Hardware.name_string()),
            assets.string(ResourceKind::Furniture.name_string()),
        )
    );
    let cancel = notice(&mut app).cncl;
    assert_eq!(
        app.world().get::<Visibility>(cancel),
        Some(&Visibility::Hidden)
    );
    assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
    dismiss(&mut app);
    assert_eq!(
        *app.world().resource::<State<AppState>>().get(),
        AppState::DealBook
    );
    assert!(app.world_mut().run_system_once(no_modal).unwrap());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn land_sales_cross_the_newspaper_boundary_once_and_center_each_tile() -> anyhow::Result<()> {
    let (mut parts, player) = news_parts(4);
    let buyer = MajorNationId::all()
        .find(|&id| id != player)
        .unwrap()
        .nation();
    let buyer_name = parts.nations.common(buyer).unwrap().display_name.0.clone();
    let sales = [3487, 991].map(|tile| LandSale {
        tile: TileId::new(tile),
        nation: buyer,
    });
    for sale in sales {
        parts.pending.nations[player]
            .turn_start_events
            .push(TurnStartEvent::land_sale(sale));
    }
    let mut app = test_support::retail_app(AppState::Newspaper)?;
    ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    app.add_plugins((ui::NewspaperPlugin, TurnMessagesPlugin));
    app.update();
    let end = test_support::scene::<generated::Flagview8451>(app.world_mut()).end;
    activate(&mut app, end);
    for sale in sales {
        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::StrategicMap
        );
        let session = GameSnapshot::capture(app.world());
        assert_eq!(
            app.world_mut().access(
                |turn: Res<TurnState>,
                 pending: Res<PendingWorkState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    pending_land_sales(&turn, &nations, &statuses, &pending).count()
                }
            ),
            0
        );
        let map = app.world().resource::<StrategicView>();
        assert_eq!(
            map.detailed_origin(&session.map),
            session.map.viewport_origin_centered_on(sale.tile)
        );
        assert!(body_text(&mut app).contains(&buyer_name));
        dismiss(&mut app);
    }
    assert!(app.world_mut().run_system_once(no_modal).unwrap());
    Ok(())
}

/// A game where one rival's transport capacity earns city advice on the turn.
fn outpaced_transport(economic_turn: i32) -> (GameSnapshot, String) {
    let mut parts = test_support::beginning_of_game_parts();
    parts.turn.economic_turn = economic_turn;
    let player = parts.turn.active_nation;
    let rival = MajorNationId::all()
        .find(|id| id.nation() != player)
        .unwrap();
    let name = parts
        .nations
        .common(rival.nation())
        .unwrap()
        .display_name
        .0
        .clone();
    let majors: IndexMap<_, _> = MajorNationId::all()
        .map(|id| {
            let mut power = parts.nations.major(id).clone();
            power.economy.capacities.transport = if id == rival { 11 } else { 5 };
            (id, power)
        })
        .collect();
    let minors: IndexMap<_, _> = MinorNationId::all()
        .filter_map(|id| parts.nations.minor(id).cloned().map(|power| (id, power)))
        .collect();
    parts.nations = NationRecords::new(majors, minors);
    (parts.with_loaded_stacks(), name)
}

#[test]
fn a_later_game_waits_for_the_last_turn_with_city_advice() {
    let mut world = World::new();
    world.init_resource::<LastCityAdvice>();
    let mut advised = |turn| {
        ui::insert_game_session_world(&mut world, outpaced_transport(turn).0);
        world.run_system_once(queue_city_advice).unwrap();
        let mut queues = world.query_filtered::<Entity, With<PendingTurnMessages>>();
        let queue = queues.iter(&world).next();
        queue.is_some_and(|queue| world.despawn(queue))
    };
    assert_eq!(
        [20, 10, 20, 30].map(&mut advised),
        [true, false, false, true]
    );
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn city_visits_show_the_named_rival_once_per_turn() -> anyhow::Result<()> {
    let (game, name) = outpaced_transport(10);
    let mut app = test_support::retail_app(AppState::City)?;
    ui::insert_game_session_world(app.world_mut(), game);
    app.add_plugins((ui::GameShellPlugin, TurnMessagesPlugin));
    app.update();
    assert!(
        GameSnapshot::capture(app.world())
            .turn
            .visited(ManagementScreen::City)
    );
    assert!(body_text(&mut app).contains(&name));
    let title = title_text(&mut app);
    assert!(
        title.ends_with(
            &app.world()
                .resource::<RetailAssetsResource>()
                .get_string(0x2753, 0)
        )
    );
    dismiss(&mut app);
    for screen in [AppState::Trade, AppState::City] {
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(screen);
        app.update();
    }
    assert!(
        GameSnapshot::capture(app.world())
            .turn
            .visited(ManagementScreen::Trade)
    );
    assert!(app.world_mut().run_system_once(no_modal).unwrap());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn production_waits_for_earlier_modal_and_award_then_dismisses_once() -> anyhow::Result<()> {
    let (mut parts, nation) = news_parts(5);
    parts
        .news
        .rewards
        .push(imperialism_model::TurnReward::RailyardExpansion);
    parts.pending.nations[nation]
        .turn_summary
        .push(entry(ProducedUnit::Merchant(ShipType::Trader), 2));
    let game = parts.with_loaded_stacks();

    let mut app = test_support::retail_app(AppState::Newspaper)?;
    ui::insert_game_session_world(app.world_mut(), game.clone());
    app.add_plugins((ui::NewspaperPlugin, ui::TurnMessagesPlugin));
    let earlier = app.world_mut().spawn(ModalWindow).id();
    app.update();
    let mut modals = app
        .world_mut()
        .query_filtered::<Entity, With<ModalWindow>>();
    assert_eq!(modals.single(app.world())?, earlier);
    app.world_mut().despawn(earlier);
    app.update();
    assert_eq!(modals.iter(app.world()).count(), 1);
    let generated::Minister9480 {
        rewa: award,
        okay: accept,
        ..
    } = test_support::scene(app.world_mut());
    assert!(app.world().get::<ImageNode>(award).is_some());
    app.world_mut().trigger(Activate { entity: accept });
    app.update();
    assert_eq!(modals.iter(app.world()).count(), 1);
    assert!(app.world().get_entity(award).is_err());
    let body = body_text(&mut app);
    let assets = app.world().resource::<RetailAssetsResource>();
    assert!(body.contains(&format!("2 {}", assets.get_string(0x271a, 1))));
    let cancel = notice(&mut app).cncl;
    let okay = notice(&mut app).okay;
    assert_eq!(
        app.world().get::<Visibility>(cancel),
        Some(&Visibility::Hidden)
    );
    assert!(app.world().get::<InteractionDisabled>(cancel).is_some());
    assert!(app.world().get::<InteractionDisabled>(okay).is_none());
    app.world_mut().trigger(Activate { entity: okay });
    app.update();
    assert_eq!(modals.iter(app.world()).count(), 0);
    assert_eq!(GameSnapshot::capture(app.world()), game);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn cycling_a_finished_engineer_waits_for_the_map_and_shows_the_third_rail_tip_once()
-> anyhow::Result<()> {
    use imperialism_model::{
        CivilianLocation, CivilianUnitId, CivilianUnitRecord, CivilianWorkOrder, RailSegment,
    };
    let mut parts = test_support::beginning_of_game_parts();
    parts.turn.difficulty = Difficulty::Introductory;
    let active = parts.turn.active_nation;
    let id = CivilianUnitId::from_serialized(9999);
    let source = TileId::new(3487);
    let target = TileId::new(3488);
    let segment = RailSegment::between(parts.map.topology, source, target).unwrap();
    parts.civilian_units.clear();
    parts.civilian_units.insert(
        id,
        CivilianUnitRecord {
            order: CivilianWorkOrder::LayRail { segment, turns: 1 },
            ..CivilianUnitRecord::idle(
                active,
                CivilianUnitKind::Engineer,
                CivilianLocation::OnMap(target),
            )
        },
    );
    let game = &mut parts.with_loaded_stacks().start();
    game.resource_mut::<TurnState>().phase = PhaseCode::CIVILIANS;
    advance_turn(test_support::OPTIONS, game);
    use crate::ui::strategic_map::MapSelection;

    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    ui::insert_game_session_world(app.world_mut(), GameSnapshot::capture(game));
    app.insert_resource(StrategicView::Detailed { origin: source })
        .add_plugins(TurnMessagesPlugin);
    app.world_mut().spawn(MapSelection::default());
    app.world_mut()
        .run_system_once(|world: &mut World| {
            let cycle = imperialism_simulation::enter_terrain_map(world);
            world
                .run_system_cached_with(crate::ui::strategic_map::show_next_cycle, cycle)
                .unwrap();
            assert_eq!(imperialism_simulation::enter_terrain_map(world).1, None);
        })
        .unwrap();
    let mut history = app.world_mut().resource_mut::<Briefings>();
    assert!(
        !history
            .0
            .record_civilian_completion(CivilianCompletion::Rail)
    );
    assert!(
        !history
            .0
            .record_civilian_completion(CivilianCompletion::Rail)
    );
    let earlier = app.world_mut().spawn(ModalWindow).id();
    app.update();
    assert_eq!(
        app.world_mut()
            .query::<&PendingTurnMessages>()
            .single(app.world())
            .unwrap()
            .notices
            .len(),
        1
    );
    app.world_mut().despawn(earlier);
    app.update();
    let assets = app.world().resource::<RetailAssetsResource>();
    let title = assets.get_string(0x2753, 0x2e);
    let body = assets.get_string(0x2753, 0x2f);
    assert!(title_text(&mut app).ends_with(&title));
    assert_eq!(body_text(&mut app), body);
    dismiss(&mut app);
    queue_completion(&mut app.world_mut().commands(), CivilianCompletion::Rail);
    app.update();
    assert!(
        app.world_mut()
            .query::<&PendingTurnMessages>()
            .single(app.world())?
            .is_empty()
    );
    assert!(app.world_mut().run_system_once(no_modal).unwrap());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn higher_difficulties_consume_completions_without_advancing_advice() -> anyhow::Result<()> {
    let mut parts = test_support::beginning_of_game_parts();
    parts.turn.difficulty = Difficulty::Easy;
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    app.add_plugins(TurnMessagesPlugin);
    queue_completion(&mut app.world_mut().commands(), CivilianCompletion::Port);
    app.update();
    assert!(
        app.world_mut()
            .query::<&PendingTurnMessages>()
            .single(app.world())?
            .is_empty()
    );
    assert_eq!(
        app.world().resource::<Briefings>().0,
        Briefings::default().0
    );
    assert!(app.world_mut().run_system_once(no_modal).unwrap());
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn concurrent_map_notices_stay_in_order_without_replacing_each_other() -> anyhow::Result<()> {
    let mut parts = test_support::beginning_of_game_parts();
    parts.turn.difficulty = Difficulty::Introductory;
    let mut app = test_support::retail_app(AppState::StrategicMap)?;
    ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
    app.add_plugins(TurnMessagesPlugin);
    let mut commands = app.world_mut().commands();
    queue_land_sales(
        &mut commands,
        std::iter::once(LandSale {
            tile: TileId::new(3487),
            nation: MajorNationId::new(0).nation(),
        }),
    );
    queue_completion(&mut commands, CivilianCompletion::Depot);
    queue_completion(&mut commands, CivilianCompletion::Port);
    app.update();
    let mut modals = app.world_mut().query::<&ModalWindow>();
    assert_eq!(modals.iter(app.world()).count(), 1);
    let body = body_text(&mut app);
    let buyer = app
        .world()
        .nation::<CountryName>(MajorNationId::new(0))
        .0
        .as_str();
    assert!(body.contains(buyer));
    for offset in [0x33, 0x35] {
        dismiss(&mut app);
        assert_eq!(modals.iter(app.world()).count(), 1);
        assert_eq!(
            body_text(&mut app),
            app.world()
                .resource::<RetailAssetsResource>()
                .get_string(0x2753, offset)
        );
    }
    dismiss(&mut app);
    assert_eq!(modals.iter(app.world()).count(), 0);

    app.world_mut()
        .resource_mut::<NextState<AppState>>()
        .set(AppState::Trade);
    app.update();
    assert_eq!(
        app.world_mut()
            .query::<&PendingTurnMessages>()
            .iter(app.world())
            .count(),
        0
    );
    Ok(())
}

#[test]
fn queued_map_alerts_only_block_the_map_and_expire_on_exit() -> anyhow::Result<()> {
    let mut app = App::new();
    app.add_plugins((MinimalPlugins, bevy::state::app::StatesPlugin))
        .insert_state(AppState::Newspaper);
    app.update();
    let world = app.world_mut();
    let mut commands = world.commands();
    queue_alerts(&mut commands, vec![TurnAlert::Starvation]);
    queue_completion(&mut commands, CivilianCompletion::Depot);
    world.flush();
    let mut queues = world.query::<&PendingTurnMessages>();
    let mut notices = queues.single(world)?.notices.iter();
    assert!(matches!(
        notices.next(),
        Some(Notice::Alert(TurnAlert::Starvation))
    ));
    assert!(matches!(
        notices.next(),
        Some(Notice::Civilian(CivilianCompletion::Depot))
    ));
    assert!(notices.next().is_none());
    assert!(world.run_system_once(no_pending_messages).unwrap());

    for (screen, accepts_input) in [(AppState::StrategicMap, false), (AppState::Trade, true)] {
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(screen);
        app.update();
        assert_eq!(
            app.world_mut()
                .run_system_once(no_pending_messages)
                .unwrap(),
            accepts_input
        );
    }
    assert_eq!(queues.iter(app.world()).count(), 0);
    Ok(())
}
