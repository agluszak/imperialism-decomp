use bevy_ecs::prelude::{Entity, Query, Res, With, World};
use imperialism_core::{
    ArmyOrders, ArmyUnitCategory, BattleReports, CouncilDecision, CouncilStage, Difficulty,
    DiplomacyState, EliminationOutcome, FocusedFleet, GameSnapshot, JoinsOrder, MajorNationId,
    MapMgr, MapTopology, NationId, Nations, NavalBattleAction, Ocean, PhaseCode, ProvinceEntities,
    ProvinceId, ProvinceName, ProvinceOwner, ProvinceOwners, RandomGameNames, RetailCrtRng,
    ScenarioMapId, ShipType, StandingOrders, TaskForceId, TechnologyState, TurnAnswer, TurnOptions,
    TurnState, TurnStop, WorldAccess, ZoneKind, advance_turn, answer,
    apply_army_province_selection, apply_navy_action, army_action_at, army_toolbar_counts,
    begin_campaign, change_province_owner, click_strategic_map, council_stage, create_random_game,
    create_scenario_game, do_elimination_phase, generate_random_setup_preview_with_clock_seed,
    navy_map_action, pending_land_battle, synchronize_army_battle,
};
use imperialism_formats::RetailAssets;
use std::sync::LazyLock;

const OPTIONS: TurnOptions = TurnOptions {
    alerts: false,
    tactical_battles: false,
    music: false,
};

static ASSETS: LazyLock<RetailAssets> = LazyLock::new(|| {
    let root = std::env::var_os("IMPERIALISM_RETAIL_DIR").expect("set IMPERIALISM_RETAIL_DIR");
    RetailAssets::open(root).expect("open retail installation")
});

static NAMES: LazyLock<RandomGameNames> =
    LazyLock::new(|| ASSETS.random_game_names().expect("load localized names"));

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR pointing at an English GOG installation"]
fn all_playable_scenario_nations_advance_at_least_four_seasons() -> anyhow::Result<()> {
    let mut assets = ASSETS.clone();
    assert_eq!(assets.language_code().to_le_bytes(), *b"enu\0");
    let scenarios = assets.single_player_scenarios()?;
    let data = assets.game_data();
    assert_eq!(
        scenarios
            .iter()
            .map(|info| info.scenario.index())
            .collect::<Vec<_>>(),
        [0, 1, 3, 9, 10, 11, 12, 13, 14, 15]
    );
    let mut active_art = 0;
    for info in scenarios {
        assert!(MajorNationId::all().any(|nation| info.difficulty_by_nation[nation].is_some()));
        let (map, provinces) = assets.scenario_map(info.scenario)?;
        let instructions = assets.scenario_script(info.scenario)?;
        let art = match info.scenario.index() {
            0 | 13 | 14 => 1,
            1 => 3,
            3 => 2,
            _ => 0,
        };
        assert_eq!(assets.select_map_art(art)?, active_art != art);
        active_art = art;
        assert!(!assets.select_map_art(art)?);
        assert_eq!(assets.game_data(), data);

        for nation in MajorNationId::all() {
            let Some(difficulty) = info.difficulty_by_nation[nation] else {
                continue;
            };
            eprintln!("{} / nation {}", info.title, nation.get());
            let mut game = create_scenario_game(
                map.clone(),
                provinces.clone(),
                info.scenario,
                &instructions,
                nation,
                difficulty,
                1,
                &NAMES.localized_nation_names,
            );
            assert_eq!(game.turn.selected_asset_set, art);
            game.data = data.clone();
            let world = &mut game.start();
            enter_scenario(world, info.scenario);
            // Exercise the mission regrouping and resource-table lookups
            // that failed only after several years of play on these starts.
            let seasons = match (info.scenario.index(), nation.get()) {
                (0, 2) => 20, // Recovery of France
                (1, 0) => 60, // Naval Competition
                _ => 4,
            };
            advance_seasons(world, nation, seasons);
        }
    }
    Ok(())
}

fn enter_scenario(world: &mut World, scenario: ScenarioMapId) {
    assert!(NationId::all().all(|nation| {
        world
            .resource::<Nations>()
            .display_name(nation)
            .is_some_and(|name| !name.is_empty())
    }));
    assert_eq!(world.resource::<MapMgr>().topology, MapTopology::Bounded);
    assert!(!world.resource::<Ocean>().routes.is_empty());
    if scenario.index() == 13 {
        // Retail NumberProvincesAndBuildBorders and BuildRoutes (0x52e413).
        let sea_zones = world
            .resource::<Ocean>()
            .zones
            .iter()
            .filter(|kind| matches!(kind, ZoneKind::Zone(_)))
            .count();
        assert_eq!(sea_zones, 40);
        assert_eq!(world.resource::<Ocean>().routes.len(), 68);
    }
    let names: Vec<_> = ProvinceId::all()
        .map(|id| province_name(id, world))
        .collect();
    let stop = begin_campaign(OPTIONS, world);
    for (id, name) in ProvinceId::all().zip(names) {
        assert_eq!(province_name(id, world), name, "{scenario:?} {id:?}");
    }
    return_to_orders(world, stop);
}

fn military_tutorial() -> anyhow::Result<(World, MajorNationId)> {
    let scenario = ScenarioMapId::new(10);
    let player = MajorNationId::new(0);
    let info = ASSETS
        .single_player_scenarios()?
        .into_iter()
        .find(|info| info.scenario == scenario)
        .expect("Tutorial Two: Military Units");
    let (map, provinces) = ASSETS.scenario_map(scenario)?;
    let mut game = create_scenario_game(
        map,
        provinces,
        scenario,
        &ASSETS.scenario_script(scenario)?,
        player,
        info.difficulty_by_nation[player].expect("playable tutorial nation"),
        1,
        &NAMES.localized_nation_names,
    );
    game.data = ASSETS.game_data();
    let mut world = game.start();
    enter_scenario(&mut world, scenario);
    Ok((world, player))
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the military tutorial"]
fn military_tutorial_starts_with_defense_missions_and_visible_fleets() -> anyhow::Result<()> {
    use imperialism_core::{MissionData, NavyMapAction, OceanZoneId, TileId};

    let (mut world, player) = military_tutorial()?;
    let world = &mut world;
    // Retail's first ReassessMissions looks up these defense missions
    // before assigning the scripted garrisons to them.
    let missions = GameSnapshot::capture(world).missions;
    for ai in MajorNationId::all().filter(|&nation| nation != player) {
        for &province in world
            .resource::<Nations>()
            .common(ai.nation())
            .unwrap()
            .owned_regions()
        {
            assert!(missions.entries().any(|(_, mission)| {
                mission.nation == ai.nation()
                    && matches!(mission.data, MissionData::DefendProvince { province: p, .. } if p == province)
            }), "missing defense for {ai:?} in {province:?}");
        }
    }

    // All seven nations start with traders in the same port. Opening the
    // map shows our fleet and one intelligence flag per foreign nation.
    let mut action = |tile| {
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             diplomacy: Res<DiplomacyState>,
             forces: Query<FocusedFleet, With<TaskForceId>>,
             ships: Query<(&ShipType, &JoinsOrder)>| {
                navy_map_action(
                    TileId::new(tile),
                    None,
                    &turn,
                    &map,
                    &provinces,
                    &owners,
                    &ocean,
                    &diplomacy,
                    &forces,
                    &ships,
                )
            },
        )
    };
    assert_eq!(
        action(2340),
        NavyMapAction::SelectZone(Some(OceanZoneId::new(65)))
    );
    for (nation, tile) in (1..=6).zip([2448, 2447, 2446, 2445, 2443, 2442]) {
        assert_eq!(
            action(tile),
            NavyMapAction::Intelligence(NationId::new(nation))
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the military tutorial"]
fn military_tutorial_resumes_campaign_after_manual_battle() -> anyhow::Result<()> {
    use imperialism_core::{
        AdjustAvailability, ArmyAction, ArmyAvailabilityChange, BattleReportKind,
        BattleReportSideSlot, LandBattleOutcome, StrategicMapClick, StrategicSelection,
        TacticalHex, TileId,
    };

    let (mut world, player) = military_tutorial()?;
    let world = &mut world;
    let start = world.resource::<TurnState>().economic_turn;

    let watched = TurnOptions {
        tactical_battles: true,
        ..OPTIONS
    };

    // Wake both regulars in the starting garrison and attack the adjacent province.
    let origin = ProvinceId::new(26);
    let target = ProvinceId::new(27);
    let toolbar = {
        let province = world.resource::<ProvinceEntities>()[origin];
        world.access(|mut units: ArmyOrders| apply_army_province_selection(province, &mut units));
        std::array::from_fn(|_| {
            world.trigger(AdjustAvailability {
                province,
                category: ArmyUnitCategory::LineInfantry,
                change: ArmyAvailabilityChange::Increase,
            });
            available(province, world)
        })
    };
    assert_eq!(toolbar, [1, 2]);
    assert_eq!(
        click_strategic_map(StrategicSelection::Army(origin), TileId::new(2132), world).click,
        StrategicMapClick::OrdersIssued,
    );
    let mut stop = answer(TurnAnswer::EndOrders, watched, world).unwrap();
    for _ in 0..2 {
        assert_eq!(stop, TurnStop::DiplomacyOffer);
        stop = answer(TurnAnswer::Diplomacy { accept: false }, watched, world).unwrap();
    }
    assert_eq!(stop, TurnStop::LandBattle);
    let battle = pending_land_battle(world.resource()).expect("pending encounter");
    assert_eq!(battle.province, target);
    let defender = battle.defender_nation;

    // Replay the local player's clicks for this seed, allowing the opponent
    // to act between them. The last attack should commit the result once.
    let mut progress = synchronize_army_battle(watched, world).expect("new encounter");
    let (mut deployments, mut moves, mut attacks) = (0, 0, 0);
    for tile in [32, 33, 122, 123, 185, 152, 185, 185, 214, 153, 214, 214] {
        assert!(progress.completion.is_none());
        let hex = TacticalHex::from_index(tile).unwrap();
        let (action, next) = army_action_at(hex, watched, world).expect("legal tactical click");
        match action {
            ArmyAction::Deploy { .. } => deployments += 1,
            ArmyAction::Move(_) => moves += 1,
            ArmyAction::Attack { .. } => attacks += 1,
            other => panic!("unexpected tactical action {other:?}"),
        }
        progress = next;
    }
    assert_eq!((deployments, moves, attacks), (2, 4, 6));
    let result = progress.completion.expect("battle finished");
    assert_eq!(result.winner, Some(defender));
    assert_eq!(result.stop, TurnStop::PostCombatReports);
    assert!(pending_land_battle(world.resource()).is_none());
    let mut reports = world
        .resource::<BattleReports>()
        .iter()
        .filter(|report| report.kind == BattleReportKind::Land(target, LandBattleOutcome::Fought));
    assert_eq!(
        reports.next().unwrap().participant,
        Some(BattleReportSideSlot::Right)
    );
    assert!(reports.next().is_none());
    return_to_orders(world, result.stop);
    assert_eq!(world.resource::<TurnState>().economic_turn, start + 1);
    assert_eq!(
        world
            .get::<ProvinceOwner>(world.resource::<ProvinceEntities>()[target])
            .unwrap()
            .0,
        Some(defender)
    );
    advance_seasons(world, player, 20);
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with random map names and newspaper data"]
fn campaign_continues_for_forty_years_after_a_major_power_is_eliminated() -> anyhow::Result<()> {
    let player = MajorNationId::new(6);
    let eliminated = MajorNationId::new(0).nation();
    let mut rng = RetailCrtRng::from_state(1);
    let _ = rng.next_rand();
    let preview =
        generate_random_setup_preview_with_clock_seed(b"Woopnist", MapTopology::Wrapping, 1, rng);
    let mut game = create_random_game(
        &preview,
        player,
        Difficulty::Easy,
        "Testland",
        true,
        1,
        &NAMES,
    );
    game.data = ASSETS.game_data();
    let world = &mut game.start();
    let stop = begin_campaign(OPTIONS, world);
    return_to_orders(world, stop);
    let provinces = world
        .resource::<Nations>()
        .common(eliminated)
        .unwrap()
        .owned_regions()
        .to_vec();
    assert!(!provinces.is_empty());
    for province in provinces {
        change_province_owner(province, player.nation(), world);
    }
    assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
    assert!(world.resource::<Nations>().common(eliminated).is_none());
    let stop = advance_turn(OPTIONS, world);
    return_to_orders(world, stop);
    advance_seasons(world, player, 160);
    assert!(world.resource::<Nations>().common(eliminated).is_none());
    Ok(())
}

/// Idle line infantry that the toolbar offers in a province.
fn available(province: Entity, world: &mut World) -> i32 {
    world.access(|technology: Res<TechnologyState>, units: StandingOrders| {
        army_toolbar_counts(province, &technology, &units).available[ArmyUnitCategory::LineInfantry]
    })
}

fn advance_seasons(world: &mut World, nation: MajorNationId, count: i32) {
    let start = world.resource::<TurnState>().economic_turn;
    for season in 1..=count {
        let stop = answer(TurnAnswer::EndOrders, OPTIONS, world).unwrap();
        return_to_orders(world, stop);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::STRATEGIC_MAP
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, start + season);
        assert_eq!(world.resource::<TurnState>().active_nation, nation.nation());
    }
}

fn return_to_orders(world: &mut World, mut stop: TurnStop) {
    for _ in 0..256 {
        let answer = match stop {
            TurnStop::PlayerOrders => return,
            TurnStop::TownNaming => TurnAnswer::TownName("New town".to_owned()),
            TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => {
                TurnAnswer::Diplomacy { accept: false }
            }
            TurnStop::TradeOffer => TurnAnswer::Trade {
                quantity: 0,
                stop_buying: true,
            },
            TurnStop::DebtNotice => TurnAnswer::AcknowledgeDebt,
            TurnStop::DealBook => TurnAnswer::CloseDealBook,
            TurnStop::PostCombatReports => TurnAnswer::CloseBattleReports,
            TurnStop::TechnologyAdvance => TurnAnswer::AcknowledgeTechnology,
            TurnStop::Newspaper => TurnAnswer::CloseNewspaper,
            TurnStop::NavalBattle => {
                stop = apply_navy_action(NavalBattleAction::Auto, OPTIONS, world)
                    .expect("pending encounter")
                    .completion
                    .expect("naval result")
                    .stop;
                continue;
            }
            TurnStop::DecadeCinematic => TurnAnswer::CloseCinematic,
            TurnStop::CouncilOfGovernors
                if council_stage(world.resource()) == Some(CouncilStage::VictoryDecision) =>
            {
                TurnAnswer::CouncilVictory(CouncilDecision::ContinuePlaying)
            }
            TurnStop::CouncilOfGovernors => TurnAnswer::CloseCouncil,
            other => panic!(
                "unexpected stop {other:?} on turn {}",
                world.resource::<TurnState>().economic_turn
            ),
        };
        stop = imperialism_core::answer(answer, OPTIONS, world).unwrap();
    }
    panic!("failed to reach player orders from {stop:?}");
}

fn province_name(id: ProvinceId, world: &World) -> String {
    let province = world.resource::<ProvinceEntities>()[id];
    world.get::<ProvinceName>(province).unwrap().0.clone()
}
