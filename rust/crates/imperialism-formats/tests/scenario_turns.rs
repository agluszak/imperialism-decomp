use imperialism_core::{
    CouncilDecision, CouncilStage, Difficulty, EliminationOutcome, GameState, MajorNationId,
    MapTopology, NationId, NavalBattleAction, PhaseCode, ProvinceId, RandomGameNames, RetailCrtRng,
    ScenarioMapId, TurnAnswer, TurnOptions, TurnStop, ZoneKind, create_random_game,
    create_scenario_game, generate_random_setup_preview_with_clock_seed,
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
        let map = assets.scenario_map(info.scenario)?;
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
                info.scenario,
                &instructions,
                nation,
                difficulty,
                1,
                &NAMES.localized_nation_names,
            );
            assert_eq!(game.turn().selected_asset_set, art);
            game.set_game_data(data.clone());
            enter_scenario(&mut game, info.scenario);
            // Exercise the mission regrouping and resource-table lookups
            // that failed only after several years of play on these starts.
            let seasons = match (info.scenario.index(), nation.get()) {
                (0, 2) => 20, // Recovery of France
                (1, 0) => 60, // Naval Competition
                _ => 4,
            };
            advance_seasons(&mut game, nation, seasons);
        }
    }
    Ok(())
}

fn enter_scenario(game: &mut GameState, scenario: ScenarioMapId) {
    assert!(NationId::all().all(|nation| {
        game.nations()
            .display_name(nation)
            .is_some_and(|name| !name.is_empty())
    }));
    assert_eq!(game.map().topology, MapTopology::Bounded);
    assert!(!game.ocean().routes.is_empty());
    if scenario.index() == 13 {
        // Retail NumberProvincesAndBuildBorders and BuildRoutes (0x52e413).
        let sea_zones = game
            .ocean()
            .zones
            .iter()
            .filter(|kind| matches!(kind, ZoneKind::Zone(_)))
            .count();
        assert_eq!(sea_zones, 40);
        assert_eq!(game.ocean().routes.len(), 68);
    }
    let names: Vec<_> = ProvinceId::all()
        .map(|id| game.map().provinces[id].name.clone())
        .collect();
    let stop = game.begin_campaign(OPTIONS);
    for (id, name) in ProvinceId::all().zip(names) {
        assert_eq!(game.map().provinces[id].name, name, "{scenario:?} {id:?}");
    }
    return_to_orders(game, stop);
}

fn military_tutorial() -> anyhow::Result<(GameState, MajorNationId)> {
    let scenario = ScenarioMapId::new(10);
    let player = MajorNationId::new(0);
    let info = ASSETS
        .single_player_scenarios()?
        .into_iter()
        .find(|info| info.scenario == scenario)
        .expect("Tutorial Two: Military Units");
    let mut game = create_scenario_game(
        ASSETS.scenario_map(scenario)?,
        scenario,
        &ASSETS.scenario_script(scenario)?,
        player,
        info.difficulty_by_nation[player].expect("playable tutorial nation"),
        1,
        &NAMES.localized_nation_names,
    );
    game.set_game_data(ASSETS.game_data());
    enter_scenario(&mut game, scenario);
    Ok((game, player))
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the military tutorial"]
fn military_tutorial_starts_with_defense_missions_and_visible_fleets() -> anyhow::Result<()> {
    use imperialism_core::{MissionData, NavyMapAction, OceanZoneId, TileId};

    let (game, player) = military_tutorial()?;
    // Retail's first ReassessMissions looks up these defense missions
    // before assigning the scripted garrisons to them.
    for ai in MajorNationId::all().filter(|&nation| nation != player) {
        for &province in game.nation(ai.nation()).unwrap().owned_regions() {
            assert!(game.missions().any(|(_, mission)| {
                mission.nation == ai.nation()
                    && matches!(mission.data, MissionData::DefendProvince { province: p, .. } if p == province)
            }), "missing defense for {ai:?} in {province:?}");
        }
    }

    // All seven nations start with traders in the same port. Opening the
    // map shows our fleet and one intelligence flag per foreign nation.
    assert_eq!(
        game.navy_map_action(TileId::new(2340), None),
        NavyMapAction::SelectZone(Some(OceanZoneId::new(65)))
    );
    for (nation, tile) in (1..=6).zip([2448, 2447, 2446, 2445, 2443, 2442]) {
        assert_eq!(
            game.navy_map_action(TileId::new(tile), None),
            NavyMapAction::Intelligence(NationId::new(nation))
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the military tutorial"]
fn military_tutorial_resumes_campaign_after_manual_battle() -> anyhow::Result<()> {
    use imperialism_core::{
        ArmyAction, ArmyAvailabilityChange, ArmyUnitCategory, BattleReportKind,
        BattleReportSideSlot, LandBattleOutcome, StrategicMapClick, StrategicSelection,
        TacticalHex, TileId,
    };

    let (mut game, player) = military_tutorial()?;
    let start = game.turn().economic_turn;

    let watched = TurnOptions {
        tactical_battles: true,
        ..OPTIONS
    };

    // Wake both regulars in the starting garrison and attack the adjacent province.
    let origin = ProvinceId::new(26);
    let target = ProvinceId::new(27);
    game.apply_army_province_selection(Some(origin));
    for count in 1..=2 {
        assert_eq!(
            game.adjust_army_availability(
                origin,
                ArmyUnitCategory::LineInfantry,
                ArmyAvailabilityChange::Increase
            ),
            count
        );
    }
    assert_eq!(
        game.act(|player| {
            player.click_strategic_map(StrategicSelection::Army(origin), TileId::new(2132))
        })
        .0
        .click,
        StrategicMapClick::OrdersIssued,
    );
    let mut stop = game.answer(TurnAnswer::EndOrders, watched).unwrap();
    for _ in 0..2 {
        assert_eq!(stop, TurnStop::DiplomacyOffer);
        stop = game
            .answer(TurnAnswer::Diplomacy { accept: false }, watched)
            .unwrap();
    }
    assert_eq!(stop, TurnStop::LandBattle);
    let battle = game.pending_land_battle().expect("pending encounter");
    assert_eq!(battle.province, target);
    let defender = battle.defender_nation;

    // Replay the local player's clicks for this seed, allowing the opponent
    // to act between them. The last attack should commit the result once.
    let mut progress = game
        .synchronize_army_battle(watched)
        .expect("new encounter");
    let (mut deployments, mut moves, mut attacks) = (0, 0, 0);
    for tile in [32, 33, 122, 123, 185, 152, 185, 185, 214, 153, 214, 214] {
        assert!(progress.completion.is_none());
        let hex = TacticalHex::from_index(tile).unwrap();
        let (action, next) = game
            .act(|player| player.army_action_at(hex, watched))
            .0
            .expect("legal tactical click");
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
    assert!(game.pending_land_battle().is_none());
    let mut reports = game
        .battle_reports()
        .iter()
        .filter(|report| report.kind == BattleReportKind::Land(target, LandBattleOutcome::Fought));
    assert_eq!(
        reports.next().unwrap().participant,
        Some(BattleReportSideSlot::Right)
    );
    assert!(reports.next().is_none());
    return_to_orders(&mut game, result.stop);
    assert_eq!(game.turn().economic_turn, start + 1);
    assert_eq!(game.map().provinces[target].owner(), Some(defender));
    advance_seasons(&mut game, player, 20);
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
    game.set_game_data(ASSETS.game_data());
    let stop = game.begin_campaign(OPTIONS);
    return_to_orders(&mut game, stop);
    let provinces = game.nation(eliminated).unwrap().owned_regions().to_vec();
    assert!(!provinces.is_empty());
    for province in provinces {
        game.change_province_owner(province, player.nation());
    }
    assert_eq!(game.do_elimination_phase(), EliminationOutcome::Continue);
    assert!(game.nation(eliminated).is_none());
    let stop = game.advance_turn(OPTIONS);
    return_to_orders(&mut game, stop);
    advance_seasons(&mut game, player, 160);
    assert!(game.nation(eliminated).is_none());
    Ok(())
}

fn advance_seasons(game: &mut GameState, nation: MajorNationId, count: i32) {
    let start = game.turn().economic_turn;
    for season in 1..=count {
        let stop = game.answer(TurnAnswer::EndOrders, OPTIONS).unwrap();
        return_to_orders(game, stop);
        assert_eq!(game.turn().phase(), PhaseCode::STRATEGIC_MAP);
        assert_eq!(game.turn().economic_turn, start + season);
        assert_eq!(game.turn().active_nation, nation.nation());
    }
}

fn return_to_orders(game: &mut GameState, mut stop: TurnStop) {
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
                stop = game
                    .act(|player| player.apply_navy_action(NavalBattleAction::Auto, OPTIONS))
                    .0
                    .expect("pending encounter")
                    .completion
                    .expect("naval result")
                    .stop;
                continue;
            }
            TurnStop::DecadeCinematic => TurnAnswer::CloseCinematic,
            TurnStop::CouncilOfGovernors
                if game.council_stage() == Some(CouncilStage::VictoryDecision) =>
            {
                TurnAnswer::CouncilVictory(CouncilDecision::ContinuePlaying)
            }
            TurnStop::CouncilOfGovernors => TurnAnswer::CloseCouncil,
            other => panic!(
                "unexpected stop {other:?} on turn {}",
                game.turn().economic_turn
            ),
        };
        stop = game.answer(answer, OPTIONS).unwrap();
    }
    panic!("failed to reach player orders from {stop:?}");
}
