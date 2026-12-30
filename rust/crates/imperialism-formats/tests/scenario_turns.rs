use imperialism_core::{
    CouncilDecision, CouncilStage, Difficulty, EliminationOutcome, GameState, MajorNationId,
    MapTopology, NavalBattleAction, PhaseCode, ProvinceId, RetailCrtRng, ScenarioMapId, TurnStop,
    ZoneKind, create_random_game, create_scenario_game,
    enter_strategic_map_without_capital_selection, generate_random_setup_preview_with_clock_seed,
};
use imperialism_formats::RetailAssets;
use std::sync::LazyLock;

static ASSETS: LazyLock<RetailAssets> = LazyLock::new(|| {
    let root = std::env::var_os("IMPERIALISM_RETAIL_DIR").expect("set IMPERIALISM_RETAIL_DIR");
    RetailAssets::open(root).expect("open retail installation")
});

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR pointing at an English GOG installation"]
fn all_playable_scenario_nations_advance_four_seasons() -> anyhow::Result<()> {
    let mut assets = ASSETS.clone();
    assert_eq!(assets.language_code().to_le_bytes(), *b"enu\0");
    let scenarios = assets.single_player_scenarios()?;
    let data = assets.game_data()?;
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
        assert_eq!(assets.game_data()?, data);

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
            );
            assert_eq!(game.turn().selected_asset_set, art);
            game.set_game_data(data.clone());
            enter_scenario(&mut game, info.scenario, nation);
            advance_seasons(&mut game, nation, 4);
        }
    }
    Ok(())
}

fn enter_scenario(game: &mut GameState, scenario: ScenarioMapId, nation: MajorNationId) {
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
    let stop = enter_strategic_map_without_capital_selection(game, nation);
    for (id, name) in ProvinceId::all().zip(names) {
        assert_eq!(game.map().provinces[id].name, name, "{scenario:?} {id:?}");
    }
    return_to_orders(game, stop);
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
        &ASSETS.random_game_names()?,
    );
    game.set_game_data(ASSETS.game_data()?);
    let stop = enter_strategic_map_without_capital_selection(&mut game, player);
    return_to_orders(&mut game, stop);
    let provinces = game.nation(eliminated).unwrap().owned_regions().to_vec();
    assert!(!provinces.is_empty());
    for province in provinces {
        game.change_province_owner(province, player.nation());
    }
    assert_eq!(game.do_elimination_phase(), EliminationOutcome::Continue);
    assert!(game.nation(eliminated).is_none());
    let stop = game.advance_turn();
    return_to_orders(&mut game, stop);
    advance_seasons(&mut game, player, 160);
    assert!(game.nation(eliminated).is_none());
    Ok(())
}

fn advance_seasons(game: &mut GameState, nation: MajorNationId, count: i32) {
    let start = game.turn().economic_turn;
    for season in 1..=count {
        let stop = game.finish_player_orders(false);
        return_to_orders(game, stop);
        assert_eq!(game.turn().phase(), PhaseCode::STRATEGIC_MAP);
        assert_eq!(game.turn().economic_turn, start + season);
        assert_eq!(game.turn().active_nation, nation.nation());
    }
}

fn return_to_orders(game: &mut GameState, mut stop: TurnStop) {
    for _ in 0..256 {
        stop = match stop {
            TurnStop::PlayerOrders => return,
            TurnStop::TownNaming => {
                game.prepare_pending_town_naming();
                assert!(game.name_pending_town("New town".to_owned()));
                game.advance_turn()
            }
            TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => {
                game.answer_diplomacy_prompt(false)
            }
            TurnStop::TradeOffer => game.answer_trade_offer(0, true),
            TurnStop::DebtNotice => game.acknowledge_debt_notice(),
            TurnStop::DealBook => game.close_turn_deal_book(),
            TurnStop::PostCombatReports => game.close_post_combat_reports(),
            TurnStop::TechnologyAdvance => game.acknowledge_technology_report(),
            TurnStop::Newspaper => game.close_newspaper(false),
            TurnStop::LandBattle => game.auto_resolve_land_battle(),
            TurnStop::NavalBattle => {
                game.apply_navy_action(NavalBattleAction::Auto)
                    .expect("pending encounter")
                    .expect("naval result")
                    .stop
            }
            TurnStop::DecadeCinematic => game.close_opening_cinematic(),
            TurnStop::CouncilOfGovernors
                if game.council_stage() == Some(CouncilStage::VictoryDecision) =>
            {
                game.answer_council_victory(CouncilDecision::ContinuePlaying)
            }
            TurnStop::CouncilOfGovernors => game.close_council_of_governors(),
            other => panic!(
                "unexpected stop {other:?} on turn {}",
                game.turn().economic_turn
            ),
        };
    }
    panic!("failed to reach player orders from {stop:?}");
}
