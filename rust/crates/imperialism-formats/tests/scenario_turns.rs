use imperialism_core::{
    CouncilDecision, CouncilStage, Difficulty, EliminationOutcome, GameState, MajorNationId,
    MapTopology, NavalBattleAction, PhaseCode, RetailCrtRng, TurnStop, create_random_game,
    create_scenario_game, enter_strategic_map_without_capital_selection,
    generate_random_setup_preview_with_clock_seed,
};
use imperialism_formats::RetailAssets;

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with the retail single-player scenarios"]
fn all_playable_scenario_nations_advance_four_seasons() -> anyhow::Result<()> {
    let assets = RetailAssets::open(std::env::var("IMPERIALISM_RETAIL_DIR")?)?;
    let scenarios = assets.single_player_scenarios()?;
    let data = assets.game_data()?;
    assert!(!scenarios.is_empty());
    for info in scenarios {
        assert!(MajorNationId::all().any(|nation| info.difficulty_by_nation[nation].is_some()));
        let map = assets.scenario_map(info.scenario)?;
        let instructions = assets.scenario_script(info.scenario)?;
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
            game.set_game_data(data.clone());
            let stop = enter_strategic_map_without_capital_selection(&mut game, nation);
            return_to_orders(&mut game, stop);
            advance_seasons(&mut game, nation, 4);
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR with random map names and newspaper data"]
fn campaign_continues_for_forty_years_after_a_major_power_is_eliminated() -> anyhow::Result<()> {
    let assets = RetailAssets::open(std::env::var("IMPERIALISM_RETAIL_DIR")?)?;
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
        &assets.random_game_names()?,
    );
    game.set_game_data(assets.game_data()?);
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
            TurnStop::DiplomacyOffer => game.answer_current_diplomacy_offer(false),
            TurnStop::DiplomacyWarJoin => game.answer_current_diplomacy_war_join(false),
            TurnStop::TradeOffer => game.answer_trade_offer(0, true),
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
