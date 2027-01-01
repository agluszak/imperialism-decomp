//! Native transition differentials for the non-military turn tail.

use super::NationCase;
use bevy_ecs::prelude::{Query, Res, ResMut};
use imperialism_model::*;
use imperialism_simulation::*;

native!(great_power_pressure_human_debt, |world, (): ()| {
    world
        .access(
            |turn: Res<TurnState>,
             market: Res<TradeMarket>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             needs: Query<&TransportNeeds>,
             aid: Query<&AidAllocation>,
             mut credits: Query<&mut Credit>,
             budgets: Query<&BudgetPool>,
             autos: Query<&AutoGreatPowerState>,
             mut stockpiles: Query<&mut Stockpile>| {
                do_great_power_pressure_phase(
                    &turn,
                    &market,
                    &nations,
                    &mut treasuries,
                    &needs,
                    &aid,
                    &mut credits,
                    &budgets,
                    &autos,
                    &mut stockpiles,
                )
            },
        )
        .contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_forced_sale, |world, (): ()| {
    let notices = world.access(
        |turn: Res<TurnState>,
         market: Res<TradeMarket>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         needs: Query<&TransportNeeds>,
         aid: Query<&AidAllocation>,
         mut credits: Query<&mut Credit>,
         budgets: Query<&BudgetPool>,
         autos: Query<&AutoGreatPowerState>,
         mut stockpiles: Query<&mut Stockpile>| {
            do_great_power_pressure_phase(
                &turn,
                &market,
                &nations,
                &mut treasuries,
                &needs,
                &aid,
                &mut credits,
                &budgets,
                &autos,
                &mut stockpiles,
            )
        },
    );
    assert_eq!(notices.front(), Some(&DebtNotice::ForcedSale));
    let Some(DebtNotice::Sale { proceeds, sold }) = notices.get(1) else {
        panic!("missing forced-sale report");
    };
    assert!(*proceeds > 0);
    assert!(sold.starts_with(&[(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)]));
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_bankruptcy, |world, (): ()| {
    let notices = world.access(
        |turn: Res<TurnState>,
         market: Res<TradeMarket>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         needs: Query<&TransportNeeds>,
         aid: Query<&AidAllocation>,
         mut credits: Query<&mut Credit>,
         budgets: Query<&BudgetPool>,
         autos: Query<&AutoGreatPowerState>,
         mut stockpiles: Query<&mut Stockpile>| {
            do_great_power_pressure_phase(
                &turn,
                &market,
                &nations,
                &mut treasuries,
                &needs,
                &aid,
                &mut credits,
                &budgets,
                &autos,
                &mut stockpiles,
            )
        },
    );
    assert_eq!(notices, [DebtNotice::Bankruptcy]);
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_ai_noop, |world, case: NationCase| {
    world
        .access(
            |turn: Res<TurnState>,
             market: Res<TradeMarket>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             needs: Query<&TransportNeeds>,
             aid: Query<&AidAllocation>,
             mut credits: Query<&mut Credit>,
             budgets: Query<&BudgetPool>,
             autos: Query<&AutoGreatPowerState>,
             mut stockpiles: Query<&mut Stockpile>| {
                update_great_power_pressure(
                    case.nation,
                    &turn,
                    &market,
                    &nations,
                    &mut treasuries,
                    &needs,
                    &aid,
                    &mut credits,
                    &budgets,
                    &autos,
                    &mut stockpiles,
                )
            },
        )
        .contains(&DebtNotice::Bankruptcy)
});

native!(season_advance_clears_status_flags, |world, (): ()| {
    advance_season_phase(&mut world.resource_mut());
});

native!(turn_alerts_skip_first_economic_turn, |world, (): ()| {
    !show_turn_alerts(true, world).is_empty()
});

native!(turn_alerts_later_turn, |world, (): ()| {
    show_turn_alerts(true, world)
        .into_iter()
        .map(|alert| match alert {
            TurnAlert::LandCapitolThreatened => 0x29,
            TurnAlert::NavalCapitolThreatened => 0x2b,
            TurnAlert::Treasury { prompt_code } => prompt_code,
            TurnAlert::CommodityShortage => 0x47,
            TurnAlert::TransportShortage => 0x23,
            TurnAlert::Starvation => 0x21,
        })
        .collect::<Vec<i16>>()
});

native!(diplomacy_offer_gate, |world, (): ()| {
    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         battle_reports: Res<BattleReports>| {
            imperialism_simulation::diplomacy_offer_gate(
                &turn,
                &nations,
                &statuses,
                &battle_reports,
            )
        },
    )
});

native!(quarter_gate_off_decade, |world, (): ()| {
    world.access(
        |mut turn: ResMut<TurnState>, diplomacy: Res<DiplomacyState>| {
            quarter_gate(&mut turn, &diplomacy)
        },
    ) == QuarterGateResult::DecadeCinematic
});

native!(return_to_map_clears_notice_queues, |world, (): ()| {
    world
        .run_system_cached(return_to_map)
        .expect("the world runs a game");
});

native!(
    [
        newspaper_navy_growth_reward_levels,
        newspaper_pending_status
    ],
    |world, (): ()| {
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut pending_actions: Query<&mut PendingActions>| {
                mark_all_pending_status_flags_handled(
                    &technology,
                    &nations,
                    &statuses,
                    &mut pending_actions,
                )
            },
        );
    }
);

native!(opening_civilian_grant, |world, (): ()| {
    let nation = MajorNationId::from_nation(world.resource::<TurnState>().active_nation)
        .expect("active nation is a great power");
    grant_opening_civilians_for_nation(nation, world);
});

native!(opening_home_city_setup, |world, (): ()| {
    for index in 0..MajorNationId::COUNT {
        finalize_home_city_setup(MajorNationId::new(index), world);
    }
});

native!(
    elimination_phase_with_landed_great_powers,
    |world, (): ()| {
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
    }
);
