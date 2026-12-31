//! Native transition differentials for the non-military turn tail.

use super::NationCase;
use bevy_ecs::prelude::{Res, ResMut};
use imperialism_core::*;

native!(great_power_pressure_human_debt, |state, (): ()| {
    do_great_power_pressure_phase(&state.turn, &state.market, &mut state.nations)
        .contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_forced_sale, |state, (): ()| {
    let notices = do_great_power_pressure_phase(&state.turn, &state.market, &mut state.nations);
    assert_eq!(notices.front(), Some(&DebtNotice::ForcedSale));
    let Some(DebtNotice::Sale { proceeds, sold }) = notices.get(1) else {
        panic!("missing forced-sale report");
    };
    assert!(*proceeds > 0);
    assert!(sold.starts_with(&[(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)]));
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_bankruptcy, |state, (): ()| {
    let notices = do_great_power_pressure_phase(&state.turn, &state.market, &mut state.nations);
    assert_eq!(notices, [DebtNotice::Bankruptcy]);
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_ai_noop, |state, case: NationCase| {
    update_great_power_pressure(case.nation, &state.turn, &state.market, &mut state.nations)
        .contains(&DebtNotice::Bankruptcy)
});

native!(season_advance_clears_status_flags, |state, (): ()| {
    advance_season_phase(&mut state.turn);
});

native!(turn_alerts_skip_first_economic_turn, |state, (): ()| {
    !state
        .access(
            |mut turn: ResMut<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| {
                show_turn_alerts(
                    true,
                    &mut turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                )
            },
        )
        .is_empty()
});

native!(turn_alerts_later_turn, |state, (): ()| {
    state
        .access(
            |mut turn: ResMut<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| {
                show_turn_alerts(
                    true,
                    &mut turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                )
            },
        )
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

native!(diplomacy_offer_gate, |state, (): ()| {
    imperialism_core::diplomacy_offer_gate(&state.turn, &state.nations, &state.battle_reports)
});

native!(quarter_gate_off_decade, |state, (): ()| {
    quarter_gate(&mut state.turn, &state.diplomacy) == QuarterGateResult::DecadeCinematic
});

native!(return_to_map_clears_notice_queues, |state, (): ()| {
    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         nations: Res<Nations>,
         navy: Navy,
         mut news: ResMut<NewsState>,
         mut pending: ResMut<PendingWorkState>| {
            return_to_map(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &nations,
                &navy,
                &mut news,
                &mut pending,
            )
        },
    );
});

native!(
    [
        newspaper_navy_growth_reward_levels,
        newspaper_pending_status
    ],
    |state, (): ()| {
        mark_all_pending_status_flags_handled(&state.technology, &mut state.nations);
    }
);

native!(opening_civilian_grant, |state, (): ()| {
    let nation = MajorNationId::from_nation(state.turn.active_nation)
        .expect("active nation is a great power");
    state.run(|world| grant_opening_civilians_for_nation(nation, world));
});

native!(opening_home_city_setup, |state, (): ()| {
    for index in 0..MajorNationId::COUNT {
        state.run(|world| finalize_home_city_setup(MajorNationId::new(index), world));
    }
});

native!(
    elimination_phase_with_landed_great_powers,
    |state, (): ()| {
        assert_eq!(
            state.run(do_elimination_phase),
            EliminationOutcome::Continue
        );
    }
);
