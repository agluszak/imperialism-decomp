//! Native transition differentials for the non-military turn tail.

use super::NationCase;
use imperialism_core::*;

native!(great_power_pressure_human_debt, |state, (): ()| {
    state
        .do_great_power_pressure_phase()
        .contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_forced_sale, |state, (): ()| {
    let notices = state.do_great_power_pressure_phase();
    assert_eq!(notices.front(), Some(&DebtNotice::ForcedSale));
    let Some(DebtNotice::Sale { proceeds, sold }) = notices.get(1) else {
        panic!("missing forced-sale report");
    };
    assert!(*proceeds > 0);
    assert!(sold.starts_with(&[(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)]));
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_bankruptcy, |state, (): ()| {
    let notices = state.do_great_power_pressure_phase();
    assert_eq!(notices, [DebtNotice::Bankruptcy]);
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_ai_noop, |state, case: NationCase| {
    state
        .update_great_power_pressure(case.nation)
        .contains(&DebtNotice::Bankruptcy)
});

native!(season_advance_clears_status_flags, |state, (): ()| {
    state.advance_season_phase();
});

native!(turn_alerts_skip_first_economic_turn, |state, (): ()| {
    !state.show_turn_alerts(true).is_empty()
});

native!(turn_alerts_later_turn, |state, (): ()| {
    state
        .show_turn_alerts(true)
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
    state.diplomacy_offer_gate()
});

native!(quarter_gate_off_decade, |state, (): ()| {
    state.quarter_gate() == QuarterGateResult::DecadeCinematic
});

native!(return_to_map_clears_notice_queues, |state, (): ()| {
    state.return_to_map();
});

native!(
    [
        newspaper_navy_growth_reward_levels,
        newspaper_pending_status
    ],
    |state, (): ()| {
        state.mark_all_pending_status_flags_handled();
    }
);

native!(opening_civilian_grant, |state, (): ()| {
    let nation = MajorNationId::from_nation(state.turn().active_nation)
        .expect("active nation is a great power");
    state.grant_opening_civilians_for_nation(nation);
});

native!(opening_home_city_setup, |state, (): ()| {
    for index in 0..MajorNationId::COUNT {
        state.finalize_home_city_setup(MajorNationId::new(index));
    }
});

native!(
    elimination_phase_with_landed_great_powers,
    |state, (): ()| {
        assert_eq!(state.do_elimination_phase(), EliminationOutcome::Continue);
    }
);
