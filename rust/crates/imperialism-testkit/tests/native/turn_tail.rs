//! Native transition differentials for the non-military turn tail.

use super::NationCase;
use bevy_ecs::prelude::{Res, ResMut};
use bevy_ecs::system::RunSystemOnce;
use imperialism_model::*;
use imperialism_simulation::*;

native!(great_power_pressure_human_debt, |world, (): ()| {
    world
        .run_system_once(do_great_power_pressure_phase)
        .unwrap()
        .contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_forced_sale, |world, (): ()| {
    let notices = world
        .run_system_once(do_great_power_pressure_phase)
        .unwrap();
    assert_eq!(notices.front(), Some(&DebtNotice::ForcedSale));
    let Some(DebtNotice::Sale { proceeds, sold }) = notices.get(1) else {
        panic!("missing forced-sale report");
    };
    assert!(*proceeds > 0);
    assert!(sold.starts_with(&[(ResourceKind::Hardware, 3), (ResourceKind::Furniture, 1)]));
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_bankruptcy, |world, (): ()| {
    let notices = world
        .run_system_once(do_great_power_pressure_phase)
        .unwrap();
    assert_eq!(notices, [DebtNotice::Bankruptcy]);
    notices.contains(&DebtNotice::Bankruptcy)
});

native!(great_power_pressure_ai_noop, |world, case: NationCase| {
    world
        .run_system_once_with(update_great_power_pressure, case.nation)
        .unwrap()
        .contains(&DebtNotice::Bankruptcy)
});

native!(season_advance_clears_status_flags, |world, (): ()| {
    advance_season_phase(&mut world.resource_mut());
});

native!(turn_alerts_skip_first_economic_turn, |world, (): ()| {
    !world
        .run_system_once_with(show_turn_alerts, true)
        .unwrap()
        .is_empty()
});

native!(turn_alerts_later_turn, |world, (): ()| {
    world
        .run_system_once_with(show_turn_alerts, true)
        .unwrap()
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
    world
        .run_system_once(imperialism_simulation::diplomacy_offer_gate)
        .unwrap()
});

native!(quarter_gate_off_decade, |world, (): ()| {
    world
        .run_system_once(
            |mut turn: ResMut<TurnState>, diplomacy: Res<DiplomacyState>| {
                quarter_gate(&mut turn, &diplomacy)
            },
        )
        .unwrap()
        == QuarterGateResult::DecadeCinematic
});

native!(return_to_map_clears_notice_queues, |world, (): ()| {
    world.run_schedule(RetailStep::ReturnToMap);
});

native!(
    [
        newspaper_navy_growth_reward_levels,
        newspaper_pending_status
    ],
    |world, (): ()| {
        world
            .run_system_once(mark_all_pending_status_flags_handled)
            .unwrap();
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
        world.run_schedule(RetailStep::Elimination);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
    }
);
