//! Native transition differentials for recruitment, maintenance, and military phases.

use super::{EmptyCase, NationCase};
use bevy_ecs::prelude::{Res, ResMut};
use imperialism_core::differential;
use imperialism_core::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct AiDevelopmentCase {
    nation: MajorNationId,
    average_allocation: i32,
}

#[derive(Debug, Deserialize)]
struct SpecialistRecruitmentCase {
    nation: MajorNationId,
    unit_kind: MilitaryUnitKind,
    quantity: i16,
}

native!(
    specialist_recruitment,
    |state, case: SpecialistRecruitmentCase| {
        state.run(|world| {
            produce_military_recruits(case.nation, case.unit_kind, case.quantity, world)
        });
    }
);

native!(military_maintenance, |state, case: NationCase| {
    state.access(
        |mut nations: ResMut<Nations>, military_units: Res<MilitaryUnits>, navy: FightingShips| {
            pay_for_military(case.nation, &mut nations, &military_units, &navy)
        },
    );
});

native!(
    [
        military_phase,
        second_turn_military_phase,
        military_phase_ships_without_orders
    ],
    |state, _: EmptyCase| state.run(do_military)
);

native!(second_turn_military_cleanup, |state, (): ()| {
    state.run(do_military_cleanup);
});

native!(
    ai_naval_industry_development,
    |state, case: AiDevelopmentCase| {
        let before = state
            .nations
            .major(case.nation)
            .economy
            .interior_civilian
            .pending_development_actions
            .len();
        differential::plan_ai_military_development(state, case.nation, case.average_allocation);
        let actions = &state
            .nations
            .major(case.nation)
            .economy
            .interior_civilian
            .pending_development_actions;
        assert!(actions.len() >= before + 2);
        assert!(
            actions[before..]
                .iter()
                .all(|action| matches!(action, PendingDevelopmentAction::Industry { .. }))
        );
    }
);

fn restore_naval_orders(before: &GameSnapshot, reports: &mut [BattleReport]) -> [TaskForceId; 2] {
    let [report] = reports else {
        panic!("retail strategic naval encounter appends one battle report");
    };
    let BattleReportKind::SeaBattle(zone) = report.kind else {
        panic!("retail strategic naval encounter produces a sea battle");
    };

    // Retail saves the overlay text, not the orders. Each nation has exactly one
    // force in this zone before combat, and either force may sink in the battle.
    [BattleReportSideSlot::Left, BattleReportSideSlot::Right].map(|slot| {
        let side = &mut report.sides[slot];
        let mut forces = before
            .navy
            .task_forces()
            .filter(|(_, force)| force.location == zone && force.nation == side.nation);
        let (id, force) = forces.next().expect("missing pre-battle task force");
        assert!(forces.next().is_none(), "ambiguous pre-battle task force");
        side.task_force_order = Some(force.order);
        id
    })
}

fn compare_naval_encounter(
    name: &str,
    participant: Option<BattleReportSideSlot>,
) -> anyhow::Result<()> {
    let mut native =
        imperialism_testkit::run_native::<EmptyCase, Option<NavyOrdersContinuation>>(name)?;
    restore_naval_orders(&native.before, &mut native.after.battle_reports);
    native.compare(|state, _| {
        let result = state.run(do_military);
        assert_eq!(state.battle_reports[0].participant, participant);
        result
    })
}

oracle!(military_phase_naval_encounter, |name| {
    compare_naval_encounter(name, None)
});
oracle!(military_phase_naval_escalation, |name| {
    compare_naval_encounter(name, Some(BattleReportSideSlot::Left))
});

#[derive(Deserialize)]
struct TierExhaustionCase {
    report_count_before: usize,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TierExhaustionResult {
    naval_outcome: NavalOutcome,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NavalOutcome {
    participant: u8,
    winner: BattleReportSideSlot,
    left: NavalSurvivor,
    right: NavalSurvivor,
    left_report_ships: Vec<ReportedShip>,
    right_report_ships: Vec<ReportedShip>,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NavalSurvivor {
    survived: bool,
    force_queued: bool,
    defeated: bool,
    strength: i16,
    experience: i16,
    admiral_experience: i16,
}

#[derive(Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ReportedShip {
    r#type: u8,
    strength: i16,
    experience_bucket: i16,
}

oracle!(military_phase_naval_tier_exhaustion, |name| {
    use BattleReportSideSlot::{Left, Right};
    let mut native =
        imperialism_testkit::run_native::<TierExhaustionCase, TierExhaustionResult>(name)?;
    let forces = restore_naval_orders(&native.before, &mut native.after.battle_reports);
    let ships = forces.map(|id| native.before.navy[id].flagship.unwrap());
    native.compare(|state, case| {
        assert_eq!(state.battle_reports.len(), case.report_count_before);
        assert!(state.run(imperialism_core::do_military).is_none());
        let report = &state.battle_reports[case.report_count_before];
        let winner = report.participant.expect("one force withdrew");
        let survivor = |index: usize| {
            let forces_left = state
                .navy
                .task_forces()
                .collect::<std::collections::HashMap<_, _>>();
            let ships_left = state
                .navy
                .ships()
                .collect::<std::collections::HashMap<_, _>>();
            let force = forces_left.get(&forces[index]);
            let ship = ships_left.get(&ships[index]);
            let admiral = state
                .navy
                .admirals()
                .find(|(_, admiral)| admiral.ship == Some(ships[index]))
                .expect("surviving flagship retains its admiral")
                .1;
            NavalSurvivor {
                survived: ship.is_some(),
                force_queued: force.is_some(),
                defeated: force.unwrap().defeated,
                strength: ship.unwrap().strength,
                experience: ship.unwrap().experience,
                admiral_experience: admiral.experience,
            }
        };
        let rows = |side| {
            report.sides[side]
                .children
                .iter()
                .map(|row| ReportedShip {
                    r#type: row.kind.retail(),
                    strength: row.stock_or_required,
                    experience_bucket: row.strength_bucket,
                })
                .collect()
        };
        TierExhaustionResult {
            naval_outcome: NavalOutcome {
                participant: winner.retail(),
                winner,
                left: survivor(0),
                right: survivor(1),
                left_report_ships: rows(Left),
                right_report_ships: rows(Right),
            },
        }
    })
});

native!(advisory_map_missions_case16, |state, _: EmptyCase| {
    differential::select_and_queue_advisory_map_missions(state);
});

native!(army_movement_give_orders, |state, _: EmptyCase| {
    for index in 0..MajorNationId::COUNT {
        let nation = MajorNationId::new(index);
        if !state.nations.major(nation).is_auto() {
            continue;
        }
        if matches!(
            state.nations.country_status(nation.nation()),
            Some(CountryStatus::ProtectorateOf(_))
        ) {
            continue;
        }
        differential::do_army_movement(state, nation);
    }
});

native!(
    [
        reassess_control_sea_missions,
        reassess_control_sea_missions_damaged_ship
    ],
    |state, _: EmptyCase| {
        differential::reassess_control_sea_missions(state);
    }
);

native!(
    recompute_nation_order_priority_metrics,
    |state, _: EmptyCase| differential::recompute_nation_order_priority_metrics(state)
);
