//! Native transition differentials for recruitment, maintenance, and military phases.

use super::{EmptyCase, NationCase};
use bevy_ecs::prelude::{Query, Res};
use imperialism_model::*;
use imperialism_simulation::differential;
use imperialism_simulation::*;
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
    |world, case: SpecialistRecruitmentCase| {
        produce_military_recruits(case.nation, case.unit_kind, case.quantity, world);
    }
);

native!(military_maintenance, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut military_budgets: Query<&mut MilitaryBudget>,
         units: FightingUnits,
         navy: FightingShips| {
            pay_for_military(
                case.nation,
                &nations,
                &mut treasuries,
                &mut military_budgets,
                &units,
                &navy,
            )
        },
    );
});

native!(
    [
        military_phase,
        second_turn_military_phase,
        military_phase_ships_without_orders
    ],
    |world, _: EmptyCase| do_military(world)
);

native!(second_turn_military_cleanup, |world, (): ()| {
    do_military_cleanup(world);
});

native!(
    ai_naval_industry_development,
    |world, case: AiDevelopmentCase| {
        let before = world
            .nation::<InteriorCivilianState>(case.nation)
            .pending_development_actions
            .len();
        differential::plan_ai_military_development(world, case.nation, case.average_allocation);
        let actions = &world
            .nation::<InteriorCivilianState>(case.nation)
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
    native.compare(|world, _| {
        let result = do_military(world);
        assert_eq!(
            world.resource::<BattleReports>()[0].participant,
            participant
        );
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
    native.compare(|world, case| {
        assert_eq!(
            world.resource::<BattleReports>().len(),
            case.report_count_before
        );
        assert!(imperialism_simulation::do_military(world).is_none());
        let report = &world.resource::<BattleReports>()[case.report_count_before];
        let winner = report.participant.expect("one force withdrew");
        let after = GameSnapshot::capture(world);
        let survivor = |index: usize| {
            let forces_left = after
                .navy
                .task_forces()
                .collect::<std::collections::HashMap<_, _>>();
            let ships_left = after
                .navy
                .ships()
                .collect::<std::collections::HashMap<_, _>>();
            let force = forces_left.get(&forces[index]);
            let ship = ships_left.get(&ships[index]);
            let admiral = after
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

native!(advisory_map_missions_case16, |world, _: EmptyCase| {
    differential::select_and_queue_advisory_map_missions(world);
});

native!(army_movement_give_orders, |world, _: EmptyCase| {
    for index in 0..MajorNationId::COUNT {
        let nation = MajorNationId::new(index);
        let entity = world.resource::<NationEntities>().nation(nation).unwrap();
        if world.get::<AutoGreatPowerState>(entity).is_none()
            || matches!(
                world.nation::<CountryStatus>(nation),
                CountryStatus::ProtectorateOf(_)
            )
        {
            continue;
        }
        differential::do_army_movement(world, nation);
    }
});

native!(
    [
        reassess_control_sea_missions,
        reassess_control_sea_missions_damaged_ship
    ],
    |world, _: EmptyCase| {
        differential::reassess_control_sea_missions(world);
    }
);

native!(
    recompute_nation_order_priority_metrics,
    |world, _: EmptyCase| differential::recompute_nation_order_priority_metrics(world)
);
