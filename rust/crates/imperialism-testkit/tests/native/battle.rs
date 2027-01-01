//! Combat moves and interactive army battles.

use super::{EmptyCase, province_index, turn_options};
use bevy_ecs::prelude::World;
use imperialism_model::*;
use imperialism_simulation::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct InteractiveBattleResult {
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct InteractiveMoveResult {
    targets: Vec<i32>,
    actuals: Vec<i32>,
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct InteractiveAttackResult {
    kinds: Vec<i32>,
    targets: Vec<i32>,
    actuals: Vec<i32>,
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct MilitaryUnitPosition {
    id: MilitaryUnitId,
    tile: i32,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CombatMovesResult {
    battles: Vec<PendingLandBattle>,
    units: Vec<MilitaryUnitPosition>,
}

fn combat_moves_result(world: &World, battles: Vec<PendingLandBattle>) -> CombatMovesResult {
    let units = GameSnapshot::capture(world)
        .military_units
        .entries()
        .map(|(id, unit)| MilitaryUnitPosition {
            id,
            tile: province_index(unit.stationed_province),
        })
        .collect();
    CombatMovesResult { battles, units }
}

native!(combat_moves_uncontested, |world, _: EmptyCase| {
    assert!(differential::combat_moves(world, None).is_none());
    combat_moves_result(world, Vec::new())
});

native!(combat_moves_creates_battle, |world, _: EmptyCase| {
    let first = differential::combat_moves(world, None).expect("hostile stack creates a battle");
    combat_moves_result(world, vec![first.battle])
});

native!(auto_resolve_land_battle, |world, _: EmptyCase| {
    let continuation = do_combat_moves(world).expect("hostile stack creates a battle");
    enter_land_battle(continuation, &mut world.resource_mut());
    let options = turn_options(world);
    let _ = imperialism_simulation::auto_resolve_land_battle(options, world);
});

fn enter_battle(world: &mut World) {
    let continuation = do_combat_moves(world).expect("hostile stack creates a battle");
    enter_land_battle(continuation, &mut world.resource_mut());
    let options = turn_options(world);
    ensure_army_battle(options, world);
    let options = turn_options(world);
    assert_eq!(
        apply_army_control(ArmyBattleControl::Auto, options, world)
            .unwrap()
            .completion,
        None
    );
}

fn snapshot(world: &World) -> differential::ArmyBattleSnapshot {
    differential::army_battle_snapshot(world).expect("battle still in progress")
}

fn finish_action(world: &mut World) {
    let options = turn_options(world);
    assert_eq!(
        apply_army_control(ArmyBattleControl::Done, options, world)
            .unwrap()
            .completion,
        None
    );
}

native!(interactive_army_battle_done, |world, _: EmptyCase| {
    enter_battle(world);
    let initial = snapshot(world);
    finish_action(world);
    let snapshots = vec![initial, snapshot(world)];
    let options = turn_options(world);
    let _ = imperialism_simulation::auto_resolve_land_battle(options, world);
    InteractiveBattleResult { snapshots }
});

native!(interactive_army_battle_retreat, |world, _: EmptyCase| {
    enter_battle(world);
    let snapshots = vec![snapshot(world)];
    let options = turn_options(world);
    assert!(
        apply_army_control(ArmyBattleControl::Retreat, options, world)
            .unwrap()
            .completion
            .is_some()
    );
    InteractiveBattleResult { snapshots }
});

fn move_unit(world: &mut World, target: i32) -> i32 {
    let target = TacticalHex::from_index(target).unwrap();
    let options = turn_options(world);
    let (action, _) = army_action_at(target, options, world).unwrap();
    let ArmyAction::Move(moved) = action else {
        panic!("native move target must classify as Move");
    };
    moved.to.index()
}

// The oracle picks legal targets dynamically. Replay only those inputs and
// compute every destination and intermediate snapshot independently.
oracle!(interactive_army_battle_move, |name| {
    let native = imperialism_testkit::run_native::<EmptyCase, InteractiveMoveResult>(name)?;
    let targets = native.result.targets.clone();
    native.compare(|world, _| {
        enter_battle(world);
        let mut snapshots = vec![snapshot(world)];
        let mut actuals = Vec::new();
        for &target in &targets {
            actuals.push(move_unit(world, target));
            snapshots.push(snapshot(world));
        }
        assert_ne!(targets.last(), actuals.last());
        let options = turn_options(world);
        let _ = imperialism_simulation::auto_resolve_land_battle(options, world);
        InteractiveMoveResult {
            targets,
            actuals,
            snapshots,
        }
    })
});

oracle!(
    [
        interactive_army_battle_melee,
        interactive_army_battle_ranged
    ],
    |name| {
        let native = imperialism_testkit::run_native::<EmptyCase, InteractiveAttackResult>(name)?;
        let kinds = native.result.kinds.clone();
        let targets = native.result.targets.clone();
        assert_eq!(kinds.len(), targets.len());
        assert!(kinds.contains(&2), "script must include an attack");
        native.compare(|world, _| {
            enter_battle(world);
            let mut snapshots = vec![snapshot(world)];
            let mut actuals = Vec::new();
            for (&kind, &target) in kinds.iter().zip(&targets) {
                actuals.push(match kind {
                    0 => {
                        assert_eq!(target, -1);
                        finish_action(world);
                        -1
                    }
                    1 => move_unit(world, target),
                    2 => {
                        let target = TacticalHex::from_index(target).unwrap();
                        // The native script picks its target by GetTileCursor.
                        let cursor = if name == "interactive_army_battle_melee" {
                            HoverAction::Melee
                        } else {
                            HoverAction::Attack
                        };
                        assert_eq!(
                            imperialism_simulation::army_battle(world.resource())
                                .unwrap()
                                .hover_action(target, world.resource::<TurnState>().active_nation),
                            cursor
                        );
                        let action =
                            differential::army_action_before_commit(world, target).unwrap();
                        assert!(matches!(action, ArmyAction::Attack { .. }));
                        -1
                    }
                    _ => panic!("unknown native tactical input kind {kind}"),
                });
                snapshots.push(snapshot(world));
            }
            let options = turn_options(world);
            let _ = imperialism_simulation::auto_resolve_land_battle(options, world);
            InteractiveAttackResult {
                kinds,
                targets,
                actuals,
                snapshots,
            }
        })
    }
);

native!(combat_moves_resumes_after_battle, |world, _: EmptyCase| {
    let first =
        differential::combat_moves(world, None).expect("first hostile stack creates a battle");
    let first_battle = first.battle.clone();
    let second = differential::combat_moves(world, Some(first))
        .expect("remaining stack creates a second battle");
    combat_moves_result(world, vec![first_battle, second.battle])
});

native!(
    combat_moves_battle_then_later_movement,
    |world, _: EmptyCase| {
        let continuation =
            differential::combat_moves(world, None).expect("hostile stack creates a battle");
        let mut battles = vec![continuation.battle.clone()];
        if let Some(second) = differential::combat_moves(world, Some(continuation)) {
            battles.push(second.battle);
        }
        combat_moves_result(world, battles)
    }
);
