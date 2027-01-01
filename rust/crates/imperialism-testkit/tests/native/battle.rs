//! Combat moves and interactive army battles.

use super::{EmptyCase, province_index, turn_options};
use imperialism_core::*;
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

fn combat_moves_result(state: &GameSnapshot, battles: Vec<PendingLandBattle>) -> CombatMovesResult {
    let units = state
        .military_units
        .entries()
        .map(|(id, unit)| MilitaryUnitPosition {
            id,
            tile: province_index(unit.stationed_province()),
        })
        .collect();
    CombatMovesResult { battles, units }
}

native!(combat_moves_uncontested, |state, _: EmptyCase| {
    assert!(differential::combat_moves(state, None).is_none());
    combat_moves_result(state, Vec::new())
});

native!(combat_moves_creates_battle, |state, _: EmptyCase| {
    let first = differential::combat_moves(state, None).expect("hostile stack creates a battle");
    combat_moves_result(state, vec![first.battle])
});

native!(auto_resolve_land_battle, |state, _: EmptyCase| {
    let continuation = state
        .run(do_combat_moves)
        .expect("hostile stack creates a battle");
    enter_land_battle(continuation, &mut state.continuation);
    let options = turn_options(state);
    let _ = state.run(|world| imperialism_core::auto_resolve_land_battle(options, world));
});

fn enter_battle(state: &mut GameSnapshot) {
    let continuation = state
        .run(do_combat_moves)
        .expect("hostile stack creates a battle");
    enter_land_battle(continuation, &mut state.continuation);
    let options = turn_options(state);
    state.run(|world| ensure_army_battle(options, world));
    let options = turn_options(state);
    assert_eq!(
        state
            .run(|world| apply_army_control(ArmyBattleControl::Auto, options, world))
            .unwrap()
            .completion,
        None
    );
}

fn snapshot(state: &GameSnapshot) -> differential::ArmyBattleSnapshot {
    differential::army_battle_snapshot(state).expect("battle still in progress")
}

fn finish_action(state: &mut GameSnapshot) {
    let options = turn_options(state);
    assert_eq!(
        state
            .run(|world| apply_army_control(ArmyBattleControl::Done, options, world))
            .unwrap()
            .completion,
        None
    );
}

native!(interactive_army_battle_done, |state, _: EmptyCase| {
    enter_battle(state);
    let initial = snapshot(state);
    finish_action(state);
    let snapshots = vec![initial, snapshot(state)];
    let options = turn_options(state);
    let _ = state.run(|world| imperialism_core::auto_resolve_land_battle(options, world));
    InteractiveBattleResult { snapshots }
});

native!(interactive_army_battle_retreat, |state, _: EmptyCase| {
    enter_battle(state);
    let snapshots = vec![snapshot(state)];
    let options = turn_options(state);
    assert!(
        state
            .run(|world| apply_army_control(ArmyBattleControl::Retreat, options, world))
            .unwrap()
            .completion
            .is_some()
    );
    InteractiveBattleResult { snapshots }
});

fn move_unit(state: &mut GameSnapshot, target: i32) -> i32 {
    let target = TacticalHex::from_index(target).unwrap();
    let options = turn_options(state);
    let (action, _) = state
        .run(|world| army_action_at(target, options, world))
        .unwrap();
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
    native.compare(|state, _| {
        enter_battle(state);
        let mut snapshots = vec![snapshot(state)];
        let mut actuals = Vec::new();
        for &target in &targets {
            actuals.push(move_unit(state, target));
            snapshots.push(snapshot(state));
        }
        assert_ne!(targets.last(), actuals.last());
        let options = turn_options(state);
        let _ = state.run(|world| imperialism_core::auto_resolve_land_battle(options, world));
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
        native.compare(|state, _| {
            enter_battle(state);
            let mut snapshots = vec![snapshot(state)];
            let mut actuals = Vec::new();
            for (&kind, &target) in kinds.iter().zip(&targets) {
                actuals.push(match kind {
                    0 => {
                        assert_eq!(target, -1);
                        finish_action(state);
                        -1
                    }
                    1 => move_unit(state, target),
                    2 => {
                        let target = TacticalHex::from_index(target).unwrap();
                        // The native script picks its target by GetTileCursor.
                        let cursor = if name == "interactive_army_battle_melee" {
                            HoverAction::Melee
                        } else {
                            HoverAction::Attack
                        };
                        assert_eq!(
                            imperialism_core::army_battle(&state.continuation)
                                .unwrap()
                                .hover_action(target, state.turn.active_nation),
                            cursor
                        );
                        let action =
                            differential::army_action_before_commit(state, target).unwrap();
                        assert!(matches!(action, ArmyAction::Attack { .. }));
                        -1
                    }
                    _ => panic!("unknown native tactical input kind {kind}"),
                });
                snapshots.push(snapshot(state));
            }
            let options = turn_options(state);
            let _ = state.run(|world| imperialism_core::auto_resolve_land_battle(options, world));
            InteractiveAttackResult {
                kinds,
                targets,
                actuals,
                snapshots,
            }
        })
    }
);

native!(combat_moves_resumes_after_battle, |state, _: EmptyCase| {
    let first =
        differential::combat_moves(state, None).expect("first hostile stack creates a battle");
    let first_battle = first.battle.clone();
    let second = differential::combat_moves(state, Some(first))
        .expect("remaining stack creates a second battle");
    combat_moves_result(state, vec![first_battle, second.battle])
});

native!(
    combat_moves_battle_then_later_movement,
    |state, _: EmptyCase| {
        let continuation =
            differential::combat_moves(state, None).expect("hostile stack creates a battle");
        let mut battles = vec![continuation.battle.clone()];
        if let Some(second) = differential::combat_moves(state, Some(continuation)) {
            battles.push(second.battle);
        }
        combat_moves_result(state, battles)
    }
);
