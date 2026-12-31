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

fn combat_moves_result(state: &GameState, battles: Vec<PendingLandBattle>) -> CombatMovesResult {
    let units = state
        .military_units()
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
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    let _ = state.auto_resolve_land_battle(turn_options(state));
});

fn enter_battle(state: &mut GameState) {
    let continuation = state
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    state.ensure_army_battle(turn_options(state));
    assert_eq!(
        state
            .apply_army_control(ArmyBattleControl::Auto, turn_options(state))
            .unwrap()
            .completion,
        None
    );
}

fn snapshot(state: &GameState) -> differential::ArmyBattleSnapshot {
    differential::army_battle_snapshot(state).expect("battle still in progress")
}

fn finish_action(state: &mut GameState) {
    assert_eq!(
        state
            .apply_army_control(ArmyBattleControl::Done, turn_options(state))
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
    let _ = state.auto_resolve_land_battle(turn_options(state));
    InteractiveBattleResult { snapshots }
});

native!(interactive_army_battle_retreat, |state, _: EmptyCase| {
    enter_battle(state);
    let snapshots = vec![snapshot(state)];
    assert!(
        state
            .apply_army_control(ArmyBattleControl::Retreat, turn_options(state))
            .unwrap()
            .completion
            .is_some()
    );
    InteractiveBattleResult { snapshots }
});

fn move_unit(state: &mut GameState, target: i32) -> i32 {
    let target = TacticalHex::from_index(target).unwrap();
    let options = turn_options(state);
    let (action, _) = state
        .act(|player| player.army_action_at(target, options))
        .0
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
        let _ = state.auto_resolve_land_battle(turn_options(state));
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
                            state
                                .army_battle()
                                .unwrap()
                                .hover_action(target, state.turn().active_nation),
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
            let _ = state.auto_resolve_land_battle(turn_options(state));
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
