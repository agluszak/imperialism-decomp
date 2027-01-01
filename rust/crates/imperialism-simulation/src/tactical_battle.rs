#[cfg(test)]
mod tests;

use crate::army::{disband, units_by_id};
use crate::combat_moves::{
    resolve_land_battle, resume_after_land_battle, take_land_battle_continuation,
};
use crate::turn_flow::advance_turn;
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyBattleControl {
    Done,
    Auto,
    Skip,
    Retreat,
}

#[cfg(feature = "oracle")]
pub(crate) fn army_battle_differential_snapshot(
    rng: &SimulationRng,
    continuation: &TurnContinuation,
) -> Option<crate::differential::ArmyBattleSnapshot> {
    use crate::differential::{ArmyBattleSnapshot, ArmyBattleUnitSnapshot};

    let battle = &army_battle(continuation)?.inner;
    let mut units = battle
        .units
        .iter()
        .map(|unit| ArmyBattleUnitSnapshot {
            source: unit.source,
            side: match unit.side {
                BattleSide::Attacker => 0,
                BattleSide::Defender => 1,
            },
            tile: unit.tile,
            action_points: unit.action_points,
            strength: unit.strength,
            morale: unit.morale,
            state: match unit.state {
                TacticalUnitState::Ready => 0,
                TacticalUnitState::MoraleBroken => 1,
                TacticalUnitState::Retreated => 2,
                TacticalUnitState::Destroyed => 3,
            },
        })
        .collect::<Vec<_>>();
    units.sort_by_key(|unit| unit.source.get());
    Some(ArmyBattleSnapshot {
        selected: battle.selected.map(|unit| battle.units[unit].source),
        current_side: match battle.current_side {
            BattleSide::Attacker => 0,
            BattleSide::Defender => 1,
        },
        round: battle.round,
        outcome: match battle.outcome {
            BattleOutcome::InProgress => 0,
            BattleOutcome::AttackerWon => 1,
            BattleOutcome::DefenderWon => 2,
        },
        units,
        fort_strength: battle.fort_strength,
        crt_rand: rng.crt_rand.state(),
    })
}

/// A battle can take a province and create another encounter. Check the
/// participants again after each settlement, never taking over a live battle.
pub(crate) fn fight_unwatched_battles(world: &mut World) {
    while let TurnContinuation::LandBattle(next) = world.resource::<TurnContinuation>() {
        let battle = &next.battle;
        if next.army_battle.is_some()
            || world.resource::<TurnOptions>().tactical_battles
                && [battle.attacker_nation, battle.defender_nation]
                    .into_iter()
                    .filter_map(MajorNationId::from_nation)
                    .any(|nation| world.nation::<DiplomacyEligible>(nation).0)
        {
            break;
        }
        fight_land_battle(world);
    }
}

pub(crate) fn start_army_battle(
    interactive: bool,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    units: &DeployedUnits,
    continuation_state: &mut TurnContinuation,
) {
    let mut inner = Battle::init(
        turn,
        map,
        provinces,
        forts,
        rng,
        nations,
        homes,
        units,
        continuation_state,
    );
    if !interactive {
        for side in inner.sides.values_mut() {
            side.auto_play = true;
        }
    }
    inner.start(&mut rng.crt_rand);
    let TurnContinuation::LandBattle(continuation) = continuation_state else {
        unreachable!("battle initialization requires a pending land battle");
    };
    continuation.army_battle = Some(Box::new(ArmyBattle { inner }));
}

/// Fight out the pending or current battle and run the turn until its next stop.
pub fn auto_resolve_land_battle(options: TurnOptions, world: &mut World) -> TurnStop {
    fight_land_battle(world);
    advance_turn(options, world)
}

/// Headless Auto completes any pending deployment or action before taking
/// over the initiative order for both sides.
pub(crate) fn fight_land_battle(world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng_state: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         units: DeployedUnits,
         mut continuation: ResMut<TurnContinuation>| {
            if let Some((battle, rng)) = army_battle_mut(&mut rng_state, &mut continuation) {
                if !battle.live {
                    battle.sides[battle.current_side].auto_play = true;
                    battle.auto_deploy_current(rng);
                } else if battle.outcome == BattleOutcome::InProgress {
                    battle.advance_auto_pulse(rng);
                }
            } else {
                start_army_battle(
                    false,
                    &turn,
                    &map,
                    &provinces,
                    &forts,
                    &mut rng_state,
                    &nations,
                    &homes,
                    &units,
                    &mut continuation,
                );
            }
            let (battle, rng) =
                army_battle_mut(&mut rng_state, &mut continuation).expect("started army battle");
            battle.pump(None, rng);
        },
    );
    complete_army_battle(world);
}

fn complete_army_battle(world: &mut World) {
    let mut continuation =
        take_land_battle_continuation(&mut world.resource_mut::<TurnContinuation>());
    let battle = continuation
        .army_battle
        .as_deref()
        .expect("finished battle");
    let attacker_won = battle.inner.outcome == BattleOutcome::AttackerWon;
    let ids = world.access(|units: Query<(Entity, &MilitaryUnitId)>| units_by_id(&units));
    let mut destroyed = Vec::new();
    for (id, strength) in battle.inner.survivors() {
        let unit = ids[&id];
        world.entity_mut(unit).insert(Strength(strength));
        if strength == 0 {
            destroyed.push(unit);
        }
    }
    // The report includes casualties. The next stack must not encounter them.
    resolve_land_battle(&mut continuation, attacker_won, world);
    world.access(
        |mut missions: Query<&mut ArmyAssignment>, mut commands: Commands| {
            disband(&destroyed, &mut missions, &mut commands);
        },
    );
    resume_after_land_battle(continuation, world);
}

pub fn army_battle(continuation_state: &TurnContinuation) -> Option<&ArmyBattle> {
    match continuation_state {
        TurnContinuation::LandBattle(continuation) => continuation.army_battle.as_deref(),
        _ => None,
    }
}

fn army_battle_mut<'a>(
    rng: &'a mut SimulationRng,
    continuation_state: &'a mut TurnContinuation,
) -> Option<(&'a mut Battle, &'a mut RetailCrtRng)> {
    let TurnContinuation::LandBattle(continuation) = continuation_state else {
        return None;
    };
    Some((
        &mut continuation.army_battle.as_mut()?.inner,
        &mut rng.crt_rand,
    ))
}

/// Opens the pending land battle and pumps to local deployment or live input.
pub fn ensure_army_battle(options: TurnOptions, world: &mut World) {
    let stop = synchronize_army_battle(options, world).and_then(|progress| progress.completion);
    assert!(
        stop.is_none(),
        "interactive army battle ended before reaching local input"
    );
}

/// Creates the live battle for the current combat-moves continuation, if needed.
///
/// Returns a turn stop only if forced/opponent actions finish the battle before
/// the active nation receives input.
pub fn synchronize_army_battle(
    options: TurnOptions,
    world: &mut World,
) -> Option<ArmyBattleProgress> {
    if army_battle(world.resource::<TurnContinuation>()).is_some() {
        return None;
    }
    let TurnContinuation::LandBattle(_) = world.resource::<TurnContinuation>() else {
        return None;
    };
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         units: DeployedUnits,
         mut continuation: ResMut<TurnContinuation>| {
            start_army_battle(
                true,
                &turn,
                &map,
                &provinces,
                &forts,
                &mut rng,
                &nations,
                &homes,
                &units,
                &mut continuation,
            )
        },
    );
    Some(finish_army_action(options, world))
}

pub fn selected_army_unit(continuation: &TurnContinuation) -> Option<ArmyUnitView> {
    let battle = &army_battle(continuation)?.inner;
    battle.units[battle.selected?].view()
}

pub fn selected_army_unit_reachable_hexes<'a>(
    turn: &'a TurnState,
    continuation: &'a TurnContinuation,
) -> impl Iterator<Item = TacticalHex> + Clone + 'a {
    let battle = army_battle(continuation)
        .map(|battle| &battle.inner)
        .filter(|battle| {
            battle
                .selected_unit_for_action(turn.active_nation)
                .is_ok_and(|idx| !battle.live || battle.units[idx].tile >= 0)
        });
    battle.into_iter().flat_map(|battle| {
        TacticalHex::all().filter(move |hex| {
            if battle.live {
                battle.movement.cost(hex.index) > 0
            } else {
                battle.can_deploy(hex.index)
            }
        })
    })
}

pub fn army_action_at(
    target: TacticalHex,
    options: TurnOptions,
    world: &mut World,
) -> Result<(ArmyAction, ArmyBattleProgress), ArmyActionRejection> {
    world
        .access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             mut continuation: ResMut<TurnContinuation>| {
                dispatch_army_action(target, &turn, &mut rng, &mut continuation)
            },
        )
        .map(|action| (action, finish_army_action(options, world)))
}

#[cfg(feature = "oracle")]
pub(crate) fn army_action_before_commit(
    target: TacticalHex,
    turn: &TurnState,
    rng_state: &mut SimulationRng,
    continuation: &mut TurnContinuation,
) -> Result<ArmyAction, ArmyActionRejection> {
    let action = dispatch_army_action(target, turn, rng_state, continuation)?;
    let active = turn.active_nation;
    let (battle, rng) = army_battle_mut(rng_state, continuation).expect("action requires battle");
    assert!(battle.live);
    battle.pump(Some(active), rng);
    Ok(action)
}

fn controlled_army_unit<'a>(
    turn: &TurnState,
    rng_state: &'a mut SimulationRng,
    continuation: &'a mut TurnContinuation,
) -> Result<(&'a mut Battle, usize, &'a mut RetailCrtRng), ArmyActionRejection> {
    let active = turn.active_nation;
    let (battle, rng) =
        army_battle_mut(rng_state, continuation).ok_or(ArmyActionRejection::NoLiveBattle)?;
    let selected = battle.selected_unit_for_action(active)?;
    Ok((battle, selected, rng))
}

fn dispatch_army_action(
    target: TacticalHex,
    turn: &TurnState,
    rng_state: &mut SimulationRng,
    continuation: &mut TurnContinuation,
) -> Result<ArmyAction, ArmyActionRejection> {
    let (battle, selected, rng) = controlled_army_unit(turn, rng_state, continuation)?;
    let action = battle.action_at(target, selected, rng)?;
    if !battle.live && battle.sides[battle.current_side].ready {
        battle.handover_deployment(rng);
    }
    Ok(action)
}

pub fn cycle_selected_army_target(
    turn: &TurnState,
    rng: &mut SimulationRng,
    continuation: &mut TurnContinuation,
) -> Result<ArmyTargetCycle, ArmyActionRejection> {
    let (battle, selected, _) = controlled_army_unit(turn, rng, continuation)?;
    battle.cycle_target(selected)
}

pub fn apply_army_control(
    control: ArmyBattleControl,
    options: TurnOptions,
    world: &mut World,
) -> Result<ArmyBattleProgress, ArmyActionRejection> {
    use ArmyBattleControl::*;
    let suspended = world.access(
        |turn: Res<TurnState>,
         mut rng_state: ResMut<SimulationRng>,
         mut continuation: ResMut<TurnContinuation>| {
            let (battle, selected, rng) =
                controlled_army_unit(&turn, &mut rng_state, &mut continuation)?;
            let side = battle.current_side;
            match control {
                Done if !battle.live => battle.select_next_deployment(),
                Done => battle.finish_action(),
                Skip => {
                    if battle.units[selected].unit_type.tactical_category()
                        == ArmyUnitCategory::Engineers
                    {
                        return Ok(Some(battle.suspend()));
                    }
                    battle.sides[side].skip_to_engineers = true;
                    battle.finish_action();
                }
                // TArmyPlayer::ProceedAfterBattleIntroAccepted assigns positions.
                // Only Auto during live play hands command to the AI.
                Auto if !battle.live => battle.auto_deploy_current(rng),
                Retreat if !battle.live => battle.handover_deployment(rng),
                Auto | Retreat => {
                    let army = &mut battle.sides[side];
                    if control == Retreat {
                        army.retreat_ordered = true;
                        army.last_stance = None;
                    }
                    army.auto_play = true;
                    battle.update_stance(side);
                    battle.advance_auto_pulse(rng);
                }
            }
            Ok(None)
        },
    )?;
    Ok(match suspended {
        Some(progress) => progress,
        None if control == Skip => pump_army_battle(options, world),
        None => finish_army_action(options, world),
    })
}

fn finish_army_action(options: TurnOptions, world: &mut World) -> ArmyBattleProgress {
    let suspended = world.access(
        |mut rng: ResMut<SimulationRng>, mut continuation: ResMut<TurnContinuation>| {
            let (battle, _) = army_battle_mut(&mut rng, &mut continuation).expect("army battle");
            (!battle.live).then(|| battle.suspend())
        },
    );
    suspended.unwrap_or_else(|| pump_army_battle(options, world))
}

fn pump_army_battle(options: TurnOptions, world: &mut World) -> ArmyBattleProgress {
    let finished = world.access(
        |turn: Res<TurnState>,
         mut rng_state: ResMut<SimulationRng>,
         mut continuation: ResMut<TurnContinuation>| {
            let (battle, rng) =
                army_battle_mut(&mut rng_state, &mut continuation).expect("army battle");
            if !battle.pump(Some(turn.active_nation), rng) {
                return Err(battle.suspend());
            }
            let summary = battle.summary();
            battle.events.push(ArmyBattleEvent::Result(summary));
            Ok((summary, std::mem::take(&mut battle.events)))
        },
    );
    let (summary, events) = match finished {
        Ok(finished) => finished,
        Err(suspended) => return suspended,
    };
    complete_army_battle(world);
    ArmyBattleProgress {
        events,
        completion: Some(TacticalResult {
            winner: Some(summary.winner),
            stop: advance_turn(options, world),
        }),
    }
}
