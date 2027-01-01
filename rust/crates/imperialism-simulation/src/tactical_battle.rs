#[cfg(test)]
mod tests;

use crate::combat_moves::{combat_moves_phase, resolve_land_battle};
use crate::turn_flow::advance_turn;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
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

/// A finished battle must publish losses and remove casualties before the
/// next stack reads its garrison. A saved battle resumes with the unplayed
/// stacks, so no second sort or initiative draw occurs.
pub(crate) fn combat_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        (
            complete_army_battle
                .pipe(resolve_land_battle)
                .run_if(|pending: Res<TurnContinuation>| battle_finished(&pending)),
            // Only a new march posts the next phase. A completed battle
            // resumes the phase saved by its caller.
            (|mut turn: ResMut<TurnState>| turn.phase = PhaseCode::MILITARY_CLEANUP)
                .run_if(|pending: Res<TurnContinuation>| *pending == TurnContinuation::None),
            combat_moves_phase(),
        )
            .chain()
            .run_if(marches_due),
        (deploy_unwatched, fight_to_completion)
            .chain()
            .run_if(unwatched),
    )
        .chain()
}

pub(crate) fn battle_finished(pending: &TurnContinuation) -> bool {
    army_battle(pending).is_some_and(|battle| battle.inner.outcome != BattleOutcome::InProgress)
}

fn marches_due(turn: Res<TurnState>, pending: Res<TurnContinuation>) -> bool {
    (turn.phase == PhaseCode::COMBAT_MOVES && *pending == TurnContinuation::None)
        || battle_finished(&pending)
}

fn unwatched(
    pending: Res<TurnContinuation>,
    options: Res<TurnOptions>,
    nations: Res<NationEntities>,
    eligible: Query<&DiplomacyEligible>,
) -> bool {
    let TurnContinuation::LandBattle(next) = &*pending else {
        return false;
    };
    let battle = &next.battle;
    next.army_battle.is_none()
        && !(options.tactical_battles
            && [battle.attacker_nation, battle.defender_nation]
                .into_iter()
                .filter_map(MajorNationId::from_nation)
                .any(|id| nations.read(id, &eligible).0))
}

#[derive(Event)]
pub(crate) struct StartArmyBattle {
    pub interactive: bool,
}

fn deploy_unwatched(mut commands: Commands) {
    commands.trigger(StartArmyBattle { interactive: false });
}

pub(crate) fn start_army_battle(
    start: On<StartArmyBattle>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    forts: Query<&Fortification>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    units: DeployedUnits,
    mut pending: ResMut<TurnContinuation>,
) {
    let TurnContinuation::LandBattle(next) = &mut *pending else {
        return;
    };
    let site = next.battle.province;
    let at_capital = |nation: NationId| {
        nations
            .get(nation, &homes)
            .and_then(|home| home.0)
            .is_some_and(|home| map[home].province == Some(site))
    };
    let soldiers = units
        .iter()
        .map(|(&id, &kind, &strength, &experience, &order)| {
            (id, (kind, strength, experience, order))
        });
    let mut inner = Battle::init(
        &next.battle,
        &map,
        provinces.read(site, &forts).0,
        start.interactive.then_some(turn.active_nation),
        at_capital,
        soldiers,
        &mut rng,
    );
    inner.start(&mut rng.crt_rand);
    next.army_battle = Some(Box::new(ArmyBattle { inner }));
}

/// Finish just this encounter. The player's preference applies again when
/// the next stack meets a garrison.
pub fn auto_resolve_land_battle(options: TurnOptions, world: &mut World) -> TurnStop {
    if army_battle(world.resource()).is_none() {
        world.trigger(StartArmyBattle { interactive: false });
        world
            .run_system_cached(fight_to_completion)
            .expect("a battle is pending");
    } else {
        world
            .run_system_cached(take_command)
            .expect("a battle is in progress");
    }
    advance_turn(options, world)
}

/// Headless Auto completes any pending deployment or action before taking
/// over the initiative order for both sides.
fn take_command(mut rng: ResMut<SimulationRng>, mut pending: ResMut<TurnContinuation>) {
    let battle = army_battle_mut(&mut pending).expect("started army battle");
    let rng = &mut rng.crt_rand;
    if !battle.live {
        battle.sides[battle.current_side].auto_play = true;
        battle.auto_deploy_current(rng);
    } else if battle.outcome == BattleOutcome::InProgress {
        battle.advance_auto_pulse(rng);
    }
    battle.pump(None, rng);
}

fn fight_to_completion(mut rng: ResMut<SimulationRng>, mut pending: ResMut<TurnContinuation>) {
    let battle = army_battle_mut(&mut pending).expect("started army battle");
    let rng = &mut rng.crt_rand;
    battle.pump(None, rng);
}

fn complete_army_battle(
    pending: Res<TurnContinuation>,
    mut units: Query<(Entity, &MilitaryUnitId, &mut Strength)>,
) -> (bool, Vec<Entity>) {
    let battle = &army_battle(&pending).expect("finished battle").inner;
    let mut losses: std::collections::HashMap<_, _> = battle.survivors().collect();
    let mut destroyed = Vec::new();
    for (unit, id, mut strength) in &mut units {
        if let Some(after) = losses.remove(id) {
            strength.0 = after;
            if after == 0 {
                destroyed.push(unit);
            }
        }
    }
    assert!(
        losses.is_empty(),
        "battle participants must survive until the report"
    );
    (battle.outcome == BattleOutcome::AttackerWon, destroyed)
}

pub fn army_battle(continuation_state: &TurnContinuation) -> Option<&ArmyBattle> {
    match continuation_state {
        TurnContinuation::LandBattle(continuation) => continuation.army_battle.as_deref(),
        _ => None,
    }
}

fn army_battle_mut(pending: &mut TurnContinuation) -> Result<&mut Battle, ArmyActionRejection> {
    let TurnContinuation::LandBattle(next) = pending else {
        return Err(ArmyActionRejection::NoLiveBattle);
    };
    next.army_battle
        .as_mut()
        .map(|battle| &mut battle.inner)
        .ok_or(ArmyActionRejection::NoLiveBattle)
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
    world.trigger(StartArmyBattle { interactive: true });
    let (_, progress) =
        play_order(BattleOrder::Begin, options, world).expect("a battle just opened");
    Some(progress)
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
    let (action, progress) = play_order(BattleOrder::Target(target), options, world)?;
    Ok((action.expect("a valid hex order has an action"), progress))
}

#[cfg(feature = "oracle")]
pub(crate) fn army_action_before_commit(
    target: TacticalHex,
    turn: &TurnState,
    rng_state: &mut SimulationRng,
    continuation: &mut TurnContinuation,
) -> Result<ArmyAction, ArmyActionRejection> {
    let active = turn.active_nation;
    let battle = army_battle_mut(continuation)?;
    let rng = &mut rng_state.crt_rand;
    let action = target_action(battle, target, active, rng)?;
    assert!(battle.live);
    battle.pump(Some(active), rng);
    Ok(action)
}

fn target_action(
    battle: &mut Battle,
    target: TacticalHex,
    active: NationId,
    rng: &mut RetailCrtRng,
) -> Result<ArmyAction, ArmyActionRejection> {
    let selected = battle.selected_unit_for_action(active)?;
    let action = battle.action_at(target, selected, rng)?;
    if !battle.live && battle.sides[battle.current_side].ready {
        battle.handover_deployment(rng);
    }
    Ok(action)
}

pub fn cycle_selected_army_target(
    active: NationId,
    continuation: &mut TurnContinuation,
) -> Result<ArmyTargetCycle, ArmyActionRejection> {
    let battle = army_battle_mut(continuation)?;
    let selected = battle.selected_unit_for_action(active)?;
    battle.cycle_target(selected)
}

pub fn apply_army_control(
    control: ArmyBattleControl,
    options: TurnOptions,
    world: &mut World,
) -> Result<ArmyBattleProgress, ArmyActionRejection> {
    play_order(BattleOrder::Control(control), options, world).map(|(_, progress)| progress)
}

enum BattleOrder {
    Begin,
    Target(TacticalHex),
    Control(ArmyBattleControl),
}

/// UI input is synchronous. Only a terminal result re-enters the turn schedule.
fn play_order(
    order: BattleOrder,
    options: TurnOptions,
    world: &mut World,
) -> Result<(Option<ArmyAction>, ArmyBattleProgress), ArmyActionRejection> {
    let (action, mut progress) = world
        .run_system_cached_with(play_to_next_order, order)
        .expect("a game is running")?;
    if battle_finished(world.resource()) {
        let summary = army_battle(world.resource())
            .expect("finished battle")
            .inner
            .summary();
        progress.events.push(ArmyBattleEvent::Result(summary));
        progress.completion = Some(TacticalResult {
            winner: Some(summary.winner),
            stop: advance_turn(options, world),
        });
    }
    Ok((action, progress))
}

fn play_to_next_order(
    In(order): In<BattleOrder>,
    turn: Res<TurnState>,
    mut rng_state: ResMut<SimulationRng>,
    mut continuation: ResMut<TurnContinuation>,
) -> Result<(Option<ArmyAction>, ArmyBattleProgress), ArmyActionRejection> {
    let mut action = None;
    let battle = army_battle_mut(&mut continuation)?;
    let rng = &mut rng_state.crt_rand;
    let pump = match order {
        BattleOrder::Begin => battle.live,
        BattleOrder::Target(target) => {
            action = Some(target_action(battle, target, turn.active_nation, rng)?);
            battle.live
        }
        BattleOrder::Control(control) => {
            let selected = battle.selected_unit_for_action(turn.active_nation)?;
            if control == ArmyBattleControl::Skip
                && battle.units[selected].unit_type.tactical_category()
                    == ArmyUnitCategory::Engineers
            {
                return Ok((None, battle.suspend()));
            }
            apply_control(battle, control, rng);
            battle.live || control == ArmyBattleControl::Skip
        }
    };
    if pump {
        battle.pump(Some(turn.active_nation), rng);
    }
    Ok((action, battle.suspend()))
}

fn apply_control(battle: &mut Battle, control: ArmyBattleControl, rng: &mut RetailCrtRng) {
    use ArmyBattleControl::*;
    let side = battle.current_side;
    match control {
        Done if !battle.live => battle.select_next_deployment(),
        Done => battle.finish_action(),
        Skip => {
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
}
