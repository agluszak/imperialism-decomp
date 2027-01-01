use super::*;
use crate::navy_orders::execution::{prune_sunk_force_ships, resume_after_naval_battle};
use imperialism_model::{
    Defeated, Exchange, Experience, FleetMembers, FleetRoster, NationId, NavalBattleAction,
    NavyActionRejection, NavyBattle, NavyBattleStage, NavyTargeting, Owner, PendingNavalBattle,
    ShipId, ShipType, SimulationRng, Strength, TacticalResult, TurnContinuation, TurnState,
};

/// A naval command includes any automatic moves and reaction fire it triggers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NavyBattleProgress {
    pub completion: Option<TacticalResult>,
    pub damaged_tiles: Vec<i32>,
}

pub(super) fn commit_outcome(battle: &NavyBattle, pending: &PendingNavalBattle, world: &mut World) {
    let roster = world.resource::<FleetRoster>();
    let forces = [pending.attacker, pending.defender]
        .map(|force| roster.task_force(force).expect("the fleets met"));
    let ships: Vec<_> = battle
        .units
        .iter()
        .map(|unit| (roster.ship(unit.ship).expect("the ship fought"), unit))
        .collect();
    for (ship, unit) in ships {
        let strength = unit.strength.clamp(0, i32::from(i16::MAX)) as i16;
        world.entity_mut(ship).insert(Strength(strength));
    }
    for force in forces {
        world.entity_mut(force).insert(Defeated(true));
    }
    for force in forces {
        prune_sunk_force_ships(force, world);
    }
}

pub fn navy_battle(continuation_state: &TurnContinuation) -> Option<&NavyBattle> {
    match continuation_state {
        imperialism_model::TurnContinuation::NavalBattle(continuation) => {
            continuation.navy_battle.as_deref()
        }
        _ => None,
    }
}

pub fn ensure_navy_battle(options: TurnOptions, world: &mut World) {
    let stop = synchronize_navy_battle(options, world);
    assert!(
        stop.is_none(),
        "interactive navy battle ended before reaching local input"
    );
}

pub fn synchronize_navy_battle(options: TurnOptions, world: &mut World) -> Option<TacticalResult> {
    let winner = world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>,
         mut continuation: ResMut<TurnContinuation>| {
            let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
                return None;
            };
            if orders.navy_battle.is_some() {
                return None;
            }
            let active = turn.active_nation;
            let mut exchange = Exchange::new(&mut rng.crt_rand, false);
            let battle = orders.start_battle(&roster, &forces, &ships, Some(active), exchange.rng);
            let side = battle.pump_until_active_input(active, &mut exchange)?;
            Some(battle.sides[side].nation)
        },
    )?;
    Some(finish_navy_battle(winner, options, world))
}

pub fn set_navy_targeting(targeting: NavyTargeting, continuation: &mut TurnContinuation) {
    if let TurnContinuation::NavalBattle(orders) = continuation
        && let Some(battle) = &mut orders.navy_battle
    {
        let side = battle.current_side();
        battle.sides[side].targeting = targeting;
    }
}

/// Apply one command to the encounter held by the current orders scan.
/// Only headless Auto can start a pending encounter without first synchronizing it.
pub fn apply_navy_action(
    action: NavalBattleAction,
    options: TurnOptions,
    world: &mut World,
) -> Result<NavyBattleProgress, NavyActionRejection> {
    let (winner, damaged_tiles) = world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>,
         mut continuation: ResMut<TurnContinuation>| {
            let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
                return Err(NavyActionRejection::NoLiveBattle);
            };
            let active = turn.active_nation;
            let report_damage = action != NavalBattleAction::Auto
                && orders
                    .navy_battle
                    .as_ref()
                    .is_some_and(|battle| battle.stage() == NavyBattleStage::Live);
            let mut exchange = Exchange::new(&mut rng.crt_rand, report_damage);
            let battle = if let Some(battle) = &mut orders.navy_battle {
                battle.apply(action, active, &mut exchange)?;
                battle.as_mut()
            } else if action == NavalBattleAction::Auto {
                orders.start_battle(&roster, &forces, &ships, None, exchange.rng)
            } else {
                return Err(NavyActionRejection::NoLiveBattle);
            };
            Ok(
                match battle.pump_until_active_input(active, &mut exchange) {
                    Some(side) => (Some(battle.sides[side].nation), Vec::new()),
                    None => (None, exchange.damaged_tiles(&battle.units)),
                },
            )
        },
    )?;
    Ok(NavyBattleProgress {
        completion: winner.map(|winner| finish_navy_battle(winner, options, world)),
        damaged_tiles,
    })
}

fn finish_navy_battle(winner: NationId, options: TurnOptions, world: &mut World) -> TacticalResult {
    TacticalResult {
        winner: Some(winner),
        stop: resume_after_naval_battle(options, world),
    }
}

#[cfg(feature = "oracle")]
pub(crate) fn navy_tactical_init_snapshot(
    our: TaskForceId,
    enemy: TaskForceId,
    turn: &TurnState,
    rng: &mut SimulationRng,
    roster: &FleetRoster,
    forces: &Query<(&Owner, Option<&FleetMembers>)>,
    ships: &Query<(&ShipId, &ShipType, &Strength, &Experience)>,
) -> crate::differential::NavyTacticalInitSnapshot {
    let battle = NavyBattle::new(
        roster,
        forces,
        ships,
        [our, enemy],
        Some(turn.active_nation),
        &mut rng.crt_rand,
    );
    crate::differential::NavyTacticalInitSnapshot {
        column_count: battle.battlefield_column_count,
        current_side: battle.current_side() as i32,
        side0_nation: i32::from(battle.sides[BattleSide::Attacker].nation.get()),
        side1_nation: i32::from(battle.sides[BattleSide::Defender].nation.get()),
        side0_selected: i32::from(
            battle
                .units
                .iter()
                .any(|unit| unit.side == BattleSide::Attacker && unit.can_fire),
        ),
        side1_selected: i32::from(
            battle
                .units
                .iter()
                .any(|unit| unit.side == BattleSide::Defender && unit.can_fire),
        ),
        side0_tiles: battle.deployable_tiles(BattleSide::Attacker),
        side1_tiles: battle.deployable_tiles(BattleSide::Defender),
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::opposing_forces;
    use super::*;
    use crate::StartGame;
    use crate::navy_orders::execution::{carry_out_navy_orders, pending_naval_battle};
    use crate::test_support::{OPTIONS, game_state, navy_record};

    #[test]
    fn player_as_defender_deployment_reaches_a_live_selected_ship() {
        let mut state = game_state();
        let player = NationId::new(0);
        let hostile = NationId::new(1);
        state.turn.active_nation = player;
        state.diplomacy.relationships[player][hostile] = DiplomaticRelationship::War;
        state.diplomacy.relationships[hostile][player] = DiplomaticRelationship::War;
        opposing_forces(&mut state, hostile, player, OceanZoneId::new(0));
        let world = &mut state.start();
        let continuation = carry_out_navy_orders(world).expect("player encounter");
        *world.resource_mut::<TurnContinuation>() =
            imperialism_model::TurnContinuation::NavalBattle(continuation);
        ensure_navy_battle(OPTIONS, world);
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::stage),
            Some(NavyBattleStage::Deploying)
        );
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::current_side),
            Some(BattleSide::Defender)
        );
        let before = GameSnapshot::capture(world);
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(-1), OPTIONS, world),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert!(
            GameSnapshot::capture(world) == before,
            "invalid deployment preserves the battle and RNG"
        );
        let deploy_tile = 5 * 29;
        assert!(
            navy_battle(world.resource())
                .unwrap()
                .selected_reachable_tiles()
                .any(|tile| tile == deploy_tile)
        );
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(deploy_tile), OPTIONS, world)
                .expect("deploy click"),
            NavyBattleProgress::default()
        );
        let battle = navy_battle(world.resource()).expect("live battle remains");
        assert_eq!(battle.stage(), NavyBattleStage::Live);
        assert!(battle.selected_unit().is_some());
        set_navy_targeting(NavyTargeting::Crew, &mut world.resource_mut());
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::targeting),
            Some(NavyTargeting::Crew)
        );
    }

    #[test]
    fn manual_move_and_fire_commit_a_sinking_and_resume_orders() {
        let mut state = game_state();
        let player = state.turn.active_nation;
        let [(ship, attacker), (target, defender)] =
            opposing_forces(&mut state, player, NationId::new(1), OceanZoneId::new(0));
        state.navy[target].strength = 1;
        let mut orders = NavyOrdersContinuation::player_encounter(attacker, defender);
        let world = &mut state.start();
        world.access(
            |mut rng: ResMut<SimulationRng>,
             roster: Res<FleetRoster>,
             forces: Query<(&Owner, Option<&FleetMembers>)>,
             ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>| {
                orders.start_battle(&roster, &forces, &ships, Some(player), &mut rng.crt_rand);
            },
        );
        // Frigate attacker deployment rows fall outside the retail board.
        // Start from an already deployed tactical position for live input.
        let battle = orders.navy_battle.as_mut().unwrap();
        for (index, tile) in [7, 9].into_iter().enumerate() {
            battle.units[index].tile = tile;
            battle.occupants[tile as usize] = Some(index);
        }
        battle.units[1].can_fire = false;
        battle.set_current_selection(0);
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::NavalBattle(orders);
        assert!(
            navy_battle(world.resource())
                .unwrap()
                .selected_reachable_tiles()
                .any(|tile| tile == 8)
        );
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(8), OPTIONS, world),
            Ok(NavyBattleProgress::default())
        );
        let moved = navy_battle(world.resource())
            .unwrap()
            .selected_unit()
            .unwrap();
        assert_eq!((moved.ship, moved.tile), (ship, 8));
        set_navy_targeting(NavyTargeting::Crew, &mut world.resource_mut());
        let result = apply_navy_action(NavalBattleAction::Click(9), OPTIONS, world)
            .unwrap()
            .completion
            .expect("ship sank");
        assert_eq!(result.winner, Some(player));
        assert_eq!(result.stop, imperialism_model::TurnStop::PlayerOrders);
        assert!(!navy_record(world).ships().any(|(id, _)| id == target));
        assert!(navy_record(world).ships().any(|(id, _)| id == ship));
        assert!(pending_naval_battle(world.resource()).is_none());
    }

    #[test]
    fn only_auto_can_start_a_pending_encounter_and_commit_it_once() {
        let mut state = game_state();
        let [(_, attacker), (_, defender)] = opposing_forces(
            &mut state,
            NationId::new(0),
            NationId::new(1),
            OceanZoneId::new(0),
        );
        state.continuation = TurnContinuation::NavalBattle(
            NavyOrdersContinuation::player_encounter(attacker, defender),
        );
        let before = state.clone();
        let world = &mut state.start();
        assert_eq!(
            apply_navy_action(NavalBattleAction::Done, OPTIONS, world),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(GameSnapshot::capture(world) == before);
        let auto = NavalBattleAction::Auto;
        assert!(
            apply_navy_action(auto, OPTIONS, world)
                .unwrap()
                .completion
                .is_some()
        );
        assert!(pending_naval_battle(world.resource()).is_none());
        let after = GameSnapshot::capture(world);
        assert_eq!(
            apply_navy_action(auto, OPTIONS, world),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(GameSnapshot::capture(world) == after);
    }
}
