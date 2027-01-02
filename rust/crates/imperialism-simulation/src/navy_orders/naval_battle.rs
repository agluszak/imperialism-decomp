use super::*;
use crate::navy_orders::execution::InteractiveNavy;
use bevy_ecs::system::SystemParam;
use imperialism_model::{
    Defeated, Exchange, Experience, FleetMembers, FleetRoster, NationId, NavalBattleAction,
    NavyActionRejection, NavyBattle, NavyBattleStage, NavyTargeting, Owner, ShipId, ShipType,
    SimulationRng, Strength, TacticalResult, TurnContinuation, TurnState,
};

/// A naval command includes any automatic moves and reaction fire it triggers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NavyBattleProgress {
    pub completion: Option<TacticalResult>,
    pub damaged_tiles: Vec<i32>,
}

pub(super) fn commit_outcome(
    resume: Res<InteractiveNavy>,
    roster: Res<FleetRoster>,
    mut ships: Query<&mut Strength, With<ShipId>>,
    mut forces: Query<&mut Defeated, With<TaskForceId>>,
    mut commands: Commands,
) {
    let Some(orders) = &resume.0 else { return };
    let battle = orders.navy_battle.as_ref().expect("completed naval battle");
    for unit in &battle.units {
        let ship = roster.ship(unit.ship).expect("the ship fought");
        let strength = unit.strength.clamp(0, i32::from(i16::MAX)) as i16;
        if strength == 0 {
            commands.entity(ship).despawn();
        } else {
            ships.get_mut(ship).unwrap().set_if_neq(Strength(strength));
        }
    }
    for id in [orders.battle.attacker, orders.battle.defender] {
        let entity = roster.task_force(id).expect("the fleets met");
        forces.get_mut(entity).unwrap().0 = true;
        commands.trigger(crate::navy::ElectFlagship { entity });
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

pub fn set_navy_targeting(targeting: NavyTargeting, continuation: &mut TurnContinuation) {
    if let TurnContinuation::NavalBattle(orders) = continuation
        && let Some(battle) = &mut orders.navy_battle
    {
        let side = battle.current_side();
        battle.sides[side].targeting = targeting;
    }
}

/// Run a player or headless command. Only a victory resumes the turn.
pub fn apply_navy_action(
    action: NavalBattleAction,
    options: TurnOptions,
    world: &mut World,
) -> Result<NavyBattleProgress, NavyActionRejection> {
    let mut play = PlayNavalBattle {
        action,
        result: Err(NavyActionRejection::NoLiveBattle),
    };
    world.trigger_ref(&mut play);
    let (winner, damaged_tiles) = play.result?;
    Ok(NavyBattleProgress {
        completion: winner.map(|winner| {
            world.flush();
            TacticalResult {
                winner: Some(winner),
                stop: advance_turn(options, world),
            }
        }),
        damaged_tiles,
    })
}

#[derive(Event)]
pub(crate) struct PlayNavalBattle {
    action: NavalBattleAction,
    result: Result<(Option<NationId>, Vec<i32>), NavyActionRejection>,
}

#[derive(SystemParam)]
pub(crate) struct Deployment<'w, 's> {
    roster: Res<'w, FleetRoster>,
    forces: Query<'w, 's, (&'static Owner, Option<&'static FleetMembers>)>,
    ships: Query<
        'w,
        's,
        (
            &'static ShipId,
            &'static ShipType,
            &'static Strength,
            &'static Experience,
        ),
    >,
}

impl Deployment<'_, '_> {
    fn battle(
        &self,
        pair: [TaskForceId; 2],
        player: Option<NationId>,
        rng: &mut RetailCrtRng,
    ) -> NavyBattle {
        let forces = pair.map(|id| {
            let force = self.roster.task_force(id).expect("the fleets met");
            let (owner, members) = self.forces.get(force).unwrap();
            let members = members.into_iter().flat_map(FleetMembers::iter);
            (owner.0, self.ships.iter_many(members).flatten())
        });
        NavyBattle::new(forces, player, rng)
    }
}

pub(crate) fn play_naval_battle(
    mut play: On<PlayNavalBattle>,
    deployment: Deployment,
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    mut continuation: ResMut<TurnContinuation>,
    mut commands: Commands,
) {
    let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
        return;
    };
    let active = turn.active_nation;
    let report_damage = play.action != NavalBattleAction::Auto
        && orders
            .navy_battle
            .as_ref()
            .is_some_and(|battle| battle.stage() == NavyBattleStage::Live);
    let mut exchange = Exchange::new(&mut rng.crt_rand, report_damage);
    let battle = if let Some(battle) = &mut orders.navy_battle {
        if let Err(error) = battle.apply(play.action, active, &mut exchange) {
            play.result = Err(error);
            return;
        }
        battle.as_mut()
    } else {
        let player = match play.action {
            NavalBattleAction::Start => Some(active),
            NavalBattleAction::Auto => None,
            _ => return,
        };
        let forces = [orders.battle.attacker, orders.battle.defender];
        orders.start_battle(deployment.battle(forces, player, exchange.rng))
    };
    if let Some(side) = battle.pump_until_active_input(active, &mut exchange) {
        play.result = Ok((Some(battle.sides[side].nation), Vec::new()));
        let TurnContinuation::NavalBattle(done) = std::mem::take(&mut *continuation) else {
            unreachable!()
        };
        commands.insert_resource(InteractiveNavy(Some(done)));
    } else {
        play.result = Ok((None, exchange.damaged_tiles(&battle.units)));
    }
}

#[cfg(feature = "oracle")]
pub(crate) fn navy_tactical_init_snapshot(
    In(pair): In<[TaskForceId; 2]>,
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    deployment: Deployment,
) -> crate::differential::NavyTacticalInitSnapshot {
    let battle = deployment.battle(pair, Some(turn.active_nation), &mut rng.crt_rand);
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
    use crate::navy_orders::execution::pending_naval_battle;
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
        world.insert_resource(InteractiveNavy::default());
        world.run_schedule(crate::RetailStep::FleetExecution);
        apply_navy_action(NavalBattleAction::Start, OPTIONS, world).unwrap();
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
        let orders = NavyOrdersContinuation::player_encounter(attacker, defender);
        let world = &mut state.start();
        world.insert_resource(TurnContinuation::NavalBattle(orders));
        apply_navy_action(NavalBattleAction::Start, OPTIONS, world).unwrap();
        let mut continuation = world.resource_mut::<TurnContinuation>();
        let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
            panic!()
        };
        // Frigate attacker deployment rows fall outside the retail board.
        // Start from an already deployed tactical position for live input.
        let battle = orders.navy_battle.as_mut().unwrap();
        for (index, tile) in [7, 9].into_iter().enumerate() {
            battle.units[index].tile = tile;
            battle.occupants[tile as usize] = Some(index);
        }
        battle.units[1].can_fire = false;
        battle.set_current_selection(0);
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
