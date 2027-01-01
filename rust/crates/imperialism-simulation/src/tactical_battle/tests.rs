use super::*;
use crate::StartGame;
use imperialism_model::*;

use crate::army::raise_unit;

use crate::combat_moves::pending_land_battle;

use crate::military::stationed_unit_scores;

use crate::test_support::{OPTIONS, game_state, push_unit, seed_province, unit_records};

#[test]
fn late_game_units_keep_retail_weights_in_garrisons() {
    let world = &mut game_state().start();
    // Full strength and zero experience give a scale of one.
    for (province, kind) in [
        (1, MilitaryUnitKind::Armor),
        (2, MilitaryUnitKind::RailroadGuns),
        (3, MilitaryUnitKind::Saboteurs),
    ] {
        let id = world.resource_mut::<UnitIdAllocator>().next_military();
        raise_unit(
            id,
            MilitaryUnitRecord::spawn(
                NationId::new(0),
                kind,
                Some(ProvinceId::new(province)),
                MilitaryOrderCode::Idle,
            ),
            world,
        );
        let scores = world.access(|provinces: Res<ProvinceEntities>, units: FightingUnits| {
            stationed_unit_scores(provinces[ProvinceId::new(province)], &units)
        });
        assert_eq!(
            scores.components(),
            kind.class_weights().components().map(f32::from)
        );
    }
}

fn init(world: &mut World) -> Battle {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         units: DeployedUnits,
         continuation: Res<TurnContinuation>| {
            Battle::init(
                &turn,
                &map,
                &provinces,
                &forts,
                &mut rng,
                &nations,
                &homes,
                &units,
                &continuation,
            )
        },
    )
}

/// The running battle, for a test to arrange.
fn live_battle(world: &mut World) -> &mut Battle {
    let TurnContinuation::LandBattle(pending) =
        world.resource_mut::<TurnContinuation>().into_inner()
    else {
        panic!("no land battle is pending");
    };
    &mut pending.army_battle.as_mut().expect("live battle").inner
}

fn regulars_vs_militia() -> (GameSnapshot, MilitaryUnitId, MilitaryUnitId) {
    let mut state = game_state();
    state.turn.economic_turn = 3;
    state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
    seed_province(&mut state, 1, 0, &[2]);
    seed_province(&mut state, 2, 1, &[1]);
    let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    let defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] = DiplomaticRelationship::War;
    (state, attacker, defender)
}

fn pending_regulars_vs_militia() -> (GameSnapshot, MilitaryUnitId, MilitaryUnitId) {
    let (state, attacker, defender) = regulars_vs_militia();
    let world = &mut state.start();
    assert_eq!(
        advance_turn(OPTIONS, world),
        imperialism_model::TurnStop::LandBattle
    );
    (GameSnapshot::capture(world), attacker, defender)
}

#[test]
fn deploy_hover_classifies_deploy_invalid_undeploy_and_wait() {
    let mut state = game_state();
    state.turn.economic_turn = 3;
    state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
    seed_province(&mut state, 1, 0, &[2]);
    seed_province(&mut state, 2, 1, &[1]);
    push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] = DiplomaticRelationship::War;
    let world = &mut state.start();
    assert_eq!(
        advance_turn(OPTIONS, world),
        imperialism_model::TurnStop::LandBattle
    );
    ensure_army_battle(OPTIONS, world);
    let nation = world.resource::<TurnState>().active_nation;
    let deploy = selected_army_unit_reachable_hexes(world.resource(), world.resource())
        .next()
        .expect("deployment hex");
    {
        let battle = army_battle(world.resource()).expect("interactive battle");
        assert_eq!(battle.hover_action(deploy, nation), HoverAction::Deploy);
        let blocked = TacticalHex::all()
            .find(|&hex| battle.hover_action(hex, nation) == HoverAction::Invalid)
            .expect("blocked hex");
        assert_eq!(battle.hover_action(blocked, nation), HoverAction::Invalid);
        let other = if battle.nation(battle.active_side()) == NationId::new(0) {
            NationId::new(1)
        } else {
            NationId::new(0)
        };
        assert_eq!(battle.hover_action(deploy, other), HoverAction::Wait);
    }
    army_action_at(deploy, OPTIONS, world).unwrap();
    let battle = army_battle(world.resource()).expect("battle remains after deploy");
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    assert_eq!(battle.hover_action(deploy, nation), HoverAction::Undeploy);
}

fn deploy_local_side(world: &mut World) {
    ensure_army_battle(OPTIONS, world);
    while army_battle(world.resource()).unwrap().stage() == ArmyBattleStage::Deploying {
        let target = selected_army_unit_reachable_hexes(world.resource(), world.resource())
            .next()
            .expect("local unit has a deployment tile");
        army_action_at(target, OPTIONS, world).unwrap();
    }
}

#[test]
fn live_hover_classifies_move_on_a_reachable_empty_hex() {
    let (state, _, _) = pending_regulars_vs_militia();
    let state = &mut state.start();
    deploy_local_side(state);
    let nation = state.resource::<TurnState>().active_nation;
    let hex = selected_army_unit_reachable_hexes(state.resource(), state.resource())
        .next()
        .expect("live unit has a reachable hex");
    let battle = army_battle(state.resource()).expect("live battle");
    assert_eq!(battle.stage(), ArmyBattleStage::Live);
    assert_eq!(battle.hover_action(hex, nation), HoverAction::Move);
}

#[test]
fn target_cycle_changes_game_state_and_resumes_on_the_next_enemy() {
    let (mut state, _, _) = regulars_vs_militia();
    push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    let world = &mut state.start();
    assert_eq!(
        advance_turn(OPTIONS, world),
        imperialism_model::TurnStop::LandBattle
    );
    let mut inner = init(world);
    let attacker = inner.sides[BattleSide::Attacker].units[0];
    let first = inner.sides[BattleSide::Defender].units[0];
    let second = inner.sides[BattleSide::Defender].units[1];
    let origin = 7 * TacticalHex::COLUMNS + 6;
    inner.place_deployed(attacker, origin);
    inner.place_deployed(first, origin + 1);
    inner.place_deployed(second, origin + 2);
    inner.live = true;
    inner.set_current_selection(attacker);
    let TurnContinuation::LandBattle(pending) = &mut *world.resource_mut::<TurnContinuation>()
    else {
        unreachable!()
    };
    pending.army_battle = Some(Box::new(ArmyBattle { inner }));

    let before = GameSnapshot::capture(world);
    let cycle = world
        .access(
            |turn: Res<TurnState>,
             mut continuation: ResMut<TurnContinuation>,
             mut rng: ResMut<SimulationRng>| {
                cycle_selected_army_target(&turn, &mut rng, &mut continuation)
            },
        )
        .unwrap();
    assert!(cycle.has_target);
    assert_eq!(cycle.center, TacticalHex::from_index(origin + 2));
    assert_ne!(before, GameSnapshot::capture(world));

    let encoded = serde_json::to_vec(&GameSnapshot::capture(world)).unwrap();
    let mut restored: GameSnapshot = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        army_battle(&restored.continuation),
        army_battle(world.resource())
    );
    let next = world
        .access(
            |turn: Res<TurnState>,
             mut continuation: ResMut<TurnContinuation>,
             mut rng: ResMut<SimulationRng>| {
                cycle_selected_army_target(&turn, &mut rng, &mut continuation)
            },
        )
        .unwrap();
    assert_eq!(next.center, TacticalHex::from_index(origin + 1));
    assert_eq!(
        cycle_selected_army_target(
            &restored.turn,
            &mut restored.rng,
            &mut restored.continuation
        ),
        Ok(next)
    );
    assert_eq!(
        army_battle(&restored.continuation),
        army_battle(world.resource())
    );
}

#[test]
fn live_army_battle_round_trip_preserves_semantic_state_and_continuation() {
    let (state, _, _) = pending_regulars_vs_militia();
    let state = &mut state.start();
    deploy_local_side(state);
    {
        let battle = live_battle(state);
        let selected = battle.selected.expect("selected source unit");
        battle.units[selected].ai_state = 7;
        battle.units[selected].initiative_roll = 19;
        battle.units[selected].morale -= 3;
        battle.tiles[31].trench_mask = 0x81;
        battle.fort_level = FortLevel::Two;
        battle.fort_strength = [123; 8];
        battle.composition_class = 3;
    }
    let expected_selected = selected_army_unit(state.resource()).unwrap().id.source();
    let encoded = serde_json::to_vec(&GameSnapshot::capture(state)).expect("serialize live battle");
    let restored: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize live battle");

    let restored_battle = army_battle(&restored.continuation).expect("restored live battle");
    assert_eq!(Some(restored_battle), army_battle(state.resource()));
    assert_eq!(restored_battle.stage(), ArmyBattleStage::Live);
    assert_eq!(
        restored_battle.active_side(),
        army_battle(state.resource()).unwrap().active_side()
    );
    assert_eq!(
        selected_army_unit(&restored.continuation)
            .unwrap()
            .id
            .source(),
        expected_selected
    );
    assert_eq!(
        restored_battle.inner.units[restored_battle.inner.selected.unwrap()].ai_state,
        7
    );
    assert_eq!(
        restored_battle.inner.units[restored_battle.inner.selected.unwrap()].initiative_roll,
        19
    );
    assert_eq!(restored_battle.inner.tiles[31].trench_mask, 0x81);
    assert_eq!(restored_battle.inner.fort_level, FortLevel::Two);
    assert_eq!(restored_battle.inner.fort_strength, [123; 8]);
    assert_eq!(restored_battle.inner.composition_class, 3);
    assert!(
        selected_army_unit_reachable_hexes(state.resource(), state.resource()).eq(
            selected_army_unit_reachable_hexes(&restored.turn, &restored.continuation)
        )
    );

    let target = selected_army_unit_reachable_hexes(state.resource(), state.resource())
        .next()
        .expect("restored selection remains actionable");
    let restored = &mut restored.start();
    assert_eq!(
        army_action_at(target, OPTIONS, state),
        army_action_at(target, OPTIONS, restored)
    );
    #[cfg(feature = "oracle")]
    assert_eq!(
        army_battle_differential_snapshot(state.resource(), state.resource()),
        army_battle_differential_snapshot(restored.resource(), restored.resource())
    );
    assert_eq!(
        *state.resource::<SimulationRng>(),
        *restored.resource::<SimulationRng>()
    );
}

#[test]
fn interactive_battle_waits_for_local_deployment() {
    let (state, attacker, defender) = pending_regulars_vs_militia();
    let world = &mut state.start();
    ensure_army_battle(OPTIONS, world);
    let battle = army_battle(world.resource()).unwrap();
    let units: Vec<_> = battle.units().collect();
    assert_eq!(units.len(), 2);
    let attacker_unit = units
        .iter()
        .find(|unit| unit.id.source() == attacker)
        .unwrap();
    let defender_unit = units
        .iter()
        .find(|unit| unit.id.source() == defender)
        .unwrap();
    assert_eq!(attacker_unit.side, BattleSide::Attacker);
    assert_eq!(defender_unit.side, BattleSide::Defender);
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    assert_eq!(battle.active_side(), BattleSide::Attacker);
    assert_eq!(attacker_unit.hex, None);
    let defender_hex = defender_unit.hex.expect("defender deploys");
    let columns = battle.column_count();
    assert!(
        defender_hex.column() <= columns - 3 && defender_hex.column() >= columns - 5,
        "defender column {} in zone for width {columns}",
        defender_hex.column()
    );
}

#[test]
fn automatic_deployment_returns_command_to_the_human_on_either_side() {
    for side in [BattleSide::Attacker, BattleSide::Defender] {
        let (mut state, _, _) = pending_regulars_vs_militia();
        if side == BattleSide::Defender {
            state.turn.active_nation = pending_land_battle(&state.continuation)
                .unwrap()
                .defender_nation;
        }
        let world = &mut state.start();
        ensure_army_battle(OPTIONS, world);
        let battle = army_battle(world.resource()).unwrap();
        assert_eq!(battle.active_side(), side);
        assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
        let progress = apply_army_control(ArmyBattleControl::Auto, OPTIONS, world).unwrap();
        assert_eq!(progress.completion, None);
        let battle = army_battle(world.resource()).unwrap();
        assert_eq!(battle.stage(), ArmyBattleStage::Live);
        assert_eq!(battle.active_side(), side);
        assert!(battle.units().all(|unit| unit.hex.is_some()));
        assert!(
            battle
                .inner
                .selected_unit_is_controlled(world.resource::<TurnState>().active_nation)
        );
        // Choosing Auto again in combat now resolves the encounter.
        let result = apply_army_control(ArmyBattleControl::Auto, OPTIONS, world).unwrap();
        assert!(result.completion.is_some());
        assert!(matches!(
            result.events.last(),
            Some(ArmyBattleEvent::Result(_))
        ));
    }
}

#[test]
fn deployment_done_keeps_core_selection_on_an_undeployed_unit() {
    let (state, attacker, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    ensure_army_battle(OPTIONS, world);

    assert_eq!(
        apply_army_control(ArmyBattleControl::Done, OPTIONS, world)
            .unwrap()
            .completion,
        None
    );
    let selected = selected_army_unit(world.resource()).expect("deployment selection remains");
    assert_eq!(selected.id.source(), attacker);
    assert_eq!(selected.hex, None);
    assert_eq!(
        army_battle(world.resource()).unwrap().stage(),
        ArmyBattleStage::Deploying
    );
}

#[test]
fn pre_live_retreat_hands_deployment_to_the_other_side() {
    let (mut state, _, defender) = pending_regulars_vs_militia();
    state.turn.active_nation = NationId::new(1);
    let world = &mut state.start();
    ensure_army_battle(OPTIONS, world);
    assert_eq!(
        army_battle(world.resource()).unwrap().active_side(),
        BattleSide::Defender
    );

    assert_eq!(
        apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world)
            .unwrap()
            .completion,
        None
    );

    let battle = army_battle(world.resource()).expect("deployment remains interactive");
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    assert_eq!(battle.active_side(), BattleSide::Defender);
    assert_eq!(
        battle.unit(ArmyUnitId(defender)).and_then(|unit| unit.hex),
        None
    );
    assert!(
        battle
            .units()
            .any(|unit| unit.side == BattleSide::Attacker && unit.hex.is_some()),
        "unwatched attacker auto-deploys during the handoff"
    );
}

#[test]
fn reachable_hexes_include_a_legal_step_and_move_updates_the_unit_tile() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let selected =
        selected_army_unit(world.resource()).expect("the active nation receives a selected unit");
    let origin = selected.hex.expect("selected unit is on the grid");
    let destination = selected_army_unit_reachable_hexes(world.resource(), world.resource())
        .find(|&hex| hex != origin)
        .expect("selected unit has at least one distinct destination after auto-deploy");
    let (action, stop) =
        army_action_at(destination, OPTIONS, world).expect("core accepts a reachable hex");
    let ArmyAction::Move(moved) = action else {
        panic!("reachable empty hex moves the selected unit");
    };
    assert_eq!(stop.completion, None);
    assert_eq!(moved.from, origin);
    let mut position = origin;
    for event in stop.events {
        if let ArmyBattleEvent::Move {
            unit,
            unit_type,
            from,
            to,
        } = event
            && unit == selected.id
        {
            assert_eq!(unit_type, selected.unit_type);
            assert_eq!(from, position);
            position = to;
        }
    }
    assert_eq!(position, moved.to);
    let after = army_battle(world.resource())
        .and_then(|battle| battle.unit(selected.id))
        .and_then(|unit| unit.hex)
        .expect("moved unit remains on the grid");
    assert_eq!(after, moved.to);
    assert_ne!(after, origin);
}

#[test]
fn unreachable_hex_is_rejected_without_moving() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let selected = selected_army_unit(world.resource()).expect("selected unit");
    let origin = selected.hex.expect("selected unit is on the grid");
    let far = TacticalHex::from_row_column(1, 20).expect("grid contains column 20");
    assert_eq!(
        army_action_at(far, OPTIONS, world),
        Err(ArmyActionRejection::InvalidTarget)
    );
    let after = army_battle(world.resource())
        .and_then(|battle| battle.unit(selected.id))
        .and_then(|unit| unit.hex)
        .expect("unit stays deployed");
    assert_eq!(after, origin);
}

#[test]
fn occupied_enemy_hex_does_not_change_the_core_selection() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let selected = selected_army_unit(world.resource()).expect("selected unit");
    let enemy_hex = army_battle(world.resource())
        .expect("live battle")
        .units()
        .find(|unit| unit.side != selected.side)
        .and_then(|unit| unit.hex)
        .expect("enemy is deployed");

    assert_eq!(
        army_action_at(enemy_hex, OPTIONS, world),
        Err(ArmyActionRejection::InvalidTarget)
    );
    assert_eq!(selected_army_unit(world.resource()), Some(selected));
}

#[test]
fn reachable_enemy_hex_attacks_with_the_core_selected_unit() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let (attacker, target) = {
        let battle = live_battle(world);
        let attacker = battle.selected.expect("selected unit");
        let defender = battle.sides[battle.current_side.opponent()].units[0];
        let old_target = battle.units[defender].tile;
        battle.tiles[old_target as usize].occupant = None;
        let target = LandMovement::neighbors(battle.units[attacker].tile)
            .values()
            .copied()
            .find(|&tile| {
                tile >= 0
                    && battle.tiles[tile as usize].occupant.is_none()
                    && !battle.tiles[tile as usize].deploy_mark.is_fort_wall()
            })
            .expect("selected unit has an open adjacent tile");
        battle.units[defender].tile = target;
        battle.units[defender].strength = 500;
        battle.units[defender].morale = 500;
        battle.tiles[target as usize].occupant = Some(defender);
        (
            ArmyUnitId(battle.units[attacker].source),
            TacticalHex::from_index(target).unwrap(),
        )
    };

    let (action, _) =
        army_action_at(target, OPTIONS, world).expect("adjacent enemy is a valid attack target");
    assert_eq!(action, ArmyAction::Attack { attacker, target });
}

#[test]
fn active_nation_cannot_move_the_other_tactical_controller() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let selected = selected_army_unit(world.resource()).expect("selected unit");
    let destination = selected_army_unit_reachable_hexes(world.resource(), world.resource())
        .find(|hex| Some(*hex) != selected.hex)
        .expect("selected unit has a destination");
    let selected_side = selected.side;
    let other_nation = army_battle(world.resource())
        .expect("live battle")
        .inner
        .sides[selected_side.opponent()]
    .nation;
    world.resource_mut::<TurnState>().active_nation = other_nation;

    assert_eq!(
        army_action_at(destination, OPTIONS, world),
        Err(ArmyActionRejection::NotControlled)
    );
    assert_eq!(
        selected_army_unit_reachable_hexes(world.resource(), world.resource()).next(),
        None
    );
}

#[test]
fn movement_ending_an_action_advances_to_exactly_the_next_unit() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let active_nation = world.resource::<TurnState>().active_nation;
    let (before, expected, destination) = {
        let battle = live_battle(world);
        let selected = battle.selected.expect("selected unit");
        battle.compute_reachable(selected);
        let destination = TacticalHex::all()
            .filter(|hex| battle.movement.cost(hex.index()) > 0)
            .max_by_key(|hex| battle.movement.cost(hex.index()))
            .expect("selected unit has a destination");
        let move_cost = i32::from(battle.movement.cost(destination.index()));
        let mut probe = battle.clone();
        let expected = probe
            .select_next_record_unit()
            .map(|unit| ArmyUnitId(probe.units[unit].source))
            .expect("another tactical unit follows");
        battle.sides[BattleSide::Attacker].nation = active_nation;
        battle.sides[BattleSide::Defender].nation = active_nation;
        battle.sides[BattleSide::Attacker].auto_play = false;
        battle.sides[BattleSide::Defender].auto_play = false;
        battle.units[selected].action_points = move_cost;
        (
            ArmyUnitId(battle.units[selected].source),
            expected,
            destination,
        )
    };

    let (_, stop) = army_action_at(destination, OPTIONS, world)
        .expect("destination remains reachable at the exact action-point budget");
    assert_eq!(stop.completion, None);
    assert_ne!(before, expected);
    assert_eq!(
        selected_army_unit(world.resource()).map(|unit| unit.id),
        Some(expected)
    );
}

#[test]
fn done_advances_to_exactly_the_next_unit() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let active_nation = world.resource::<TurnState>().active_nation;
    let expected = {
        let battle = live_battle(world);
        battle.sides[BattleSide::Attacker].nation = active_nation;
        battle.sides[BattleSide::Defender].nation = active_nation;
        battle.sides[BattleSide::Attacker].auto_play = false;
        battle.sides[BattleSide::Defender].auto_play = false;
        let mut probe = battle.clone();
        probe
            .select_next_record_unit()
            .map(|unit| ArmyUnitId(probe.units[unit].source))
            .expect("another tactical unit follows")
    };

    assert_eq!(
        apply_army_control(ArmyBattleControl::Done, OPTIONS, world)
            .unwrap()
            .completion,
        None
    );
    assert_eq!(
        selected_army_unit(world.resource()).map(|unit| unit.id),
        Some(expected)
    );
}

#[test]
fn retreat_uses_the_tactical_players_retreat_stance() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let active_nation = world.resource::<TurnState>().active_nation;
    let reports_before = world.resource::<BattleReports>().len();

    let stop = apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world)
        .expect("active tactical player may retreat");

    assert!(
        stop.completion.is_some(),
        "retreat auto-runs until the battle ends"
    );
    assert_eq!(world.resource::<BattleReports>().len(), reports_before + 1);
    let report = world
        .resource::<BattleReports>()
        .last()
        .expect("battle was committed");
    let winner = report.sides[report.participant.expect("battle report has a winner")].nation;
    assert_ne!(winner, active_nation);
    assert_eq!(stop.completion.unwrap().winner, Some(winner));
    let Some(ArmyBattleEvent::Result(summary)) = stop.events.last() else {
        panic!("the result dialog follows the final action");
    };
    assert_eq!(summary.winner, winner);
    assert_eq!(summary.attacker, active_nation);
    assert_eq!(summary.defender, winner);
    assert_eq!(
        apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world),
        Err(ArmyActionRejection::NoLiveBattle)
    );
    assert_eq!(world.resource::<BattleReports>().len(), reports_before + 1);
}

#[test]
fn interactive_initialization_then_auto_matches_direct_auto_and_rng() {
    let (state, _, _) = pending_regulars_vs_militia();
    let direct = &mut state.clone().start();
    let direct_stop = auto_resolve_land_battle(OPTIONS, direct);
    let world = &mut state.start();
    ensure_army_battle(OPTIONS, world);
    let interactive_stop = auto_resolve_land_battle(OPTIONS, world);

    assert_eq!(interactive_stop, direct_stop);
    assert_eq!(
        world.resource::<SimulationRng>(),
        direct.resource::<SimulationRng>()
    );
    assert_eq!(GameSnapshot::capture(world), GameSnapshot::capture(direct));
}

#[test]
fn live_and_auto_commit_casualties_before_the_next_stack_attacks_the_same_province() {
    let mut state = game_state();
    state.turn.economic_turn = 3;
    state.turn.phase = PhaseCode::COMBAT_MOVES;
    seed_province(&mut state, 1, 0, &[2]);
    seed_province(&mut state, 2, 1, &[1, 3, 4]);
    seed_province(&mut state, 3, 2, &[2]);
    seed_province(&mut state, 4, 1, &[2]);
    for (attacker, defender) in [(0, 1), (2, 0)] {
        state.diplomacy.relationships[NationId::new(attacker)][NationId::new(defender)] =
            DiplomaticRelationship::War;
    }
    let first = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
    let second = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
    let casualty = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    let challenger = push_unit(&mut state, 2, 3, MilitaryUnitKind::Regulars, Some(2));
    let state = &mut state.start();
    assert_eq!(advance_turn(OPTIONS, state), TurnStop::LandBattle);

    // Give both routes the same terminal position.
    state.access(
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
                false,
                &turn,
                &map,
                &provinces,
                &forts,
                &mut rng,
                &nations,
                &homes,
                &units,
                &mut continuation,
            );
        },
    );
    let battle = live_battle(state);
    battle.outcome = BattleOutcome::AttackerWon;
    let defender = battle.sides[BattleSide::Defender].units[0];
    battle.units[defender].strength = 0;
    battle.units[defender].state = TacticalUnitState::Destroyed;
    let mut expected_rng = *state.resource::<SimulationRng>();
    expected_rng.next_crt_rand(); // One retreat candidate. No new stack sort.
    let auto = &mut GameSnapshot::capture(state).start();
    assert_eq!(
        auto_resolve_land_battle(OPTIONS, auto),
        TurnStop::LandBattle
    );
    let progress = pump_army_battle(OPTIONS, state);
    assert_eq!(progress.completion.unwrap().stop, TurnStop::LandBattle);
    assert_eq!(GameSnapshot::capture(state), GameSnapshot::capture(auto));
    assert_eq!(*state.resource::<SimulationRng>(), expected_rng);
    assert!(!unit_records(state).contains_key(&casualty));
    assert_eq!(state.resource::<BattleReports>().len(), 1);
    let losses = &state.resource::<BattleReports>()[0].sides[BattleReportSideSlot::Right].children;
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0].stock_or_required, 0);
    let next = pending_land_battle(state.resource()).unwrap();
    assert_eq!(next.defender_nation, NationId::new(0));
    assert_eq!(next.attacker_units, [challenger]);
    assert_eq!(next.defender_units, [first, second]);
}

#[test]
fn rejected_battle_controls_leave_the_same_live_battle_and_streams() {
    let (state, _, _) = pending_regulars_vs_militia();
    let world = &mut state.start();
    deploy_local_side(world);
    let side = army_battle(world.resource()).unwrap().active_side();
    world.resource_mut::<TurnState>().active_nation = army_battle(world.resource())
        .unwrap()
        .nation(side.opponent());
    let before = GameSnapshot::capture(world);
    for result in [
        apply_army_control(ArmyBattleControl::Done, OPTIONS, world),
        apply_army_control(ArmyBattleControl::Auto, OPTIONS, world),
        apply_army_control(ArmyBattleControl::Skip, OPTIONS, world),
        apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world),
    ] {
        assert_eq!(result, Err(ArmyActionRejection::NotControlled));
    }
    assert_eq!(
        world.access(
            |turn: Res<TurnState>,
             mut continuation: ResMut<TurnContinuation>,
             mut rng: ResMut<SimulationRng>| cycle_selected_army_target(
                &turn,
                &mut rng,
                &mut continuation
            )
        ),
        Err(ArmyActionRejection::NotControlled)
    );
    assert_eq!(GameSnapshot::capture(world), before);
}
