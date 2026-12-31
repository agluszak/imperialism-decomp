use super::*;
use crate::combat_moves::pending_land_battle;
use crate::military::stationed_unit_scores;
use crate::test_support::{OPTIONS, game_state, push_unit, seed_province};

fn side() -> Side {
    Side {
        ready: false,
        auto_play: false,
        at_home_capital: false,
        nation: NationId::new(0),
        deployment_cursor: 0,
        units: Vec::new(),
        reserves: Vec::new(),
        skip_to_engineers: false,
        allow_broken_targets: false,
        retreat_ordered: false,
        last_stance: None,
        retreat_toward_north: false,
        cached_bombard_tile: -1,
    }
}

fn unit(tile: i32, side: BattleSide) -> TacUnit {
    TacUnit {
        source: MilitaryUnitId::from_serialized(0),
        unit_type: MilitaryUnitKind::Minutemen,
        tile,
        can_fire: false,
        state: TacticalUnitState::Ready,
        action_points: 10,
        ai_state: 0,
        strength: 100,
        morale: 100,
        quality: 0,
        sap_target: -1,
        provides_cover: false,
        side,
        initiative_roll: 0,
        attack_target: None,
    }
}

fn battle() -> Battle {
    Battle {
        tiles: [Tile {
            terrain: TacticalTerrain::Class0,
            occupant: None,
            deploy_mark: DeployMark::Clear,
            mine_run: MineRun::None,
            trench_mask: 0,
        }; TACTICAL_TILE_COUNT],
        movement: LandMovement::default(),
        threat: [0; TACTICAL_TILE_COUNT],
        distance_field: [0; TACTICAL_TILE_COUNT],
        units: Vec::new(),
        sides: BattleSideTable::from_array([side(), side()]),
        records: Vec::new(),
        current_side: BattleSide::Defender,
        selected: None,
        column_count: TACTICAL_STRIDE,
        outcome: BattleOutcome::InProgress,
        action_in_progress: false,
        fort_level: FortLevel::None,
        fort_strength: [0; 8],
        battle_site: ProvinceId::new(0),
        round: 0,
        composition_class: 0,
        live: false,
        events: Vec::new(),
    }
}

#[test]
fn retail_second_flank_bug_blocks_reachability_from_the_east_slot() {
    let source = TACTICAL_STRIDE * 8 + 10;
    let direction = HexDirection::SouthWest;
    let neighbors = LandMovement::neighbors(source);
    let target = neighbors[direction];
    let east_blocker = neighbors[HexDirection::East];

    assert_ne!(
        retail_second_flank_direction(direction),
        direction.next_clockwise()
    );

    let mut battle = battle();
    battle.units.push(unit(source, BattleSide::Defender));
    battle.units.push(unit(east_blocker, BattleSide::Attacker));
    battle.tiles[source as usize].occupant = Some(0);
    battle.tiles[east_blocker as usize].occupant = Some(1);

    battle.compute_reachable(0);

    assert_eq!(battle.movement.cost(target), -1);
}

#[test]
fn routed_survivor_finishes_the_move_without_checking_victory() {
    // Leave the other side empty so an extra victory check is observable.
    let mut battle = battle();
    let source = TACTICAL_STRIDE * 8 + 14;
    battle.units.push(TacUnit {
        state: TacticalUnitState::MoraleBroken,
        morale: 0,
        ..unit(source, BattleSide::Attacker)
    });
    battle.records.push(0);
    battle.sides[BattleSide::Attacker].units.push(0);
    battle.place_deployed(0, source);
    battle.action_in_progress = true;
    battle.set_current_selection(0);

    let mut rng = RetailCrtRng::from_state(23);
    let mut trapped = battle.clone();
    let mut escaping = battle.clone();
    battle.process_morale_broken(&mut rng, 0);
    assert_ne!(battle.units[0].tile, source);
    assert!(battle.units[0].state == TacticalUnitState::MoraleBroken);
    assert!(battle.outcome == BattleOutcome::InProgress);
    assert!(!battle.action_in_progress);

    trapped.units[0].action_points = 0;
    trapped.compute_reachable(0);
    trapped.process_morale_broken(&mut rng, 0);
    assert!(trapped.units[0].state == TacticalUnitState::Destroyed);
    assert!(trapped.outcome == BattleOutcome::DefenderWon);
    assert!(!trapped.action_in_progress);

    escaping.tiles[source as usize].occupant = None;
    escaping.place_deployed(0, TACTICAL_STRIDE * 8 + 1);
    escaping.compute_reachable(0);
    escaping.process_morale_broken(&mut rng, 0);
    assert!(escaping.units[0].state == TacticalUnitState::Retreated);
    assert!(escaping.outcome == BattleOutcome::DefenderWon);
    assert!(!escaping.action_in_progress);
}

#[test]
fn late_game_units_keep_retail_weights_in_garrisons_and_battles() {
    let mut state = game_state();
    let mut battle = battle();
    // Full strength and zero experience give both scoring paths a scale of one.
    for (province, kind, expected) in [
        (1, MilitaryUnitKind::Armor, [466, 566, 1, 1, 550]),
        (2, MilitaryUnitKind::RailroadGuns, [400, 106, 961, 1280, 40]),
        (3, MilitaryUnitKind::Saboteurs, [160, 80, 1846, 1, 80]),
    ] {
        let id = push_unit(&mut state, 0, province, kind, None);
        state.military_units[&id].strength = 500;
        let index = battle.units.len();
        battle.units.push(TacUnit {
            source: id,
            unit_type: kind,
            strength: 500,
            ..unit(0, BattleSide::Defender)
        });
        let projection = battle.units[index].projection();

        assert_eq!(kind.class_weights().components(), expected);
        let scores = state.read(|military_units: MilitaryUnits| {
            stationed_unit_scores(ProvinceId::new(province), &military_units)
        });
        assert_eq!(scores.components(), expected.map(f32::from));
        assert_eq!(projection.components(), expected.map(f32::from));
    }
}

fn regulars_vs_militia() -> (GameSnapshot, MilitaryUnitId, MilitaryUnitId) {
    let mut state = game_state();
    state.turn.economic_turn = 3;
    state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
    seed_province(&mut state, 1, 0, &[2]);
    seed_province(&mut state, 2, 1, &[1]);
    let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    let defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] = DiplomaticRelationship::War;
    (state, attacker, defender)
}

fn pending_regulars_vs_militia() -> (GameSnapshot, MilitaryUnitId, MilitaryUnitId) {
    let (mut state, attacker, defender) = regulars_vs_militia();
    assert_eq!(
        state.run(|world| advance_turn(OPTIONS, world)),
        crate::TurnStop::LandBattle
    );
    (state, attacker, defender)
}

#[test]
fn deploy_hover_classifies_deploy_invalid_undeploy_and_wait() {
    let mut state = game_state();
    state.turn.economic_turn = 3;
    state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
    seed_province(&mut state, 1, 0, &[2]);
    seed_province(&mut state, 2, 1, &[1]);
    push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
    push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] = DiplomaticRelationship::War;
    assert_eq!(
        state.run(|world| advance_turn(OPTIONS, world)),
        crate::TurnStop::LandBattle
    );
    state.run(|world| ensure_army_battle(OPTIONS, world));
    let nation = state.turn.active_nation;
    let deploy = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
        .next()
        .expect("deployment hex");
    {
        let battle = army_battle(&state.continuation).expect("interactive battle");
        assert_eq!(battle.hover_action(deploy, nation), HoverAction::Deploy);
        let blocked = (0..TACTICAL_TILE_COUNT as i32)
            .filter_map(TacticalHex::from_index)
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
    state
        .run(|world| army_action_at(deploy, OPTIONS, world))
        .unwrap();
    let battle = army_battle(&state.continuation).expect("battle remains after deploy");
    assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
    assert_eq!(battle.hover_action(deploy, nation), HoverAction::Undeploy);
}

fn deploy_local_side(state: &mut GameSnapshot) {
    state.run(|world| ensure_army_battle(OPTIONS, world));
    while army_battle(&state.continuation).unwrap().stage() == ArmyBattleStage::Deploying {
        let target = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
            .next()
            .expect("local unit has a deployment tile");
        state
            .run(|world| army_action_at(target, OPTIONS, world))
            .unwrap();
    }
}

#[test]
fn live_hover_classifies_move_on_a_reachable_empty_hex() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let nation = state.turn.active_nation;
    let hex = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
        .next()
        .expect("live unit has a reachable hex");
    let battle = army_battle(&state.continuation).expect("live battle");
    assert_eq!(battle.stage(), ArmyBattleStage::Live);
    assert_eq!(battle.hover_action(hex, nation), HoverAction::Move);
}

#[test]
fn target_cycle_changes_game_state_and_resumes_on_the_next_enemy() {
    let (mut state, _, _) = regulars_vs_militia();
    push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
    assert_eq!(
        state.run(|world| advance_turn(OPTIONS, world)),
        crate::TurnStop::LandBattle
    );
    let mut inner = state.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         mut rng: ResMut<RngState>,
         nations: Res<Nations>,
         military_units: MilitaryUnits,
         continuation: Res<TurnContinuation>| {
            Battle::init(
                &turn,
                &map,
                &provinces,
                &mut rng,
                &nations,
                &military_units,
                &continuation,
            )
        },
    );
    let attacker = inner.sides[BattleSide::Attacker].units[0];
    let first = inner.sides[BattleSide::Defender].units[0];
    let second = inner.sides[BattleSide::Defender].units[1];
    let origin = 7 * TACTICAL_STRIDE + 6;
    inner.place_deployed(attacker, origin);
    inner.place_deployed(first, origin + 1);
    inner.place_deployed(second, origin + 2);
    inner.live = true;
    inner.set_current_selection(attacker);
    let TurnContinuation::LandBattle(pending) = &mut state.continuation else {
        unreachable!()
    };
    pending.army_battle = Some(Box::new(ArmyBattle { inner }));

    let before = state.clone();
    let cycle =
        cycle_selected_army_target(&state.turn, &mut state.rng, &mut state.continuation).unwrap();
    assert!(cycle.has_target);
    assert_eq!(cycle.center, TacticalHex::from_index(origin + 2));
    assert_ne!(before, state);

    let encoded = serde_json::to_vec(&state).unwrap();
    let mut restored: GameSnapshot = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(
        army_battle(&restored.continuation),
        army_battle(&state.continuation)
    );
    let next =
        cycle_selected_army_target(&state.turn, &mut state.rng, &mut state.continuation).unwrap();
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
        army_battle(&state.continuation)
    );
}

#[test]
fn refreshing_unchanged_strategy_does_not_change_saved_battle_after_damage() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    let mut battle = ArmyBattle {
        inner: state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             mut rng: ResMut<RngState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             continuation: Res<TurnContinuation>| {
                Battle::init(
                    &turn,
                    &map,
                    &provinces,
                    &mut rng,
                    &nations,
                    &military_units,
                    &continuation,
                )
            },
        ),
    };
    let defender = BattleSide::Defender;
    let attacker = battle.inner.sides[BattleSide::Attacker].units[0];
    battle.inner.units[attacker].strength = 50;
    battle.inner.update_stance(defender);
    assert!(battle.inner.sides[defender].last_stance == Some(TacticalStance::Bombard));
    battle.inner.units[attacker].strength -= 10;

    let encoded = serde_json::to_vec(&battle).unwrap();
    let mut restored: ArmyBattle = serde_json::from_slice(&encoded).unwrap();
    restored.inner.update_stance(defender);
    assert_eq!(restored, battle);
    assert_eq!(serde_json::to_vec(&restored).unwrap(), encoded);
}

#[test]
fn battle_rejects_ambiguous_source_unit_references() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    let mut battle = ArmyBattle {
        inner: state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             mut rng: ResMut<RngState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             continuation: Res<TurnContinuation>| {
                Battle::init(
                    &turn,
                    &map,
                    &provinces,
                    &mut rng,
                    &nations,
                    &military_units,
                    &continuation,
                )
            },
        ),
    };
    battle.inner.units[1].source = battle.inner.units[0].source;
    let encoded = serde_json::to_vec(&battle).unwrap();
    let error = serde_json::from_slice::<ArmyBattle>(&encoded).unwrap_err();
    assert!(error.to_string().contains("duplicate source unit"));
}

#[test]
fn battle_rejects_an_unknown_saved_attack_target() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    let mut battle = ArmyBattle {
        inner: state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             mut rng: ResMut<RngState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             continuation: Res<TurnContinuation>| {
                Battle::init(
                    &turn,
                    &map,
                    &provinces,
                    &mut rng,
                    &nations,
                    &military_units,
                    &continuation,
                )
            },
        ),
    };
    battle.inner.units[0].attack_target = Some(MilitaryUnitId::from_serialized(999));
    let encoded = serde_json::to_vec(&battle).unwrap();
    let error = serde_json::from_slice::<ArmyBattle>(&encoded).unwrap_err();
    assert!(error.to_string().contains("unknown source unit"));
}

#[test]
fn live_army_battle_round_trip_preserves_semantic_state_and_continuation() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    {
        let (battle, _) =
            army_battle_mut(&mut state.rng, &mut state.continuation).expect("live battle");
        let selected = battle.selected.expect("selected source unit");
        battle.units[selected].ai_state = 7;
        battle.units[selected].initiative_roll = 19;
        battle.units[selected].morale -= 3;
        battle.tiles[31].trench_mask = 0x81;
        battle.fort_level = FortLevel::Two;
        battle.fort_strength = [123; 8];
        battle.composition_class = 3;
    }
    let expected_selected = selected_army_unit(&state.continuation).unwrap().id.source();
    let encoded = serde_json::to_vec(&state).expect("serialize live battle");
    let mut restored: GameSnapshot =
        serde_json::from_slice(&encoded).expect("deserialize live battle");

    let restored_battle = army_battle(&restored.continuation).expect("restored live battle");
    assert_eq!(Some(restored_battle), army_battle(&state.continuation));
    assert_eq!(restored_battle.stage(), ArmyBattleStage::Live);
    assert_eq!(
        restored_battle.active_side(),
        army_battle(&state.continuation).unwrap().active_side()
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
        selected_army_unit_reachable_hexes(&state.turn, &state.continuation).eq(
            selected_army_unit_reachable_hexes(&restored.turn, &restored.continuation)
        )
    );

    let target = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
        .next()
        .expect("restored selection remains actionable");
    assert_eq!(
        state.run(|world| army_action_at(target, OPTIONS, world)),
        restored.run(|world| army_action_at(target, OPTIONS, world))
    );
    #[cfg(feature = "oracle")]
    assert_eq!(
        army_battle_differential_snapshot(&state.rng, &state.continuation),
        army_battle_differential_snapshot(&restored.rng, &restored.continuation)
    );
    assert_eq!(state.rng, restored.rng);
}

#[test]
fn interactive_battle_waits_for_local_deployment() {
    let (mut state, attacker, defender) = pending_regulars_vs_militia();
    state.run(|world| ensure_army_battle(OPTIONS, world));
    let battle = army_battle(&state.continuation).unwrap();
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
        state.run(|world| ensure_army_battle(OPTIONS, world));
        let battle = army_battle(&state.continuation).unwrap();
        assert_eq!(battle.active_side(), side);
        assert_eq!(battle.stage(), ArmyBattleStage::Deploying);
        let progress = state
            .run(|world| apply_army_control(ArmyBattleControl::Auto, OPTIONS, world))
            .unwrap();
        assert_eq!(progress.completion, None);
        let battle = army_battle(&state.continuation).unwrap();
        assert_eq!(battle.stage(), ArmyBattleStage::Live);
        assert_eq!(battle.active_side(), side);
        assert!(battle.units().all(|unit| unit.hex.is_some()));
        assert!(
            battle
                .inner
                .selected_unit_is_controlled(state.turn.active_nation)
        );
        // Choosing Auto again in combat now resolves the encounter.
        let result = state
            .run(|world| apply_army_control(ArmyBattleControl::Auto, OPTIONS, world))
            .unwrap();
        assert!(result.completion.is_some());
        assert!(matches!(
            result.events.last(),
            Some(ArmyBattleEvent::Result(_))
        ));
    }
}

#[test]
fn deployment_done_keeps_core_selection_on_an_undeployed_unit() {
    let (mut state, attacker, _) = pending_regulars_vs_militia();
    state.run(|world| ensure_army_battle(OPTIONS, world));

    assert_eq!(
        state
            .run(|world| apply_army_control(ArmyBattleControl::Done, OPTIONS, world))
            .unwrap()
            .completion,
        None
    );
    let selected = selected_army_unit(&state.continuation).expect("deployment selection remains");
    assert_eq!(selected.id.source(), attacker);
    assert_eq!(selected.hex, None);
    assert_eq!(
        army_battle(&state.continuation).unwrap().stage(),
        ArmyBattleStage::Deploying
    );
}

#[test]
fn pre_live_retreat_hands_deployment_to_the_other_side() {
    let (mut state, _, defender) = pending_regulars_vs_militia();
    state.turn.active_nation = NationId::new(1);
    state.run(|world| ensure_army_battle(OPTIONS, world));
    assert_eq!(
        army_battle(&state.continuation).unwrap().active_side(),
        BattleSide::Defender
    );

    assert_eq!(
        state
            .run(|world| apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world))
            .unwrap()
            .completion,
        None
    );

    let battle = army_battle(&state.continuation).expect("deployment remains interactive");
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
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let selected = selected_army_unit(&state.continuation)
        .expect("the active nation receives a selected unit");
    let origin = selected.hex.expect("selected unit is on the grid");
    let destination = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
        .find(|&hex| hex != origin)
        .expect("selected unit has at least one distinct destination after auto-deploy");
    let (action, stop) = state
        .run(|world| army_action_at(destination, OPTIONS, world))
        .expect("core accepts a reachable hex");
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
    let after = army_battle(&state.continuation)
        .and_then(|battle| battle.unit(selected.id))
        .and_then(|unit| unit.hex)
        .expect("moved unit remains on the grid");
    assert_eq!(after, moved.to);
    assert_ne!(after, origin);
}

#[test]
fn unreachable_hex_is_rejected_without_moving() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let selected = selected_army_unit(&state.continuation).expect("selected unit");
    let origin = selected.hex.expect("selected unit is on the grid");
    let far = TacticalHex::from_row_column(1, 20).expect("grid contains column 20");
    assert_eq!(
        state.run(|world| army_action_at(far, OPTIONS, world)),
        Err(ArmyActionRejection::InvalidTarget)
    );
    let after = army_battle(&state.continuation)
        .and_then(|battle| battle.unit(selected.id))
        .and_then(|unit| unit.hex)
        .expect("unit stays deployed");
    assert_eq!(after, origin);
}

#[test]
fn occupied_enemy_hex_does_not_change_the_core_selection() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let selected = selected_army_unit(&state.continuation).expect("selected unit");
    let enemy_hex = army_battle(&state.continuation)
        .expect("live battle")
        .units()
        .find(|unit| unit.side != selected.side)
        .and_then(|unit| unit.hex)
        .expect("enemy is deployed");

    assert_eq!(
        state.run(|world| army_action_at(enemy_hex, OPTIONS, world)),
        Err(ArmyActionRejection::InvalidTarget)
    );
    assert_eq!(selected_army_unit(&state.continuation), Some(selected));
}

#[test]
fn reachable_enemy_hex_attacks_with_the_core_selected_unit() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let (attacker, target) = {
        let (battle, _) =
            army_battle_mut(&mut state.rng, &mut state.continuation).expect("live battle");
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

    let (action, _) = state
        .run(|world| army_action_at(target, OPTIONS, world))
        .expect("adjacent enemy is a valid attack target");
    assert_eq!(action, ArmyAction::Attack { attacker, target });
}

#[test]
fn active_nation_cannot_move_the_other_tactical_controller() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let selected = selected_army_unit(&state.continuation).expect("selected unit");
    let destination = selected_army_unit_reachable_hexes(&state.turn, &state.continuation)
        .find(|hex| Some(*hex) != selected.hex)
        .expect("selected unit has a destination");
    let selected_side = selected.side;
    let other_nation = army_battle(&state.continuation)
        .expect("live battle")
        .inner
        .sides[selected_side.opponent()]
    .nation;
    state.turn.active_nation = other_nation;

    assert_eq!(
        state.run(|world| army_action_at(destination, OPTIONS, world)),
        Err(ArmyActionRejection::NotControlled)
    );
    assert_eq!(
        selected_army_unit_reachable_hexes(&state.turn, &state.continuation).next(),
        None
    );
}

#[test]
fn movement_ending_an_action_advances_to_exactly_the_next_unit() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let active_nation = state.turn.active_nation;
    let (before, expected, destination) = {
        let (battle, _) =
            army_battle_mut(&mut state.rng, &mut state.continuation).expect("live battle");
        let selected = battle.selected.expect("selected unit");
        battle.compute_reachable(selected);
        let destination = (0..TACTICAL_TILE_COUNT as i32)
            .filter(|&tile| battle.movement.cost(tile) > 0)
            .max_by_key(|&tile| battle.movement.cost(tile))
            .and_then(TacticalHex::from_index)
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

    let (_, stop) = state
        .run(|world| army_action_at(destination, OPTIONS, world))
        .expect("destination remains reachable at the exact action-point budget");
    assert_eq!(stop.completion, None);
    assert_ne!(before, expected);
    assert_eq!(
        selected_army_unit(&state.continuation).map(|unit| unit.id),
        Some(expected)
    );
}

#[test]
fn done_advances_to_exactly_the_next_unit() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let active_nation = state.turn.active_nation;
    let expected = {
        let (battle, _) =
            army_battle_mut(&mut state.rng, &mut state.continuation).expect("live battle");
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
        state
            .run(|world| apply_army_control(ArmyBattleControl::Done, OPTIONS, world))
            .unwrap()
            .completion,
        None
    );
    assert_eq!(
        selected_army_unit(&state.continuation).map(|unit| unit.id),
        Some(expected)
    );
}

#[test]
fn summary_counts_destroyed_records_and_excludes_retreats_and_reserves() {
    let mut battle = battle();
    battle.sides[BattleSide::Defender].nation = NationId::new(1);
    battle.units = vec![
        unit(25, BattleSide::Attacker),
        unit(26, BattleSide::Attacker),
        unit(27, BattleSide::Defender),
        unit(28, BattleSide::Defender),
        unit(29, BattleSide::Defender),
    ];
    battle.records = vec![0, 1, 2, 3];
    battle.units[0].state = TacticalUnitState::Retreated;
    for i in [1, 2, 4] {
        battle.units[i].state = TacticalUnitState::Destroyed;
    }
    battle.evaluate_outcome();
    let result = battle.summary();
    assert_eq!(result.winner, result.defender);
    assert_eq!((result.attacker_losses, result.defender_losses), (1, 1));
}

#[test]
fn retreat_uses_the_tactical_players_retreat_stance() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let active_nation = state.turn.active_nation;
    let reports_before = state.battle_reports.len();

    let stop = state
        .run(|world| apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world))
        .expect("active tactical player may retreat");

    assert!(
        stop.completion.is_some(),
        "retreat auto-runs until the battle ends"
    );
    assert_eq!(state.battle_reports.len(), reports_before + 1);
    let report = state.battle_reports.last().expect("battle was committed");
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
        state.run(|world| apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world)),
        Err(ArmyActionRejection::NoLiveBattle)
    );
    assert_eq!(state.battle_reports.len(), reports_before + 1);
}

#[test]
fn interactive_initialization_then_auto_matches_direct_auto_and_rng() {
    let (state, _, _) = pending_regulars_vs_militia();
    let mut direct = state.clone();
    let direct_stop = direct.run(|world| auto_resolve_land_battle(OPTIONS, world));
    let mut interactive = state;
    interactive.run(|world| ensure_army_battle(OPTIONS, world));
    let interactive_stop = interactive.run(|world| auto_resolve_land_battle(OPTIONS, world));

    assert_eq!(interactive_stop, direct_stop);
    assert_eq!(&interactive.rng, &direct.rng);
    assert_eq!(interactive, direct);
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
    assert_eq!(
        state.run(|world| advance_turn(OPTIONS, world)),
        TurnStop::LandBattle
    );

    // Give both routes the same terminal position.
    state.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         mut rng: ResMut<RngState>,
         nations: Res<Nations>,
         military_units: MilitaryUnits,
         mut continuation: ResMut<TurnContinuation>| {
            start_army_battle(
                false,
                &turn,
                &map,
                &provinces,
                &mut rng,
                &nations,
                &military_units,
                &mut continuation,
            )
        },
    );
    let (battle, _) =
        army_battle_mut(&mut state.rng, &mut state.continuation).expect("started battle");
    battle.outcome = BattleOutcome::AttackerWon;
    let defender = battle.sides[BattleSide::Defender].units[0];
    battle.units[defender].strength = 0;
    battle.units[defender].state = TacticalUnitState::Destroyed;
    let mut expected_rng = state.rng;
    expected_rng.next_crt_rand(); // One retreat candidate. No new stack sort.
    let mut auto = state.clone();
    assert_eq!(
        auto.run(|world| auto_resolve_land_battle(OPTIONS, world)),
        TurnStop::LandBattle
    );
    let progress = state.run(|world| pump_army_battle(OPTIONS, world));
    assert_eq!(progress.completion.unwrap().stop, TurnStop::LandBattle);
    assert_eq!(state, auto);
    assert_eq!(state.rng, expected_rng);
    assert!(!state.military_units.contains_key(&casualty));
    assert_eq!(state.battle_reports.len(), 1);
    let losses = &state.battle_reports[0].sides[BattleReportSideSlot::Right].children;
    assert_eq!(losses.len(), 1);
    assert_eq!(losses[0].stock_or_required, 0);
    let next = pending_land_battle(&state.continuation).unwrap();
    assert_eq!(next.defender_nation, NationId::new(0));
    assert_eq!(next.attacker_units, [challenger]);
    assert_eq!(next.defender_units, [first, second]);
}

#[test]
fn engineer_orders_and_hover_share_trench_and_wall_rules() {
    let source = TACTICAL_STRIDE * 8 + 10;
    let target = TacticalHex::from_index(source + 1).unwrap();
    let mut battle = ArmyBattle { inner: battle() };
    battle.inner.live = true;
    battle.inner.units.push(TacUnit {
        unit_type: MilitaryUnitKind::Sappers,
        ..unit(source, BattleSide::Attacker)
    });
    battle.inner.place_deployed(0, source);
    battle.inner.set_current_selection(0);
    let nation = battle.nation(BattleSide::Attacker);
    let mut rng = RetailCrtRng::from_state(23);
    let before = rng;
    let mut dig = battle.clone();
    assert_eq!(dig.hover_action(target, nation), HoverAction::Dig);
    assert!(matches!(
        dig.inner.action_at(target, 0, &mut rng),
        Ok(ArmyAction::Dig(_))
    ));
    assert_ne!(dig.inner.tiles[source as usize].trench_mask, 0);
    assert_eq!(rng, before);

    let mut blocked = battle.clone();
    blocked.inner.tiles[source as usize].trench_mask = 0x40;
    assert_eq!(blocked.hover_action(target, nation), HoverAction::Move);
    assert!(matches!(
        blocked.inner.action_at(target, 0, &mut rng),
        Ok(ArmyAction::Move(_))
    ));
    assert_eq!(rng, before);

    battle.inner.tiles[target.index() as usize].deploy_mark = DeployMark::FortWallLevelOne;
    battle.inner.fort_strength = [1000; 8];
    assert_eq!(battle.hover_action(target, nation), HoverAction::Mine);
    assert!(matches!(
        battle.inner.action_at(target, 0, &mut rng),
        Ok(ArmyAction::Mine { .. })
    ));
    assert_eq!(battle.inner.events, vec![ArmyBattleEvent::Mine { target }]);
    let mut expected = before;
    expected.next_rand();
    assert_eq!(rng, expected);
}

#[test]
fn rejected_battle_controls_leave_the_same_live_battle_and_streams() {
    let (mut state, _, _) = pending_regulars_vs_militia();
    deploy_local_side(&mut state);
    let side = army_battle(&state.continuation).unwrap().active_side();
    state.turn.active_nation = army_battle(&state.continuation)
        .unwrap()
        .nation(side.opponent());
    let before = state.clone();
    for result in [
        state.run(|world| apply_army_control(ArmyBattleControl::Done, OPTIONS, world)),
        state.run(|world| apply_army_control(ArmyBattleControl::Auto, OPTIONS, world)),
        state.run(|world| apply_army_control(ArmyBattleControl::Skip, OPTIONS, world)),
        state.run(|world| apply_army_control(ArmyBattleControl::Retreat, OPTIONS, world)),
    ] {
        assert_eq!(result, Err(ArmyActionRejection::NotControlled));
    }
    assert_eq!(
        cycle_selected_army_target(&state.turn, &mut state.rng, &mut state.continuation),
        Err(ArmyActionRejection::NotControlled)
    );
    assert_eq!(state, before);
}

fn battle_at_fort_gun_slot(kind: MilitaryUnitKind, side: BattleSide) -> (ArmyBattle, TacticalHex) {
    let mut battle = battle();
    battle.live = true;
    battle.fort_level = FortLevel::One;
    battle.fort_strength = [1000; 8];
    let wall = 7 * TACTICAL_STRIDE + battle.column_count - 6;
    battle.tiles[wall as usize].deploy_mark = DeployMark::FortWallLevelOne;
    battle.units.push(TacUnit {
        unit_type: kind,
        ..unit(wall - 1, side)
    });
    battle.place_deployed(0, wall - 1);
    battle.set_current_selection(0);
    (
        ArmyBattle { inner: battle },
        TacticalHex::from_index(wall).unwrap(),
    )
}

#[test]
fn cover_links_stop_at_staggered_tactical_grid_edges() {
    let mut battle = ArmyBattle { inner: battle() };
    for tile in &mut battle.inner.tiles {
        tile.deploy_mark = DeployMark::UnitCover;
    }
    let cover = |row, column| {
        battle
            .adjacent_cover(TacticalHex::from_row_column(row, column).unwrap())
            .into_array()
    };
    assert_eq!(cover(0, 0), [false, true, true, false, false, false]);
    assert_eq!(
        cover(1, TacticalHex::COLUMNS - 1),
        [false, false, false, true, true, true]
    );
    assert_eq!(
        cover(TacticalHex::ROWS - 1, 0),
        [true, true, false, false, false, false]
    );
}

#[test]
fn tile_view_tracks_breaches_and_occupied_gun_slots() {
    let (mut battle, wall) =
        battle_at_fort_gun_slot(MilitaryUnitKind::Minutemen, BattleSide::Defender);
    let adjacent = TacticalHex::from_index(wall.index() - 1).unwrap();
    assert_eq!(battle.tile(adjacent).fort_wall_intact, None);
    assert_eq!(battle.tile(adjacent).fort_gun_occupied, None);
    assert_eq!(battle.tile(wall).fort_wall_intact, Some(true));
    assert_eq!(battle.tile(wall).fort_gun_occupied, Some(false));
    battle.inner.fort_strength[3] = 0;
    battle.inner.place_deployed(0, wall.index());
    assert_eq!(battle.tile(wall).fort_wall_intact, Some(false));
    assert_eq!(battle.tile(wall).fort_gun_occupied, Some(true));
}

#[test]
fn bombardment_precedes_movement_into_a_walkable_fort_gun_slot() {
    let (mut battle, target) =
        battle_at_fort_gun_slot(MilitaryUnitKind::FieldArtillery, BattleSide::Defender);
    let nation = battle.nation(BattleSide::Defender);
    let mut rng = RetailCrtRng::from_state(23);
    let before = rng;
    assert!(battle.inner.movement.cost(target.index()) > 0);
    assert_eq!(battle.hover_action(target, nation), HoverAction::Attack);
    assert!(matches!(
        battle.inner.action_at(target, 0, &mut rng),
        Ok(ArmyAction::Attack { .. })
    ));
    assert_eq!(battle.inner.units[0].tile, target.index() - 1);
    assert!(battle.inner.fort_strength[3] < 1000);
    assert!(matches!(
        battle.inner.events.as_slice(),
        [ArmyBattleEvent::Attack {
            fort_target: true,
            ..
        }]
    ));
    assert_eq!(rng, before);
}

#[test]
fn direct_fire_cannot_target_a_fort_gun_slot_until_the_wall_is_breached() {
    let (mut battle, target) =
        battle_at_fort_gun_slot(MilitaryUnitKind::Minutemen, BattleSide::Attacker);
    let nation = battle.nation(BattleSide::Attacker);
    battle.inner.units.push(TacUnit {
        source: MilitaryUnitId::from_serialized(1),
        ..unit(target.index(), BattleSide::Defender)
    });
    battle.inner.place_deployed(1, target.index());
    battle.inner.set_current_selection(0);
    let mut rng = RetailCrtRng::from_state(23);
    let before = rng;
    assert_eq!(battle.hover_action(target, nation), HoverAction::CanAttack);
    assert_eq!(
        battle.inner.action_at(target, 0, &mut rng),
        Err(ArmyActionRejection::InvalidTarget)
    );
    assert!(battle.inner.events.is_empty());
    assert_eq!(battle.inner.units[1].strength, 100);
    assert_eq!(rng, before);

    battle.inner.fort_strength[3] = 0;
    assert_eq!(battle.hover_action(target, nation), HoverAction::Melee);
    assert!(matches!(
        battle.inner.action_at(target, 0, &mut rng),
        Ok(ArmyAction::Attack { .. })
    ));
    assert!(battle.inner.units[1].strength < 100);
    assert_eq!(rng, before);
}
