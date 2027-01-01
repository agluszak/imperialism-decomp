use super::*;

use crate::{
    ArmyAction, ArmyActionRejection, ArmyBattle, ArmyBattleEvent, Battle, BattleOutcome,
    BattleSide, FortLevel, HexDirection, HoverAction, MilitaryUnitId, MilitaryUnitKind, NationId,
    ProvinceId, RetailCrtRng, TacticalHex, TacticalUnitState,
};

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

#[test]
fn late_game_units_keep_retail_weights_in_battles() {
    for (kind, expected) in [
        (MilitaryUnitKind::Armor, [466, 566, 1, 1, 550]),
        (MilitaryUnitKind::RailroadGuns, [400, 106, 961, 1280, 40]),
        (MilitaryUnitKind::Saboteurs, [160, 80, 1846, 1, 80]),
    ] {
        // Full strength and zero experience give a scale of one.
        let unit = TacUnit {
            unit_type: kind,
            strength: 500,
            ..unit(0, BattleSide::Defender)
        };
        assert_eq!(kind.class_weights().components(), expected);
        assert_eq!(unit.projection().components(), expected.map(f32::from));
    }
}

/// Attacking regulars and defending militia, seven columns apart.
fn duel() -> ArmyBattle {
    let mut inner = battle();
    for (index, (side, unit_type)) in [
        (BattleSide::Attacker, MilitaryUnitKind::Regulars),
        (BattleSide::Defender, MilitaryUnitKind::Militia),
    ]
    .into_iter()
    .enumerate()
    {
        let tile = TACTICAL_STRIDE * 7 + 6 + 7 * index as i32;
        inner.units.push(TacUnit {
            source: MilitaryUnitId::from_serialized(index as i32),
            unit_type,
            ..unit(tile, side)
        });
        inner.sides[side].units.push(index);
        inner.records.push(index);
        inner.tiles[tile as usize].occupant = Some(index);
    }
    ArmyBattle { inner }
}

#[test]
fn refreshing_unchanged_strategy_does_not_change_saved_battle_after_damage() {
    let mut battle = duel();
    let defender = BattleSide::Defender;
    battle.inner.units[0].strength = 50;
    battle.inner.update_stance(defender);
    assert!(battle.inner.sides[defender].last_stance == Some(TacticalStance::Bombard));
    battle.inner.units[0].strength -= 10;

    let encoded = serde_json::to_vec(&battle).unwrap();
    let mut restored: ArmyBattle = serde_json::from_slice(&encoded).unwrap();
    restored.inner.update_stance(defender);
    assert_eq!(restored, battle);
    assert_eq!(serde_json::to_vec(&restored).unwrap(), encoded);
}

#[test]
fn battle_rejects_ambiguous_source_unit_references() {
    let mut battle = duel();
    battle.inner.units[1].source = battle.inner.units[0].source;
    let encoded = serde_json::to_vec(&battle).unwrap();
    let error = serde_json::from_slice::<ArmyBattle>(&encoded).unwrap_err();
    assert!(error.to_string().contains("duplicate source unit"));
}

#[test]
fn battle_rejects_an_unknown_saved_attack_target() {
    let mut battle = duel();
    battle.inner.units[0].attack_target = Some(MilitaryUnitId::from_serialized(999));
    let encoded = serde_json::to_vec(&battle).unwrap();
    let error = serde_json::from_slice::<ArmyBattle>(&encoded).unwrap_err();
    assert!(error.to_string().contains("unknown source unit"));
}
