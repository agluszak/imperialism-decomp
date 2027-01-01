//! Combat-movement phase (`TArmyMgr::DoCombatMoves`) without tactical battle UI.

use crate::army::{disband, release_from_army_missions, units_by_id};
use crate::battle_report::{ReportedUnits, append_land_battle_report};
use crate::military_phase::strategic_combat_class;
use crate::territory::ChangeProvinceOwner;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;
use indexmap::IndexMap;
use std::cmp::Reverse;
use std::collections::VecDeque;

const STACK_COMPOSITION: StrategicCombatClassTable<StrategicCombatClassTable<i16>> =
    StrategicCombatClassTable::from_array([
        StrategicCombatClassTable::from_array([1, 0, 0]),
        StrategicCombatClassTable::from_array([2, 3, 0]),
        StrategicCombatClassTable::from_array([3, 4, 5]),
    ]);

const EXPERIENCE_WINNER: i16 = 0x23;

const EXPERIENCE_LOSER: i16 = 0x14;

const EXPERIENCE_CAP: i16 = 0x190;

#[derive(Clone, Copy)]
enum StackMove {
    Advance,
    RetreatTo(Option<Entity>),
}

/// Retail links each garrison by category, newest first. During one march,
/// arrivals go before all troops in the same category, regardless of seniority.
type Garrisons = ProvinceTable<Vec<(ArmyUnitCategory, Reverse<Seniority>, Entity)>>;

struct Marches {
    garrisons: Garrisons,
    remaining: VecDeque<ArmyStack>,
    owners: ProvinceTable<Option<NationId>>,
}

/// Only a completed march passes its ownership changes to FinishArmyMoves.
/// A tactical stop keeps them in the saved battle continuation instead.
#[derive(Resource)]
struct Occupations(ProvinceTable<Option<NationId>>);

pub(crate) fn combat_moves_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        form_stacks.pipe(advance_stacks),
        finish_army_moves.run_if(resource_exists::<Occupations>),
    )
        .chain()
}

pub fn pending_land_battle(continuation: &TurnContinuation) -> Option<&PendingLandBattle> {
    match continuation {
        TurnContinuation::LandBattle(moves) => Some(&moves.battle),
        _ => None,
    }
}

/// A tactical stop releases the province lists. Rebuild them from survivors,
/// retaining every unplayed stack's sort key and position in the queue.
fn form_stacks(
    mut continuation: ResMut<TurnContinuation>,
    provinces: Res<ProvinceEntities>,
    province_ids: Query<&ProvinceId>,
    owners: ProvinceOwners,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    eligible: Query<&DiplomacyEligible>,
    stationed: StationedUnits,
    ids: Query<(Entity, &MilitaryUnitId)>,
    mut units: Query<(&Owner, &MilitaryUnitKind, &mut MilitaryOrder, &mut Strength)>,
    mut rng: ResMut<SimulationRng>,
) -> Marches {
    let mut garrisons = Garrisons::default();
    for (unit, &seniority, kind, station) in &stationed {
        let &province = province_ids
            .get(station.0)
            .expect("a unit stands in a province");
        garrisons[province].push((kind.tactical_category(), Reverse(seniority), unit));
    }
    for province in ProvinceId::all() {
        garrisons[province].sort_unstable();
    }
    match std::mem::take(&mut *continuation) {
        TurnContinuation::LandBattle(saved) => {
            let ids = units_by_id(&ids);
            let remaining = saved
                .remaining
                .into_iter()
                .map(|stack| stack.with_units(|id| ids.get(&id).copied()))
                .collect();
            return Marches {
                garrisons,
                remaining,
                owners: saved.owner_cache,
            };
        }
        TurnContinuation::None => {}
        _ => unreachable!("combat moves start with no decision or resume a land battle"),
    }

    let mut stacks = IndexMap::<(Entity, NationId), ArmyStack>::new();
    for source in ProvinceId::all() {
        for &(_, _, unit) in &garrisons[source] {
            let (&Owner(owner), _, mut order, mut strength) =
                units.get_mut(unit).expect("a garrison lists units");
            let Some(target) = order.target else {
                let rested = if strength.0 < 0x191 {
                    strength.0 + 100
                } else {
                    500
                };
                strength.set_if_neq(Strength(rested));
                if let Some(major) = MajorNationId::from_nation(owner)
                    && !nations.read(major, &eligible).0
                {
                    order.set_if_neq(MilitaryOrder::new(MilitaryOrderCode::Sleep));
                }
                continue;
            };
            stacks
                .entry((target, owner))
                .or_insert_with(|| ArmyStack {
                    dest: *province_ids.get(target).expect("units march to provinces"),
                    owner,
                    source,
                    units: Vec::new(),
                    sort_key: 0,
                })
                .units
                .push(unit);
        }
    }

    // Both linked lists prepend. The rolls precede the randomized quicksort.
    let mut stacks: Vec<_> = stacks.into_values().rev().collect();
    for stack in &mut stacks {
        stack.units.reverse();
        let mut min_class = StrategicCombatClass::Third;
        let mut max_class = StrategicCombatClass::First;
        for &unit in &stack.units {
            let class = strategic_combat_class(*units.get(unit).unwrap().1);
            min_class = min_class.min(class);
            max_class = max_class.max(class);
        }
        let composition = STACK_COMPOSITION[max_class][min_class];
        stack.sort_key = (composition << 8) + (rng.next_crt_rand() & 0xff) as i16;
    }
    sort_stacks_descending(&mut stacks, &mut rng);
    Marches {
        garrisons,
        remaining: stacks.into(),
        owners: ProvinceTable::from_fn(|province| {
            normalized_province_owner(province, &provinces, &owners, &nations, &statuses)
        }),
    }
}

/// ResolveNextMove tests each stack against earlier arrivals and occupations.
/// Commands update the ECS at the end of the march, before the next battle.
fn advance_stacks(
    In(Marches {
        mut garrisons,
        mut remaining,
        mut owners,
    }): In<Marches>,
    provinces: Res<ProvinceEntities>,
    province_ids: Query<&ProvinceId>,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    units: Query<(
        &MilitaryUnitId,
        &MilitaryUnitKind,
        &Seniority,
        Option<&StationedIn>,
    )>,
    mut orders: Query<&mut MilitaryOrder>,
    reported: ReportedUnits,
    mut reports: ResMut<BattleReports>,
    mut continuation: ResMut<TurnContinuation>,
    mut commands: Commands,
) {
    while let Some(stack) = remaining.pop_front() {
        let destination = provinces[stack.dest];
        let cached_owner = owners[stack.dest];
        let (moving, movement) = if cached_owner == Some(stack.owner) {
            (stack.units, StackMove::Advance)
        } else {
            // ResolveConflict prepends each unit still ordered to this target.
            let attackers: Vec<_> = stack
                .units
                .iter()
                .rev()
                .copied()
                .filter(|&unit| {
                    orders
                        .get(unit)
                        .is_ok_and(|order| order.target == Some(destination))
                })
                .collect();
            if attackers.is_empty() {
                continue;
            }
            let defenders: Vec<_> = garrisons[stack.dest]
                .iter()
                .rev()
                .map(|&(_, _, unit)| unit)
                .collect();
            let defender = cached_owner.expect("a contested province has an owner");
            let preempted = !nation_pair_war_stamp_out_of_date(
                stack.owner,
                cached_owner,
                &turn,
                &diplomacy,
                &nations,
            );
            if !preempted && !defenders.is_empty() {
                let id = |unit| units.get(unit).ok().map(|(&id, ..)| id);
                // The tactical stack starts at the head of the original march,
                // even if that unit no longer has the order to attack.
                let retreat_source = stack
                    .units
                    .iter()
                    .find_map(|&unit| units.get(unit).ok())
                    .and_then(|(_, _, _, station)| station)
                    .map(|station| *province_ids.get(station.0).expect("a province"));
                *continuation = TurnContinuation::LandBattle(CombatMovesContinuation {
                    remaining: remaining
                        .into_iter()
                        .map(|stack| stack.with_units(id))
                        .collect(),
                    retreat_source,
                    owner_cache: owners,
                    battle: PendingLandBattle {
                        province: stack.dest,
                        attacker_nation: stack.owner,
                        defender_nation: defender,
                        attacker_units: attackers.into_iter().filter_map(id).collect(),
                        defender_units: defenders.into_iter().filter_map(id).collect(),
                    },
                    army_battle: None,
                });
                return;
            }

            let outcome = if preempted {
                LandBattleOutcome::Preempted
            } else {
                LandBattleOutcome::UncontestedTakeover
            };
            append_land_battle_report(
                outcome,
                stack.dest,
                stack.owner,
                defender,
                &attackers,
                &defenders,
                !preempted,
                &reported,
                &mut reports,
            );
            if preempted {
                // Retail reports the tactical units but retreats the whole march.
                (
                    stack.units,
                    StackMove::RetreatTo(Some(provinces[stack.source])),
                )
            } else {
                owners[stack.dest] = Some(stack.owner);
                (attackers, StackMove::Advance)
            }
        };

        for unit in moving {
            let Ok(order) = orders.get_mut(unit) else {
                continue;
            };
            let (_, kind, &seniority, station) = units.get(unit).expect("a marching unit");
            let origin = station.map(|station| station.0);
            let target = march(unit, order, movement, &mut commands);
            if matches!(movement, StackMove::RetreatTo(_)) && origin == target {
                continue;
            }
            if let Some(origin) = origin {
                let &province = province_ids.get(origin).unwrap();
                garrisons[province].retain(|&(_, _, other)| other != unit);
            }
            if let Some(target) = target {
                let &province = province_ids.get(target).unwrap();
                let chain = &mut garrisons[province];
                let category = kind.tactical_category();
                let at = chain.partition_point(|&(other, ..)| other < category);
                chain.insert(at, (category, Reverse(seniority), unit));
            }
        }
    }
    commands.insert_resource(Occupations(owners));
}

/// MoveAll also moves units whose queued destination was cleared in battle.
fn march(
    unit: Entity,
    mut order: Mut<MilitaryOrder>,
    movement: StackMove,
    commands: &mut Commands,
) -> Option<Entity> {
    let destination = match movement {
        StackMove::Advance => order.target,
        StackMove::RetreatTo(source) => source,
    };
    order.set_if_neq(MilitaryOrder::default());
    let mut unit = commands.entity(unit);
    match destination {
        Some(province) => unit.insert(StationedIn(province)),
        None => unit.remove::<StationedIn>(),
    };
    destination
}

pub(crate) fn normalized_province_owner(
    province: ProvinceId,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> Option<NationId> {
    let owner = provinces.read(province, owners).0?;
    Some(match nations.get(owner, statuses).copied() {
        Some(CountryStatus::ColonyOf(master)) => master,
        _ => owner,
    })
}

pub(crate) fn nation_pair_war_stamp_out_of_date(
    source: NationId,
    target: Option<NationId>,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    if !nations.contains(source) || !nations.contains(target) {
        return false;
    }
    if diplomacy.relationships[source][target] != DiplomaticRelationship::War {
        return false;
    }
    diplomacy.relationship_turns[source][target] != Some(turn.economic_turn as i16)
}

/// FinishArmyMoves removes casualties and detached units before transferring
/// territory. Every transfer can alter the holdings and missions of both sides.
fn finish_army_moves(
    occupations: Res<Occupations>,
    mut map: ResMut<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut units: Query<(Entity, &Strength, Has<StationedIn>, &mut MilitaryOrder)>,
    mut missions: Query<&mut ArmyAssignment>,
    mut commands: Commands,
) {
    for tile in &mut map.tiles[..] {
        tile.per_tile_visited = 0;
    }
    let mut lost = Vec::new();
    for (unit, strength, stationed, mut order) in &mut units {
        if strength.0 <= 0 || !stationed {
            lost.push(unit);
        } else if !matches!(
            order.code,
            MilitaryOrderCode::Sleep | MilitaryOrderCode::Idle
        ) {
            order.code = MilitaryOrderCode::Idle;
        }
    }
    disband(&lost, &mut missions, &mut commands);
    for province in ProvinceId::all() {
        let Some(current) = provinces.read(province, &owners).0 else {
            continue;
        };
        let Some(new_owner) = occupations.0[province] else {
            continue;
        };
        if new_owner == current
            || matches!(
                *nations.read(current, &statuses),
                CountryStatus::ColonyOf(master) if master == new_owner
            )
        {
            continue;
        }
        commands.trigger(ChangeProvinceOwner {
            province,
            new_owner,
        });
    }
    commands.remove_resource::<Occupations>();
}

/// EndTacticalBattle records casualties before redistributing survivors.
/// The next march will rebuild its garrisons after the despawns have applied.
pub(crate) fn resolve_land_battle(
    In((attacker_won, destroyed)): In<(bool, Vec<Entity>)>,
    mut continuation: ResMut<TurnContinuation>,
    ids: Query<(Entity, &MilitaryUnitId)>,
    mut reports: ResMut<BattleReports>,
    mut experience: ParamSet<(ReportedUnits, Query<(&Strength, &mut Experience)>)>,
    provinces: Res<ProvinceEntities>,
    map: Res<MapMgr>,
    mut rng: ResMut<SimulationRng>,
    mut units: Query<(
        &Owner,
        &MilitaryUnitKind,
        &Strength,
        &mut MilitaryOrder,
        Option<&mut RetailUnitFields>,
    )>,
    mut missions: Query<&mut ArmyAssignment>,
    mut commands: Commands,
) {
    let TurnContinuation::LandBattle(saved) = &mut *continuation else {
        unreachable!("settlement requires a land battle");
    };
    let battle = &saved.battle;
    let ids = units_by_id(&ids);
    let entities = |units: &[MilitaryUnitId]| -> Vec<Entity> {
        units.iter().filter_map(|id| ids.get(id).copied()).collect()
    };
    let attackers = entities(&battle.attacker_units);
    let defenders = entities(&battle.defender_units);
    append_land_battle_report(
        LandBattleOutcome::Fought,
        battle.province,
        battle.attacker_nation,
        battle.defender_nation,
        &attackers,
        &defenders,
        attacker_won,
        &experience.p0(),
        &mut reports,
    );

    let (winners, losers, movement) = if attacker_won {
        if let Some(&head) = defenders.first() {
            let (&Owner(owner), ..) = units.get(head).expect("a defender is a unit");
            let mut candidates = map.provinces[battle.province]
                .adjacency
                .iter()
                .copied()
                .filter(|&province| saved.owner_cache[province] == Some(owner))
                .take(12);
            let count = candidates.clone().count();
            // The whole defending stack shares one draw, including militia.
            let retreat = (count > 0).then(|| {
                let index = rng.next_crt_rand() as usize % count;
                provinces[candidates.nth(index).unwrap()]
            });
            for &unit in &defenders {
                let (_, kind, strength, mut order, retail) = units.get_mut(unit).unwrap();
                if let Some(chosen) = retreat
                    && !kind.is_militia_category()
                {
                    order.set_if_neq(MilitaryOrder::default());
                    commands.entity(unit).insert(StationedIn(chosen));
                } else if retreat.is_some() || strength.0 != 0 {
                    // Vaporize detaches the unit and clears both paths. It
                    // remains on the report until FinishArmyMoves.
                    let code = if retreat.is_some() {
                        MilitaryOrderCode::Idle
                    } else {
                        order.code
                    };
                    order.set_if_neq(MilitaryOrder::new(code));
                    commands.entity(unit).remove::<StationedIn>();
                    if let Some(mut retail) = retail {
                        retail.clear_paths();
                    }
                    release_from_army_missions(&[unit], &mut missions);
                }
            }
        }
        saved.owner_cache[battle.province] = Some(battle.attacker_nation);
        (&attackers, &defenders, StackMove::Advance)
    } else {
        let source = saved.retreat_source.map(|source| provinces[source]);
        (&defenders, &attackers, StackMove::RetreatTo(source))
    };
    for &unit in &attackers {
        if let Ok((_, _, _, order, _)) = units.get_mut(unit) {
            march(unit, order, movement, &mut commands);
        }
    }
    let mut survivors = experience.p1();
    for (stack, amount) in [(winners, EXPERIENCE_WINNER), (losers, EXPERIENCE_LOSER)] {
        for &unit in stack {
            if let Ok((strength, mut experience)) = survivors.get_mut(unit)
                && strength.0 > 0
            {
                experience.0 = (experience.0 + amount).min(EXPERIENCE_CAP);
            }
        }
    }
    disband(&destroyed, &mut missions, &mut commands);
}

fn sort_stacks_descending(stacks: &mut [ArmyStack], rng: &mut SimulationRng) {
    if !stacks.is_empty() {
        quick_sort_stacks(stacks, 1, stacks.len() as i32, rng);
    }
}

fn quick_sort_stacks(stacks: &mut [ArmyStack], lo: i32, hi: i32, rng: &mut SimulationRng) {
    if lo < hi {
        let pivot = partition_stacks(stacks, lo, hi, rng);
        quick_sort_stacks(stacks, lo, pivot, rng);
        quick_sort_stacks(stacks, pivot + 1, hi, rng);
    }
}

fn partition_stacks(stacks: &mut [ArmyStack], lo: i32, hi: i32, rng: &mut SimulationRng) -> i32 {
    let mut pivot_ordinal = lo;
    if lo != hi {
        pivot_ordinal = rng.next_crt_rand() % (hi - lo).abs() + lo;
    }
    stacks.swap((lo - 1) as usize, (pivot_ordinal - 1) as usize);
    partition_stacks_core(stacks, lo, hi)
}

fn partition_stacks_core(stacks: &mut [ArmyStack], lo: i32, hi: i32) -> i32 {
    if lo >= hi {
        return hi;
    }
    let pivot = stacks[(lo - 1) as usize].sort_key;
    let mut below = lo - 1;
    let mut above = hi + 1;
    loop {
        loop {
            above -= 1;
            if compare_stack_keys(pivot, stacks[(above - 1) as usize].sort_key) > -1 {
                break;
            }
        }
        loop {
            below += 1;
            if compare_stack_keys(pivot, stacks[(below - 1) as usize].sort_key) < 1 {
                break;
            }
        }
        if above <= below {
            return above;
        }
        stacks.swap((below - 1) as usize, (above - 1) as usize);
    }
}

fn compare_stack_keys(a: i16, b: i16) -> i16 {
    if a < b {
        1
    } else if a > b {
        -1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::battle_report::battle_reports_pending;
    use crate::tactical_battle::auto_resolve_land_battle;
    use crate::test_support::{
        OPTIONS, entity, game_state, province_records, push_unit, seed_province, unit_records,
    };
    use crate::turn_flow::advance_turn;
    use imperialism_model::MilitaryOrderRecord;

    #[test]
    fn finalization_resets_the_code_and_preserves_a_pending_destination() {
        let mut state = game_state();
        let id = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let order = state.military_units[&id].order;
        let world = &mut state.start();
        world.insert_resource(Occupations(ProvinceTable::default()));
        world.run_system_cached(finish_army_moves).unwrap();
        assert_eq!(
            unit_records(world)[&id].order,
            MilitaryOrderRecord {
                code: MilitaryOrderCode::Idle,
                ..order
            }
        );
    }

    #[test]
    fn uncontested_redeploy_moves_the_unit_and_keeps_the_old_path() {
        let mut state = game_state();
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 0, &[1]);
        let id = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let mirrors = [None, Some(ProvinceId::new(2)), None];
        state.military_units[&id].order.target_mirrors = mirrors;
        let world = &mut state.start();
        world.run_schedule(RetailStep::CombatMoves);
        assert!(pending_land_battle(world.resource()).is_none());
        assert!(!world.contains_resource::<Occupations>());
        let unit = &unit_records(world)[&id];
        assert_eq!(unit.stationed_province, Some(ProvinceId::new(2)));
        assert_eq!(unit.order.code, MilitaryOrderCode::Idle);
        assert_eq!(unit.order.target, None);
        assert_eq!(unit.order.targets, [Some(ProvinceId::new(1)); 3]);
        assert_eq!(unit.order.target_mirrors, mirrors);
        assert_eq!(unit.strength, 400);
        assert!(world.resource::<BattleReports>().is_empty());
    }

    #[test]
    fn preemption_retreats_to_the_march_source_and_defeat_to_the_tactical_source() {
        for at_war in [false, true] {
            let mut state = game_state();
            state.turn.economic_turn = 3;
            seed_province(&mut state, 1, 0, &[2]);
            seed_province(&mut state, 2, 1, &[1, 3]);
            seed_province(&mut state, 3, 0, &[2]);
            // The first source follows province order, regardless of roster order.
            let later = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(2));
            let first = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
            push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
            if at_war {
                seed_war(&mut state);
            }
            let world = &mut state.start();
            world.run_schedule(RetailStep::CombatMoves);
            let outcome = if at_war {
                let pending = pending_land_battle(world.resource()).expect("contested battle");
                assert_eq!(pending.attacker_units, [first, later]);
                world
                    .run_system_cached_with(resolve_land_battle, (false, Vec::new()))
                    .unwrap();
                world.run_schedule(RetailStep::CombatMoves);
                LandBattleOutcome::Fought
            } else {
                LandBattleOutcome::Preempted
            };
            assert!(pending_land_battle(world.resource()).is_none());
            assert_eq!(
                world.resource::<BattleReports>()[0].kind,
                BattleReportKind::Land(ProvinceId::new(2), outcome)
            );
            let source = if at_war { 3 } else { 1 };
            for (id, origin) in [(first, 1), (later, 3)] {
                let unit = &unit_records(world)[&id];
                assert_eq!(unit.stationed_province, Some(ProvinceId::new(source)));
                assert_eq!(unit.order.code, MilitaryOrderCode::Idle);
                assert_eq!(unit.order.targets, [Some(ProvinceId::new(origin)); 3]);
            }
        }
    }

    #[test]
    fn preemption_retreats_the_whole_march_even_after_an_order_changes() {
        let mut state = game_state();
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1, 3]);
        seed_province(&mut state, 3, 0, &[2]);
        let first = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let later = push_unit(&mut state, 0, 3, MilitaryUnitKind::Hussars, Some(2));
        let world = &mut state.start();
        let stacks = world.run_system_cached(form_stacks).unwrap();
        let changed = entity(later, world);
        *world.get_mut::<MilitaryOrder>(changed).unwrap() = MilitaryOrder::default();
        world
            .run_system_cached_with(advance_stacks, stacks)
            .unwrap();
        world.run_system_cached(finish_army_moves).unwrap();
        assert!(pending_land_battle(world.resource()).is_none());
        let report = &world.resource::<BattleReports>()[0].sides[BattleReportSideSlot::Left];
        assert_eq!(report.children.len(), 1);
        assert_eq!(
            report.children[0].kind,
            BattleReportUnitKind::Military(MilitaryUnitKind::Regulars)
        );
        for id in [first, later] {
            assert_eq!(
                unit_records(world)[&id].stationed_province,
                Some(ProvinceId::new(1))
            );
        }
    }

    #[test]
    fn retreat_moves_regulars_only_when_a_friendly_province_is_available() {
        for escape in [false, true] {
            let mut state = game_state();
            state.rng.seed_crt(0x1234);
            seed_province(&mut state, 1, 0, &[4]);
            seed_province(&mut state, 2, u8::from(escape), &[4]);
            seed_province(&mut state, 4, 1, &[1, 2]);
            let regulars = push_unit(&mut state, 1, 4, MilitaryUnitKind::Regulars, Some(7));
            let militia = push_unit(&mut state, 1, 4, MilitaryUnitKind::Militia, Some(7));
            let site = ProvinceId::new(4);
            state
                .nations
                .major_mut(MajorNationId::new(1))
                .common
                .owned_regions
                .0
                .push(site);
            let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(4));
            state.continuation = TurnContinuation::LandBattle(CombatMovesContinuation {
                remaining: VecDeque::new(),
                retreat_source: Some(ProvinceId::new(1)),
                owner_cache: ProvinceTable::from_fn(|province| state.provinces[province].owner),
                battle: PendingLandBattle {
                    province: site,
                    attacker_nation: NationId::new(0),
                    defender_nation: NationId::new(1),
                    attacker_units: vec![attacker],
                    defender_units: vec![militia, regulars],
                },
                army_battle: None,
            });
            let world = &mut state.start();
            world
                .run_system_cached_with(resolve_land_battle, (true, Vec::new()))
                .unwrap();

            let order = if escape {
                MilitaryOrderCode::Idle
            } else {
                MilitaryOrderCode::Redeploy
            };
            let unit = &unit_records(world)[&regulars];
            assert_eq!(
                unit.stationed_province,
                escape.then_some(ProvinceId::new(2))
            );
            assert_eq!(
                unit.order,
                MilitaryOrderRecord::at(order, escape.then_some(site))
            );
            assert_eq!(unit_records(world)[&militia].stationed_province, None);
            assert_eq!(
                unit_records(world)[&militia].order,
                MilitaryOrderRecord::at(order, None)
            );
            assert_eq!(
                world.resource_mut::<SimulationRng>().next_crt_rand(),
                if escape { 25789 } else { 15256 }
            );
            world.run_schedule(RetailStep::CombatMoves);
            assert_eq!(unit_records(world).contains_key(&regulars), escape);
            assert!(!unit_records(world).contains_key(&militia));
        }
    }

    #[test]
    fn later_attack_meets_reinforcements_in_arrival_order() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 0, &[1, 3]);
        seed_province(&mut state, 3, 1, &[2]);
        seed_war(&mut state);
        // The cavalry moves first. The home unit was raised last, so sorting
        // the defenders by seniority again would put it behind both arrivals.
        let first = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
        let second = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
        let home = push_unit(&mut state, 0, 2, MilitaryUnitKind::Hussars, None);
        let enemy = push_unit(&mut state, 1, 3, MilitaryUnitKind::Regulars, Some(2));
        let world = &mut state.start();
        world.run_schedule(RetailStep::CombatMoves);
        let battle = pending_land_battle(world.resource()).expect("the infantry attacks");
        assert_eq!(battle.defender_units, [home, first, second]);
        assert_eq!(battle.attacker_units, [enemy]);
    }

    #[test]
    fn hostile_garrison_creates_pending_battle_without_moving() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
            DiplomaticRelationship::War;
        let world = &mut state.start();
        world.run_schedule(RetailStep::CombatMoves);
        let battle = pending_land_battle(world.resource()).expect("hostile move creates a battle");
        assert_eq!(
            battle,
            &PendingLandBattle {
                province: ProvinceId::new(2),
                attacker_nation: NationId::new(0),
                defender_nation: NationId::new(1),
                attacker_units: vec![attacker],
                defender_units: vec![defender],
            }
        );
        assert_eq!(
            unit_records(world)[0].stationed_province,
            Some(ProvinceId::new(1))
        );
        assert_eq!(
            unit_records(world)[0].order.code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(
            unit_records(world)[1].stationed_province,
            Some(ProvinceId::new(2))
        );
        assert!(!world.contains_resource::<Occupations>());
        assert!(
            world.resource::<BattleReports>().is_empty(),
            "land-battle records are written in ApplyPostBattleStackOutcome, not CreateTacticalBattle"
        );
    }

    #[test]
    fn combat_moves_phase_keeps_the_battle_in_continuation() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
            DiplomaticRelationship::War;
        let expected = PendingLandBattle {
            province: ProvinceId::new(2),
            attacker_nation: NationId::new(0),
            defender_nation: NationId::new(1),
            attacker_units: vec![attacker],
            defender_units: vec![defender],
        };
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            imperialism_model::PhaseCode::MILITARY_CLEANUP
        );
        assert_eq!(pending_land_battle(world.resource()), Some(&expected));
        let encoded = serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize");
        let restored: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(pending_land_battle(&restored.continuation), Some(&expected));
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        assert_eq!(
            unit_records(world)[0].stationed_province,
            Some(ProvinceId::new(1))
        );
    }

    #[test]
    fn tactical_preference_only_exposes_battles_with_a_human_major() {
        fn pending_battle() -> GameSnapshot {
            let mut state = game_state();
            state.turn.economic_turn = 3;
            state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
            seed_province(&mut state, 1, 0, &[2]);
            seed_province(&mut state, 2, 1, &[1]);
            push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
            push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
            state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
                DiplomaticRelationship::War;
            state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
                DiplomaticRelationship::War;
            let world = &mut state.start();
            assert_eq!(
                advance_turn(OPTIONS, world),
                imperialism_model::TurnStop::LandBattle
            );
            GameSnapshot::capture(world)
        }

        let watched = &mut pending_battle().start();
        assert_eq!(
            advance_turn(OPTIONS, watched),
            imperialism_model::TurnStop::LandBattle
        );
        assert!(pending_land_battle(watched.resource()).is_some());

        let disabled = &mut pending_battle().start();
        assert_ne!(
            advance_turn(
                crate::TurnOptions {
                    tactical_battles: false,
                    ..OPTIONS
                },
                disabled
            ),
            imperialism_model::TurnStop::LandBattle
        );
        assert!(pending_land_battle(disabled.resource()).is_none());

        let mut ai_only = pending_battle();
        ai_only
            .nations
            .major_mut(MajorNationId::new(0))
            .economy
            .diplomacy_eligible
            .0 = false;
        ai_only
            .nations
            .major_mut(MajorNationId::new(1))
            .economy
            .diplomacy_eligible
            .0 = false;
        let world = &mut ai_only.start();
        assert_ne!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        assert!(pending_land_battle(world.resource()).is_none());
    }

    #[test]
    fn land_battle_stop_keeps_remaining_stacks_for_resume() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 1, &[3]);
        let first_attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let first_defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        let second_attacker = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        let second_defender = push_unit(&mut state, 1, 4, MilitaryUnitKind::Militia, None);
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
            DiplomaticRelationship::War;

        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        let first = pending_land_battle(world.resource())
            .cloned()
            .expect("first hostile stack creates a battle");
        assert!(
            first.attacker_units.contains(&first_attacker)
                || first.attacker_units.contains(&second_attacker)
        );

        let remaining_attacker = if first.attacker_units.contains(&first_attacker) {
            second_attacker
        } else {
            first_attacker
        };
        let remaining_defender = if first.defender_units.contains(&first_defender) {
            second_defender
        } else {
            first_defender
        };

        let encoded =
            serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize remaining stacks");
        let saved: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        let TurnContinuation::LandBattle(moves) = &saved.continuation else {
            panic!("saved battle")
        };
        assert_eq!(moves.remaining.len(), 1);
        let rng = saved.rng;
        let world = &mut saved.start();
        world.run_schedule(RetailStep::CombatMoves);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        let second = pending_land_battle(world.resource())
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }

    fn seed_war(state: &mut GameSnapshot) {
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
            DiplomaticRelationship::War;
    }

    fn battle_then_later_uncontested_state() -> (GameSnapshot, MilitaryUnitId, MilitaryUnitId) {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 0, &[3]);
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(1));
        state
            .nations
            .common_mut(NationId::new(1))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(2));
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(3));
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(4));
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
        let _defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        let mover = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        seed_war(&mut state);
        (state, attacker, mover)
    }

    #[test]
    fn later_uncontested_stack_moves_without_reforming() {
        let (state, attacker, mover) = battle_then_later_uncontested_state();
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        let battle = pending_land_battle(world.resource())
            .cloned()
            .expect("higher-class hostile stack battles first");
        assert_eq!(battle.attacker_units, vec![attacker]);
        assert_eq!(
            unit_records(world)[2].stationed_province,
            Some(ProvinceId::new(3))
        );

        world.run_schedule(RetailStep::CombatMoves);
        assert!(
            pending_land_battle(world.resource()).is_none(),
            "remaining uncontested stack should finish combat moves"
        );
        assert_eq!(
            unit_records(world)[0].stationed_province,
            Some(ProvinceId::new(1)),
            "unresolved attackers stay put"
        );
        assert_eq!(unit_records(world).keys().nth(2).copied(), Some(mover));
        assert_eq!(
            unit_records(world)[2].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert_eq!(unit_records(world)[2].order.code, MilitaryOrderCode::Idle);
    }

    #[test]
    fn resolve_land_battle_then_continue_remaining_stacks() {
        let (state, attacker, mover) = battle_then_later_uncontested_state();
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        world
            .run_system_cached_with(resolve_land_battle, (true, Vec::new()))
            .unwrap();
        assert_eq!(unit_records(world).keys().next().copied(), Some(attacker));
        assert_eq!(
            unit_records(world)[0].stationed_province,
            Some(ProvinceId::new(2))
        );
        assert_eq!(unit_records(world)[0].order.code, MilitaryOrderCode::Idle);
        assert_eq!(unit_records(world)[0].experience, EXPERIENCE_WINNER);
        assert_eq!(unit_records(world)[1].experience, EXPERIENCE_LOSER);
        assert_eq!(unit_records(world)[1].stationed_province, None);
        assert_eq!(
            unit_records(world)[&mover].stationed_province,
            Some(ProvinceId::new(3))
        );

        world.run_schedule(RetailStep::CombatMoves);
        assert!(pending_land_battle(world.resource()).is_none());
        assert_eq!(
            unit_records(world).keys().copied().collect::<Vec<_>>(),
            [attacker, mover]
        );
        assert_eq!(
            unit_records(world)[&mover].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert_eq!(
            province_records(world)[ProvinceId::new(2)].owner,
            Some(NationId::new(0))
        );
    }

    #[test]
    fn auto_resolve_writes_strengths_then_continues() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 0, &[3]);
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(1));
        state
            .nations
            .common_mut(NationId::new(1))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(2));
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(3));
        state
            .nations
            .common_mut(NationId::new(0))
            .unwrap()
            .owned_regions
            .0
            .push(ProvinceId::new(4));
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        state.military_units[0].strength = 500;
        let _defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        state.military_units[1].strength = 100;
        let mover = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        seed_war(&mut state);

        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        let attacker_strength = unit_records(world)[0].strength;
        let defender_strength = unit_records(world)[1].strength;
        let _ = auto_resolve_land_battle(OPTIONS, world);
        assert!(battle_reports_pending(world.resource()));
        assert_ne!(
            (
                unit_records(world)[0].strength,
                unit_records(world)[1].strength
            ),
            (attacker_strength, defender_strength),
            "ApplyChanges must write tactical strengths before post-battle"
        );
        assert!(unit_records(world).contains_key(&attacker));
        assert!(unit_records(world).contains_key(&mover));
        assert_eq!(
            unit_records(world)[&mover].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert!(pending_land_battle(world.resource()).is_none());
        let attacker_xp = unit_records(world)
            .get(&attacker)
            .map_or(0, |unit| unit.experience);
        let defender_xp = unit_records(world)
            .get(&_defender)
            .map_or(0, |unit| unit.experience);
        assert!(
            attacker_xp == EXPERIENCE_WINNER && defender_xp == EXPERIENCE_LOSER
                || attacker_xp == EXPERIENCE_LOSER && defender_xp == EXPERIENCE_WINNER
                || attacker_xp == EXPERIENCE_WINNER && defender_xp == 0
                || attacker_xp == 0 && defender_xp == EXPERIENCE_WINNER,
            "post-battle experience must follow the Auto outcome, got {attacker_xp}/{defender_xp}"
        );
    }

    #[test]
    fn land_battle_resume_follows_unit_ids_after_roster_shift() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = imperialism_model::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 1, &[3]);
        let first_attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let first_defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        let second_attacker = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        let second_defender = push_unit(&mut state, 1, 4, MilitaryUnitKind::Militia, None);
        seed_war(&mut state);

        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            imperialism_model::TurnStop::LandBattle
        );
        let first = pending_land_battle(world.resource())
            .cloned()
            .expect("first hostile stack creates a battle");
        let remaining_attacker = if first.attacker_units.contains(&first_attacker) {
            second_attacker
        } else {
            first_attacker
        };
        let remaining_defender = if first.defender_units.contains(&first_defender) {
            second_defender
        } else {
            first_defender
        };

        let dummy = world.resource_mut::<UnitIdAllocator>().next_military();
        crate::army::raise_unit(
            dummy,
            MilitaryUnitRecord::spawn(
                NationId::new(0),
                MilitaryUnitKind::Minutemen,
                Some(ProvinceId::new(1)),
                MilitaryOrderCode::Idle,
            ),
            world,
        );

        world.run_schedule(RetailStep::CombatMoves);
        let second = pending_land_battle(world.resource())
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }
}
