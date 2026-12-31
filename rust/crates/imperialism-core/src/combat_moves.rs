//! Combat-movement phase (`TArmyMgr::DoCombatMoves`) without tactical battle UI.

use crate::army_orders::stationed_units;
use crate::battle_report::append_land_battle_report;
use crate::military::remove_military_units_where;
use crate::military_phase::strategic_combat_class;
use crate::territory::change_province_owner;
use crate::*;
use bevy_ecs::prelude::{Res, ResMut, World};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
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

/// Land battle that retail would open as a modal tactical view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingLandBattle {
    pub province: ProvinceId,
    pub attacker_nation: NationId,
    pub defender_nation: NationId,
    pub attacker_units: Vec<MilitaryUnitId>,
    pub defender_units: Vec<MilitaryUnitId>,
}

/// Remaining `DoCombatMoves` work after a tactical battle stop.
///
/// Preserve retail's stack order without reforming or re-rolling sort keys.
/// The current battle owns the attackers, so only their retreat source is
/// needed from the interrupted stack.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CombatMovesContinuation {
    remaining: VecDeque<ArmyStack>,
    retreat_source: Option<ProvinceId>,
    owner_cache: ProvinceTable<Option<NationId>>,
    pub battle: PendingLandBattle,
    pub(crate) army_battle: Option<Box<ArmyBattle>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct ArmyStack {
    dest: ProvinceId,
    owner: NationId,
    source: ProvinceId,
    units: Vec<MilitaryUnitId>,
    sort_key: i16,
}

#[derive(Clone, Copy)]
enum StackMove {
    Advance,
    RetreatTo(Option<ProvinceId>),
}

pub(crate) struct StationedUnits {
    by_province: ProvinceTable<Vec<MilitaryUnitId>>,
}

/// Retail `TArmyMgr::DoCombatMoves` for a non-client host.
///
/// Identical orders produce identical movement and battle-creation state.
/// The first would-be tactical battle is returned with the remaining stacks
/// for the turn driver to store as [`crate::TurnContinuation::LandBattle`].
pub fn do_combat_moves(world: &mut World) -> Option<CombatMovesContinuation> {
    let stationed =
        world.access(|military_units: MilitaryUnits| StationedUnits::from_units(&military_units));
    let stacks = world.access(
        |mut rng: ResMut<RngState>, nations: Res<Nations>, mut military_units: MilitaryUnitsMut| {
            form_stacks(&stationed, &mut rng, &nations, &mut military_units)
        },
    );
    let owner_cache = world.access(|provinces: Provinces, nations: Res<Nations>| {
        normalized_owner_cache(&provinces, &nations)
    });
    resolve_next_move(Some(stationed), stacks.into(), owner_cache, world)
}

pub(crate) fn resume_combat_moves(
    continuation: CombatMovesContinuation,
    world: &mut World,
) -> Option<CombatMovesContinuation> {
    resolve_next_move(
        None,
        continuation.remaining,
        continuation.owner_cache,
        world,
    )
}

pub fn pending_land_battle(continuation_state: &TurnContinuation) -> Option<&PendingLandBattle> {
    match continuation_state {
        crate::turn_flow::TurnContinuation::LandBattle(continuation) => Some(&continuation.battle),
        _ => None,
    }
}

/// `TArmyMgr::EndTacticalBattle` records losses before redistribution.
/// The caller removes casualties before resuming the remaining moves.
pub(crate) fn resolve_land_battle(
    continuation: &mut CombatMovesContinuation,
    attacker_won: bool,
    provinces: &Provinces,
    rng: &mut RngState,
    military_units: &mut MilitaryUnitsMut,
    missions: &mut MissionsMut,
    battle_reports: &mut BattleReports,
) {
    let battle = &continuation.battle;
    append_land_battle_report(
        LandBattleOutcome::Fought,
        battle.province,
        battle.attacker_nation,
        battle.defender_nation,
        &battle.attacker_units,
        &battle.defender_units,
        attacker_won,
        &military_units.as_readonly(),
        battle_reports,
    );

    // A tactical stop has no live province index. The next stack, if
    // any, will see the roster after the casualties have been removed.
    if attacker_won {
        redistribute_losers(
            &battle.defender_units,
            battle.province,
            &continuation.owner_cache,
            provinces,
            rng,
            military_units,
            missions,
        );
        move_stack(
            &battle.attacker_units,
            StackMove::Advance,
            None,
            military_units,
        );
        continuation.owner_cache[battle.province] = Some(battle.attacker_nation);
        grow_stack_experience(&battle.attacker_units, EXPERIENCE_WINNER, military_units);
        grow_stack_experience(&battle.defender_units, EXPERIENCE_LOSER, military_units);
    } else {
        move_stack(
            &battle.attacker_units,
            StackMove::RetreatTo(continuation.retreat_source),
            None,
            military_units,
        );
        grow_stack_experience(&battle.attacker_units, EXPERIENCE_LOSER, military_units);
        grow_stack_experience(&battle.defender_units, EXPERIENCE_WINNER, military_units);
    }
}

/// Stores a `DoCombatMoves` land-battle continuation (same as `advance_turn`).
pub fn enter_land_battle(
    continuation: CombatMovesContinuation,
    continuation_state: &mut TurnContinuation,
) {
    *continuation_state = crate::turn_flow::TurnContinuation::LandBattle(continuation);
}

pub(crate) fn take_land_battle_continuation(
    continuation_state: &mut TurnContinuation,
) -> CombatMovesContinuation {
    let crate::turn_flow::TurnContinuation::LandBattle(continuation) =
        std::mem::take(continuation_state)
    else {
        panic!("land-battle resume requires a combat-moves continuation");
    };
    continuation
}

/// Continues `DoCombatMoves` after the current land battle has been resolved.
pub(crate) fn resume_after_land_battle(continuation: CombatMovesContinuation, world: &mut World) {
    if let Some(continuation) = resume_combat_moves(continuation, world) {
        enter_land_battle(continuation, &mut world.resource_mut::<TurnContinuation>());
    }
}

fn form_stacks(
    stationed: &StationedUnits,
    rng: &mut RngState,
    nations: &Nations,
    military_units: &mut MilitaryUnitsMut,
) -> Vec<ArmyStack> {
    let mut stacks = IndexMap::<(ProvinceId, NationId), ArmyStack>::new();
    for province in ProvinceId::all() {
        for &id in stationed.in_province(province) {
            let mut unit = military_units.unit_mut(id);
            let owner = unit.owner_nation.0;
            let Some(dest) = unit.order.target else {
                let strength = unit.strength.0;
                unit.strength.0 = if strength < 0x191 {
                    100 + strength
                } else {
                    500
                };
                if let Some(major) = MajorNationId::from_nation(owner)
                    && !nations.majors[&major].economy.diplomacy_eligible
                {
                    unit.order.set(MilitaryOrderCode::Sleep, None);
                }
                continue;
            };

            stacks
                .entry((dest, owner))
                .or_insert_with(|| ArmyStack {
                    dest,
                    owner,
                    source: province,
                    units: Vec::new(),
                    sort_key: 0,
                })
                .units
                .push(id);
        }
    }

    let mut stacks = stacks
        .into_values()
        .map(|mut stack| {
            stack.units.reverse();
            stack
        })
        .collect::<Vec<_>>();
    stacks.reverse();

    for stack in &mut stacks {
        let mut min_class = StrategicCombatClass::Third;
        let mut max_class = StrategicCombatClass::First;
        for &id in &stack.units {
            let unit = military_units
                .get(id)
                .expect("formed stacks only contain live units");
            let class = strategic_combat_class(unit.unit_type);
            min_class = min_class.min(class);
            max_class = max_class.max(class);
        }
        let composition = STACK_COMPOSITION[max_class][min_class];
        let roll = rng.next_crt_rand();
        stack.sort_key = (composition << 8) + (roll & 0xff) as i16;
    }
    sort_stacks_descending(&mut stacks, rng);
    stacks
}

fn resolve_next_move(
    mut stationed: Option<StationedUnits>,
    mut remaining: VecDeque<ArmyStack>,
    mut owner_cache: ProvinceTable<Option<NationId>>,
    world: &mut World,
) -> Option<CombatMovesContinuation> {
    while let Some(stack) = remaining.pop_front() {
        let stationed = stationed.get_or_insert_with(|| {
            world
                .access(|military_units: MilitaryUnits| StationedUnits::from_units(&military_units))
        });
        if owner_cache[stack.dest] == Some(stack.owner) {
            world.access(|mut military_units: MilitaryUnitsMut| {
                move_stack(
                    &stack.units,
                    StackMove::Advance,
                    Some(stationed),
                    &mut military_units,
                )
            });
            continue;
        }
        if let Some(battle) = world.access(
            |turn: Res<TurnState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut battle_reports: ResMut<BattleReports>| {
                try_create_land_battle(
                    stationed,
                    &stack,
                    &mut owner_cache,
                    &turn,
                    &diplomacy,
                    &nations,
                    &mut military_units,
                    &mut battle_reports,
                )
            },
        ) {
            // ResolveConflict initializes the tactical stack from the head
            // of the march, before checking which units still have orders.
            let retreat_source = stack
                .units
                .iter()
                .find_map(|&id| {
                    world.access(|military_units: MilitaryUnits| {
                        Some(military_units.get(id)?.stationed_province)
                    })
                })
                .expect("an attacking stack has a head unit");
            return Some(CombatMovesContinuation {
                remaining,
                retreat_source,
                owner_cache,
                battle,
                army_battle: None,
            });
        }
    }
    finalize_military_units_without_ui(&owner_cache, world);
    None
}

fn try_create_land_battle(
    stationed: &mut StationedUnits,
    stack: &ArmyStack,
    owner_cache: &mut ProvinceTable<Option<NationId>>,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &mut MilitaryUnitsMut,
    battle_reports: &mut BattleReports,
) -> Option<PendingLandBattle> {
    let cached_owner = owner_cache[stack.dest];
    // ResolveConflict prepends each unit to its side's tactical stack.
    let attacker_ids = stack
        .units
        .iter()
        .rev()
        .copied()
        .filter(|id| {
            military_units
                .get(*id)
                .is_some_and(|unit| unit.order.target == Some(stack.dest))
        })
        .collect::<Vec<_>>();
    if attacker_ids.is_empty() {
        return None;
    }
    let defender_ids = stationed
        .in_province(stack.dest)
        .iter()
        .rev()
        .copied()
        .collect::<Vec<_>>();

    if !nation_pair_war_stamp_out_of_date(stack.owner, cached_owner, turn, diplomacy, nations) {
        // Retail records the tactical units but retreats the original march.
        let defender = cached_owner.expect("preempted stack has a province owner");
        append_land_battle_report(
            LandBattleOutcome::Preempted,
            stack.dest,
            stack.owner,
            defender,
            &attacker_ids,
            &defender_ids,
            false,
            &military_units.as_readonly(),
            battle_reports,
        );
        move_stack(
            &stack.units,
            StackMove::RetreatTo(Some(stack.source)),
            Some(stationed),
            military_units,
        );
        return None;
    }
    if !defender_ids.is_empty() {
        let defender = cached_owner.expect("war stamp requires a province owner");
        return Some(PendingLandBattle {
            province: stack.dest,
            attacker_nation: stack.owner,
            defender_nation: defender,
            attacker_units: attacker_ids,
            defender_units: defender_ids,
        });
    }

    let defender = cached_owner.expect("uncontested takeover has a province owner");
    append_land_battle_report(
        LandBattleOutcome::UncontestedTakeover,
        stack.dest,
        stack.owner,
        defender,
        &attacker_ids,
        &[],
        true,
        &military_units.as_readonly(),
        battle_reports,
    );
    move_stack(
        &attacker_ids,
        StackMove::Advance,
        Some(stationed),
        military_units,
    );
    owner_cache[stack.dest] = Some(stack.owner);
    None
}

/// During an uninterrupted march, keep the index in retail arrival order
/// so a later stack sees any troops that have just moved into its province.
fn move_stack(
    ids: &[MilitaryUnitId],
    movement: StackMove,
    mut stationed: Option<&mut StationedUnits>,
    military_units: &mut MilitaryUnitsMut,
) {
    for &id in ids {
        let Some(mut unit) = military_units.get_mut(id) else {
            continue;
        };
        let origin = unit.stationed_province.0;
        let destination = match movement {
            // A battle earlier in this march can clear a queued destination.
            // MoveAll still calls MoveTo(-1) for such a unit.
            StackMove::Advance => unit.order.target,
            StackMove::RetreatTo(source) => source,
        };
        unit.stationed_province.0 = destination;
        unit.order.set(MilitaryOrderCode::Idle, None);
        if let Some(index) = stationed.as_deref_mut()
            && (matches!(movement, StackMove::Advance) || origin != destination)
        {
            index.unlink(id, origin);
            index.link(&military_units.as_readonly(), id, destination);
        }
    }
}

fn normalized_owner_cache(
    provinces: &Provinces,
    nations: &Nations,
) -> ProvinceTable<Option<NationId>> {
    ProvinceTable::from_fn(|province| normalized_province_owner(province, provinces, nations))
}

pub(crate) fn normalized_province_owner(
    province: ProvinceId,
    provinces: &Provinces,
    nations: &Nations,
) -> Option<NationId> {
    let owner = provinces.province(province).owner?;
    Some(match nations.country_status(owner) {
        Some(CountryStatus::ColonyOf(master)) => master,
        _ => owner,
    })
}

pub(crate) fn nation_pair_war_stamp_out_of_date(
    source: NationId,
    target: Option<NationId>,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    let Some(target) = target else {
        return false;
    };
    if nations.common(source).is_none() || nations.common(target).is_none() {
        return false;
    }
    if diplomacy.relationships[source][target] != DiplomaticRelationship::War {
        return false;
    }
    diplomacy.relationship_turns[source][target] != Some(turn.economic_turn as i16)
}

fn finalize_military_units_without_ui(
    owner_cache: &ProvinceTable<Option<NationId>>,
    world: &mut World,
) {
    for tile in world.resource_mut::<MapMgr>().tiles.iter_mut() {
        tile.per_tile_visited = 0;
    }
    // FinishArmyMoves frees casualties and detached units before ownership changes.
    remove_military_units_where(
        |unit| unit.strength <= 0 || unit.stationed_province.is_none(),
        world,
    );
    world.access(|mut military_units: MilitaryUnitsMut| {
        for mut unit in military_units.iter_mut() {
            if unit.order.code != MilitaryOrderCode::Sleep {
                unit.order.code = MilitaryOrderCode::Idle;
            }
        }
    });
    apply_ownership_changes(owner_cache, world);
}

fn apply_ownership_changes(owner_cache: &ProvinceTable<Option<NationId>>, world: &mut World) {
    for province in ProvinceId::all() {
        let Some(current) = world.access(|provinces: Provinces| provinces.province(province).owner)
        else {
            continue;
        };
        let Some(new_owner) = owner_cache[province] else {
            continue;
        };
        if new_owner == current {
            continue;
        }
        if matches!(
            world.resource::<Nations>().country_status(current),
            Some(CountryStatus::ColonyOf(master)) if master == new_owner
        ) {
            continue;
        }
        change_province_owner(province, new_owner, world);
    }
}

fn redistribute_losers(
    defender_ids: &[MilitaryUnitId],
    battle_site: ProvinceId,
    owner_cache: &ProvinceTable<Option<NationId>>,
    provinces: &Provinces,
    rng: &mut RngState,
    military_units: &mut MilitaryUnitsMut,
    missions: &mut MissionsMut,
) {
    let Some(head) = defender_ids.iter().find_map(|id| military_units.get(*id)) else {
        return;
    };
    let owner = head.owner_nation;
    let mut candidates = [ProvinceId::new(0); 12];
    let mut count = 0_i32;
    for &adjacent in provinces.province(battle_site).adjacency {
        if owner_cache[adjacent] == Some(owner) {
            candidates[count as usize] = adjacent;
            count += 1;
            if count == 12 {
                break;
            }
        }
    }
    let chosen = (count > 0).then(|| candidates[(rng.next_crt_rand() % count) as usize]);
    for id in defender_ids {
        let Some(mut unit) = military_units.get_mut(*id) else {
            continue;
        };
        if let Some(chosen) = chosen
            && !unit.unit_type.is_militia_category()
        {
            unit.order.set(MilitaryOrderCode::Redeploy, Some(chosen));
        } else if chosen.is_some() || unit.strength.0 != 0 {
            // Vaporize detaches the unit and clears both paths. Its stack
            // and battle report still refer to it until FinishArmyMoves.
            unit.stationed_province.0 = None;
            *unit.order = MilitaryOrder::at(unit.order.code, None);
            missions.release_units(|unit| unit == *id);
        }
    }
    if chosen.is_some() {
        move_stack(defender_ids, StackMove::Advance, None, military_units);
    }
}

fn grow_stack_experience(
    ids: &[MilitaryUnitId],
    amount: i16,
    military_units: &mut MilitaryUnitsMut,
) {
    for id in ids {
        if let Some(mut unit) = military_units.get_mut(*id)
            && unit.strength.0 > 0
        {
            unit.experience.0 = (unit.experience.0 + amount).min(EXPERIENCE_CAP);
        }
    }
}

/// Build just the requested chain for order-sensitive single-province actions.
pub(crate) fn stationed_chain_ids(
    units: &MilitaryUnits,
    province: ProvinceId,
) -> Vec<MilitaryUnitId> {
    let mut chain = Vec::new();
    for unit in stationed_units(province, units) {
        insert_stationed_unit(&mut chain, units, unit.id);
    }
    chain
}

fn insert_stationed_unit(
    chain: &mut Vec<MilitaryUnitId>,
    units: &MilitaryUnits,
    id: MilitaryUnitId,
) {
    // Retail links a new unit before the first equal category, newest first on ties.
    let category = units.unit(id).unit_type.tactical_category();
    let at =
        chain.partition_point(|other| units.unit(*other).unit_type.tactical_category() < category);
    chain.insert(at, id);
}

impl StationedUnits {
    pub(crate) fn from_units(units: &MilitaryUnits) -> Self {
        let mut stationed = Self {
            by_province: ProvinceTable::default(),
        };
        for unit in units.iter() {
            stationed.link(units, unit.id, unit.stationed_province);
        }
        stationed
    }

    pub(crate) fn in_province(&self, province: ProvinceId) -> &[MilitaryUnitId] {
        &self.by_province[province]
    }

    fn unlink(&mut self, id: MilitaryUnitId, province: Option<ProvinceId>) {
        let Some(province) = province else {
            return;
        };
        self.by_province[province].retain(|&candidate| candidate != id);
    }

    fn link(&mut self, units: &MilitaryUnits, id: MilitaryUnitId, province: Option<ProvinceId>) {
        if let Some(province) = province {
            insert_stationed_unit(&mut self.by_province[province], units, id);
        }
    }
}

fn sort_stacks_descending(stacks: &mut [ArmyStack], rng: &mut RngState) {
    if !stacks.is_empty() {
        quick_sort_stacks(stacks, 1, stacks.len() as i32, rng);
    }
}

fn quick_sort_stacks(stacks: &mut [ArmyStack], lo: i32, hi: i32, rng: &mut RngState) {
    if lo < hi {
        let pivot = partition_stacks(stacks, lo, hi, rng);
        quick_sort_stacks(stacks, lo, pivot, rng);
        quick_sort_stacks(stacks, pivot + 1, hi, rng);
    }
}

fn partition_stacks(stacks: &mut [ArmyStack], lo: i32, hi: i32, rng: &mut RngState) -> i32 {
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
    use crate::test_support::{OPTIONS, game_state, push_unit, seed_province};
    use crate::turn_flow::advance_turn;

    #[test]
    fn finalization_resets_the_code_and_preserves_a_pending_destination() {
        let mut state = game_state();
        let id = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let order = state.military_units[&id].order;
        let owners = state.read(|provinces: Provinces, nations: Res<Nations>| {
            normalized_owner_cache(&provinces, &nations)
        });
        state.run(|world| finalize_military_units_without_ui(&owners, world));
        assert_eq!(
            state.military_units[&id].order,
            MilitaryOrder {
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
        assert_eq!(state.run(do_combat_moves), None);
        let unit = &state.military_units[&id];
        assert_eq!(unit.stationed_province, Some(ProvinceId::new(2)));
        assert_eq!(unit.order.code, MilitaryOrderCode::Idle);
        assert_eq!(unit.order.target, None);
        assert_eq!(unit.order.targets, [Some(ProvinceId::new(1)); 3]);
        assert_eq!(unit.order.target_mirrors, mirrors);
        assert_eq!(unit.strength, 400);
        assert!(state.battle_reports.is_empty());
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
            let outcome = if at_war {
                seed_war(&mut state);
                let mut pending = state.run(do_combat_moves).expect("contested battle");
                assert_eq!(pending.battle.attacker_units, [first, later]);
                state.access(
                    |provinces: Provinces,
                     mut rng: ResMut<RngState>,
                     mut military_units: MilitaryUnitsMut,
                     mut missions: MissionsMut,
                     mut battle_reports: ResMut<BattleReports>| {
                        resolve_land_battle(
                            &mut pending,
                            false,
                            &provinces,
                            &mut rng,
                            &mut military_units,
                            &mut missions,
                            &mut battle_reports,
                        )
                    },
                );
                assert!(
                    state
                        .run(|world| resume_combat_moves(pending, world))
                        .is_none()
                );
                LandBattleOutcome::Fought
            } else {
                assert!(state.run(do_combat_moves).is_none());
                LandBattleOutcome::Preempted
            };
            assert_eq!(
                state.battle_reports[0].kind,
                BattleReportKind::Land(ProvinceId::new(2), outcome)
            );
            let source = if at_war { 3 } else { 1 };
            for (id, origin) in [(first, 1), (later, 3)] {
                let unit = &state.military_units[&id];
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
        let stationed =
            state.read(|military_units: MilitaryUnits| StationedUnits::from_units(&military_units));
        let stacks = state.access(
            |mut rng: ResMut<RngState>,
             nations: Res<Nations>,
             mut military_units: MilitaryUnitsMut| {
                form_stacks(&stationed, &mut rng, &nations, &mut military_units)
            },
        );
        state.military_units[&later]
            .order
            .set(MilitaryOrderCode::Idle, None);
        let owners = state.read(|provinces: Provinces, nations: Res<Nations>| {
            normalized_owner_cache(&provinces, &nations)
        });
        assert!(
            state
                .run(|world| resolve_next_move(Some(stationed), stacks.into(), owners, world))
                .is_none()
        );
        let report = &state.battle_reports[0].sides[BattleReportSideSlot::Left];
        assert_eq!(report.children.len(), 1);
        assert_eq!(
            report.children[0].kind,
            BattleReportUnitKind::Military(MilitaryUnitKind::Regulars)
        );
        for id in [first, later] {
            assert_eq!(
                state.military_units[&id].stationed_province,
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
            let owners = state.read(|provinces: Provinces, nations: Res<Nations>| {
                normalized_owner_cache(&provinces, &nations)
            });
            state.access(
                |provinces: Provinces,
                 mut rng: ResMut<RngState>,
                 mut military_units: MilitaryUnitsMut,
                 mut missions: MissionsMut| {
                    redistribute_losers(
                        &[militia, regulars],
                        site,
                        &owners,
                        &provinces,
                        &mut rng,
                        &mut military_units,
                        &mut missions,
                    )
                },
            );

            let order = if escape {
                MilitaryOrderCode::Idle
            } else {
                MilitaryOrderCode::Redeploy
            };
            let unit = &state.military_units[&regulars];
            assert_eq!(
                unit.stationed_province,
                escape.then_some(ProvinceId::new(2))
            );
            assert_eq!(unit.order, MilitaryOrder::at(order, escape.then_some(site)));
            assert_eq!(state.military_units[&militia].stationed_province, None);
            assert_eq!(
                state.military_units[&militia].order,
                MilitaryOrder::at(order, None)
            );
            assert_eq!(
                state.rng.next_crt_rand(),
                if escape { 25789 } else { 15256 }
            );
            state.run(|world| finalize_military_units_without_ui(&owners, world));
            assert_eq!(state.military_units.contains_key(&regulars), escape);
            assert!(!state.military_units.contains_key(&militia));
        }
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
        let battle = state
            .run(do_combat_moves)
            .expect("hostile move creates a battle")
            .battle;
        assert_eq!(
            battle,
            PendingLandBattle {
                province: ProvinceId::new(2),
                attacker_nation: NationId::new(0),
                defender_nation: NationId::new(1),
                attacker_units: vec![attacker],
                defender_units: vec![defender],
            }
        );
        assert_eq!(
            state.military_units[0].stationed_province,
            Some(ProvinceId::new(1))
        );
        assert_eq!(
            state.military_units[0].order.code,
            MilitaryOrderCode::Redeploy
        );
        assert_eq!(
            state.military_units[1].stationed_province,
            Some(ProvinceId::new(2))
        );
        assert!(pending_land_battle(&state.continuation).is_none());
        assert!(
            state.battle_reports.is_empty(),
            "land-battle records are written in ApplyPostBattleStackOutcome, not CreateTacticalBattle"
        );
    }

    #[test]
    fn combat_moves_phase_keeps_the_battle_in_continuation() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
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
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::MILITARY_CLEANUP);
        assert_eq!(pending_land_battle(&state.continuation), Some(&expected));
        let encoded = serde_json::to_vec(&state).expect("serialize");
        let restored: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(pending_land_battle(&restored.continuation), Some(&expected));
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        assert_eq!(
            state.military_units[0].stationed_province,
            Some(ProvinceId::new(1))
        );
    }

    #[test]
    fn tactical_preference_only_exposes_battles_with_a_human_major() {
        fn pending_battle() -> GameSnapshot {
            let mut state = game_state();
            state.turn.economic_turn = 3;
            state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
            seed_province(&mut state, 1, 0, &[2]);
            seed_province(&mut state, 2, 1, &[1]);
            push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
            push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
            state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
                DiplomaticRelationship::War;
            state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
                DiplomaticRelationship::War;
            assert_eq!(
                state.run(|world| advance_turn(OPTIONS, world)),
                crate::TurnStop::LandBattle
            );
            state
        }

        let mut watched = pending_battle();
        assert_eq!(
            watched.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        assert!(pending_land_battle(&watched.continuation).is_some());

        let mut disabled = pending_battle();
        assert_ne!(
            disabled.run(|world| advance_turn(
                crate::TurnOptions {
                    tactical_battles: false,
                    ..OPTIONS
                },
                world
            )),
            crate::TurnStop::LandBattle
        );
        assert!(pending_land_battle(&disabled.continuation).is_none());

        let mut ai_only = pending_battle();
        ai_only
            .nations
            .major_mut(MajorNationId::new(0))
            .economy
            .diplomacy_eligible = false;
        ai_only
            .nations
            .major_mut(MajorNationId::new(1))
            .economy
            .diplomacy_eligible = false;
        assert_ne!(
            ai_only.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        assert!(pending_land_battle(&ai_only.continuation).is_none());
    }

    #[test]
    fn land_battle_stop_keeps_remaining_stacks_for_resume() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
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

        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        let first = pending_land_battle(&state.continuation)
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

        let encoded = serde_json::to_vec(&state).expect("serialize remaining stacks");
        let mut state: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        let continuation = take_land_battle_continuation(&mut state.continuation);
        assert_eq!(continuation.remaining.len(), 1);
        state.run(|world| resume_after_land_battle(continuation, world));
        let second = pending_land_battle(&state.continuation)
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
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 0, &[3]);
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(1));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(1), ProvinceId::new(2));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(3));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(4));
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Hussars, Some(2));
        let _defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        let mover = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        seed_war(&mut state);
        (state, attacker, mover)
    }

    #[test]
    fn later_uncontested_stack_moves_without_reforming() {
        let (mut state, attacker, mover) = battle_then_later_uncontested_state();
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        let battle = pending_land_battle(&state.continuation)
            .cloned()
            .expect("higher-class hostile stack battles first");
        assert_eq!(battle.attacker_units, vec![attacker]);
        assert_eq!(
            state.military_units[2].stationed_province,
            Some(ProvinceId::new(3))
        );

        let continuation = take_land_battle_continuation(&mut state.continuation);
        assert!(
            state
                .run(|world| resume_combat_moves(continuation, world))
                .is_none(),
            "remaining uncontested stack should finish combat moves"
        );
        assert_eq!(
            state.military_units[0].stationed_province,
            Some(ProvinceId::new(1)),
            "unresolved attackers stay put"
        );
        assert_eq!(state.military_units.keys().nth(2).copied(), Some(mover));
        assert_eq!(
            state.military_units[2].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert_eq!(state.military_units[2].order.code, MilitaryOrderCode::Idle);
    }

    #[test]
    fn resolve_land_battle_then_continue_remaining_stacks() {
        let (mut state, attacker, mover) = battle_then_later_uncontested_state();
        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        let mut continuation = take_land_battle_continuation(&mut state.continuation);
        state.access(
            |provinces: Provinces,
             mut rng: ResMut<RngState>,
             mut military_units: MilitaryUnitsMut,
             mut missions: MissionsMut,
             mut battle_reports: ResMut<BattleReports>| {
                resolve_land_battle(
                    &mut continuation,
                    true,
                    &provinces,
                    &mut rng,
                    &mut military_units,
                    &mut missions,
                    &mut battle_reports,
                )
            },
        );
        assert_eq!(state.military_units.keys().next().copied(), Some(attacker));
        assert_eq!(
            state.military_units[0].stationed_province,
            Some(ProvinceId::new(2))
        );
        assert_eq!(state.military_units[0].order.code, MilitaryOrderCode::Idle);
        assert_eq!(state.military_units[0].experience, EXPERIENCE_WINNER);
        assert_eq!(state.military_units[1].experience, EXPERIENCE_LOSER);
        assert_eq!(state.military_units[1].stationed_province, None);
        assert_eq!(
            state.military_units[&mover].stationed_province,
            Some(ProvinceId::new(3))
        );

        assert!(
            state
                .run(|world| resume_combat_moves(continuation, world))
                .is_none()
        );
        assert_eq!(
            state.military_units.keys().copied().collect::<Vec<_>>(),
            [attacker, mover]
        );
        assert_eq!(
            state.military_units[&mover].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert_eq!(
            state.provinces[ProvinceId::new(2)].owner,
            Some(NationId::new(0))
        );
    }

    #[test]
    fn auto_resolve_writes_strengths_then_continues() {
        let mut state = game_state();
        state.turn.economic_turn = 3;
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 0, &[3]);
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(1));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(1), ProvinceId::new(2));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(3));
        state
            .nations
            .append_owned_region_during_construction(NationId::new(0), ProvinceId::new(4));
        let attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        state.military_units[0].strength = 500;
        let _defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        state.military_units[1].strength = 100;
        let mover = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        seed_war(&mut state);

        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        let attacker_strength = state.military_units[0].strength;
        let defender_strength = state.military_units[1].strength;
        let _ = state.run(|world| auto_resolve_land_battle(OPTIONS, world));
        assert!(battle_reports_pending(&state.battle_reports));
        assert_ne!(
            (
                state.military_units[0].strength,
                state.military_units[1].strength
            ),
            (attacker_strength, defender_strength),
            "ApplyChanges must write tactical strengths before post-battle"
        );
        assert!(state.military_units.contains_key(&attacker));
        assert!(state.military_units.contains_key(&mover));
        assert_eq!(
            state.military_units[&mover].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert!(pending_land_battle(&state.continuation).is_none());
        let attacker_xp = state
            .military_units
            .get(&attacker)
            .map_or(0, |unit| unit.experience);
        let defender_xp = state
            .military_units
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
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
        seed_province(&mut state, 1, 0, &[2]);
        seed_province(&mut state, 2, 1, &[1]);
        seed_province(&mut state, 3, 0, &[4]);
        seed_province(&mut state, 4, 1, &[3]);
        let first_attacker = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let first_defender = push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
        let second_attacker = push_unit(&mut state, 0, 3, MilitaryUnitKind::Regulars, Some(4));
        let second_defender = push_unit(&mut state, 1, 4, MilitaryUnitKind::Militia, None);
        seed_war(&mut state);

        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            crate::TurnStop::LandBattle
        );
        let first = pending_land_battle(&state.continuation)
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

        let dummy = push_unit(&mut state, 0, 1, MilitaryUnitKind::Minutemen, None);
        let dummy_unit = state
            .military_units
            .shift_remove(&dummy)
            .expect("dummy was pushed");
        state.military_units.insert(dummy, dummy_unit);

        let continuation = take_land_battle_continuation(&mut state.continuation);
        state.run(|world| resume_after_land_battle(continuation, world));
        let second = pending_land_battle(&state.continuation)
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }
}
