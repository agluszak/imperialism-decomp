//! Combat-movement phase (`TArmyMgr::DoCombatMoves`) without tactical battle UI.

use crate::military_phase::strategic_combat_class;
use crate::*;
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

impl GameState {
    /// Retail `TArmyMgr::DoCombatMoves` for a non-client host.
    ///
    /// Identical orders produce identical movement and battle-creation state.
    /// The first would-be tactical battle is returned with the remaining stacks
    /// for the turn driver to store as [`crate::TurnContinuation::LandBattle`].
    pub fn do_combat_moves(&mut self) -> Option<CombatMovesContinuation> {
        let stationed = StationedUnits::from_units(&self.military_units);
        let stacks = self.form_stacks(&stationed);
        let owner_cache = self.normalized_owner_cache();
        self.resolve_next_move(Some(stationed), stacks.into(), owner_cache)
    }

    pub(crate) fn resume_combat_moves(
        &mut self,
        continuation: CombatMovesContinuation,
    ) -> Option<CombatMovesContinuation> {
        self.resolve_next_move(None, continuation.remaining, continuation.owner_cache)
    }

    pub fn pending_land_battle(&self) -> Option<&PendingLandBattle> {
        match &self.continuation {
            crate::turn_flow::TurnContinuation::LandBattle(continuation) => {
                Some(&continuation.battle)
            }
            _ => None,
        }
    }

    /// `TArmyMgr::EndTacticalBattle` records losses before redistribution.
    /// The caller removes casualties before resuming the remaining moves.
    pub(crate) fn resolve_land_battle(
        &mut self,
        continuation: &mut CombatMovesContinuation,
        attacker_won: bool,
    ) {
        let battle = &continuation.battle;
        self.append_land_battle_report(
            LandBattleOutcome::Fought,
            battle.province,
            battle.attacker_nation,
            battle.defender_nation,
            &battle.attacker_units,
            &battle.defender_units,
            attacker_won,
        );

        // A tactical stop has no live province index. The next stack, if
        // any, will see the roster after the casualties have been removed.
        if attacker_won {
            self.redistribute_losers(
                &battle.defender_units,
                battle.province,
                &continuation.owner_cache,
            );
            self.move_stack(&battle.attacker_units, StackMove::Advance, None);
            continuation.owner_cache[battle.province] = Some(battle.attacker_nation);
            self.grow_stack_experience(&battle.attacker_units, EXPERIENCE_WINNER);
            self.grow_stack_experience(&battle.defender_units, EXPERIENCE_LOSER);
        } else {
            self.move_stack(
                &battle.attacker_units,
                StackMove::RetreatTo(continuation.retreat_source),
                None,
            );
            self.grow_stack_experience(&battle.attacker_units, EXPERIENCE_LOSER);
            self.grow_stack_experience(&battle.defender_units, EXPERIENCE_WINNER);
        }
    }

    /// Stores a `DoCombatMoves` land-battle continuation (same as `advance_turn`).
    pub fn enter_land_battle(&mut self, continuation: CombatMovesContinuation) {
        self.continuation = crate::turn_flow::TurnContinuation::LandBattle(continuation);
    }

    pub(crate) fn take_land_battle_continuation(&mut self) -> CombatMovesContinuation {
        let crate::turn_flow::TurnContinuation::LandBattle(continuation) =
            std::mem::take(&mut self.continuation)
        else {
            panic!("land-battle resume requires a combat-moves continuation");
        };
        continuation
    }

    /// Continues `DoCombatMoves` after the current land battle has been resolved.
    pub(crate) fn resume_after_land_battle(
        &mut self,
        continuation: CombatMovesContinuation,
    ) -> crate::TurnStop {
        if let Some(continuation) = self.resume_combat_moves(continuation) {
            self.enter_land_battle(continuation);
        }
        self.advance_turn()
    }

    fn form_stacks(&mut self, stationed: &StationedUnits) -> Vec<ArmyStack> {
        let mut stacks = IndexMap::<(ProvinceId, NationId), ArmyStack>::new();
        for province in ProvinceId::all() {
            for &id in stationed.in_province(province) {
                let unit = &mut self.military_units[&id];
                let owner = unit.owner_nation;
                let Some(dest) = unit.order.target else {
                    let strength = unit.strength;
                    unit.strength = if strength < 0x191 {
                        strength + 100
                    } else {
                        500
                    };
                    if let Some(major) = MajorNationId::from_nation(owner)
                        && !self.nations.majors[&major].economy.diplomacy_eligible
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
                let unit = self
                    .military_units
                    .get(&id)
                    .expect("formed stacks only contain live units");
                let class = strategic_combat_class(unit.unit_type);
                min_class = min_class.min(class);
                max_class = max_class.max(class);
            }
            let composition = STACK_COMPOSITION[max_class][min_class];
            let roll = self.rng.next_crt_rand();
            stack.sort_key = (composition << 8) + (roll & 0xff) as i16;
        }
        sort_stacks_descending(&mut stacks, &mut self.rng);
        stacks
    }

    fn resolve_next_move(
        &mut self,
        mut stationed: Option<StationedUnits>,
        mut remaining: VecDeque<ArmyStack>,
        mut owner_cache: ProvinceTable<Option<NationId>>,
    ) -> Option<CombatMovesContinuation> {
        while let Some(stack) = remaining.pop_front() {
            let stationed =
                stationed.get_or_insert_with(|| StationedUnits::from_units(&self.military_units));
            if owner_cache[stack.dest] == Some(stack.owner) {
                self.move_stack(&stack.units, StackMove::Advance, Some(stationed));
                continue;
            }
            if let Some(battle) = self.try_create_land_battle(stationed, &stack, &mut owner_cache) {
                // ResolveConflict initializes the tactical stack from the head
                // of the march, before checking which units still have orders.
                let retreat_source = stack
                    .units
                    .iter()
                    .find_map(|id| self.military_units.get(id))
                    .expect("an attacking stack has a head unit")
                    .stationed_province;
                return Some(CombatMovesContinuation {
                    remaining,
                    retreat_source,
                    owner_cache,
                    battle,
                    army_battle: None,
                });
            }
        }
        self.finalize_military_units_without_ui(&owner_cache);
        None
    }

    fn try_create_land_battle(
        &mut self,
        stationed: &mut StationedUnits,
        stack: &ArmyStack,
        owner_cache: &mut ProvinceTable<Option<NationId>>,
    ) -> Option<PendingLandBattle> {
        let cached_owner = owner_cache[stack.dest];
        // ResolveConflict prepends each unit to its side's tactical stack.
        let attacker_ids = stack
            .units
            .iter()
            .rev()
            .copied()
            .filter(|id| {
                self.military_units
                    .get(id)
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

        if !self.nation_pair_war_stamp_out_of_date(stack.owner, cached_owner) {
            // Retail records the tactical units but retreats the original march.
            let defender = cached_owner.expect("preempted stack has a province owner");
            self.append_land_battle_report(
                LandBattleOutcome::Preempted,
                stack.dest,
                stack.owner,
                defender,
                &attacker_ids,
                &defender_ids,
                false,
            );
            self.move_stack(
                &stack.units,
                StackMove::RetreatTo(Some(stack.source)),
                Some(stationed),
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
        self.append_land_battle_report(
            LandBattleOutcome::UncontestedTakeover,
            stack.dest,
            stack.owner,
            defender,
            &attacker_ids,
            &[],
            true,
        );
        self.move_stack(&attacker_ids, StackMove::Advance, Some(stationed));
        owner_cache[stack.dest] = Some(stack.owner);
        None
    }

    /// During an uninterrupted march, keep the index in retail arrival order
    /// so a later stack sees any troops that have just moved into its province.
    fn move_stack(
        &mut self,
        ids: &[MilitaryUnitId],
        movement: StackMove,
        mut stationed: Option<&mut StationedUnits>,
    ) {
        for &id in ids {
            let Some(unit) = self.military_units.get_mut(&id) else {
                continue;
            };
            let origin = unit.stationed_province;
            let destination = match movement {
                // A battle earlier in this march can clear a queued destination.
                // MoveAll still calls MoveTo(-1) for such a unit.
                StackMove::Advance => unit.order.target,
                StackMove::RetreatTo(source) => source,
            };
            unit.stationed_province = destination;
            unit.order.set(MilitaryOrderCode::Idle, None);
            if let Some(index) = stationed.as_deref_mut()
                && (matches!(movement, StackMove::Advance) || origin != destination)
            {
                index.unlink(id, origin);
                index.link(&self.military_units, id, destination);
            }
        }
    }

    fn normalized_owner_cache(&self) -> ProvinceTable<Option<NationId>> {
        ProvinceTable::from_fn(|province| self.normalized_province_owner(province))
    }

    pub(crate) fn normalized_province_owner(&self, province: ProvinceId) -> Option<NationId> {
        let owner = self.map.provinces[province].owner()?;
        Some(match self.nations.country_status(owner) {
            Some(CountryStatus::ColonyOf(master)) => master,
            _ => owner,
        })
    }

    pub(crate) fn nation_pair_war_stamp_out_of_date(
        &self,
        source: NationId,
        target: Option<NationId>,
    ) -> bool {
        let Some(target) = target else {
            return false;
        };
        if self.nations.common(source).is_none() || self.nations.common(target).is_none() {
            return false;
        }
        if self.diplomacy.relationships[source][target] != DiplomaticRelationship::War {
            return false;
        }
        self.diplomacy.relationship_turns[source][target] != Some(self.turn.economic_turn as i16)
    }

    fn finalize_military_units_without_ui(
        &mut self,
        owner_cache: &ProvinceTable<Option<NationId>>,
    ) {
        for tile in self.map.tiles.iter_mut() {
            tile.per_tile_visited = 0;
        }
        // FinishArmyMoves frees casualties and detached units before ownership changes.
        self.remove_military_units_where(|_, unit| {
            unit.strength <= 0 || unit.stationed_province.is_none()
        });
        for unit in self.military_units.values_mut() {
            if unit.order.code != MilitaryOrderCode::Sleep {
                unit.order.code = MilitaryOrderCode::Idle;
            }
        }
        self.apply_ownership_changes(owner_cache);
    }

    fn apply_ownership_changes(&mut self, owner_cache: &ProvinceTable<Option<NationId>>) {
        for province in ProvinceId::all() {
            let Some(current) = self.map.provinces[province].owner() else {
                continue;
            };
            let Some(new_owner) = owner_cache[province] else {
                continue;
            };
            if new_owner == current {
                continue;
            }
            if matches!(
                self.nations.country_status(current),
                Some(CountryStatus::ColonyOf(master)) if master == new_owner
            ) {
                continue;
            }
            self.change_province_owner(province, new_owner);
        }
    }

    fn redistribute_losers(
        &mut self,
        defender_ids: &[MilitaryUnitId],
        battle_site: ProvinceId,
        owner_cache: &ProvinceTable<Option<NationId>>,
    ) {
        let Some(head) = defender_ids
            .iter()
            .find_map(|id| self.military_units.get(id))
        else {
            return;
        };
        let owner = head.owner_nation;
        let mut candidates = [ProvinceId::new(0); 12];
        let mut count = 0_i32;
        for &adjacent in self.map.provinces[battle_site].adjacency() {
            if owner_cache[adjacent] == Some(owner) {
                candidates[count as usize] = adjacent;
                count += 1;
                if count == 12 {
                    break;
                }
            }
        }
        let chosen = (count > 0).then(|| candidates[(self.rng.next_crt_rand() % count) as usize]);
        for id in defender_ids {
            let Some(unit) = self.military_units.get_mut(id) else {
                continue;
            };
            if let Some(chosen) = chosen
                && !unit.unit_type.is_militia_category()
            {
                unit.order.set(MilitaryOrderCode::Redeploy, Some(chosen));
            } else if chosen.is_some() || unit.strength != 0 {
                // Vaporize detaches the unit and clears both paths. Its stack
                // and battle report still refer to it until FinishArmyMoves.
                unit.stationed_province = None;
                unit.order = MilitaryOrder::at(unit.order.code, None);
                for mission in self.missions.values_mut() {
                    if let Some(army) = mission.data.army_mut() {
                        army.units.shift_remove(id);
                    }
                }
            }
        }
        if chosen.is_some() {
            self.move_stack(defender_ids, StackMove::Advance, None);
        }
    }

    fn grow_stack_experience(&mut self, ids: &[MilitaryUnitId], amount: i16) {
        for id in ids {
            if let Some(unit) = self.military_units.get_mut(id)
                && unit.strength > 0
            {
                unit.experience = (unit.experience + amount).min(EXPERIENCE_CAP);
            }
        }
    }
}

/// Build just the requested chain for order-sensitive single-province actions.
pub(crate) fn stationed_chain_ids(
    units: &IndexMap<MilitaryUnitId, MilitaryUnitState>,
    province: ProvinceId,
) -> Vec<MilitaryUnitId> {
    let mut chain = Vec::new();
    for (&id, unit) in units {
        if unit.stationed_province == Some(province) {
            insert_stationed_unit(&mut chain, units, id);
        }
    }
    chain
}

fn insert_stationed_unit(
    chain: &mut Vec<MilitaryUnitId>,
    units: &IndexMap<MilitaryUnitId, MilitaryUnitState>,
    id: MilitaryUnitId,
) {
    // Retail links a new unit before the first equal category, newest first on ties.
    let category = units[&id].unit_type.tactical_category();
    let at = chain.partition_point(|other| units[other].unit_type.tactical_category() < category);
    chain.insert(at, id);
}

impl StationedUnits {
    pub(crate) fn from_units(units: &IndexMap<MilitaryUnitId, MilitaryUnitState>) -> Self {
        let mut stationed = Self {
            by_province: ProvinceTable::default(),
        };
        for (&id, unit) in units {
            stationed.link(units, id, unit.stationed_province);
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

    fn link(
        &mut self,
        units: &IndexMap<MilitaryUnitId, MilitaryUnitState>,
        id: MilitaryUnitId,
        province: Option<ProvinceId>,
    ) {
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
    use crate::test_support::{game_state, push_unit, seed_province};

    #[test]
    fn finalization_resets_the_code_and_preserves_a_pending_destination() {
        let mut state = game_state();
        let id = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let order = state.military_units[&id].order;
        state.finalize_military_units_without_ui(&state.normalized_owner_cache());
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
        assert_eq!(state.do_combat_moves(), None);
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
                let mut pending = state.do_combat_moves().expect("contested battle");
                assert_eq!(pending.battle.attacker_units, [first, later]);
                state.resolve_land_battle(&mut pending, false);
                assert!(state.resume_combat_moves(pending).is_none());
                LandBattleOutcome::Fought
            } else {
                assert!(state.do_combat_moves().is_none());
                LandBattleOutcome::Preempted
            };
            assert_eq!(
                state.battle_reports()[0].kind,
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
        let stationed = StationedUnits::from_units(&state.military_units);
        let stacks = state.form_stacks(&stationed);
        state.military_units[&later]
            .order
            .set(MilitaryOrderCode::Idle, None);
        let owners = state.normalized_owner_cache();
        assert!(
            state
                .resolve_next_move(Some(stationed), stacks.into(), owners)
                .is_none()
        );
        let report = &state.battle_reports()[0].sides[BattleReportSideSlot::Left];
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
            let owners = state.normalized_owner_cache();
            state.redistribute_losers(&[militia, regulars], site, &owners);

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
            state.finalize_military_units_without_ui(&owners);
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
            .do_combat_moves()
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
        assert!(state.pending_land_battle().is_none());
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
        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        assert_eq!(state.turn.phase(), crate::PhaseCode::MILITARY_CLEANUP);
        assert_eq!(state.pending_land_battle(), Some(&expected));
        let encoded = serde_json::to_vec(&state).expect("serialize");
        let restored: GameState = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(restored.pending_land_battle(), Some(&expected));
        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        assert_eq!(
            state.military_units[0].stationed_province,
            Some(ProvinceId::new(1))
        );
    }

    #[test]
    fn tactical_preference_only_exposes_battles_with_a_human_major() {
        fn pending_battle() -> GameState {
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
            assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
            state
        }

        let mut watched = pending_battle();
        assert_eq!(
            watched.apply_land_battle_watch_policy(crate::TurnStop::LandBattle, true),
            crate::TurnStop::LandBattle
        );
        assert!(watched.pending_land_battle().is_some());

        let mut disabled = pending_battle();
        assert_ne!(
            disabled.apply_land_battle_watch_policy(crate::TurnStop::LandBattle, false),
            crate::TurnStop::LandBattle
        );
        assert!(disabled.pending_land_battle().is_none());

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
            ai_only.apply_land_battle_watch_policy(crate::TurnStop::LandBattle, true),
            crate::TurnStop::LandBattle
        );
        assert!(ai_only.pending_land_battle().is_none());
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

        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        let first = state
            .pending_land_battle()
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
        let mut state: GameState = serde_json::from_slice(&encoded).expect("deserialize");
        let continuation = state.take_land_battle_continuation();
        assert_eq!(continuation.remaining.len(), 1);
        assert_eq!(
            state.resume_after_land_battle(continuation),
            crate::TurnStop::LandBattle
        );
        let second = state
            .pending_land_battle()
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }

    fn seed_war(state: &mut GameState) {
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
            DiplomaticRelationship::War;
    }

    fn battle_then_later_uncontested_state() -> (GameState, MilitaryUnitId, MilitaryUnitId) {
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
        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        let battle = state
            .pending_land_battle()
            .cloned()
            .expect("higher-class hostile stack battles first");
        assert_eq!(battle.attacker_units, vec![attacker]);
        assert_eq!(
            state.military_units[2].stationed_province,
            Some(ProvinceId::new(3))
        );

        let continuation = state.take_land_battle_continuation();
        assert!(
            state.resume_combat_moves(continuation).is_none(),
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
        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        let mut continuation = state.take_land_battle_continuation();
        state.resolve_land_battle(&mut continuation, true);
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

        assert!(state.resume_combat_moves(continuation).is_none());
        assert_eq!(
            state.military_units.keys().copied().collect::<Vec<_>>(),
            [attacker, mover]
        );
        assert_eq!(
            state.military_units[&mover].stationed_province,
            Some(ProvinceId::new(4))
        );
        assert_eq!(
            state.map.provinces[ProvinceId::new(2)].owner(),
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

        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        let attacker_strength = state.military_units[0].strength;
        let defender_strength = state.military_units[1].strength;
        let _ = state.auto_resolve_land_battle();
        assert!(state.battle_reports_pending());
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
        assert!(state.pending_land_battle().is_none());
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

        assert_eq!(state.advance_turn(), crate::TurnStop::LandBattle);
        let first = state
            .pending_land_battle()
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

        let continuation = state.take_land_battle_continuation();
        assert_eq!(
            state.resume_after_land_battle(continuation),
            crate::TurnStop::LandBattle
        );
        let second = state
            .pending_land_battle()
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }
}
