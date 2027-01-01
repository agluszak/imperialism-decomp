//! Combat-movement phase (`TArmyMgr::DoCombatMoves`) without tactical battle UI.

use crate::army::{
    RetailUnitFields, disband, garrison_chain, release_from_army_missions, units_by_id,
};
use crate::battle_report::{ReportedUnits, append_land_battle_report};
use crate::components::{Experience, Owner, Strength};
use crate::military_phase::strategic_combat_class;
use crate::territory::change_province_owner;
use crate::*;
use bevy_ecs::prelude::*;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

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
    remaining: VecDeque<ArmyStack<MilitaryUnitId>>,
    retreat_source: Option<ProvinceId>,
    owner_cache: ProvinceTable<Option<NationId>>,
    pub battle: PendingLandBattle,
    pub(crate) army_battle: Option<Box<ArmyBattle>>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
struct ArmyStack<Unit = Entity> {
    dest: ProvinceId,
    owner: NationId,
    source: ProvinceId,
    units: Vec<Unit>,
    sort_key: i16,
}

impl<Unit> ArmyStack<Unit> {
    fn with_units<Other>(self, units: impl FnMut(Unit) -> Option<Other>) -> ArmyStack<Other> {
        ArmyStack {
            dest: self.dest,
            owner: self.owner,
            source: self.source,
            units: self.units.into_iter().filter_map(units).collect(),
            sort_key: self.sort_key,
        }
    }
}

#[derive(Clone, Copy)]
enum StackMove {
    Advance,
    RetreatTo(Option<Entity>),
}

/// The units of each province in the order retail links them. During an
/// uninterrupted march this is arrival order, so a later stack sees any troops
/// that have just moved into its province.
struct Garrisons(HashMap<Entity, Vec<Entity>>);

impl Garrisons {
    fn new(provinces: Res<ProvinceEntities>, units: StationedUnits) -> Self {
        Self(
            ProvinceId::all()
                .map(|province| provinces[province])
                .map(|province| (province, garrison_chain(province, &units)))
                .collect(),
        )
    }

    fn transfer(
        &mut self,
        unit: Entity,
        origin: Option<Entity>,
        destination: Option<Entity>,
        kinds: &Query<&MilitaryUnitKind>,
    ) {
        if let Some(origin) = origin {
            self.0
                .get_mut(&origin)
                .expect("the origin is a province")
                .retain(|&other| other != unit);
        }
        if let Some(destination) = destination {
            // Retail links a new unit before the first equal category.
            let category = |unit| {
                kinds
                    .get(unit)
                    .expect("a garrison lists units")
                    .tactical_category()
            };
            let chain = self
                .0
                .get_mut(&destination)
                .expect("the destination is a province");
            let at = chain.partition_point(|&other| category(other) < category(unit));
            chain.insert(at, unit);
        }
    }
}

/// Retail `TArmyMgr::DoCombatMoves` for a non-client host.
///
/// Identical orders produce identical movement and battle-creation state.
/// The first would-be tactical battle is returned with the remaining stacks
/// for the turn driver to store as [`crate::TurnContinuation::LandBattle`].
pub fn do_combat_moves(world: &mut World) -> Option<CombatMovesContinuation> {
    let garrisons = world.access(Garrisons::new);
    let stacks = world.access(
        |provinces: Res<ProvinceEntities>,
         province_ids: Query<&ProvinceId>,
         mut rng: ResMut<RngState>,
         nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>,
         kinds: Query<&MilitaryUnitKind>,
         mut units: Query<(&Owner, &mut MilitaryOrder, &mut Strength)>| {
            form_stacks(
                &garrisons,
                &provinces,
                &province_ids,
                &mut rng,
                &nations,
                &eligible,
                &kinds,
                &mut units,
            )
        },
    );
    let owner_cache = world.access(
        |provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            normalized_owner_cache(&provinces, &owners, &nations, &statuses)
        },
    );
    resolve_next_move(garrisons, stacks.into(), owner_cache, world)
}

pub(crate) fn resume_combat_moves(
    continuation: CombatMovesContinuation,
    world: &mut World,
) -> Option<CombatMovesContinuation> {
    let ids = world.access(|units: Query<(Entity, &MilitaryUnitId)>| units_by_id(&units));
    let remaining = continuation
        .remaining
        .into_iter()
        .map(|stack| stack.with_units(|id| ids.get(&id).copied()))
        .collect();
    let garrisons = world.access(Garrisons::new);
    resolve_next_move(garrisons, remaining, continuation.owner_cache, world)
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
    world: &mut World,
) {
    let battle = &continuation.battle;
    let ids = world.access(|units: Query<(Entity, &MilitaryUnitId)>| units_by_id(&units));
    let entities = |units: &[MilitaryUnitId]| -> Vec<Entity> {
        units.iter().filter_map(|id| ids.get(id).copied()).collect()
    };
    let attackers = entities(&battle.attacker_units);
    let defenders = entities(&battle.defender_units);
    world.access(
        |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
            append_land_battle_report(
                LandBattleOutcome::Fought,
                battle.province,
                battle.attacker_nation,
                battle.defender_nation,
                &attackers,
                &defenders,
                attacker_won,
                &units,
                &mut battle_reports,
            );
        },
    );

    // A tactical stop has no live province index. The next stack, if
    // any, will see the roster after the casualties have been removed.
    let (winners, losers, movement) = if attacker_won {
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             mut rng: ResMut<RngState>,
             mut units: Query<(&Owner, &MilitaryUnitKind, &Strength, &mut MilitaryOrder)>,
             mut retail: Query<&mut RetailUnitFields>,
             mut missions: Query<&mut ArmyAssignment>,
             mut commands: Commands| {
                redistribute_losers(
                    &defenders,
                    battle.province,
                    &continuation.owner_cache,
                    &map,
                    &provinces,
                    &mut rng,
                    &mut units,
                    &mut retail,
                    &mut missions,
                    &mut commands,
                );
            },
        );
        continuation.owner_cache[battle.province] = Some(battle.attacker_nation);
        (&attackers, &defenders, StackMove::Advance)
    } else {
        let source = continuation
            .retreat_source
            .map(|source| world.resource::<ProvinceEntities>()[source]);
        (&defenders, &attackers, StackMove::RetreatTo(source))
    };
    world.access(
        |mut units: Query<&mut MilitaryOrder>,
         mut experience: Query<(&Strength, &mut Experience)>,
         mut commands: Commands| {
            for &unit in &attackers {
                march(unit, movement, &mut units, &mut commands);
            }
            grow_stack_experience(winners, EXPERIENCE_WINNER, &mut experience);
            grow_stack_experience(losers, EXPERIENCE_LOSER, &mut experience);
        },
    );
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
    garrisons: &Garrisons,
    provinces: &ProvinceEntities,
    province_ids: &Query<&ProvinceId>,
    rng: &mut RngState,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    kinds: &Query<&MilitaryUnitKind>,
    units: &mut Query<(&Owner, &mut MilitaryOrder, &mut Strength)>,
) -> Vec<ArmyStack> {
    let mut stacks = IndexMap::<(Entity, NationId), ArmyStack>::new();
    for source in ProvinceId::all() {
        for &unit in &garrisons.0[&provinces[source]] {
            let (&Owner(owner), mut order, mut strength) =
                units.get_mut(unit).expect("a garrison lists units");
            let Some(target) = order.target else {
                let rested = if strength.0 < 0x191 {
                    strength.0 + 100
                } else {
                    500
                };
                strength.set_if_neq(Strength(rested));
                if let Some(major) = MajorNationId::from_nation(owner)
                    && !nations.read(major, eligible).0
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
        for &unit in &stack.units {
            let &kind = kinds
                .get(unit)
                .expect("formed stacks only contain live units");
            let class = strategic_combat_class(kind);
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
    mut garrisons: Garrisons,
    mut remaining: VecDeque<ArmyStack>,
    mut owner_cache: ProvinceTable<Option<NationId>>,
    world: &mut World,
) -> Option<CombatMovesContinuation> {
    while let Some(stack) = remaining.pop_front() {
        if owner_cache[stack.dest] == Some(stack.owner) {
            move_stack(&stack.units, StackMove::Advance, &mut garrisons, world);
            continue;
        }
        if let Some((attackers, defenders, defender)) =
            try_create_land_battle(&mut garrisons, &stack, &mut owner_cache, world)
        {
            return Some(world.access(
                |ids: Query<&MilitaryUnitId>,
                 stations: Query<&StationedIn>,
                 province_ids: Query<&ProvinceId>| {
                    let id = |unit: Entity| ids.get(unit).ok().copied();
                    // ResolveConflict initializes the tactical stack from the head
                    // of the march, before checking which units still have orders.
                    let retreat_source = stack
                        .units
                        .iter()
                        .find(|&&unit| ids.contains(unit))
                        .and_then(|&head| stations.get(head).ok())
                        .map(|station| *province_ids.get(station.0).expect("a province"));
                    CombatMovesContinuation {
                        remaining: remaining
                            .into_iter()
                            .map(|stack| stack.with_units(id))
                            .collect(),
                        retreat_source,
                        owner_cache,
                        battle: PendingLandBattle {
                            province: stack.dest,
                            attacker_nation: stack.owner,
                            defender_nation: defender,
                            attacker_units: attackers.into_iter().filter_map(id).collect(),
                            defender_units: defenders.into_iter().filter_map(id).collect(),
                        },
                        army_battle: None,
                    }
                },
            ));
        }
    }
    finalize_military_units_without_ui(&owner_cache, world);
    None
}

/// The attackers, the defenders and the defending nation of a battle that the
/// stack runs into. A stack that meets no resistance completes its march.
fn try_create_land_battle(
    garrisons: &mut Garrisons,
    stack: &ArmyStack,
    owner_cache: &mut ProvinceTable<Option<NationId>>,
    world: &mut World,
) -> Option<(Vec<Entity>, Vec<Entity>, NationId)> {
    let cached_owner = owner_cache[stack.dest];
    let destination = world.resource::<ProvinceEntities>()[stack.dest];
    // ResolveConflict prepends each unit to its side's tactical stack.
    let attackers: Vec<_> = stack
        .units
        .iter()
        .rev()
        .copied()
        .filter(|&unit| {
            world
                .get::<MilitaryOrder>(unit)
                .is_some_and(|order| order.target == Some(destination))
        })
        .collect();
    if attackers.is_empty() {
        return None;
    }
    let defenders: Vec<_> = garrisons.0[&destination].iter().rev().copied().collect();
    let preempted = !nation_pair_war_stamp_out_of_date(
        stack.owner,
        cached_owner,
        world.resource(),
        world.resource(),
        world.resource(),
    );
    let defender = cached_owner.expect("a contested province has an owner");
    if !preempted && !defenders.is_empty() {
        return Some((attackers, defenders, defender));
    }

    let (outcome, reported_defenders) = if preempted {
        (LandBattleOutcome::Preempted, defenders)
    } else {
        (LandBattleOutcome::UncontestedTakeover, Vec::new())
    };
    world.access(
        |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
            append_land_battle_report(
                outcome,
                stack.dest,
                stack.owner,
                defender,
                &attackers,
                &reported_defenders,
                !preempted,
                &units,
                &mut battle_reports,
            );
        },
    );
    if preempted {
        // Retail records the tactical units but retreats the original march.
        let source = world.resource::<ProvinceEntities>()[stack.source];
        move_stack(
            &stack.units,
            StackMove::RetreatTo(Some(source)),
            garrisons,
            world,
        );
    } else {
        move_stack(&attackers, StackMove::Advance, garrisons, world);
        owner_cache[stack.dest] = Some(stack.owner);
    }
    None
}

fn move_stack(stack: &[Entity], movement: StackMove, garrisons: &mut Garrisons, world: &mut World) {
    world.access(
        |kinds: Query<&MilitaryUnitKind>,
         stations: Query<&StationedIn>,
         mut units: Query<&mut MilitaryOrder>,
         mut commands: Commands| {
            for &unit in stack {
                let Some(destination) = march(unit, movement, &mut units, &mut commands) else {
                    continue;
                };
                let origin = stations.get(unit).ok().map(|station| station.0);
                if matches!(movement, StackMove::Advance) || origin != destination {
                    garrisons.transfer(unit, origin, destination, &kinds);
                }
            }
        },
    );
}

/// Carry out one unit's order. Returns where it stands now, if it still exists.
fn march(
    unit: Entity,
    movement: StackMove,
    orders: &mut Query<&mut MilitaryOrder>,
    commands: &mut Commands,
) -> Option<Option<Entity>> {
    let mut order = orders.get_mut(unit).ok()?;
    let destination = match movement {
        // A battle earlier in this march can clear a queued destination.
        // MoveAll still calls MoveTo(-1) for such a unit.
        StackMove::Advance => order.target,
        StackMove::RetreatTo(source) => source,
    };
    order.set_if_neq(MilitaryOrder::default());
    let mut unit = commands.entity(unit);
    match destination {
        Some(province) => unit.insert(StationedIn(province)),
        None => unit.remove::<StationedIn>(),
    };
    Some(destination)
}

fn normalized_owner_cache(
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> ProvinceTable<Option<NationId>> {
    ProvinceTable::from_fn(|province| {
        normalized_province_owner(province, provinces, owners, nations, statuses)
    })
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

fn finalize_military_units_without_ui(
    owner_cache: &ProvinceTable<Option<NationId>>,
    world: &mut World,
) {
    for tile in world.resource_mut::<MapMgr>().tiles.iter_mut() {
        tile.per_tile_visited = 0;
    }
    // FinishArmyMoves frees casualties and detached units before ownership changes.
    world.access(
        |mut units: Query<(Entity, &Strength, Has<StationedIn>, &mut MilitaryOrder)>,
         mut missions: Query<&mut ArmyAssignment>,
         mut commands: Commands| {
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
        },
    );
    apply_ownership_changes(owner_cache, world);
}

fn apply_ownership_changes(owner_cache: &ProvinceTable<Option<NationId>>, world: &mut World) {
    for province in ProvinceId::all() {
        let entity = world.resource::<ProvinceEntities>()[province];
        let Some(&ProvinceOwner(Some(current))) = world.get(entity) else {
            continue;
        };
        let Some(new_owner) = owner_cache[province] else {
            continue;
        };
        if new_owner == current {
            continue;
        }
        if matches!(
            *world.nation::<CountryStatus>(current),
            CountryStatus::ColonyOf(master) if master == new_owner
        ) {
            continue;
        }
        change_province_owner(province, new_owner, world);
    }
}

fn redistribute_losers(
    defenders: &[Entity],
    battle_site: ProvinceId,
    owner_cache: &ProvinceTable<Option<NationId>>,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    rng: &mut RngState,
    units: &mut Query<(&Owner, &MilitaryUnitKind, &Strength, &mut MilitaryOrder)>,
    retail: &mut Query<&mut RetailUnitFields>,
    missions: &mut Query<&mut ArmyAssignment>,
    commands: &mut Commands,
) {
    let Some(&head) = defenders.first() else {
        return;
    };
    let owner = units.get(head).expect("defenders are units").0.0;
    let mut candidates = [ProvinceId::new(0); 12];
    let mut count = 0_i32;
    for &adjacent in &map.provinces[battle_site].adjacency {
        if owner_cache[adjacent] == Some(owner) {
            candidates[count as usize] = adjacent;
            count += 1;
            if count == 12 {
                break;
            }
        }
    }
    let chosen = (count > 0).then(|| provinces[candidates[(rng.next_crt_rand() % count) as usize]]);
    for &unit in defenders {
        let (_, kind, strength, mut order) = units.get_mut(unit).expect("defenders are units");
        if let Some(chosen) = chosen
            && !kind.is_militia_category()
        {
            order.set_if_neq(MilitaryOrder::default());
            commands.entity(unit).insert(StationedIn(chosen));
        } else if chosen.is_some() || strength.0 != 0 {
            // Vaporize detaches the unit and clears both paths. Its stack
            // and battle report still refer to it until FinishArmyMoves.
            let code = if chosen.is_some() {
                MilitaryOrderCode::Idle
            } else {
                order.code
            };
            order.set_if_neq(MilitaryOrder::new(code));
            commands.entity(unit).remove::<StationedIn>();
            if let Ok(mut retail) = retail.get_mut(unit) {
                retail.clear_paths();
            }
            release_from_army_missions(&[unit], missions);
        }
    }
}

fn grow_stack_experience(
    stack: &[Entity],
    amount: i16,
    units: &mut Query<(&Strength, &mut Experience)>,
) {
    for &unit in stack {
        if let Ok((strength, mut experience)) = units.get_mut(unit)
            && strength.0 > 0
        {
            experience.0 = (experience.0 + amount).min(EXPERIENCE_CAP);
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
    use crate::MilitaryOrderRecord;
    use crate::battle_report::battle_reports_pending;
    use crate::tactical_battle::auto_resolve_land_battle;
    use crate::test_support::{
        OPTIONS, entity, game_state, province_records, push_unit, seed_province, unit_records,
    };
    use crate::turn_flow::advance_turn;

    #[test]
    fn finalization_resets_the_code_and_preserves_a_pending_destination() {
        let mut state = game_state();
        let id = push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
        let order = state.military_units[&id].order;
        let world = &mut state.start();
        let owners = world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                normalized_owner_cache(&provinces, &owners, &nations, &statuses)
            },
        );
        finalize_military_units_without_ui(&owners, world);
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
        assert_eq!(do_combat_moves(world), None);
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
            let outcome = if at_war {
                let mut pending = do_combat_moves(world).expect("contested battle");
                assert_eq!(pending.battle.attacker_units, [first, later]);
                resolve_land_battle(&mut pending, false, world);
                assert!(resume_combat_moves(pending, world).is_none());
                LandBattleOutcome::Fought
            } else {
                assert!(do_combat_moves(world).is_none());
                LandBattleOutcome::Preempted
            };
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
        let owners = world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                normalized_owner_cache(&provinces, &owners, &nations, &statuses)
            },
        );
        assert!(
            {
                let garrisons = world.access(Garrisons::new);
                let stacks = world.access(
                        |provinces: Res<ProvinceEntities>, province_ids: Query<&ProvinceId>, mut rng: ResMut<RngState>, nations: Res<NationEntities>, eligible: Query<&DiplomacyEligible>, kinds: Query<&MilitaryUnitKind>, mut units: Query<(&Owner, &mut MilitaryOrder, &mut Strength)>| {
                            form_stacks(&garrisons, &provinces, &province_ids, &mut rng, &nations, &eligible, &kinds, &mut units)
                        },
                    );
                let changed = entity(later, world);
                *world.get_mut::<MilitaryOrder>(changed).unwrap() = MilitaryOrder::default();
                resolve_next_move(garrisons, stacks.into(), owners, world)
            }
            .is_none()
        );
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
            let world = &mut state.start();
            let owners = world.access(
                |provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>| {
                    normalized_owner_cache(&provinces, &owners, &nations, &statuses)
                },
            );
            {
                let defenders = [militia, regulars].map(|unit| entity(unit, world));
                world.access(
                    |map: Res<MapMgr>,
                     provinces: Res<ProvinceEntities>,
                     mut rng: ResMut<RngState>,
                     mut units: Query<(
                        &Owner,
                        &MilitaryUnitKind,
                        &Strength,
                        &mut MilitaryOrder,
                    )>,
                     mut retail: Query<&mut RetailUnitFields>,
                     mut missions: Query<&mut ArmyAssignment>,
                     mut commands: Commands| {
                        redistribute_losers(
                            &defenders,
                            site,
                            &owners,
                            &map,
                            &provinces,
                            &mut rng,
                            &mut units,
                            &mut retail,
                            &mut missions,
                            &mut commands,
                        );
                    },
                );
            };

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
                world.resource_mut::<RngState>().next_crt_rand(),
                if escape { 25789 } else { 15256 }
            );
            finalize_military_units_without_ui(&owners, world);
            assert_eq!(unit_records(world).contains_key(&regulars), escape);
            assert!(!unit_records(world).contains_key(&militia));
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
        let world = &mut state.start();
        let battle = do_combat_moves(world)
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
        assert!(pending_land_battle(world.resource()).is_none());
        assert!(
            world.resource::<BattleReports>().is_empty(),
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
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::MILITARY_CLEANUP
        );
        assert_eq!(pending_land_battle(world.resource()), Some(&expected));
        let encoded = serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize");
        let restored: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(pending_land_battle(&restored.continuation), Some(&expected));
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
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
            state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
            seed_province(&mut state, 1, 0, &[2]);
            seed_province(&mut state, 2, 1, &[1]);
            push_unit(&mut state, 0, 1, MilitaryUnitKind::Regulars, Some(2));
            push_unit(&mut state, 1, 2, MilitaryUnitKind::Militia, None);
            state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
                DiplomaticRelationship::War;
            state.diplomacy.relationships[NationId::new(1)][NationId::new(0)] =
                DiplomaticRelationship::War;
            let world = &mut state.start();
            assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
            GameSnapshot::capture(world)
        }

        let watched = &mut pending_battle().start();
        assert_eq!(advance_turn(OPTIONS, watched), crate::TurnStop::LandBattle);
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
            crate::TurnStop::LandBattle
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
        assert_ne!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
        assert!(pending_land_battle(world.resource()).is_none());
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

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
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
        let _state: GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        let continuation = take_land_battle_continuation(&mut world.resource_mut());
        assert_eq!(continuation.remaining.len(), 1);
        resume_after_land_battle(continuation, world);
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
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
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
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
        let battle = pending_land_battle(world.resource())
            .cloned()
            .expect("higher-class hostile stack battles first");
        assert_eq!(battle.attacker_units, vec![attacker]);
        assert_eq!(
            unit_records(world)[2].stationed_province,
            Some(ProvinceId::new(3))
        );

        let continuation = take_land_battle_continuation(&mut world.resource_mut());
        assert!(
            resume_combat_moves(continuation, world).is_none(),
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
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
        let mut continuation = take_land_battle_continuation(&mut world.resource_mut());
        resolve_land_battle(&mut continuation, true, world);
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

        assert!(resume_combat_moves(continuation, world).is_none());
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
        state.turn.phase = crate::PhaseCode::COMBAT_MOVES;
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
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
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

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::LandBattle);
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

        let continuation = take_land_battle_continuation(&mut world.resource_mut());
        resume_after_land_battle(continuation, world);
        let second = pending_land_battle(world.resource())
            .cloned()
            .expect("remaining hostile stack creates a second battle");
        assert_eq!(second.attacker_units, vec![remaining_attacker]);
        assert_eq!(second.defender_units, vec![remaining_defender]);
        assert_ne!(first.province, second.province);
    }
}
