pub(crate) mod interception;

use super::*;
use crate::combat_moves::nation_pair_war_stamp_out_of_date;
use crate::components::{Experience, Owner, Strength, UnitName};
use crate::diplomacy_phase::planner::post_policy;
use crate::diplomacy_phase::war_stamp_stale;
use crate::military::NavalAggressionTable;
use crate::navy_orders::execution::interception::resolve_naval_interactions;
use crate::navy_orders::player::refresh_zone_focus;
use crate::navy_orders::roster::{
    add_loose_ships, create_task_force, demand_exclusive_task_force, free_task_force,
    loose_ships_at,
};
use crate::ocean::first_port_zone_for_nation;
use crate::turn_flow::advance_turn;
use serde::{Deserialize, Serialize};

/// Strategic fleets handed to retail's modal naval battle view.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingNavalBattle {
    pub attacker: TaskForceId,
    pub defender: TaskForceId,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
enum NavyPass {
    PatrolAgainstBlockade,
    BlockadeAgainstSail,
    Sail,
    SharedZone,
    SailAgainstMarines,
    MarinesAndRepair,
}

impl NavyPass {
    const fn next(self) -> Option<Self> {
        match self {
            Self::PatrolAgainstBlockade => Some(Self::BlockadeAgainstSail),
            Self::BlockadeAgainstSail => Some(Self::Sail),
            Self::Sail => Some(Self::SharedZone),
            Self::SharedZone => Some(Self::SailAgainstMarines),
            Self::SailAgainstMarines => Some(Self::MarinesAndRepair),
            Self::MarinesAndRepair => None,
        }
    }

    const fn is_action(self) -> bool {
        matches!(self, Self::Sail | Self::MarinesAndRepair)
    }
}

/// Exact `TNavyMgr::CarryOutOrders` semantic scan state following a modal encounter.
/// Indices address an immutable snapshot of stable force IDs, never the mutable
/// authoritative task-force vector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyOrdersContinuation {
    pass: NavyPass,
    forces: Vec<TaskForceId>,
    outer: usize,
    inner: usize,
    pub battle: PendingNavalBattle,
    pub(crate) navy_battle: Option<Box<NavyBattle>>,
}

impl NavyOrdersContinuation {
    /// Player encounter waiting for the tactical navy battle, with the scan
    /// cursor past this pair so a later resume continues or finishes orders.
    pub fn player_encounter(attacker: TaskForceId, defender: TaskForceId) -> Self {
        Self {
            pass: NavyPass::MarinesAndRepair,
            forces: vec![attacker, defender],
            outer: usize::MAX,
            inner: 0,
            battle: PendingNavalBattle { attacker, defender },
            navy_battle: None,
        }
    }
}

pub fn pending_naval_battle(continuation_state: &TurnContinuation) -> Option<&PendingNavalBattle> {
    match continuation_state {
        crate::turn_flow::TurnContinuation::NavalBattle(continuation) => Some(&continuation.battle),
        _ => None,
    }
}

/// Commit the completed encounter once, then resume the retained orders scan.
pub(super) fn resume_after_naval_battle(
    options: crate::TurnOptions,
    world: &mut World,
) -> crate::TurnStop {
    let crate::turn_flow::TurnContinuation::NavalBattle(continuation) =
        std::mem::take(&mut *world.resource_mut::<TurnContinuation>())
    else {
        panic!("naval-battle resume requires a navy-orders continuation");
    };
    continuation
        .navy_battle
        .as_ref()
        .expect("completed naval battle")
        .commit_outcome(&continuation.battle, world);
    if let Some(continuation) = resume_navy_orders(continuation, world) {
        *world.resource_mut::<TurnContinuation>() =
            crate::turn_flow::TurnContinuation::NavalBattle(continuation);
    }
    advance_turn(options, world)
}

pub(crate) fn give_navy_mission_orders(mission: Entity, world: &mut World) {
    let nation = world
        .get::<Owner>(mission)
        .expect("a mission has a nation")
        .0;
    let orders = world.access(
        |map: Res<MapMgr>,
         ocean: Res<Ocean>,
         diplomacy: Res<DiplomacyState>,
         navy_state: FightingShips,
         mut missions: Query<(&MissionObjective, &mut NavyAssignment)>| {
            // An invasion may have no beachhead.
            let (objective, mut navy) = missions.get_mut(mission).ok()?;
            for selected in navy.ships.values_mut() {
                *selected = false;
            }
            if navy.selection == NavyMissionSelection::AssembleAtPort
                && navy.resolved_port_zone.is_none()
                && let Some(target) = navy.target_zone
            {
                navy.resolved_port_zone = if *objective == MissionObjective::ControlSeaZone {
                    control_sea_port_zone(target, nation, &map, &ocean, &diplomacy, &navy_state)
                } else {
                    safest_nearby_zone(target, nation, &map, &ocean, &diplomacy, &navy_state)
                };
            }
            let ships: Vec<_> = navy.ships.keys().copied().collect();
            Some((navy.selection, navy.destination()?, ships))
        },
    );
    let Some((selection, destination, ships)) = orders else {
        return;
    };
    if ships.is_empty() {
        return;
    }
    consolidate_mission_ships_to(&ships, destination, world);
    let Some(force) = combine_force_at(mission, nation, &ships, destination, world) else {
        return;
    };
    match selection {
        NavyMissionSelection::ExecuteAtTarget => give_navy_action_orders(force, mission, world),
        NavyMissionSelection::EvadeAtTarget => {
            world.entity_mut(force).insert(TaskForceOrder::Evade);
        }
        NavyMissionSelection::AssembleAtPort => {
            world
                .entity_mut(force)
                .insert((NavalAggression::Cautious, TaskForceOrder::Patrol));
        }
    }
}

/// `TControlSeaZoneMission::RefreshMissionPortZoneContextForNation` reuses the
/// nation's first port when its cached primary context is this target.
fn control_sea_port_zone(
    target: OceanZoneId,
    nation: NationId,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    navy: &FightingShips,
) -> Option<OceanZoneId> {
    let home = first_port_zone_for_nation(nation, map, ocean)?;
    if base_zone(home, ocean).primary_neighbors.first().copied() == Some(target) {
        Some(home)
    } else {
        safest_nearby_zone(target, nation, map, ocean, diplomacy, navy)
    }
}

pub(crate) fn assign_unassigned_ships_to_navy_missions(
    nation: Owner,
    fleet: &FleetRoster,
    ships: &Query<&Owner, With<ShipId>>,
    roster: &MissionRoster,
    missions: &mut Query<(&Owner, &Held, &mut NavyAssignment)>,
) {
    let assigned: std::collections::HashSet<_> = missions
        .iter()
        .flat_map(|(.., navy)| navy.ships.keys().copied())
        .collect();
    // Assigning a ship never changes which mission is first in the queue.
    let first = roster.iter().find(|&mission| {
        missions
            .get(mission)
            .is_ok_and(|(&owner, held, _)| owner == nation && !held.0)
    });
    if let Some(first) = first
        && let Ok((.., mut navy)) = missions.get_mut(first)
    {
        for ship in fleet.ships() {
            if ships.get(ship) == Ok(&nation) && !assigned.contains(&ship) {
                navy.ships.insert(ship, false);
            }
        }
    }
}

/// Retail `TNavyMgr::ClearAllTransientOrders`: `RemoveStragglers` then clear
/// selection bit 1. Sail/repair and empty task forces are freed; patrol and
/// blockade forces remain.
pub(crate) fn clear_all_transient_navy_orders(world: &mut World) {
    let stragglers = world.access(
        |turn: Res<TurnState>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         roster: Res<FleetRoster>,
         forces: Query<(
            Entity,
            &Owner,
            &TaskForceOrder,
            &TaskForceTarget,
            Has<FleetMembers>,
        )>| {
            forces
                .iter_many(roster.task_forces())
                .flatten()
                .filter(|&(_, owner, &order, &target, has_ships)| {
                    !has_ships
                        || order_is_straggling(
                            owner.0, order, target, &turn, &provinces, &owners, &diplomacy,
                            &nations,
                        )
                })
                .map(|(force, ..)| force)
                .collect::<Vec<_>>()
        },
    );
    for force in stragglers {
        free_task_force(force, world);
    }
    world.access(|mut ships: Query<&mut ShipSelection>| {
        for mut selection in &mut ships {
            if *selection == ShipSelection::Transient {
                *selection = ShipSelection::Available;
            }
        }
    });
}

fn order_is_straggling(
    nation: NationId,
    order: TaskForceOrder,
    target: TaskForceTarget,
    turn: &TurnState,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    match (order, target) {
        (
            TaskForceOrder::None
            | TaskForceOrder::Sail
            | TaskForceOrder::Transit
            | TaskForceOrder::Escort
            | TaskForceOrder::Repair,
            _,
        ) => true,
        (TaskForceOrder::Marines, TaskForceTarget::Province(province)) => {
            let owner = provinces.read(province, owners).0;
            !nation_pair_war_stamp_out_of_date(nation, owner, turn, diplomacy, nations)
        }
        _ => false,
    }
}

pub(crate) fn prepare_to_carry_out_navy_orders(world: &mut World) {
    world.access(|mut explored: Query<&mut ExploredBy>| {
        for mut explored in &mut explored {
            explored.set_if_neq(ExploredBy(MajorNationTable::default()));
        }
    });
    make_sure_all_ships_have_orders(world);
    world.access(|mut forces: Query<&mut Defeated>| {
        for mut defeated in &mut forces {
            defeated.set_if_neq(Defeated(false));
        }
    });
}

/// Semantic `MakeSureAllShipsHaveOrders` normalization. Task forces are the
/// authoritative navy-order records in core, so the retail rebuild becomes
/// a rebuild of only ships which are not already in the committed queue.
fn make_sure_all_ships_have_orders(world: &mut World) {
    let idle = world.access(
        |roster: Res<FleetRoster>, forces: Query<(Entity, &TaskForceOrder)>| {
            forces
                .iter_many(roster.task_forces())
                .flatten()
                .filter(|&(_, &order)| order == TaskForceOrder::None)
                .map(|(force, _)| force)
                .collect::<Vec<_>>()
        },
    );
    for force in idle {
        free_task_force(force, world);
    }

    // `g_pMapActionContextListHead` is newest-first; context ordinals grow
    // at construction, so retail visits them in descending ordinal order.
    for zone_index in (0..world.resource::<Ocean>().zones.len()).rev() {
        let zone = OceanZoneId::new(
            u16::try_from(zone_index).expect("ocean context ordinal fits a zone id"),
        );
        let in_port = is_port_zone(zone, world.resource::<Ocean>());
        for nation in MajorNationId::all() {
            let (damaged, ready): (Vec<_>, Vec<_>) = world.access(
                |roster: Res<FleetRoster>,
                 loose: LooseShips,
                 ships: Query<(&ShipType, &Strength)>| {
                    loose_ships_at(zone, nation.nation(), &roster, &loose)
                        .into_iter()
                        .partition(|&ship| {
                            let (&ship_type, strength) =
                                ships.get(ship).expect("a loose ship is a ship");
                            in_port && i32::from(strength.0) < NAVY_DESCRIPTORS[ship_type].stock_cap
                        })
                },
            );
            if in_port {
                commit_rebuilt_force(damaged, TaskForceOrder::Repair, world);
                commit_rebuilt_force(ready, TaskForceOrder::Escort, world);
            } else {
                commit_rebuilt_force(ready, TaskForceOrder::Transit, world);
            }
        }
    }
}

fn commit_rebuilt_force(ships: Vec<Entity>, order: TaskForceOrder, world: &mut World) {
    if let Some(force) = add_loose_ships(None, ships, world) {
        world.entity_mut(force).insert(order);
    }
}

#[cfg(test)]
pub(crate) fn carry_out_navy_orders(world: &mut World) -> Option<NavyOrdersContinuation> {
    carry_out_navy_orders_with_tactical_battles(true, world)
}

pub(crate) fn carry_out_navy_orders_without_tactical_battles(
    world: &mut World,
) -> Option<NavyOrdersContinuation> {
    carry_out_navy_orders_with_tactical_battles(false, world)
}

fn carry_out_navy_orders_with_tactical_battles(
    allow_tactical_battles: bool,
    world: &mut World,
) -> Option<NavyOrdersContinuation> {
    let forces = world.resource::<FleetRoster>().task_force_ids().collect();
    carry_out_navy_orders_from(
        NavyPass::PatrolAgainstBlockade,
        forces,
        0,
        0,
        allow_tactical_battles,
        world,
    )
}

pub(crate) fn resume_navy_orders(
    continuation: NavyOrdersContinuation,
    world: &mut World,
) -> Option<NavyOrdersContinuation> {
    carry_out_navy_orders_from(
        continuation.pass,
        continuation.forces,
        continuation.outer,
        continuation.inner,
        true,
        world,
    )
}

fn carry_out_navy_orders_from(
    mut pass: NavyPass,
    mut forces: Vec<TaskForceId>,
    mut outer: usize,
    mut inner: usize,
    allow_tactical_battles: bool,
    world: &mut World,
) -> Option<NavyOrdersContinuation> {
    loop {
        if pass.is_action() {
            world.access(
                |provinces: Res<ProvinceEntities>,
                 mut explored: Query<&mut ExploredBy>,
                 mut forces: Query<(
                    &Owner,
                    &TaskForceOrder,
                    &TaskForceTarget,
                    &mut Defeated,
                    Option<&FleetMembers>,
                )>,
                 mut ships: Query<
                    (&ShipType, &mut SeaZone, &mut Strength),
                    Without<TaskForceId>,
                >| {
                    execute_navy_order_pass(
                        pass,
                        &provinces,
                        &mut explored,
                        &mut forces,
                        &mut ships,
                    )
                },
            );
        } else {
            while outer < forces.len() {
                while inner < forces.len() {
                    let pair = [forces[outer], forces[inner]];
                    inner += 1;
                    let roster = world.resource::<FleetRoster>();
                    let [Some(attacker), Some(defender)] = pair.map(|id| roster.task_force(id))
                    else {
                        continue;
                    };
                    let encounter = world
                        .run_system_cached_with(navy_encounter, (pass, attacker, defender))
                        .expect("the world runs a game");
                    if !encounter {
                        continue;
                    }
                    let player = Owner(world.resource::<TurnState>().active_nation);
                    if allow_tactical_battles
                        && [attacker, defender]
                            .into_iter()
                            .any(|force| world.get::<Owner>(force) == Some(&player))
                    {
                        let [attacker, defender] = pair;
                        return Some(NavyOrdersContinuation {
                            pass,
                            forces,
                            outer,
                            inner,
                            battle: PendingNavalBattle { attacker, defender },
                            navy_battle: None,
                        });
                    }
                    resolve_strategic_naval_battle(attacker, defender, world);
                }
                outer += 1;
                inner = 0;
            }
        }

        let Some(next) = pass.next() else {
            finish_carry_out_navy_orders(world);
            return None;
        };
        pass = next;
        forces = world.resource::<FleetRoster>().task_force_ids().collect();
        outer = 0;
        inner = 0;
    }
}

/// Whether two forces meet in this pass, and neither gets away.
fn navy_encounter(
    In((pass, outer, inner)): In<(NavyPass, Entity, Entity)>,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<Nations>,
    mut rng: ResMut<RngState>,
    orders: Query<(&Owner, &SeaZone, &TaskForceOrder, &TaskForceTarget)>,
    members: Query<&FleetMembers>,
    ships: Query<(&ShipType, &Strength, &Experience)>,
    joining: Query<(&ShipType, &JoinsOrder)>,
    mut readiness: Query<(&NavalAggression, &mut Defeated)>,
) -> bool {
    let entry = orders.get(outer).expect("the roster lists task forces");
    let other = orders.get(inner).expect("the roster lists task forces");
    let (_, defeated) = readiness.get(outer).expect("the roster lists task forces");
    if defeated.0
        || !navy_outer_matches(pass, *entry.2)
        || !navy_pair_matches(pass, entry, other, &turn, &diplomacy, &nations)
    {
        return false;
    }
    let (Ok(outer_ships), Ok(inner_ships)) = (members.get(outer), members.get(inner)) else {
        return false;
    };
    let outer_speed = deci_speed(outer_ships, &joining);
    let inner_speed = deci_speed(inner_ships, &joining);
    // Retail always attempts the pass against marines.
    if pass != NavyPass::SailAgainstMarines
        && *entry.2 != TaskForceOrder::Blockade
        && !matches!(other.2, TaskForceOrder::Blockade | TaskForceOrder::Marines)
    {
        let threshold = outer_speed - inner_speed
            + 50
            + (outer_ships.len() + inner_ships.len()).saturating_sub(10) as i32;
        if rng.next_crt_rand() % 100 >= threshold {
            return false;
        }
    }

    let weight = NavalAggressionTable::from_array([200, 100, 50]);
    let this = i32::from(battle_strength(outer_ships, &ships) as i16);
    let that = i32::from(battle_strength(inner_ships, &ships) as i16);
    let avoids = |force, own: i32, enemy: i32| {
        let (&aggression, _) = readiness.get(force).expect("the force exists");
        own * 100 < weight[aggression] * enemy
    };
    // The weaker force breaks off if it can outrun the other.
    let (fleeing, runners, pursuit) = if avoids(outer, this, that) {
        let (_, defeated) = readiness.get(inner).expect("the force exists");
        if avoids(inner, that, this) || defeated.0 {
            return false;
        }
        (outer, outer_ships, inner_speed)
    } else if avoids(inner, that, this) {
        (inner, inner_ships, outer_speed)
    } else {
        return true;
    };
    let worst = slowest_selected_speed(runners, &joining).unwrap_or(0);
    if rng.next_crt_rand() % 100 < (worst + 5) * 10 - pursuit {
        let (_, mut defeated) = readiness.get_mut(fleeing).expect("the force exists");
        defeated.0 = true;
        return false;
    }
    true
}

fn execute_navy_order_pass(
    pass: NavyPass,
    provinces: &ProvinceEntities,
    explored: &mut Query<&mut ExploredBy>,
    forces: &mut Query<(
        &Owner,
        &TaskForceOrder,
        &TaskForceTarget,
        &mut Defeated,
        Option<&FleetMembers>,
    )>,
    ships: &mut Query<(&ShipType, &mut SeaZone, &mut Strength), Without<TaskForceId>>,
) {
    // Every force acts on its own ships, so the order of forces does not matter.
    for (owner, &order, &target, mut defeated, members) in forces {
        if defeated.0 {
            continue;
        }
        let members = members.into_iter().flat_map(FleetMembers::iter);
        match (pass, order) {
            (NavyPass::Sail, TaskForceOrder::Sail) => {
                if let TaskForceTarget::Zone(destination) = target {
                    for ship in members {
                        let (_, mut zone, _) = ships.get_mut(ship).expect("a member is a ship");
                        zone.set_if_neq(SeaZone(destination));
                    }
                }
            }
            (NavyPass::MarinesAndRepair, TaskForceOrder::Marines) => {
                if let TaskForceTarget::Province(province) = target
                    && let Some(major) = MajorNationId::from_nation(owner.0)
                {
                    provinces.write(province, explored).0[major] = true;
                }
                defeated.0 = true;
            }
            (NavyPass::MarinesAndRepair, TaskForceOrder::Repair) => {
                for ship in members {
                    let (&ship_type, _, mut strength) =
                        ships.get_mut(ship).expect("a member is a ship");
                    let cap = ship_stock_cap(ship_type);
                    let repaired = (strength.0 + cap / 4).min(cap);
                    strength.set_if_neq(Strength(repaired));
                }
                defeated.0 = true;
            }
            _ => {}
        }
    }
}

fn finish_carry_out_navy_orders(world: &mut World) {
    resolve_naval_interactions(world);
    clear_all_transient_navy_orders(world);
    world.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         ships: Query<(&Owner, &SeaZone), With<ShipId>>,
         loose: LooseShips| {
            update_naval_occupants(&turn, &mut map, &provinces, &owners, &ocean, &ships, &loose)
        },
    );
}

/// `TZone::OccupyBy` handles a newly created ship before the next fleet rebuild.
pub(crate) fn occupy_new_ship_zone(
    ship: Entity,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    ships: &Query<(Entity, &Owner, &SeaZone), With<ShipId>>,
    loose: &LooseShips,
) {
    let (_, &Owner(nation), &SeaZone(zone)) = ships.get(ship).expect("the ship was launched");
    let player = turn.active_nation;
    refresh_zone_focus(zone, player, map, ocean, loose);
    let Some(area) = ocean.zones.get(usize::from(zone.get())) else {
        return;
    };
    let Some(center) = area.zone().target_tile else {
        return;
    };
    let mut occupants = 0u32;
    for (other, owner, location) in ships {
        if other != ship && location.0 == zone {
            occupants |= 1 << owner.0.get();
        }
    }
    if occupants & (1 << nation.get()) != 0 {
        return;
    }
    if nation == player {
        mark_foreign_fleets(center, occupants, turn, map);
    } else if player_sees_zone(zone, occupants, turn, provinces, owners, ocean) {
        // The arrival path uses the player's slot, even for an incoming foreign fleet.
        place_fleet_marker(center, player.get(), map);
    }
}

fn player_sees_zone(
    zone: OceanZoneId,
    occupants: u32,
    turn: &TurnState,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
) -> bool {
    let player = turn.active_nation;
    occupants & (1 << player.get()) != 0
        || base_zone(zone, ocean)
            .secondary_neighbors
            .iter()
            .any(|&province| provinces.read(province, owners).0 == Some(player))
}

fn mark_foreign_fleets(center: TileId, occupants: u32, turn: &TurnState, map: &mut MapMgr) {
    for offset in 1..MajorNationId::COUNT {
        let slot = (turn.active_nation.get() + offset) % MajorNationId::COUNT;
        if occupants & (1 << slot) != 0 {
            place_fleet_marker(center, slot, map);
        }
    }
}

fn place_fleet_marker(center: TileId, slot: u8, map: &mut MapMgr) {
    if let Some(tile) = fleet_marker_tile(center, map) {
        map[tile].action = TileAction::try_from_retail(7 + i16::from(slot));
        map[tile].invasion_force_index = None;
    }
}

/// `TOcean::UpdateOccupants` rebuilds fleet markers after movement and losses.
pub(crate) fn update_naval_occupants(
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    ships: &Query<(&Owner, &SeaZone), With<ShipId>>,
    loose: &LooseShips,
) {
    let player = turn.active_nation;
    let mut occupants = vec![0_u32; ocean.zones.len()];
    for (owner, zone) in ships {
        if let Some(mask) = occupants.get_mut(usize::from(zone.0.get())) {
            *mask |= 1 << owner.0.get();
        }
    }
    for tile in &mut map.tiles[..] {
        match tile.action.map(TileAction::retail) {
            // Indexed invasion markers refer to individual orders, independent of zone visibility.
            Some(7..=13) if tile.invasion_force_index.is_none() => tile.action = None,
            Some(marker @ 14..=21) => tile.action = TileAction::try_from_retail(-marker),
            _ => {}
        }
    }
    for (index, mask) in occupants.into_iter().enumerate().rev() {
        let zone = OceanZoneId::new(index as u16);
        if player_sees_zone(zone, mask, turn, provinces, owners, ocean) {
            refresh_zone_focus(zone, player, map, ocean, loose);
            if let Some(center) = base_zone(zone, ocean).target_tile {
                mark_foreign_fleets(center, mask, turn, map);
            }
        }
    }
}

/// `TZone::PickIngotTile` visits the center, then +1, -1, +2, -2, ...
fn fleet_marker_tile(center: TileId, map: &MapMgr) -> Option<TileId> {
    (0..TileId::COUNT)
        .flat_map(|offset| {
            [
                center.get().checked_sub(offset),
                center.get().checked_add(offset + 1),
            ]
        })
        .flatten()
        .filter_map(TileId::try_new)
        .find(|&tile| {
            map[tile].action.is_none()
                && map[tile]
                    .owner_nation
                    .and_then(TileOwnerTag::ocean_zone)
                    .is_some()
        })
}

fn navy_outer_matches(pass: NavyPass, order: TaskForceOrder) -> bool {
    match pass {
        NavyPass::PatrolAgainstBlockade | NavyPass::SharedZone => {
            matches!(order, TaskForceOrder::Patrol | TaskForceOrder::Transit)
        }
        NavyPass::BlockadeAgainstSail => order == TaskForceOrder::Blockade,
        NavyPass::SailAgainstMarines => order == TaskForceOrder::Sail,
        _ => false,
    }
}

fn navy_pair_matches(
    pass: NavyPass,
    (owner, zone, _, target): (&Owner, &SeaZone, &TaskForceOrder, &TaskForceTarget),
    (other_owner, other_zone, &other_order, other_target): (
        &Owner,
        &SeaZone,
        &TaskForceOrder,
        &TaskForceTarget,
    ),
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    if !nation_pair_war_stamp_out_of_date(other_owner.0, Some(owner.0), turn, diplomacy, nations) {
        return false;
    }
    match pass {
        NavyPass::PatrolAgainstBlockade => {
            other_zone == zone && other_order == TaskForceOrder::Blockade
        }
        NavyPass::BlockadeAgainstSail => {
            other_order == TaskForceOrder::Sail
                && (other_zone.0
                    == match *target {
                        TaskForceTarget::Zone(zone) => zone,
                        _ => zone.0,
                    }
                    || other_target == target)
        }
        NavyPass::SharedZone => other_zone == zone && other_order != TaskForceOrder::Blockade,
        NavyPass::SailAgainstMarines => {
            other_zone == zone && other_order == TaskForceOrder::Marines
        }
        _ => false,
    }
}

/// Ten times the average speed of the ships that join the order.
fn deci_speed(members: &FleetMembers, ships: &Query<(&ShipType, &JoinsOrder)>) -> i32 {
    let (sum, count) = ships
        .iter_many(members.iter())
        .flatten()
        .filter(|(_, joins)| joins.0)
        .fold((0, 0), |(sum, count), (&ship_type, _)| {
            (sum + descriptor_weight(ship_type), count + 1)
        });
    if count == 0 { 0 } else { sum * 10 / count }
}

fn battle_strength(
    members: &FleetMembers,
    ships: &Query<(&ShipType, &Strength, &Experience)>,
) -> i32 {
    ships
        .iter_many(members.iter())
        .flatten()
        .map(|(&ship_type, strength, experience)| {
            let descriptor = NAVY_DESCRIPTORS[ship_type];
            let quality = i32::from(experience.0 / 100);
            let priority = (quality + descriptor.navy_priority_weight * 10 + 5) / 10;
            let resolve = (quality + descriptor.resolve_weight * 10 + 5) / 10;
            ((priority + descriptor.calculate_weight) * 100 + resolve + i32::from(strength.0))
                / descriptor.task_force_weight
        })
        .sum()
}

/// Retail `TNavyMgr::ResolveStrategicBattle` resolves AI and unattended player battles.
fn resolve_strategic_naval_battle(left: Entity, right: Entity, world: &mut World) {
    let sides = [left, right];
    // Capture orders before the battle loop mutates either force.
    let Some((report_ships, thresholds, max_tier, mut report)) = world.access(
        |forces: Query<(
            &Owner,
            &SeaZone,
            &TaskForceOrder,
            &NavalAggression,
            Option<&FleetMembers>,
        )>,
         ships: Query<ReportedShip>| {
            let forces = [forces.get(left).ok()?, forces.get(right).ok()?];
            let members = forces.map(|(.., members)| {
                members
                    .into_iter()
                    .flat_map(FleetMembers::iter)
                    .collect::<Vec<_>>()
            });
            let max_tier = ships
                .iter_many(members.iter().flatten())
                .flatten()
                .map(|(&ship_type, ..)| NAVY_DESCRIPTORS[ship_type].priority_tier)
                .max()
                .unwrap_or(1)
                .max(1);
            let report = BattleReport {
                participant: None,
                displayed_side: BattleReportSideSlot::Left,
                kind: BattleReportKind::SeaBattle(forces[0].1.0),
                sides: BattleReportSideTable::from_array([0, 1].map(|side| {
                    let (owner, _, &order, ..) = forces[side];
                    naval_report_side(owner.0, &members[side], order, &ships)
                })),
            };
            let thresholds = NavalAggressionTable::from_array([1.1_f32, 0.95, 0.8]);
            let thresholds = forces.map(|(.., &aggression, _)| thresholds[aggression]);
            Some((members, thresholds, max_tier, report))
        },
    ) else {
        return;
    };
    let mut tier = max_tier;
    let lost = loop {
        let withdrawn = world
            .run_system_cached_with(
                fight_naval_round,
                NavalRound {
                    sides,
                    thresholds,
                    max_tier,
                    tier,
                },
            )
            .expect("the world runs a game");
        match withdrawn {
            Ok(next) => tier = next,
            // Retail's DoMilitary caller enters the first round with both
            // elimination flags clear. With both fleets afloat, only the
            // withdrawal thresholds decide the report (0x55b136).
            Err(withdraws) => break withdraws,
        }
        let empty = sides.map(|force| {
            prune_sunk_force_ships(force, world);
            // Empty forces are defeated even when both sink in a draw.
            let empty = world.get::<FleetMembers>(force).is_none();
            if empty {
                world.entity_mut(force).insert(Defeated(true));
            }
            empty
        });
        if empty[0] || empty[1] {
            break empty;
        }
    };

    report.participant = match lost {
        [true, false] => Some(BattleReportSideSlot::Right),
        [false, true] => Some(BattleReportSideSlot::Left),
        _ => None,
    };
    if let Some(winning_side) = report.participant {
        let loser = usize::from(winning_side == BattleReportSideSlot::Left);
        let started = report_ships[loser].len();
        let remaining = world
            .get::<FleetMembers>(sides[loser])
            .map_or(0, |members| members.len());
        let bump = ((started - remaining) * 5 + remaining) as i16;
        world
            .run_system_cached_with(
                crate::navy::award_experience,
                (sides[1 - loser], i32::from(bump)),
            )
            .expect("the world runs a game");
        world.entity_mut(sides[loser]).insert(Defeated(true));
    }
    world.access(
        |ships: Query<(&MemberOf, &Strength, &Experience)>,
         mut battle_reports: ResMut<BattleReports>| {
            for (side, slot) in [BattleReportSideSlot::Left, BattleReportSideSlot::Right]
                .into_iter()
                .enumerate()
            {
                refresh_naval_report_side(
                    &mut report.sides[slot],
                    sides[side],
                    &report_ships[side],
                    &ships,
                );
            }
            battle_reports.push(report);
        },
    );
}

struct NavalRound {
    sides: [Entity; 2],
    thresholds: [f32; 2],
    max_tier: i32,
    tier: i32,
}

/// Move the fleets closer or apart, then exchange one volley. Returns the tier
/// they fought at, or which sides withdrew once they are out of range.
fn fight_naval_round(
    In(round): In<NavalRound>,
    mut rng: ResMut<RngState>,
    forces: Query<(&FleetMembers, &Flagship)>,
    leaders: Query<&LedBy>,
    admirals: Query<&Experience, With<AdmiralId>>,
    joining: Query<(&ShipType, &JoinsOrder)>,
    mut ships: Query<(&ShipType, &mut Strength, &Experience), Without<AdmiralId>>,
) -> Result<i32, [bool; 2]> {
    let members = round
        .sides
        .map(|force| forces.get(force).expect("both fleets are afloat"));
    let buckets = members.map(|(_, flagship)| {
        flagship
            .0
            .and_then(|ship| leaders.get(ship).ok())
            .and_then(|admirals| admirals.iter().next())
            .and_then(|admiral| admirals.get(admiral).ok())
            .map_or(0, |experience| i32::from(experience.0 / 100))
    });
    let power = |side: usize, tier: i32| {
        let power = ships
            .iter_many(members[side].0.iter())
            .flatten()
            .map(|(&ship_type, _, experience)| (NAVY_DESCRIPTORS[ship_type], experience.0))
            .filter(|(descriptor, _)| descriptor.priority_tier >= tier)
            .map(|(descriptor, experience)| {
                (i32::from(experience / 100) + descriptor.resolve_weight * 10 + 5) / 10
            })
            .sum::<i32>();
        power as f32 * (1.0 + buckets[side] as f32 * 0.1)
    };
    let best = [0, 1].map(|side| {
        let mut best = (0, 0.0_f32);
        for tier in 1..=round.max_tier {
            let ratio = power(side, tier) / power(1 - side, tier);
            if ratio > best.1 {
                best = (tier, ratio);
            }
        }
        best
    });
    let withdraws = [0, 1].map(|side| best[side].1 < round.thresholds[side]);
    let weights = [0, 1].map(|side| (buckets[side] + 10) * deci_speed(members[side].0, &joining));
    let total = weights[0] + weights[1];
    let mut tier = round.tier;
    for side in [0, 1] {
        let adjust = tier_adjust(best[side].0, round.tier, withdraws[side]);
        if rng.next_crt_rand() % total < weights[side] {
            tier += adjust;
        }
    }
    let tier = tier.max(1);
    if tier > round.max_tier {
        return Err(withdraws);
    }

    // Both volleys use the opposing firepower at the chosen tier before losses.
    let volleys = [0, 1].map(|side| {
        let eligible = ships
            .iter_many(members[1 - side].0.iter())
            .flatten()
            .filter(|&(&ship_type, ..)| NAVY_DESCRIPTORS[ship_type].priority_tier >= tier)
            .count();
        (power(1 - side, tier), eligible.min(members[side].0.len()))
    });
    for (side, (power, target)) in volleys.into_iter().enumerate() {
        apply_naval_attrition(members[side].0, power, target, &mut rng, &mut ships);
    }
    Ok(tier)
}

/// What a battle report shows about a ship.
type ReportedShip = (
    &'static ShipType,
    &'static UnitName,
    &'static Strength,
    &'static Experience,
);

fn naval_report_side(
    nation: NationId,
    members: &[Entity],
    order: TaskForceOrder,
    ships: &Query<ReportedShip>,
) -> BattleReportSide {
    BattleReportSide {
        nation,
        children: ships
            .iter_many(members)
            .flatten()
            .map(
                |(&ship_type, name, strength, experience)| BattleReportUnit {
                    kind: BattleReportUnitKind::Ship(ship_type),
                    stock_or_required: strength.0,
                    name: name.0.clone(),
                    strength_bucket: experience.0 / 100,
                    detail_identity: BATTLE_REPORT_NAVY_IDENTITY,
                },
            )
            .collect(),
        task_force_order: Some(order),
        caption: None,
    }
}

fn refresh_naval_report_side(
    side: &mut BattleReportSide,
    force: Entity,
    reported: &[Entity],
    ships: &Query<(&MemberOf, &Strength, &Experience)>,
) {
    for (row, &ship) in side.children.iter_mut().zip(reported) {
        // A sunk ship is gone.
        if let Ok((member, strength, experience)) = ships.get(ship)
            && member.get() == force
        {
            row.stock_or_required = strength.0;
            row.strength_bucket = experience.0 / 100;
        } else {
            row.stock_or_required = 0;
        }
        row.detail_identity = BATTLE_REPORT_NAVY_IDENTITY;
    }
}

fn apply_naval_attrition(
    members: &FleetMembers,
    incoming_power: f32,
    target: usize,
    rng: &mut RngState,
    ships: &mut Query<(&ShipType, &mut Strength, &Experience), Without<AdmiralId>>,
) {
    if target == 0 {
        return;
    }
    let current_count = members.len();
    let power_per_ship = incoming_power / target as f32;
    let mut selected = 0;
    while selected < target {
        for child in members.iter() {
            if selected == target {
                break;
            }
            if current_count == target
                || rng.next_crt_rand() % (current_count as i32) < target as i32
            {
                selected += 1;
                let roll = rng.next_crt_rand() % 100 + rng.next_crt_rand() % 100 + 100;
                let (&ship_type, mut strength, _) =
                    ships.get_mut(child).expect("a member is a ship");
                let armor = NAVY_DESCRIPTORS[ship_type].task_force_weight;
                let damage = (0.5
                    + f64::from(armor)
                        * (f64::from(roll) * 0.005)
                        * f64::from(power_per_ship)
                        * 0.01) as i16;
                strength.0 -= damage;
            }
        }
    }
}

pub(super) fn prune_sunk_force_ships(force: Entity, world: &mut World) {
    let sunk = world.access(
        |forces: Query<&FleetMembers>, ships: Query<(Entity, &Strength)>| {
            let members = forces.get(force).into_iter().flat_map(FleetMembers::iter);
            ships
                .iter_many(members)
                .flatten()
                .filter(|(_, strength)| strength.0 < 1)
                .map(|(ship, _)| ship)
                .collect::<Vec<_>>()
        },
    );
    for ship in sunk {
        remove_ship_completely(ship, world);
    }
    world
        .run_system_cached_with(crate::navy::elect_flagship, force)
        .expect("the world runs a game");
}

fn remove_ship_completely(ship: Entity, world: &mut World) {
    crate::navy::remove_ship(ship, world);
    world.access(|mut missions: Query<&mut NavyAssignment>| {
        for mut navy in &mut missions {
            if navy.ships.contains_key(&ship) || navy.selected_ship == Some(ship) {
                navy.ships.shift_remove(&ship);
                navy.selected_ship = navy.selected_ship.filter(|&selected| selected != ship);
            }
        }
    });
}

pub(crate) fn retire_ship_and_reassign_admiral(ship: Entity, world: &mut World) {
    let admiral = world
        .get::<LedBy>(ship)
        .and_then(|admirals| admirals.iter().next());
    remove_ship_completely(ship, world);
    if let Some(admiral) = admiral {
        crate::navy::reassign_admiral(admiral, world);
    }
}

fn consolidate_mission_ships_to(ships: &[Entity], destination: OceanZoneId, world: &mut World) {
    let mut pending = ships.to_vec();
    while let Some(ship) = pending.pop() {
        let location = *world.get::<SeaZone>(ship).expect("a ship has a zone");
        let force = demand_exclusive_task_force(ship, world);
        let companions = pending
            .extract_if(.., |&mut other| {
                world.get::<SeaZone>(other) == Some(&location)
            })
            .collect::<Vec<_>>();
        for companion in companions {
            crate::navy::assign_ship(companion, force, world);
        }
        order_sail_towards(force, destination, world);
    }
}

fn combine_force_at(
    mission: Entity,
    nation: NationId,
    ships: &[Entity],
    location: OceanZoneId,
    world: &mut World,
) -> Option<Entity> {
    let mut force = world
        .get::<NavyAssignment>(mission)
        .and_then(|navy| navy.task_force);
    if let Some(elsewhere) =
        force.filter(|&force| world.get::<SeaZone>(force) != Some(&SeaZone(location)))
    {
        free_task_force(elsewhere, world);
        force = None;
    }
    for &ship in ships {
        if world.get::<SeaZone>(ship) != Some(&SeaZone(location)) {
            continue;
        }
        if let Some(force) = force {
            crate::navy::assign_ship(ship, force, world);
        } else {
            force = Some(create_task_force(location, nation, ship, world));
        }
    }
    if let Some(mut navy) = world.get_mut::<NavyAssignment>(mission) {
        navy.task_force = force;
    }
    force
}

fn give_navy_action_orders(force: Entity, mission: Entity, world: &mut World) {
    let &Owner(nation) = world.get(mission).expect("a mission has a nation");
    let &objective = world.get(mission).expect("a mission has an objective");
    match objective {
        MissionObjective::ControlSeaZone => {
            let zone = world.get::<SeaZone>(force).expect("the force exists").0;
            let blockade = world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 ships: Query<(&Owner, &SeaZone), With<ShipId>>| {
                    control_sea_blockade_port(nation, zone, &turn, &map, &ocean, &diplomacy, &ships)
                },
            );
            let mut force = world.entity_mut(force);
            force.insert(NavalAggression::Balanced);
            if let Some(port) = blockade {
                force.insert((TaskForceOrder::Blockade, TaskForceTarget::Zone(port)));
            } else {
                force.insert(TaskForceOrder::Patrol);
            }
        }
        MissionObjective::BlockadePort(port_zone) => {
            world
                .entity_mut(force)
                .insert((TaskForceOrder::Blockade, TaskForceTarget::Zone(port_zone)));
        }
        MissionObjective::Invade(attack) => {
            let target_province = attack.target_province;
            let ProvinceOwner(Some(owner)) = *world
                .get::<ProvinceOwner>(world.resource::<ProvinceEntities>()[target_province])
                .expect("a province has all its components")
            else {
                return;
            };
            if war_stamp_stale(nation, owner, world.resource(), world.resource()) {
                world.entity_mut(force).insert((
                    TaskForceOrder::Marines,
                    TaskForceTarget::Province(target_province),
                ));
                return;
            }
            if at_war(nation, owner, world.resource()) {
                return;
            }
            world.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut units: Armies,
                 (mut civilians, mut commands): (CivilianPlaces, Commands),
                 mut pending: ResMut<PendingWorkState>| {
                    if let Some(major) = MajorNationId::from_nation(nation)
                        && nations.majors[&major].economy.diplomacy_policy_by_nation[owner]
                            != Some(DiplomacyPolicy::DeclareWar)
                    {
                        post_policy(
                            major,
                            owner,
                            DiplomacyPolicy::DeclareWar,
                            &turn,
                            &mut map,
                            &ocean,
                            &mut rng,
                            &mut diplomacy,
                            &mut nations,
                            &mut units,
                            &mut civilians,
                            &mut commands,
                            &mut pending,
                        );
                    }
                },
            );
        }
        _ => {}
    }
}

fn control_sea_blockade_port(
    nation: NationId,
    location: OceanZoneId,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    ships: &Query<(&Owner, &SeaZone), With<ShipId>>,
) -> Option<OceanZoneId> {
    let mut present_mask = 0_u8;
    for (owner, zone) in ships {
        if zone.0 == location
            && let Some(major) = MajorNationId::from_nation(owner.0)
        {
            present_mask |= 1 << major.get();
        }
    }
    let mut war_mask = 0_u8;
    let mut first_match = None;
    for other in MajorNationId::all() {
        if !war_stamp_stale(other.nation(), nation, turn, diplomacy) {
            continue;
        }
        war_mask |= 1 << other.get();
        if let Some(port) = first_port_zone_for_nation(other.nation(), map, ocean) {
            let neighbor = base_zone(port, ocean).primary_neighbors.first().copied();
            if neighbor == Some(location) {
                first_match = Some(port);
            }
        }
    }
    if present_mask & war_mask == 0 {
        first_match
    } else {
        None
    }
}

fn order_sail_towards(force: Entity, destination: OceanZoneId, world: &mut World) {
    let (location, hops) = world.access(
        |forces: Query<(&SeaZone, &FleetMembers)>, ships: Query<(&ShipType, &JoinsOrder)>| {
            let (zone, members) = forces.get(force).expect("the force has ships");
            (zone.0, slowest_selected_speed(members, &ships).unwrap_or(0))
        },
    );
    let distances = zone_hop_distances_from(destination, world.resource::<Ocean>());
    let mut current = location;
    for _ in 0..hops {
        let current_distance = distances[usize::from(current.get())];
        let mut stepped = false;
        for &neighbor in &base_zone(current, world.resource::<Ocean>()).primary_neighbors {
            if distances[usize::from(neighbor.get())] < current_distance {
                current = neighbor;
                stepped = true;
                break;
            }
        }
        if !stepped {
            break;
        }
    }
    world
        .entity_mut(force)
        .insert((TaskForceOrder::Sail, TaskForceTarget::Zone(current)));
    crate::navy::detach_unselected_ships(force, world);
}

fn tier_adjust(best_tier: i32, candidate: i32, withdraws: bool) -> i32 {
    if best_tier < candidate {
        -1
    } else if withdraws || best_tier > candidate {
        1
    } else {
        0
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{encounter_force, frigate, opposing_forces, zone};
    use super::*;
    use crate::military::insert_named_ship;
    use crate::military_phase::do_military;
    use crate::missions::plan_mission;
    use crate::missions::remove_mission;
    use crate::navy_orders::map_action::navy_map_action;
    use crate::navy_orders::naval_battle::{ensure_navy_battle, navy_battle};
    use crate::test_support::entity;
    use crate::test_support::{OPTIONS, add_ship, force, game_state, ship};
    use crate::test_support::{mission_records, navy_record};

    fn join(id: ShipId, into: TaskForceId, world: &mut World) {
        crate::navy::assign_ship(ship(id, world), force(into, world), world);
    }

    /// Sends the ship out in a new force where it stands.
    fn detach_force(world: &mut World, id: ShipId) -> TaskForceId {
        let (location, nation) = (
            navy_record(world)[id].location,
            navy_record(world)[id].nation,
        );
        create_task_force(location, nation, ship(id, world), world);
        navy_record(world)
            .task_force_of_ship(id)
            .expect("a new force")
    }

    const BUYER: MajorNationId = MajorNationId::new(0);
    const SELLER: MajorNationId = MajorNationId::new(1);
    const RAIDER: MajorNationId = MajorNationId::new(2);
    const GOODS: TradeCommodity = TradeCommodity::Lumber;

    fn convoy(seed: u32, target: MajorNationId) -> (GameSnapshot, ShipId, TaskForceId) {
        let mut state = game_state();
        state.rng.crt_rand = RetailCrtRng::from_state(seed);
        let sea = OceanZoneId::new(0);
        state.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        for (nation, partner, kind) in [
            (BUYER, SELLER, DealBookEntryKind::Offer),
            (SELLER, BUYER, DealBookEntryKind::Accept),
        ] {
            let tile = TileId::new(u16::from(nation.get()) + 10);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
            state.map[tile].former_owner_nation = state.map[tile].owner_nation;
            state.ocean.zones.push(ZoneKind::PortZone(PortZone {
                port_tile: tile,
                zone: zone(vec![sea]),
            }));
            let major = state.nations.major_mut(nation);
            major.city.ship_order_count_by_type[ShipType::Trader] = 2;
            major.economy.capacities.trade_offer = 4;
            major.economy.capacities.available_merchant = 0;
            major.economy.deal_book[GOODS].push(TradeDealBookEntry {
                kind,
                nation: partner.nation(),
                amount: 4,
                unit_price: 25,
            });
        }
        let (ship, force) =
            encounter_force(&mut state, RAIDER.nation(), sea, TaskForceOrder::Blockade);
        let port = first_port_zone_for_nation(target.nation(), &state.map, &state.ocean).unwrap();
        state.navy[force].target = TaskForceTarget::Zone(port);
        for (a, b) in [(RAIDER, BUYER), (BUYER, RAIDER)] {
            state.diplomacy.relationships[a.nation()][b.nation()] = DiplomaticRelationship::War;
        }
        (state, ship, force)
    }

    #[test]
    fn blockade_turns_back_a_departing_convoy_and_cancels_both_deal_entries_once() {
        let (state, ship, _) = convoy(1, BUYER);
        let mut expected = state.rng;
        assert_eq!(expected.next_crt_rand() % 100, 41);
        assert_eq!(expected.next_crt_rand() % 100, 67);
        let world = &mut state.start();
        assert_eq!(carry_out_navy_orders_without_tactical_battles(world), None);
        assert_eq!(*world.resource::<RngState>(), expected);
        let buyer = world.resource::<Nations>().major(BUYER);
        let seller = world.resource::<Nations>().major(SELLER);
        assert_eq!((buyer.common.treasury, seller.common.treasury), (1100, 900));
        assert_eq!(buyer.economy.budget_pool_delta, -100);
        assert_eq!(seller.economy.budget_pool_base, -100);
        assert_eq!(
            seller.economy.purchased_items_by_resource[GOODS.resource()],
            4
        );
        for (nation, status) in [(buyer, -123_459), (seller, -123_457)] {
            let line = nation.economy.deal_book[GOODS][0];
            assert_eq!((line.amount, line.unit_price), (0, status));
        }
        assert_eq!(navy_record(world)[ship].experience, 12);
        assert_eq!(world.resource::<BattleReports>().len(), 1);
        let report = &world.resource::<BattleReports>()[0];
        assert_eq!(
            report.kind,
            BattleReportKind::MerchantInterception(OceanZoneId::new(0))
        );
        assert_eq!(report.sides[BattleReportSideSlot::Right].children.len(), 1);
    }

    #[test]
    fn convoy_at_the_foreign_port_can_lose_ships_and_cargo_to_capture_or_sinking() {
        for (seed, captured) in [(22, true), (27, false)] {
            let (mut state, ship, force) = convoy(seed, SELLER);
            state.navy[force].order = TaskForceOrder::Patrol;
            // Only the foreign port opens onto the patrol zone.
            state.ocean.zones.push(ZoneKind::Zone(Zone::default()));
            state.ocean.zones[1].zone_mut().primary_neighbors = vec![OceanZoneId::new(3)];
            let mut expected = state.rng;
            for _ in 0..4 {
                expected.next_crt_rand();
            }
            let world = &mut state.start();
            carry_out_navy_orders_without_tactical_battles(world);
            assert_eq!(*world.resource::<RngState>(), expected);
            let buyer = world.resource::<Nations>().major(BUYER);
            let raider = world.resource::<Nations>().major(RAIDER);
            assert_eq!(buyer.city.ship_order_count_by_type[ShipType::Trader], 0);
            assert_eq!(
                raider.city.ship_order_count_by_type[ShipType::Trader],
                if captured { 2 } else { 0 }
            );
            assert_eq!(
                buyer.economy.purchased_items_by_resource[GOODS.resource()],
                -4
            );
            assert_eq!(
                raider.economy.purchased_items_by_resource[GOODS.resource()],
                if captured { 4 } else { 0 }
            );
            assert_eq!(buyer.common.treasury, 1000);
            assert_eq!(buyer.economy.deal_book[GOODS][0].unit_price, -123_456);
            assert_eq!(navy_record(world)[ship].experience, 48);
            let report = &world.resource::<BattleReports>()[0];
            let details = &report.sides[BattleReportSideSlot::Right].children;
            assert_eq!(details.len(), if captured { 4 } else { 3 });
            assert_eq!(details[0].detail_identity, BATTLE_REPORT_RUPT_IDENTITY);
            assert_eq!(details[0].strength_bucket, 1);
            for row in &details[1..3] {
                assert_eq!(row.kind, BattleReportUnitKind::Ship(ShipType::Trader));
                assert_eq!(row.stock_or_required, i16::from(captured));
            }
            if captured {
                assert_eq!(details[3].detail_identity, BATTLE_REPORT_ITEM_IDENTITY);
                assert_eq!(details[3].stock_or_required, 4);
            }
        }
    }

    #[test]
    fn escort_deterrence_precedes_cleanup_and_consumes_one_roll_per_healthy_ship_per_pass() {
        let (mut state, _, force) = convoy(2, BUYER);
        state.navy[force].aggression = NavalAggression::Cautious;
        let home = first_port_zone_for_nation(BUYER.nation(), &state.map, &state.ocean).unwrap();
        let (_, escort) = encounter_force(&mut state, BUYER.nation(), home, TaskForceOrder::Escort);
        let mut expected = state.rng;
        for _ in 0..3 {
            expected.next_crt_rand();
        }
        let world = &mut state.start();
        carry_out_navy_orders_without_tactical_battles(world);
        assert_eq!(*world.resource::<RngState>(), expected);
        assert!(!navy_record(world).task_forces().any(|(id, _)| id == escort));
        assert_eq!(
            world.resource::<Nations>().major(BUYER).economy.deal_book[GOODS][0].amount,
            4
        );
        assert_eq!(world.resource::<BattleReports>().len(), 1);
        let report = &world.resource::<BattleReports>()[0];
        assert_eq!(
            report.kind,
            BattleReportKind::SeaBattle(OceanZoneId::new(0))
        );
        assert_eq!(report.participant, Some(BattleReportSideSlot::Right));
        assert_eq!(
            report.sides[BattleReportSideSlot::Right].task_force_order,
            Some(TaskForceOrder::Escort)
        );
    }

    #[test]
    fn winning_the_escort_battle_does_not_grant_the_raider_a_second_interception() {
        let (mut state, raider, _) = convoy(27, BUYER);
        let home = first_port_zone_for_nation(BUYER.nation(), &state.map, &state.ocean).unwrap();
        let (guard, _) = encounter_force(&mut state, BUYER.nation(), home, TaskForceOrder::Escort);
        // At 0x55842c retail resolves the fight strategically and clears
        // the candidate. This seed sinks the escort in three volleys.
        let mut expected = state.rng;
        for _ in 0..2 + 3 * 6 {
            // Escort and contact, then two tier and four damage rolls per volley.
            expected.next_crt_rand();
        }
        let world = &mut state.start();
        assert_eq!(carry_out_navy_orders_without_tactical_battles(world), None);
        assert_eq!(*world.resource::<RngState>(), expected);
        assert_eq!(navy_record(world)[raider].strength, 158);
        let [report] = &world.resource::<BattleReports>()[..] else {
            panic!("expected only the escort battle")
        };
        assert_eq!(
            report.kind,
            BattleReportKind::SeaBattle(OceanZoneId::new(0))
        );
        assert_eq!(report.participant, Some(BattleReportSideSlot::Left));
        assert_eq!(
            report.sides[BattleReportSideSlot::Right].task_force_order,
            Some(TaskForceOrder::Escort)
        );
        assert!(!navy_record(world).ships().any(|(id, _)| id == guard));
        for nation in [BUYER, SELLER] {
            let party = world.resource::<Nations>().major(nation);
            assert_eq!(party.economy.deal_book[GOODS][0].amount, 4);
            assert_eq!(party.common.treasury, 1000);
        }
    }

    #[test]
    fn mixed_escorts_roll_in_toolbar_order_with_older_ships_first_within_a_slot() {
        let (mut state, _, raider) = convoy(1, BUYER);
        let port = first_port_zone_for_nation(BUYER.nation(), &state.map, &state.ocean).unwrap();
        let [frigate, line, ironclad, scout] = [
            ShipType::Frigate,
            ShipType::ShipOfTheLine,
            ShipType::AdvancedIronclad,
            ShipType::Raider,
        ]
        .map(|ship_type| {
            add_ship(
                &mut state,
                ShipRecord {
                    ship_type,
                    location: port,
                    aggression: NavalAggression::Balanced,
                    nation: BUYER.nation(),
                    name: String::new(),
                    strength: ship_stock_cap(ship_type),
                    experience: 0,
                    selection: ShipSelection::Available,
                },
            )
        });
        let world = &mut state.start();
        prepare_to_carry_out_navy_orders(world);
        let raider = force(raider, world);
        world.entity_mut(raider).insert(Defeated(true));
        world
            .resource_mut::<Nations>()
            .major_mut(BUYER)
            .economy
            .capacities
            .trade_offer = 8;
        let escort = navy_record(world).task_force_of_ship(frigate).unwrap();
        let mut expected = *world.resource::<RngState>();
        // The second pass rolls 69, 24, 78, 58 at a 50% chance.
        for _ in 0..8 {
            expected.next_crt_rand();
        }
        resolve_naval_interactions(world);
        assert_eq!(*world.resource::<RngState>(), expected);
        assert_eq!(
            navy_record(world)[escort].ships().collect::<Vec<_>>(),
            [
                (line, false),
                (ironclad, true),
                (frigate, false),
                (scout, false)
            ]
        );
    }

    #[test]
    fn a_new_war_cannot_interrupt_a_convoy_until_next_turn() {
        let (mut state, _, _) = convoy(1, BUYER);
        state.diplomacy.relationship_turns[RAIDER.nation()][BUYER.nation()] =
            Some(state.turn.economic_turn as i16);
        let before = state.rng;
        let world = &mut state.start();
        carry_out_navy_orders_without_tactical_battles(world);
        assert_eq!(*world.resource::<RngState>(), before);
        assert!(world.resource::<BattleReports>().is_empty());
        world.resource_mut::<TurnState>().economic_turn += 1;
        carry_out_navy_orders_without_tactical_battles(world);
        assert_eq!(world.resource::<BattleReports>().len(), 1);
    }

    #[test]
    fn foreign_ship_creation_uses_player_marker_until_the_fleet_rebuild() {
        let mut state = game_state();
        let sea = OceanZoneId::new(0);
        let center = TileId::new(300);
        let nearby = TileId::new(301);
        state.ocean.zones.push(ZoneKind::Zone(Zone {
            target_tile: Some(center),
            ..Zone::default()
        }));
        for tile in [center, nearby] {
            state.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(sea));
        }
        state.turn.active_nation = NationId::new(3);
        let nation = state.turn.active_nation;
        let world = &mut state.start();
        insert_named_ship(frigate(nation, sea, NavalAggression::Cautious), world);
        let foreign = frigate(NationId::new(2), sea, NavalAggression::Cautious);
        insert_named_ship(foreign.clone(), world);
        insert_named_ship(foreign, world);
        assert_eq!(
            world.resource::<MapMgr>()[center].action,
            TileAction::try_from_retail(10)
        );
        assert_eq!(world.resource::<MapMgr>()[nearby].action, None);
        world.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             ocean: Res<Ocean>,
             ships: Query<(&Owner, &SeaZone), With<ShipId>>,
             loose: LooseShips| {
                update_naval_occupants(&turn, &mut map, &provinces, &owners, &ocean, &ships, &loose)
            },
        );
        assert_eq!(
            world.resource::<MapMgr>()[center].action,
            TileAction::try_from_retail(9)
        );
    }

    #[test]
    fn fleet_markers_follow_visible_survivors_and_retire_with_their_orders() {
        let mut state = game_state();
        let sea = OceanZoneId::new(0);
        let center = TileId::new(300);
        let nearby = TileId::new(301);
        let invasion = TileId::new(302);
        state.map[invasion].action = TileAction::try_from_retail(10);
        state.map[invasion].invasion_force_index = Some(0);
        state.ocean.zones.push(ZoneKind::Zone(Zone {
            target_tile: Some(center),
            ..Zone::default()
        }));
        for tile in [center, nearby] {
            state.map[tile].owner_nation = Some(TileOwnerTag::from_ocean_zone(sea));
        }
        let player = state.turn.active_nation;
        let (ship, force) = encounter_force(&mut state, player, sea, TaskForceOrder::Patrol);
        state.navy[force].order_marker = Some(center);
        state.map[center].action = TileAction::try_from_retail(5);
        let foreign = NationId::new(2);
        encounter_force(&mut state, foreign, sea, TaskForceOrder::Blockade);

        let world = &mut state.start();
        finish_carry_out_navy_orders(world);
        assert_eq!(
            world.resource::<MapMgr>()[center].action,
            TileAction::try_from_retail(5)
        );
        assert_eq!(
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 forces: Query<FocusedFleet, With<TaskForceId>>,
                 ships: Query<(&ShipType, &JoinsOrder)>| navy_map_action(
                    nearby, None, &turn, &map, &provinces, &owners, &ocean, &diplomacy, &forces,
                    &ships
                )
            ),
            NavyMapAction::Intelligence(foreign)
        );

        remove_ship_completely(crate::test_support::ship(ship, world), world);
        finish_carry_out_navy_orders(world);
        assert_eq!(world.resource::<MapMgr>()[center].action, None);
        assert_eq!(world.resource::<MapMgr>()[nearby].action, None);
        assert_eq!(
            world.resource::<MapMgr>()[invasion].action,
            TileAction::try_from_retail(10)
        );
        assert_eq!(
            world.resource::<MapMgr>()[invasion].invasion_force_index,
            Some(0)
        );
    }

    #[test]
    fn preparation_splits_unordered_port_ships_into_escort_then_repair() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.ocean.zones = vec![ZoneKind::PortZone(PortZone {
            zone: Zone::default(),
            port_tile: TileId::new(0),
        })];
        for (index, (ship_type, strength)) in [
            (ShipType::Frigate, 1),
            (ShipType::AdvancedIronclad, i16::MAX),
        ]
        .into_iter()
        .enumerate()
        {
            state.navy.insert_ship(
                ShipId::new(index),
                ShipRecord {
                    ship_type,
                    location: OceanZoneId::new(0),
                    aggression: NavalAggression::Balanced,
                    nation,
                    name: String::new(),
                    strength,
                    experience: 0,
                    selection: ShipSelection::Available,
                },
            );
        }

        let world = &mut state.start();
        prepare_to_carry_out_navy_orders(world);

        assert_eq!(navy_record(world).task_forces().len(), 2);
        let navy = navy_record(world);
        let mut forces = navy.task_forces().rev();
        let (_, escort) = forces.next().expect("escort force");
        let (_, repair) = forces.next().expect("repair force");
        assert_eq!(escort.order, TaskForceOrder::Escort);
        assert_eq!(escort.ship_ids().next(), Some(ShipId::new(1)));
        assert_eq!(repair.order, TaskForceOrder::Repair);
        assert_eq!(repair.ship_ids().next(), Some(ShipId::new(0)));
        assert_eq!(
            navy_record(world).task_force_of_ship(ShipId::new(0)),
            Some(TaskForceId::new(1))
        );
        assert_eq!(
            navy_record(world).task_force_of_ship(ShipId::new(1)),
            Some(TaskForceId::new(2))
        );
    }

    #[test]
    fn transferring_the_first_ship_of_a_mission_does_not_leave_a_sunk_flagship() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let zone = OceanZoneId::new(0);
        let (ship, old) = encounter_force(&mut state, nation, zone, TaskForceOrder::Patrol);
        let (companion, _) = encounter_force(&mut state, nation, zone, TaskForceOrder::Escort);
        let world = &mut state.start();
        join(companion, old, world);
        let new = detach_force(world, ship);
        assert_eq!(navy_record(world).task_force_of_ship(ship), Some(new));
        assert_eq!(navy_record(world)[old].flagship, Some(companion));
        remove_ship_completely(crate::test_support::ship(ship, world), world);
        assert!(navy_record(world).task_force_of_ship(ship).is_none());
        assert_eq!(navy_record(world)[new].flagship, None);
        join(companion, new, world);
        assert_eq!(navy_record(world)[new].flagship, Some(companion));
    }

    #[test]
    fn freeing_a_task_force_does_not_retarget_later_references_or_reuse_its_id() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let (_, removed) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(0),
            TaskForceOrder::Patrol,
        );
        let (survivor_ship, survivor) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(1),
            TaskForceOrder::Patrol,
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionRecord {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(1)),
                    resolved_port_zone: None,
                    selected_ship: Some(survivor_ship),
                    task_force: Some(survivor),
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: [(survivor_ship, false)].into_iter().collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

        let world = &mut state.start();
        free_task_force(force(removed, world), world);

        assert!(
            navy_record(world)
                .task_forces()
                .any(|(id, _)| id == survivor)
        );
        assert_eq!(
            navy_record(world).task_force_of_ship(survivor_ship),
            Some(survivor)
        );
        assert_eq!(
            mission_records(world)[&mission]
                .data
                .navy()
                .expect("navy mission")
                .task_force,
            Some(survivor)
        );

        let ship = world.resource_mut::<ObjectIdAllocator>().ship();
        crate::navy::insert_ship(
            ship,
            frigate(nation, OceanZoneId::new(2), NavalAggression::Balanced),
            world,
        );
        let replacement = detach_force(world, ship);
        assert_ne!(replacement, removed);

        remove_mission(entity(mission, world), world);
        assert!(
            navy_record(world)
                .ships()
                .any(|(id, _)| id == survivor_ship)
        );
        assert_eq!(navy_record(world).task_force_of_ship(survivor_ship), None);
        assert!(
            !navy_record(world)
                .task_forces()
                .any(|(id, _)| id == survivor)
        );
        assert!(
            navy_record(world)
                .task_forces()
                .any(|(id, _)| id == replacement)
        );
    }

    #[test]
    fn naval_encounters_resume_from_the_retained_pair_cursor() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        let [(_, first_attacker), (_, first_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let [(_, second_attacker), (_, second_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(1));

        let world = &mut state.start();
        let first = carry_out_navy_orders(world).expect("first encounter");
        assert_eq!(first.battle.attacker, first_attacker);
        assert_eq!(first.battle.defender, first_defender);
        let second = resume_navy_orders(first, world).expect("second encounter");
        assert_eq!(second.battle.attacker, second_attacker);
        assert_eq!(second.battle.defender, second_defender);
    }

    #[test]
    fn pending_encounter_initializes_the_recovered_headless_navy_battle_once() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.turn.active_nation = attacker;
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        let [
            (attacker_ship, attacker_force),
            (defender_ship, defender_force),
        ] = opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let world = &mut state.start();
        let continuation = carry_out_navy_orders(world).expect("player encounter");
        assert_eq!(continuation.battle.attacker, attacker_force);
        assert_eq!(continuation.battle.defender, defender_force);
        *world.resource_mut::<TurnContinuation>() =
            crate::turn_flow::TurnContinuation::NavalBattle(continuation);

        let mut expected_rng = *world.resource::<RngState>();
        expected_rng.next_crt_rand();
        expected_rng.next_crt_rand();
        let rotation = (expected_rng.next_crt_rand() % 6) as usize;
        ensure_navy_battle(OPTIONS, world);
        let battle = navy_battle(world.resource()).unwrap();
        assert_eq!(
            battle.units().map(|unit| unit.ship).collect::<Vec<_>>(),
            vec![attacker_ship, defender_ship]
        );
        assert_eq!(battle.current_side(), crate::BattleSide::Attacker);
        assert_eq!(battle.stage(), crate::NavyBattleStage::Deploying);
        assert_eq!(
            battle.selected_unit().map(|unit| unit.ship),
            Some(attacker_ship)
        );
        let units: Vec<_> = battle.units().collect();
        assert_eq!(units[0].tile(), None);
        assert_eq!(
            units[1].tile(),
            None,
            "auto-deploy origin 0x29 is row 1 under tile/29, not defender rows 5..=6"
        );
        assert_eq!(battle.battlefield_column_count(), 16);
        assert_eq!(battle.move_cost_rotation_start(), rotation);
        for (offset, cost) in [15, 10, 20, 40, 20, 10].into_iter().enumerate() {
            assert_eq!(
                battle.move_costs_by_direction()[(rotation + offset) % 6],
                cost
            );
        }
        assert_eq!(*world.resource::<RngState>(), expected_rng);
        ensure_navy_battle(OPTIONS, world);
        assert_eq!(
            *world.resource::<RngState>(),
            expected_rng,
            "idempotent initialization consumes no RNG"
        );

        let encoded =
            serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize navy battle");
        let restored: GameSnapshot =
            serde_json::from_slice(&encoded).expect("deserialize navy battle");
        assert_eq!(
            navy_battle(&restored.continuation),
            navy_battle(world.resource())
        );
    }

    #[test]
    fn serialized_naval_resume_survives_task_force_queue_mutation() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let [(_, expected_attacker), (_, expected_defender)] =
            opposing_forces(&mut state, attacker, defender, OceanZoneId::new(1));

        let world = &mut state.start();
        let first = carry_out_navy_orders(world).expect("first encounter");
        let encoded = serde_json::to_string(&first).expect("serialize continuation");
        let first: NavyOrdersContinuation =
            serde_json::from_str(&encoded).expect("deserialize continuation");

        let loose_ship = world.resource_mut::<ObjectIdAllocator>().ship();
        crate::navy::insert_ship(
            loose_ship,
            frigate(attacker, OceanZoneId::new(9), NavalAggression::Balanced),
            world,
        );
        let inserted = detach_force(world, loose_ship);
        assert_eq!(
            navy_record(world).task_forces().last().map(|(id, _)| id),
            Some(inserted)
        );

        let second = resume_navy_orders(first, world).expect("second encounter");
        assert_eq!(second.battle.attacker, expected_attacker);
        assert_eq!(second.battle.defender, expected_defender);
    }

    #[test]
    fn invalid_navy_pass_cannot_deserialize_as_completed_execution() {
        let mut state = game_state();
        let attacker = NationId::new(0);
        let defender = NationId::new(1);
        state.diplomacy.relationships[defender][attacker] = DiplomaticRelationship::War;
        opposing_forces(&mut state, attacker, defender, OceanZoneId::new(0));
        let world = &mut state.start();
        let continuation = carry_out_navy_orders(world).expect("encounter");
        let mut value = serde_json::to_value(continuation).expect("serialize continuation");
        value["pass"] = serde_json::Value::String("invalid".into());
        assert!(serde_json::from_value::<NavyOrdersContinuation>(value).is_err());
    }

    #[test]
    fn sinking_non_contiguous_ships_preserves_survivor_identity() {
        let mut state = game_state();
        let nation = NationId::new(1);
        let (first_ship, force) = encounter_force(
            &mut state,
            nation,
            OceanZoneId::new(0),
            TaskForceOrder::Patrol,
        );
        let mut ships = vec![first_ship];
        let world = &mut state.start();
        for _ in 0..3 {
            let ship = world.resource_mut::<ObjectIdAllocator>().ship();
            crate::navy::insert_ship(
                ship,
                frigate(nation, OceanZoneId::new(0), NavalAggression::Balanced),
                world,
            );
            join(ship, force, world);
            ships.push(ship);
        }
        for &id in &ships {
            let ship = ship(id, world);
            let admiral = world.resource_mut::<ObjectIdAllocator>().admiral();
            crate::navy::hire_admiral(admiral, nation, String::new(), Some(ship), world);
        }
        let mission = world.resource_mut::<ObjectIdAllocator>().mission();
        plan_mission(
            mission,
            MissionRecord {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(0)),
                    resolved_port_zone: None,
                    selected_ship: Some(ships[2]),
                    task_force: Some(force),
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: ships.iter().copied().map(|ship| (ship, false)).collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
            world,
        );
        for id in [ships[1], ships[3]] {
            let ship = ship(id, world);
            world.entity_mut(ship).insert(Strength(0));
        }

        prune_sunk_force_ships(crate::test_support::force(force, world), world);

        assert_eq!(
            navy_record(world)
                .ships()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            vec![ships[0], ships[2]]
        );
        let navy = navy_record(world);
        let survivors = &navy[force];
        assert_eq!(
            survivors.ships().collect::<Vec<_>>(),
            [(ships[2], true), (ships[0], true)]
        );
        assert_eq!(survivors.flagship, Some(ships[2]));
        assert_eq!(
            navy_record(world)
                .admirals()
                .map(|(_, admiral)| admiral.ship)
                .collect::<Vec<_>>(),
            [Some(ships[0]), None, Some(ships[2]), None]
        );
        let missions = mission_records(world);
        let navy = missions[&mission].data.navy().expect("navy mission");
        assert_eq!(navy.selected_ship, Some(ships[2]));
        assert_eq!(
            navy.ships.keys().copied().collect::<Vec<_>>(),
            vec![ships[0], ships[2]]
        );
    }

    #[test]
    fn naval_tier_exhaustion_before_the_first_volley_uses_withdrawal_thresholds() {
        // Retail DoMilitary probes with two frigates. The cautious attacker
        // consumes an extra draw when it tries to evade before the battle.
        use BattleReportSideSlot::{Left, Right};
        use NavalAggression::{Balanced, Cautious};
        for (experience, aggression, winner, rng) in [
            ([0, 100], Balanced, Some(Right), 1_690_128_974),
            ([400, 200], Balanced, Some(Left), 1_690_128_974),
            ([300, 200], Cautious, None, 313_876_441),
        ] {
            let mut state = game_state();
            state.rng.seed_crt(0x1234);
            let active = state.turn.active_nation;
            let enemy = NationId::new(1);
            state.diplomacy.relationships[enemy][active] = DiplomaticRelationship::War;
            let forces = opposing_forces(&mut state, active, enemy, OceanZoneId::new(0));
            state.navy[forces[0].1].aggression = aggression;
            for ((ship, force), experience) in forces.into_iter().zip(experience) {
                state.navy[ship].strength = 100;
                state
                    .navy
                    .insert_admiral(
                        state.object_ids.admiral(),
                        AdmiralRecord {
                            nation: state.navy[force].nation,
                            name: String::new(),
                            experience,
                            ship: Some(ship),
                        },
                    )
                    .unwrap();
            }
            let world = &mut state.start();
            assert_eq!(do_military(world), None);
            assert_eq!(world.resource::<BattleReports>()[0].participant, winner);
            assert_eq!(world.resource::<RngState>().crt_rand.state(), rng);
            for (index, (ship, force)) in forces.into_iter().enumerate() {
                let won = Some([Left, Right][index]) == winner;
                assert_eq!(navy_record(world)[force].defeated, winner.is_some() && !won);
                assert_eq!(navy_record(world)[ship].strength, 100);
                assert_eq!(navy_record(world)[ship].experience, if won { 3 } else { 0 });
                let navy = navy_record(world);
                let admiral = navy
                    .admirals()
                    .find(|(_, admiral)| admiral.ship == Some(ship));
                assert_eq!(
                    admiral.unwrap().1.experience,
                    experience[index] + i16::from(won)
                );
            }
        }
    }

    #[test]
    fn simultaneous_naval_losses_defeat_both_forces_without_a_winner() {
        let mut state = game_state();
        state.rng.seed_crt(0x1234);
        let forces = opposing_forces(
            &mut state,
            NationId::new(0),
            NationId::new(1),
            OceanZoneId::new(0),
        );
        for (ship, force) in forces {
            state.navy[ship].strength = 1;
            state.navy[force].aggression = NavalAggression::Aggressive;
        }
        let world = &mut state.start();
        {
            let [left, right] = forces.map(|(_, id)| force(id, world));
            resolve_strategic_naval_battle(left, right, world)
        };
        let report = &world.resource::<BattleReports>()[0];
        assert_eq!(report.participant, None);
        for ((ship, force), side) in forces.into_iter().zip(report.sides.values()) {
            assert!(!navy_record(world).ships().any(|(id, _)| id == ship));
            assert!(navy_record(world)[force].defeated);
            assert_eq!(side.children[0].stock_or_required, 0);
        }
    }

    #[test]
    fn naval_encounter_between_inactive_nations_resolves_without_a_turn_stop() {
        let mut state = game_state();
        let left = NationId::new(1);
        let right = NationId::new(2);
        state.diplomacy.relationships[right][left] = DiplomaticRelationship::War;
        opposing_forces(&mut state, left, right, OceanZoneId::new(0));
        let rng_before = state.rng;

        let world = &mut state.start();
        assert_eq!(carry_out_navy_orders(world), None);
        assert_ne!(*world.resource::<RngState>(), rng_before);
    }

    #[test]
    fn retail_production_resolves_an_active_nation_naval_encounter_strategically() {
        let mut state = game_state();
        let active = NationId::new(0);
        let enemy = NationId::new(1);
        state.turn.active_nation = active;
        state.diplomacy.relationships[enemy][active] = DiplomaticRelationship::War;
        opposing_forces(&mut state, active, enemy, OceanZoneId::new(0));
        let rng_before = state.rng;

        let world = &mut state.start();
        assert_eq!(do_military(world), None);
        assert_ne!(*world.resource::<RngState>(), rng_before);
        assert!(navy_battle(world.resource()).is_none());
    }

    #[test]
    fn control_sea_give_orders_sails_an_assigned_frigate_one_descriptor_hop() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.ocean.zones = vec![
            ZoneKind::Zone(zone(vec![OceanZoneId::new(1)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(0), OceanZoneId::new(2)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(1), OceanZoneId::new(3)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(2), OceanZoneId::new(4)])),
            ZoneKind::Zone(zone(vec![OceanZoneId::new(3)])),
        ];
        state.navy.insert_ship(
            ShipId::new(0),
            frigate(nation, OceanZoneId::new(0), NavalAggression::Cautious),
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionRecord {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(4)),
                    resolved_port_zone: None,
                    selected_ship: None,
                    task_force: None,
                    state: NavyMissionSelection::ExecuteAtTarget,
                    required_equipage_bits: [0; 4],
                    ships: [(ShipId::new(0), false)].into_iter().collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );
        let world = &mut state.start();
        give_navy_mission_orders(entity(mission, world), world);
        let force = navy_record(world)
            .task_force_of_ship(ShipId::new(0))
            .expect("assigned ship has a task force");
        assert_eq!(navy_record(world)[force].order, TaskForceOrder::Sail);
        let _ = carry_out_navy_orders(world);
        assert_eq!(
            navy_record(world)[ShipId::new(0)].location,
            OceanZoneId::new(3)
        );
        assert!(
            navy_record(world).task_forces().len() == 0,
            "sail orders are stragglers after CarryOutOrders"
        );

        give_navy_mission_orders(entity(mission, world), world);
        let _ = carry_out_navy_orders(world);
        assert_eq!(
            navy_record(world)[ShipId::new(0)].location,
            OceanZoneId::new(4)
        );
        give_navy_mission_orders(entity(mission, world), world);
        let patrol = mission_records(world)[&mission]
            .data
            .navy()
            .unwrap()
            .task_force
            .unwrap();
        let forces: Vec<_> = navy_record(world)
            .task_forces()
            .filter_map(|(id, force)| force.ship_selected(ShipId::new(0)).is_some().then_some(id))
            .collect();
        assert_eq!(
            forces,
            [patrol],
            "the mission took the ship from its sail force"
        );
    }
}
