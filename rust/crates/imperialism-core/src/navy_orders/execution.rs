pub(crate) mod interception;

use super::*;
use crate::combat_moves::nation_pair_war_stamp_out_of_date;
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
use bevy_ecs::prelude::{Query, Res, ResMut, World};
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

pub(crate) fn give_navy_mission_orders(mission: MissionId, world: &mut World) {
    let Some((nation, control_sea, selection, target, mut destination, ships)) =
        world.access(|mut missions: MissionsMut| {
            let mut entry = missions.mission_mut(mission);
            let control_sea = matches!(*entry.data, MissionData::ControlSeaZone(_));
            let navy = entry.data.navy_mut()?;
            for selected in navy.ships.values_mut() {
                *selected = false;
            }
            Some((
                entry.nation.0,
                control_sea,
                navy.state,
                navy.target_zone,
                navy.destination(),
                navy.ships.keys().copied().collect::<Vec<_>>(),
            ))
        })
    else {
        return;
    };
    world.access(
        |map: Res<MapMgr>,
         ocean: Res<Ocean>,
         diplomacy: Res<DiplomacyState>,
         navy_state: Navy,
         mut missions: MissionsMut| {
            if selection == NavyMissionSelection::AssembleAtPort
                && destination.is_none()
                && let Some(target) = target
            {
                destination = if control_sea {
                    control_sea_port_zone(target, nation, &map, &ocean, &diplomacy, &navy_state)
                } else {
                    safest_nearby_zone(target, nation, &map, &ocean, &diplomacy, &navy_state)
                };
                missions
                    .mission_mut(mission)
                    .data
                    .navy_mut()
                    .expect("navy mission")
                    .resolved_port_zone = destination;
            }
        },
    );
    let Some(destination) = destination else {
        return;
    };
    if ships.is_empty() {
        return;
    }
    consolidate_mission_ships_to(&ships, destination, world);
    let Some(force) = combine_force_at(mission, nation, &ships, destination, world) else {
        return;
    };
    world.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         mut navy_state: NavyMut,
         missions: Missions,
         mut pending: ResMut<PendingWorkState>| match selection {
            NavyMissionSelection::ExecuteAtTarget => give_navy_action_orders(
                force,
                mission,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut navy_state,
                &missions,
                &mut pending,
            ),
            NavyMissionSelection::EvadeAtTarget => {
                *navy_state.task_force_mut(force).order = TaskForceOrder::Evade;
            }
            NavyMissionSelection::AssembleAtPort => {
                let mut force = navy_state.task_force_mut(force);
                *force.aggression = NavalAggression::Cautious;
                *force.order = TaskForceOrder::Patrol;
            }
        },
    )
}

/// `TControlSeaZoneMission::RefreshMissionPortZoneContextForNation` reuses the
/// nation's first port when its cached primary context is this target.
fn control_sea_port_zone(
    target: OceanZoneId,
    nation: NationId,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    navy: &Navy,
) -> Option<OceanZoneId> {
    let home = first_port_zone_for_nation(nation, map, ocean)?;
    if base_zone(home, ocean).primary_neighbors.first().copied() == Some(target) {
        Some(home)
    } else {
        safest_nearby_zone(target, nation, map, ocean, diplomacy, navy)
    }
}

pub(crate) fn assign_unassigned_ships_to_navy_missions(
    nation: NationId,
    navy_state: &Navy,
    missions: &mut MissionsMut,
) {
    let assigned: std::collections::HashSet<_> = missions
        .iter()
        .filter_map(|mission| mission.data.navy())
        .flat_map(|navy| navy.ships.keys().copied())
        .collect();
    // Assigning a ship never changes which mission is first in the queue.
    if let Some(mut mission) = missions.iter_mut().find(|mission| {
        mission.nation.0 == nation && !mission.held.0 && mission.data.navy().is_some()
    }) && let Some(navy) = mission.data.navy_mut()
    {
        for (id, ship) in navy_state.ships() {
            if ship.nation == nation && !assigned.contains(&id) {
                navy.ships.insert(id, false);
            }
        }
    }
}

/// Retail `TNavyMgr::ClearAllTransientOrders`: `RemoveStragglers` then clear
/// selection bit 1. Sail/repair and empty task forces are freed; patrol and
/// blockade forces remain.
pub(crate) fn clear_all_transient_navy_orders(world: &mut World) {
    let mut remove = Vec::new();
    world.access(
        |turn: Res<TurnState>,
         provinces: Provinces,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         navy: Navy| {
            for (id, force) in navy.task_forces() {
                if task_force_is_straggler(force, &turn, &provinces, &diplomacy, &nations) {
                    remove.push(id);
                }
            }
        },
    );
    for force in remove {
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

fn task_force_is_straggler(
    force: TaskForce<'_>,
    turn: &TurnState,
    provinces: &Provinces,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    if force.is_empty() {
        return true;
    }
    match force.order {
        TaskForceOrder::None
        | TaskForceOrder::Sail
        | TaskForceOrder::Transit
        | TaskForceOrder::Escort
        | TaskForceOrder::Repair => true,
        TaskForceOrder::Marines => match force.target {
            TaskForceTarget::Province(province) => {
                let owner = provinces.province(province).owner;
                !nation_pair_war_stamp_out_of_date(force.nation, owner, turn, diplomacy, nations)
            }
            _ => false,
        },
        _ => false,
    }
}

pub(crate) fn prepare_to_carry_out_navy_orders(world: &mut World) {
    world.access(|mut provinces: ProvincesMut| {
        for province in ProvinceId::all() {
            let explored = provinces
                .province(province)
                .explored_by_majors
                .iter()
                .any(|flag| *flag);
            if explored {
                provinces.province_mut(province).explored_by_majors.0 = MajorNationTable::default();
            }
        }
    });
    make_sure_all_ships_have_orders(world);
    world.access(|mut navy: NavyMut| navy.clear_defeats());
}

/// Semantic `MakeSureAllShipsHaveOrders` normalization. Task forces are the
/// authoritative navy-order records in core, so the retail rebuild becomes
/// a rebuild of only ships which are not already in the committed queue.
fn make_sure_all_ships_have_orders(world: &mut World) {
    let idle = world.access(|navy: Navy| {
        navy.task_forces()
            .filter_map(|(id, force)| (force.order == TaskForceOrder::None).then_some(id))
            .collect::<Vec<_>>()
    });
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
            let (damaged, ready): (Vec<_>, Vec<_>) = world.access(|navy: Navy| {
                loose_ships_at(zone, nation.nation(), &navy).partition(|&id| {
                    let ship = navy.ship(id);
                    in_port && i32::from(ship.strength) < NAVY_DESCRIPTORS[ship.ship_type].stock_cap
                })
            });
            if in_port {
                commit_rebuilt_force(damaged, TaskForceOrder::Repair, world);
                commit_rebuilt_force(ready, TaskForceOrder::Escort, world);
            } else {
                commit_rebuilt_force(ready, TaskForceOrder::Transit, world);
            }
        }
    }
}

fn commit_rebuilt_force(ships: Vec<ShipId>, order: TaskForceOrder, world: &mut World) {
    if let Some(force) = add_loose_ships(None, ships, world) {
        world.access(|mut navy: NavyMut| *navy.task_force_mut(force).order = order);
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
    let forces = world.access(|navy: Navy| navy.task_force_ids());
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
            world.access(|mut provinces: ProvincesMut, mut navy: NavyMut| {
                execute_navy_order_pass(pass, &mut provinces, &mut navy)
            });
        } else {
            while outer < forces.len() {
                while inner < forces.len() {
                    let outer_force = forces[outer];
                    let inner_force = forces[inner];
                    inner += 1;
                    if world.access(|navy: Navy| {
                        navy.find_task_force(outer_force)
                            .is_none_or(|force| force.defeated)
                            || !navy_outer_matches(pass, outer_force, &navy)
                    }) {
                        continue;
                    }
                    if world.access(
                        |turn: Res<TurnState>,
                         diplomacy: Res<DiplomacyState>,
                         nations: Res<Nations>,
                         navy: Navy| {
                            !navy_pair_matches(
                                pass,
                                outer_force,
                                inner_force,
                                &turn,
                                &diplomacy,
                                &nations,
                                &navy,
                            )
                        },
                    ) {
                        continue;
                    }
                    let proceed = world.access(|mut rng: ResMut<RngState>, navy: Navy| {
                        if pass == NavyPass::SailAgainstMarines {
                            navy_inline_spot(outer_force, inner_force, &navy)
                        } else {
                            navy_try_to_spot(outer_force, inner_force, &mut rng, &navy)
                        }
                    });
                    if world.access(|mut rng: ResMut<RngState>, mut navy: NavyMut| {
                        proceed
                            && navy_resolve_encounter(outer_force, inner_force, &mut rng, &mut navy)
                    }) {
                        let active = world.resource::<TurnState>().active_nation;
                        let player_involved = world.access(|navy: Navy| {
                            navy.find_task_force(outer_force)
                                .is_some_and(|force| force.nation == active)
                                || navy
                                    .find_task_force(inner_force)
                                    .is_some_and(|f| f.nation == active)
                        });
                        if allow_tactical_battles && player_involved {
                            return Some(NavyOrdersContinuation {
                                pass,
                                forces,
                                outer,
                                inner,
                                battle: PendingNavalBattle {
                                    attacker: outer_force,
                                    defender: inner_force,
                                },
                                navy_battle: None,
                            });
                        }
                        resolve_strategic_naval_battle(outer_force, inner_force, world);
                    }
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
        forces = world.access(|navy: Navy| navy.task_force_ids());
        outer = 0;
        inner = 0;
    }
}

fn execute_navy_order_pass(pass: NavyPass, provinces: &mut ProvincesMut, navy: &mut NavyMut) {
    for id in navy.as_readonly().task_force_ids() {
        let navy_state = navy.as_readonly();
        let force = navy_state.task_force(id);
        if force.defeated {
            continue;
        }
        let selected = match pass {
            NavyPass::Sail => force.order == TaskForceOrder::Sail,
            NavyPass::MarinesAndRepair => {
                matches!(
                    force.order,
                    TaskForceOrder::Marines | TaskForceOrder::Repair
                )
            }
            _ => false,
        };
        if !selected {
            continue;
        }
        match force.order {
            TaskForceOrder::Sail => {
                if let TaskForceTarget::Zone(zone) = force.target {
                    for ship in force.ship_ids().collect::<Vec<_>>() {
                        navy.ship_mut(ship).zone.0 = zone;
                    }
                }
            }
            TaskForceOrder::Marines => {
                if let TaskForceTarget::Province(province) = force.target
                    && let Some(major) = MajorNationId::from_nation(force.nation)
                {
                    provinces.province_mut(province).explored_by_majors.0[major] = true;
                }
                navy.task_force_mut(id).defeated.0 = true;
            }
            TaskForceOrder::Repair => {
                for ship in force.ship_ids().collect::<Vec<_>>() {
                    let mut ship = navy.ship_mut(ship);
                    let cap = ship_stock_cap(*ship.ship_type);
                    ship.strength.0 = (ship.strength.0 + cap / 4).min(cap);
                }
                navy.task_force_mut(id).defeated.0 = true;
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
         provinces: Provinces,
         ocean: Res<Ocean>,
         navy: Navy| { update_naval_occupants(&turn, &mut map, &provinces, &ocean, &navy) },
    );
}

/// `TZone::OccupyBy` handles a newly created ship before the next fleet rebuild.
pub(crate) fn occupy_new_ship_zone(
    id: ShipId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    navy: &Navy,
) {
    let ship = navy.ship(id);
    let (zone, nation) = (ship.location, ship.nation);
    let player = turn.active_nation;
    refresh_zone_focus(zone, player, map, ocean, navy);
    let Some(area) = ocean.zones.get(usize::from(zone.get())) else {
        return;
    };
    let Some(center) = area.zone().target_tile else {
        return;
    };
    let mut occupants = 0u32;
    for (other, ship) in navy.ships() {
        if other != id && ship.location == zone {
            occupants |= 1 << ship.nation.get();
        }
    }
    if occupants & (1 << nation.get()) != 0 {
        return;
    }
    if nation == player {
        mark_foreign_fleets(center, occupants, turn, map);
    } else if player_sees_zone(zone, occupants, turn, provinces, ocean) {
        // The arrival path uses the player's slot, even for an incoming foreign fleet.
        place_fleet_marker(center, player.get(), map);
    }
}

fn player_sees_zone(
    zone: OceanZoneId,
    occupants: u32,
    turn: &TurnState,
    provinces: &Provinces,
    ocean: &Ocean,
) -> bool {
    let player = turn.active_nation;
    occupants & (1 << player.get()) != 0
        || base_zone(zone, ocean)
            .secondary_neighbors
            .iter()
            .any(|&province| provinces.province(province).owner == Some(player))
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
    provinces: &Provinces,
    ocean: &Ocean,
    navy: &Navy,
) {
    let player = turn.active_nation;
    let mut occupants = vec![0_u32; ocean.zones.len()];
    for (_, ship) in navy.ships() {
        if let Some(mask) = occupants.get_mut(usize::from(ship.location.get())) {
            *mask |= 1 << ship.nation.get();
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
        if player_sees_zone(zone, mask, turn, provinces, ocean) {
            refresh_zone_focus(zone, player, map, ocean, navy);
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

fn navy_outer_matches(pass: NavyPass, force: TaskForceId, navy: &Navy) -> bool {
    let Some(entry) = navy.find_task_force(force) else {
        return false;
    };
    match pass {
        NavyPass::PatrolAgainstBlockade | NavyPass::SharedZone => matches!(
            entry.order,
            TaskForceOrder::Patrol | TaskForceOrder::Transit
        ),
        NavyPass::BlockadeAgainstSail => entry.order == TaskForceOrder::Blockade,
        NavyPass::SailAgainstMarines => entry.order == TaskForceOrder::Sail,
        _ => false,
    }
}

fn navy_pair_matches(
    pass: NavyPass,
    outer: TaskForceId,
    inner: TaskForceId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy: &Navy,
) -> bool {
    let (Some(entry), Some(other)) = (navy.find_task_force(outer), navy.find_task_force(inner))
    else {
        return false;
    };
    if !nation_pair_war_stamp_out_of_date(
        other.nation,
        Some(entry.nation),
        turn,
        diplomacy,
        nations,
    ) {
        return false;
    }
    match pass {
        NavyPass::PatrolAgainstBlockade => {
            other.location == entry.location && other.order == TaskForceOrder::Blockade
        }
        NavyPass::BlockadeAgainstSail => {
            other.order == TaskForceOrder::Sail
                && (other.location
                    == match entry.target {
                        TaskForceTarget::Zone(zone) => zone,
                        _ => entry.location,
                    }
                    || other.target == entry.target)
        }
        NavyPass::SharedZone => {
            other.location == entry.location && other.order != TaskForceOrder::Blockade
        }
        NavyPass::SailAgainstMarines => {
            other.location == entry.location && other.order == TaskForceOrder::Marines
        }
        _ => false,
    }
}

fn navy_try_to_spot(
    outer: TaskForceId,
    inner: TaskForceId,
    rng: &mut RngState,
    navy: &Navy,
) -> bool {
    let (Some(outer_force), Some(inner_force)) =
        (navy.find_task_force(outer), navy.find_task_force(inner))
    else {
        return false;
    };
    if outer_force.is_empty() || inner_force.is_empty() {
        return false;
    }
    if outer_force.order == TaskForceOrder::Blockade
        || matches!(
            inner_force.order,
            TaskForceOrder::Blockade | TaskForceOrder::Marines
        )
    {
        return true;
    }
    let threshold = task_force_deci_speed(outer, navy) - task_force_deci_speed(inner, navy)
        + 50
        + (outer_force.ships().len() + inner_force.ships().len()).saturating_sub(10) as i32;
    rng.next_crt_rand() % 100 < threshold
}

fn navy_inline_spot(outer: TaskForceId, inner: TaskForceId, navy: &Navy) -> bool {
    let (Some(outer), Some(inner)) = (navy.find_task_force(outer), navy.find_task_force(inner))
    else {
        return false;
    };
    if outer.is_empty() || inner.is_empty() {
        return false;
    }
    // Pass E always pairs against order 5, which retail force-attempts.
    true
}

fn task_force_deci_speed(force: TaskForceId, navy: &Navy) -> i32 {
    let mut sum = 0;
    let mut count = 0;
    let Some(force) = navy.find_task_force(force) else {
        return 0;
    };
    for ship in force.selected_ships() {
        sum += descriptor_weight(
            navy.find_ship(ship)
                .expect("task-force ship exists")
                .ship_type,
        );
        count += 1;
    }
    if count == 0 { 0 } else { sum * 10 / count }
}

fn task_force_battle_strength(force: TaskForceId, navy: &Navy) -> i32 {
    navy.find_task_force(force)
        .expect("battle task force exists")
        .ship_ids()
        .map(|child| {
            let ship = navy.find_ship(child).expect("task-force ship exists");
            let descriptor = NAVY_DESCRIPTORS[ship.ship_type];
            let quality = i32::from(ship.experience / 100);
            let priority = (quality + descriptor.navy_priority_weight * 10 + 5) / 10;
            let resolve = (quality + descriptor.resolve_weight * 10 + 5) / 10;
            ((priority + descriptor.calculate_weight) * 100 + resolve + i32::from(ship.strength))
                / descriptor.task_force_weight
        })
        .sum()
}

fn navy_resolve_encounter(
    outer: TaskForceId,
    inner: TaskForceId,
    rng: &mut RngState,
    navy: &mut NavyMut,
) -> bool {
    let navy_state = navy.as_readonly();
    let (Some(outer_force), Some(inner_force)) = (
        navy_state.find_task_force(outer),
        navy_state.find_task_force(inner),
    ) else {
        return false;
    };
    let weight = NavalAggressionTable::from_array([200, 100, 50]);
    let this = task_force_battle_strength(outer, &navy_state) as i16 as i32;
    let other = task_force_battle_strength(inner, &navy_state) as i16 as i32;
    if this * 100 < weight[outer_force.aggression] * other {
        if other * 100 < weight[inner_force.aggression] * this || inner_force.defeated {
            return false;
        }
        let worst = slowest_selected_speed(outer_force, &navy_state).unwrap_or(0);
        if rng.next_crt_rand() % 100 < (worst + 5) * 10 - task_force_deci_speed(inner, &navy_state)
        {
            navy.task_force_mut(outer).defeated.0 = true;
            return false;
        }
        return true;
    }
    if other * 100 < weight[inner_force.aggression] * this {
        let worst = slowest_selected_speed(inner_force, &navy_state).unwrap_or(0);
        if rng.next_crt_rand() % 100 < (worst + 5) * 10 - task_force_deci_speed(outer, &navy_state)
        {
            navy.task_force_mut(inner).defeated.0 = true;
            return false;
        }
    }
    true
}

/// Retail `TNavyMgr::ResolveStrategicBattle` resolves AI and unattended player battles.
fn resolve_strategic_naval_battle(left_id: TaskForceId, right_id: TaskForceId, world: &mut World) {
    // Capture orders before the battle loop mutates either force.
    let Some((
        left_report_ships,
        right_report_ships,
        left_aggression,
        right_aggression,
        mut report,
    )) = world.access(|navy: Navy| {
        let left = navy.find_task_force(left_id)?;
        let right = navy.find_task_force(right_id)?;
        let left_ships = left.ship_ids().collect::<Vec<_>>();
        let right_ships = right.ship_ids().collect::<Vec<_>>();
        let report = BattleReport {
            participant: None,
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::SeaBattle(left.location),
            sides: BattleReportSideTable::from_array([
                naval_report_side(left.nation, &left_ships, left.order, &navy),
                naval_report_side(right.nation, &right_ships, right.order, &navy),
            ]),
        };
        Some((
            left_ships,
            right_ships,
            left.aggression,
            right.aggression,
            report,
        ))
    })
    else {
        return;
    };
    let left_start = left_report_ships.len();
    let right_start = right_report_ships.len();
    let max_tier = world.access(|navy: Navy| {
        left_report_ships
            .iter()
            .chain(&right_report_ships)
            .map(|&ship| NAVY_DESCRIPTORS[navy.ship(ship).ship_type].priority_tier)
            .max()
            .unwrap_or(1)
            .max(1)
    });
    let thresholds = NavalAggressionTable::from_array([1.1_f32, 0.95, 0.8]);
    let left_threshold = thresholds[left_aggression];
    let right_threshold = thresholds[right_aggression];
    let mut tier = max_tier;
    let (left_lost, right_lost) = loop {
        let left_bucket =
            world.access(|navy: Navy| task_force_admiral_experience_bucket(left_id, &navy));
        let right_bucket =
            world.access(|navy: Navy| task_force_admiral_experience_bucket(right_id, &navy));
        let (left_best_tier, left_ratio) = world.access(|navy: Navy| {
            best_naval_tier_ratio(
                left_id,
                right_id,
                max_tier,
                left_bucket,
                right_bucket,
                &navy,
            )
        });
        let (right_best_tier, right_ratio) = world.access(|navy: Navy| {
            best_naval_tier_ratio(
                right_id,
                left_id,
                max_tier,
                right_bucket,
                left_bucket,
                &navy,
            )
        });
        let left_withdraws = left_ratio < left_threshold;
        let right_withdraws = right_ratio < right_threshold;
        let left_adjust = tier_adjust(left_best_tier, tier, left_withdraws);
        let right_adjust = tier_adjust(right_best_tier, tier, right_withdraws);
        let left_weight = world.access(|navy: Navy| {
            (left_bucket + 10) * task_force_active_average_weight_x10(left_id, &navy)
        });
        let right_weight = world.access(|navy: Navy| {
            (right_bucket + 10) * task_force_active_average_weight_x10(right_id, &navy)
        });
        let total = left_weight + right_weight;
        world.access(|mut rng: ResMut<RngState>| {
            if rng.next_crt_rand() % total < left_weight {
                tier += left_adjust;
            }
            if rng.next_crt_rand() % total < right_weight {
                tier += right_adjust;
            }
        });
        tier = tier.max(1);
        if tier > max_tier {
            // Retail's DoMilitary caller enters the first round with both
            // elimination flags clear. With both fleets afloat, only the
            // withdrawal thresholds decide the report (0x55b136).
            break (left_withdraws, right_withdraws);
        }

        let left_eligible =
            world.access(|navy: Navy| task_force_count_at_or_above_tier(left_id, tier, &navy));
        let right_eligible =
            world.access(|navy: Navy| task_force_count_at_or_above_tier(right_id, tier, &navy));
        let [left_count, right_count] = world
            .access(|navy: Navy| [left_id, right_id].map(|id| navy.task_force(id).ships().len()));
        // Both volleys use the opposing firepower at the chosen tier before losses.
        let left_power =
            world.access(|navy: Navy| task_force_firepower(left_id, tier, left_bucket, &navy));
        let right_power =
            world.access(|navy: Navy| task_force_firepower(right_id, tier, right_bucket, &navy));
        world.access(|mut rng: ResMut<RngState>, mut navy: NavyMut| {
            apply_naval_attrition(
                left_id,
                right_power,
                right_eligible.min(left_count),
                &mut rng,
                &mut navy,
            );
            apply_naval_attrition(
                right_id,
                left_power,
                left_eligible.min(right_count),
                &mut rng,
                &mut navy,
            );
        });
        let [left_empty, right_empty] = [left_id, right_id].map(|id| {
            prune_sunk_force_ships(id, world);
            // Empty forces are defeated even when both sink in a draw.
            world.access(|mut navy: NavyMut| {
                let empty = navy.as_readonly().task_force(id).is_empty();
                navy.task_force_mut(id).defeated.0 |= empty;
                empty
            })
        });
        if left_empty || right_empty {
            break (left_empty, right_empty);
        }
    };

    report.participant = match (left_lost, right_lost) {
        (true, false) => Some(BattleReportSideSlot::Right),
        (false, true) => Some(BattleReportSideSlot::Left),
        _ => None,
    };
    world.access(
        |mut navy: NavyMut, mut battle_reports: ResMut<BattleReports>| {
            if let Some(winning_side) = report.participant {
                let (loser, winner, loser_start) = if winning_side == BattleReportSideSlot::Right {
                    (left_id, right_id, left_start)
                } else {
                    (right_id, left_id, right_start)
                };
                let remaining = navy.as_readonly().task_force(loser).ships().len();
                let bump = ((loser_start - remaining) * 5 + remaining) as i16;
                navy.award_experience(winner, i32::from(bump));
                navy.task_force_mut(loser).defeated.0 = true;
            }
            refresh_naval_report_side(
                &mut report.sides[BattleReportSideSlot::Left],
                left_id,
                &left_report_ships,
                &navy.as_readonly(),
            );
            refresh_naval_report_side(
                &mut report.sides[BattleReportSideSlot::Right],
                right_id,
                &right_report_ships,
                &navy.as_readonly(),
            );
            battle_reports.push(report);
        },
    );
}

fn naval_report_side(
    nation: NationId,
    ships: &[ShipId],
    order: TaskForceOrder,
    navy: &Navy,
) -> BattleReportSide {
    BattleReportSide {
        nation,
        children: ships
            .iter()
            .map(|&ship_id| {
                let ship = navy.find_ship(ship_id).expect("battle-report ship exists");
                BattleReportUnit {
                    kind: BattleReportUnitKind::Ship(ship.ship_type),
                    stock_or_required: ship.strength,
                    name: ship.name.to_owned(),
                    strength_bucket: ship.experience / 100,
                    detail_identity: BATTLE_REPORT_NAVY_IDENTITY,
                }
            })
            .collect(),
        task_force_order: Some(order),
        caption: None,
    }
}

fn refresh_naval_report_side(
    side: &mut BattleReportSide,
    force: TaskForceId,
    ships: &[ShipId],
    navy: &Navy,
) {
    for (row, &ship_id) in side.children.iter_mut().zip(ships) {
        let still_present = navy
            .find_task_force(force)
            .is_some_and(|force| force.ship_selected(ship_id).is_some());
        if still_present {
            let ship = navy
                .find_ship(ship_id)
                .expect("surviving battle-report ship exists");
            row.stock_or_required = ship.strength;
            row.strength_bucket = ship.experience / 100;
        } else {
            row.stock_or_required = 0;
        }
        row.detail_identity = BATTLE_REPORT_NAVY_IDENTITY;
    }
}

fn task_force_admiral_experience_bucket(force: TaskForceId, navy: &Navy) -> i32 {
    navy.find_task_force(force)
        .expect("battle task force exists")
        .flagship
        .and_then(|flagship| navy.admiral_assigned_to(flagship))
        .map_or(0, |admiral| i32::from(admiral.experience / 100))
}

fn task_force_firepower(force: TaskForceId, tier: i32, admiral_bucket: i32, navy: &Navy) -> f32 {
    let power = navy
        .find_task_force(force)
        .expect("battle task force exists")
        .ship_ids()
        .filter_map(|child| {
            let ship = navy.find_ship(child).expect("task-force ship exists");
            let descriptor = NAVY_DESCRIPTORS[ship.ship_type];
            (descriptor.priority_tier >= tier).then_some(
                (i32::from(ship.experience / 100) + descriptor.resolve_weight * 10 + 5) / 10,
            )
        })
        .sum::<i32>();
    power as f32 * (1.0 + admiral_bucket as f32 * 0.1)
}

fn best_naval_tier_ratio(
    force: TaskForceId,
    other: TaskForceId,
    max_tier: i32,
    bucket: i32,
    other_bucket: i32,
    navy: &Navy,
) -> (i32, f32) {
    let mut best_tier = 0;
    let mut best_ratio = 0.0_f32;
    for tier in 1..=max_tier {
        let power = task_force_firepower(force, tier, bucket, navy);
        let other_power = task_force_firepower(other, tier, other_bucket, navy);
        let ratio = power / other_power;
        if ratio > best_ratio {
            best_tier = tier;
            best_ratio = ratio;
        }
    }
    (best_tier, best_ratio)
}

fn task_force_active_average_weight_x10(force: TaskForceId, navy: &Navy) -> i32 {
    let (sum, count) = navy
        .find_task_force(force)
        .expect("battle task force exists")
        .selected_ships()
        .fold((0, 0), |(sum, count), child| {
            (
                sum + descriptor_weight(
                    navy.find_ship(child)
                        .expect("task-force ship exists")
                        .ship_type,
                ),
                count + 1,
            )
        });
    if count == 0 { 0 } else { sum * 10 / count }
}

fn task_force_count_at_or_above_tier(force: TaskForceId, tier: i32, navy: &Navy) -> usize {
    navy.find_task_force(force)
        .expect("battle task force exists")
        .ship_ids()
        .filter(|&child| {
            NAVY_DESCRIPTORS[navy
                .find_ship(child)
                .expect("task-force ship exists")
                .ship_type]
                .priority_tier
                >= tier
        })
        .count()
}

fn apply_naval_attrition(
    force: TaskForceId,
    incoming_power: f32,
    target: usize,
    rng: &mut RngState,
    navy: &mut NavyMut,
) {
    if target == 0 {
        return;
    }
    let ships = navy
        .as_readonly()
        .task_force(force)
        .ship_ids()
        .collect::<Vec<_>>();
    let current_count = ships.len();
    let power_per_ship = incoming_power / target as f32;
    let mut selected = 0;
    while selected < target {
        for &child in &ships {
            if selected == target {
                break;
            }
            if current_count == target
                || rng.next_crt_rand() % (current_count as i32) < target as i32
            {
                selected += 1;
                let roll = rng.next_crt_rand() % 100 + rng.next_crt_rand() % 100 + 100;
                let mut ship = navy.ship_mut(child);
                let armor = NAVY_DESCRIPTORS[*ship.ship_type].task_force_weight;
                let damage = (0.5
                    + f64::from(armor)
                        * (f64::from(roll) * 0.005)
                        * f64::from(power_per_ship)
                        * 0.01) as i16;
                ship.strength.0 -= damage;
            }
        }
    }
}

pub(super) fn prune_sunk_force_ships(force: TaskForceId, world: &mut World) {
    let sunk = world.access(|navy: Navy| {
        navy.find_task_force(force)
            .expect("battle task force exists")
            .ship_ids()
            .filter(|&child| navy.find_ship(child).is_some_and(|ship| ship.strength < 1))
            .collect::<Vec<_>>()
    });
    for ship in sunk {
        remove_ship_completely(ship, world);
    }
    world.access(|mut navy: NavyMut| navy.elect_flagship(force));
}

fn remove_ship_completely(ship: ShipId, world: &mut World) {
    crate::navy::remove_ship(ship, world);
    world.access(|mut missions: MissionsMut| {
        for mut mission in missions.iter_mut() {
            remove_mission_ship_id(&mut mission.data, ship);
        }
    });
}

pub(crate) fn retire_ship_and_reassign_admiral(ship: ShipId, world: &mut World) {
    let admiral =
        world.access(|navy: Navy| navy.admiral_assigned_to(ship).map(|admiral| admiral.id));
    remove_ship_completely(ship, world);
    if let Some(admiral) = admiral {
        crate::navy::reassign_admiral(admiral, world);
    }
}

fn consolidate_mission_ships_to(ships: &[ShipId], destination: OceanZoneId, world: &mut World) {
    let mut pending = ships.to_vec();
    while let Some(ship) = pending.pop() {
        let Some(location) =
            world.access(|navy: Navy| navy.find_ship(ship).map(|ship| ship.location))
        else {
            continue;
        };
        let force = demand_exclusive_task_force(ship, world);
        let mut companions = Vec::new();
        world.access(|navy: Navy| {
            pending.retain(|other| {
                let same = navy
                    .find_ship(*other)
                    .is_some_and(|state| state.location == location);
                if same {
                    companions.push(*other);
                    false
                } else {
                    true
                }
            });
        });
        for companion in companions {
            crate::navy::assign_ship(companion, force, world);
        }
        order_sail_towards(force, destination, world);
    }
}

fn combine_force_at(
    mission: MissionId,
    nation: NationId,
    ships: &[ShipId],
    location: OceanZoneId,
    world: &mut World,
) -> Option<TaskForceId> {
    let assigned_force = |missions: Missions| {
        let navy = missions.mission(mission).data.navy()?;
        navy.task_force
    };
    if let Some(existing) = world.access(assigned_force)
        && world.access(|navy_state: Navy| {
            navy_state
                .find_task_force(existing)
                .is_some_and(|force| force.location != location)
        })
    {
        free_task_force(existing, world);
    }
    let mut force = world.access(assigned_force);
    for &ship in ships {
        if world.access(|navy_state: Navy| {
            !navy_state
                .find_ship(ship)
                .is_some_and(|state| state.location == location)
        }) {
            continue;
        }
        if force.is_none() {
            force = Some(create_task_force(location, nation, ship, world));
        } else if let Some(force) = force {
            crate::navy::assign_ship(ship, force, world);
        }
    }
    world.access(|mut missions: MissionsMut| {
        if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
            navy.task_force = force;
        }
    });
    force
}

fn give_navy_action_orders(
    force: TaskForceId,
    mission: MissionId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    navy: &mut NavyMut,
    missions: &Missions,
    pending: &mut PendingWorkState,
) {
    let mission = missions.mission(mission);
    let nation = mission.nation;
    match &mission.data {
        MissionData::ControlSeaZone(_) => {
            *navy.task_force_mut(force).aggression = NavalAggression::Balanced;
            let blockade = control_sea_blockade_port(
                nation,
                navy.as_readonly().task_force(force).location,
                turn,
                map,
                ocean,
                diplomacy,
                &navy.as_readonly(),
            );
            let mut force = navy.task_force_mut(force);
            if let Some(port) = blockade {
                *force.order = TaskForceOrder::Blockade;
                *force.target = TaskForceTarget::Zone(port);
            } else {
                *force.order = TaskForceOrder::Patrol;
            }
        }
        MissionData::BlockadePort { port_zone, .. } => {
            let mut force = navy.task_force_mut(force);
            *force.order = TaskForceOrder::Blockade;
            *force.target = TaskForceTarget::Zone(*port_zone);
        }
        MissionData::Invade { attack, .. } => {
            let target_province = attack.target_province;
            let Some(owner) = provinces.province(target_province).owner else {
                return;
            };
            if war_stamp_stale(nation, owner, turn, diplomacy) {
                let mut force = navy.task_force_mut(force);
                *force.order = TaskForceOrder::Marines;
                *force.target = TaskForceTarget::Province(target_province);
                return;
            }
            if at_war(nation, owner, diplomacy) {
                return;
            }
            if let Some(major) = MajorNationId::from_nation(nation)
                && nations.majors[&major].economy.diplomacy_policy_by_nation[owner]
                    != Some(DiplomacyPolicy::DeclareWar)
            {
                post_policy(
                    major,
                    owner,
                    DiplomacyPolicy::DeclareWar,
                    turn,
                    map,
                    provinces,
                    ocean,
                    rng,
                    diplomacy,
                    nations,
                    military_units,
                    civilian_units,
                    pending,
                );
            }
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
    navy: &Navy,
) -> Option<OceanZoneId> {
    let mut present_mask = 0_u8;
    for (_, ship) in navy.ships() {
        if ship.location == location
            && let Some(major) = MajorNationId::from_nation(ship.nation)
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

fn order_sail_towards(force: TaskForceId, destination: OceanZoneId, world: &mut World) {
    let Some((location, hops)) = world.access(|navy: Navy| {
        let force = navy.find_task_force(force)?;
        Some((
            force.location,
            slowest_selected_speed(force, &navy).unwrap_or(0),
        ))
    }) else {
        return;
    };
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
    world.access(|mut navy: NavyMut| {
        let mut force = navy.task_force_mut(force);
        *force.target = TaskForceTarget::Zone(current);
        *force.order = TaskForceOrder::Sail;
    });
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

fn remove_mission_ship_id(data: &mut MissionData, removed: ShipId) {
    let Some(navy) = data.navy_mut() else {
        return;
    };
    if navy.selected_ship == Some(removed) {
        navy.selected_ship = None;
    }
    navy.ships.shift_remove(&removed);
}

#[cfg(test)]
mod tests {
    use super::super::tests::{encounter_force, frigate, opposing_forces, zone};
    use super::*;
    use crate::military::{insert_named_ship, insert_ship};
    use crate::military_phase::do_military;
    use crate::missions::remove_mission;
    use crate::navy_orders::map_action::navy_map_action;
    use crate::navy_orders::naval_battle::{ensure_navy_battle, navy_battle};
    use crate::test_support::{OPTIONS, game_state};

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
        let (mut state, ship, _) = convoy(1, BUYER);
        let mut expected = state.rng;
        assert_eq!(expected.next_crt_rand() % 100, 41);
        assert_eq!(expected.next_crt_rand() % 100, 67);
        assert_eq!(
            state.run(carry_out_navy_orders_without_tactical_battles),
            None
        );
        assert_eq!(state.rng, expected);
        let buyer = state.nations.major(BUYER);
        let seller = state.nations.major(SELLER);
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
        assert_eq!(state.navy[ship].experience, 12);
        assert_eq!(state.battle_reports.len(), 1);
        let report = &state.battle_reports[0];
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
            state.run(carry_out_navy_orders_without_tactical_battles);
            assert_eq!(state.rng, expected);
            let buyer = state.nations.major(BUYER);
            let raider = state.nations.major(RAIDER);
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
            assert_eq!(state.navy[ship].experience, 48);
            let report = &state.battle_reports[0];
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
        state.run(carry_out_navy_orders_without_tactical_battles);
        assert_eq!(state.rng, expected);
        assert!(!state.navy.task_forces().any(|(id, _)| id == escort));
        assert_eq!(
            state.nations.major(BUYER).economy.deal_book[GOODS][0].amount,
            4
        );
        assert_eq!(state.battle_reports.len(), 1);
        let report = &state.battle_reports[0];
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
        assert_eq!(
            state.run(carry_out_navy_orders_without_tactical_battles),
            None
        );
        assert_eq!(state.rng, expected);
        assert_eq!(state.navy[raider].strength, 158);
        let [report] = &state.battle_reports[..] else {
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
        assert!(!state.navy.ships().any(|(id, _)| id == guard));
        for nation in [BUYER, SELLER] {
            let party = state.nations.major(nation);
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
            state.run(|world| {
                insert_ship(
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
                    world,
                )
            })
        });
        state.run(prepare_to_carry_out_navy_orders);
        state.navy[raider].defeated = true;
        state
            .nations
            .major_mut(BUYER)
            .economy
            .capacities
            .trade_offer = 8;
        let escort = state.navy.task_force_of_ship(frigate).unwrap();
        let mut expected = state.rng;
        // The second pass rolls 69, 24, 78, 58 at a 50% chance.
        for _ in 0..8 {
            expected.next_crt_rand();
        }
        state.run(resolve_naval_interactions);
        assert_eq!(state.rng, expected);
        assert_eq!(
            state.navy[escort].ships().collect::<Vec<_>>(),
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
        state.run(carry_out_navy_orders_without_tactical_battles);
        assert_eq!(state.rng, before);
        assert!(state.battle_reports.is_empty());
        state.turn.economic_turn += 1;
        state.run(carry_out_navy_orders_without_tactical_battles);
        assert_eq!(state.battle_reports.len(), 1);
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
        state
            .run(|world| insert_named_ship(frigate(nation, sea, NavalAggression::Cautious), world));
        let foreign = frigate(NationId::new(2), sea, NavalAggression::Cautious);
        state.run(|world| insert_named_ship(foreign.clone(), world));
        state.run(|world| insert_named_ship(foreign, world));
        assert_eq!(state.map[center].action, TileAction::try_from_retail(10));
        assert_eq!(state.map[nearby].action, None);
        state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             navy: Navy| {
                update_naval_occupants(&turn, &mut map, &provinces, &ocean, &navy)
            },
        );
        assert_eq!(state.map[center].action, TileAction::try_from_retail(9));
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

        state.run(finish_carry_out_navy_orders);
        assert_eq!(state.map[center].action, TileAction::try_from_retail(5));
        assert_eq!(
            state.read(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 navy: Navy| navy_map_action(
                    nearby, None, &turn, &map, &provinces, &ocean, &diplomacy, &navy
                )
            ),
            NavyMapAction::Intelligence(foreign)
        );

        state.run(|world| remove_ship_completely(ship, world));
        state.run(finish_carry_out_navy_orders);
        assert_eq!(state.map[center].action, None);
        assert_eq!(state.map[nearby].action, None);
        assert_eq!(state.map[invasion].action, TileAction::try_from_retail(10));
        assert_eq!(state.map[invasion].invasion_force_index, Some(0));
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

        state.run(prepare_to_carry_out_navy_orders);

        assert_eq!(state.navy.task_forces().len(), 2);
        let mut forces = state.navy.task_forces().rev();
        let (_, escort) = forces.next().expect("escort force");
        let (_, repair) = forces.next().expect("repair force");
        assert_eq!(escort.order, TaskForceOrder::Escort);
        assert_eq!(escort.ship_ids().next(), Some(ShipId::new(1)));
        assert_eq!(repair.order, TaskForceOrder::Repair);
        assert_eq!(repair.ship_ids().next(), Some(ShipId::new(0)));
        assert_eq!(
            state.navy.task_force_of_ship(ShipId::new(0)),
            Some(TaskForceId::new(1))
        );
        assert_eq!(
            state.navy.task_force_of_ship(ShipId::new(1)),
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
        state.run(|world| crate::navy::assign_ship(companion, old, world));
        let new = state.run(|world| create_task_force(zone, nation, ship, world));
        assert_eq!(state.navy.task_force_of_ship(ship), Some(new));
        assert_eq!(state.navy[old].flagship, Some(companion));
        state.run(|world| remove_ship_completely(ship, world));
        assert!(state.navy.task_force_of_ship(ship).is_none());
        assert_eq!(state.navy[new].flagship, None);
        state.run(|world| crate::navy::assign_ship(companion, new, world));
        assert_eq!(state.navy[new].flagship, Some(companion));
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

        state.run(|world| free_task_force(removed, world));

        assert!(state.navy.task_forces().any(|(id, _)| id == survivor));
        assert_eq!(state.navy.task_force_of_ship(survivor_ship), Some(survivor));
        assert_eq!(
            state.missions[&mission]
                .data
                .navy()
                .expect("navy mission")
                .task_force,
            Some(survivor)
        );

        let ship = state.object_ids.ship();
        state.navy.insert_ship(
            ship,
            frigate(nation, OceanZoneId::new(2), NavalAggression::Balanced),
        );
        let replacement =
            state.run(|world| create_task_force(OceanZoneId::new(2), nation, ship, world));
        assert_ne!(replacement, removed);

        state.run(|world| remove_mission(mission, world));
        assert!(state.navy.ships().any(|(id, _)| id == survivor_ship));
        assert_eq!(state.navy.task_force_of_ship(survivor_ship), None);
        assert!(!state.navy.task_forces().any(|(id, _)| id == survivor));
        assert!(state.navy.task_forces().any(|(id, _)| id == replacement));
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

        let first = state.run(carry_out_navy_orders).expect("first encounter");
        assert_eq!(first.battle.attacker, first_attacker);
        assert_eq!(first.battle.defender, first_defender);
        let second = state
            .run(|world| resume_navy_orders(first, world))
            .expect("second encounter");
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
        let continuation = state.run(carry_out_navy_orders).expect("player encounter");
        assert_eq!(continuation.battle.attacker, attacker_force);
        assert_eq!(continuation.battle.defender, defender_force);
        state.continuation = crate::turn_flow::TurnContinuation::NavalBattle(continuation);

        let mut expected_rng = state.rng;
        expected_rng.next_crt_rand();
        expected_rng.next_crt_rand();
        let rotation = (expected_rng.next_crt_rand() % 6) as usize;
        state.run(|world| ensure_navy_battle(OPTIONS, world));
        let battle = navy_battle(&state.continuation).unwrap();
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
        assert_eq!(state.rng, expected_rng);
        state.run(|world| ensure_navy_battle(OPTIONS, world));
        assert_eq!(
            state.rng, expected_rng,
            "idempotent initialization consumes no RNG"
        );

        let encoded = serde_json::to_vec(&state).expect("serialize navy battle");
        let restored: GameSnapshot =
            serde_json::from_slice(&encoded).expect("deserialize navy battle");
        assert_eq!(
            navy_battle(&restored.continuation),
            navy_battle(&state.continuation)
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

        let first = state.run(carry_out_navy_orders).expect("first encounter");
        let encoded = serde_json::to_string(&first).expect("serialize continuation");
        let first: NavyOrdersContinuation =
            serde_json::from_str(&encoded).expect("deserialize continuation");

        let loose_ship = state.object_ids.ship();
        state.navy.insert_ship(
            loose_ship,
            frigate(attacker, OceanZoneId::new(9), NavalAggression::Balanced),
        );
        let inserted =
            state.run(|world| create_task_force(OceanZoneId::new(9), attacker, loose_ship, world));
        assert_eq!(
            state.navy.task_forces().last().map(|(id, _)| id),
            Some(inserted)
        );

        let second = state
            .run(|world| resume_navy_orders(first, world))
            .expect("second encounter");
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
        let continuation = state.run(carry_out_navy_orders).expect("encounter");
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
        for _ in 0..3 {
            let ship = state.object_ids.ship();
            state.navy.insert_ship(
                ship,
                frigate(nation, OceanZoneId::new(0), NavalAggression::Balanced),
            );
            state.run(|world| crate::navy::assign_ship(ship, force, world));
            ships.push(ship);
        }
        for &ship in &ships {
            state
                .navy
                .insert_admiral(
                    state.object_ids.admiral(),
                    AdmiralRecord {
                        nation,
                        name: String::new(),
                        experience: 0,
                        ship: Some(ship),
                    },
                )
                .unwrap();
        }
        let mission = state.object_ids.mission();
        state.missions.insert(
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
        );
        state.navy[ships[1]].strength = 0;
        state.navy[ships[3]].strength = 0;

        state.run(|world| prune_sunk_force_ships(force, world));

        assert_eq!(
            state.navy.ships().map(|(id, _)| id).collect::<Vec<_>>(),
            vec![ships[0], ships[2]]
        );
        let survivors = &state.navy[force];
        assert_eq!(
            survivors.ships().collect::<Vec<_>>(),
            [(ships[2], true), (ships[0], true)]
        );
        assert_eq!(survivors.flagship, Some(ships[2]));
        assert_eq!(
            state
                .navy
                .admirals()
                .map(|(_, admiral)| admiral.ship)
                .collect::<Vec<_>>(),
            [Some(ships[0]), None, Some(ships[2]), None]
        );
        let navy = state.missions[&mission].data.navy().expect("navy mission");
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
            assert_eq!(state.run(do_military), None);
            assert_eq!(state.battle_reports[0].participant, winner);
            assert_eq!(state.rng.crt_rand.state(), rng);
            for (index, (ship, force)) in forces.into_iter().enumerate() {
                let won = Some([Left, Right][index]) == winner;
                assert_eq!(state.navy[force].defeated, winner.is_some() && !won);
                assert_eq!(state.navy[ship].strength, 100);
                assert_eq!(state.navy[ship].experience, if won { 3 } else { 0 });
                assert_eq!(
                    state.read(|navy: Navy| navy.admiral_assigned_to(ship).unwrap().experience),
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
        state.run(|world| resolve_strategic_naval_battle(forces[0].1, forces[1].1, world));
        let report = &state.battle_reports[0];
        assert_eq!(report.participant, None);
        for ((ship, force), side) in forces.into_iter().zip(report.sides.values()) {
            assert!(!state.navy.ships().any(|(id, _)| id == ship));
            assert!(state.navy[force].defeated);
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

        assert_eq!(state.run(carry_out_navy_orders), None);
        assert_ne!(state.rng, rng_before);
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

        assert_eq!(state.run(do_military), None);
        assert_ne!(state.rng, rng_before);
        assert!(navy_battle(&state.continuation).is_none());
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
        state.run(|world| give_navy_mission_orders(mission, world));
        let force = state
            .navy
            .task_force_of_ship(ShipId::new(0))
            .expect("assigned ship has a task force");
        assert_eq!(state.navy[force].order, TaskForceOrder::Sail);
        let _ = state.run(carry_out_navy_orders);
        assert_eq!(state.navy[ShipId::new(0)].location, OceanZoneId::new(3));
        assert!(
            state.navy.task_forces().len() == 0,
            "sail orders are stragglers after CarryOutOrders"
        );

        state.run(|world| give_navy_mission_orders(mission, world));
        let _ = state.run(carry_out_navy_orders);
        assert_eq!(state.navy[ShipId::new(0)].location, OceanZoneId::new(4));
        state.run(|world| give_navy_mission_orders(mission, world));
        let patrol = state.missions[&mission]
            .data
            .navy()
            .unwrap()
            .task_force
            .unwrap();
        let forces: Vec<_> = state
            .navy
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
