//! Task-force membership, selection and flagship rules shared by player and automatic orders.

use super::*;
use crate::military::{ships_in_zone_for_nation, task_force};
use crate::navy_orders::player::{destroy_order_marker, refresh_zone_focus};
use bevy_ecs::prelude::{Res, ResMut, World};

/// MaxOut and DropShips visit the primary list newest first. Reserved
/// ships still belong in the roster, but start with their selection off.
pub(super) fn loose_ships_at(
    zone: OceanZoneId,
    nation: NationId,
    navy: &Navy,
) -> impl Iterator<Item = ShipId> + '_ {
    ships_in_zone_for_nation(zone, nation, navy).filter(|&id| navy.task_force_of_ship(id).is_none())
}

pub(super) fn fill_task_force_from_loose_ships(
    zone: OceanZoneId,
    nation: NationId,
    existing: Option<TaskForceId>,
    world: &mut World,
) -> Option<TaskForceId> {
    let loose = world.access(|navy: Res<Navy>| loose_ships_at(zone, nation, &navy).collect());
    let force = add_loose_ships(existing, loose, world)?;
    world
        .resource_mut::<Navy>()
        .select_ships(force, |ship| ship.selection == ShipSelection::Available);
    Some(force)
}

/// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
pub(super) fn democratically_determine_aggression(force: TaskForceId, navy: &mut Navy) {
    let Some(entry) = task_force(force, navy) else {
        return;
    };
    let mut sum = 0;
    let mut count = 0;
    for ship_id in entry.ship_ids() {
        let Some(ship) = crate::military::ship(ship_id, navy) else {
            continue;
        };
        sum += ship.aggression.retail();
        count += 1;
    }
    if let Some(entry) = navy.task_force_mut(force) {
        *entry.aggression = if count == 0 {
            NavalAggression::Cautious
        } else {
            NavalAggression::from_retail((count / 2 + sum) / count)
                .expect("average of valid navy aggression levels remains valid")
        };
    }
}

/// Build or extend one zone's force. Allocate an ID only on the first arrival.
pub(super) fn add_loose_ships(
    mut force: Option<TaskForceId>,
    ships: Vec<ShipId>,
    world: &mut World,
) -> Option<TaskForceId> {
    for ship in ships {
        if let Some(id) = force {
            world.resource_mut::<Navy>().assign_ship(ship, id);
        } else {
            let first = &world.resource::<Navy>()[ship];
            force = Some(create_task_force(first.location, first.nation, ship, world));
        }
    }
    force
}

pub(super) fn demand_exclusive_task_force(ship: ShipId, world: &mut World) -> TaskForceId {
    if let Some(force) = world.resource::<Navy>().task_force_of_ship(ship)
        && world.resource::<Navy>()[force].ships().len() == 1
    {
        world.resource_mut::<Navy>().select_ships(force, |_| true);
        return force;
    }
    let state = &world.resource::<Navy>()[ship];
    create_task_force(state.location, state.nation, ship, world)
}

pub(super) fn create_task_force(
    location: OceanZoneId,
    nation: NationId,
    ship: ShipId,
    world: &mut World,
) -> TaskForceId {
    let id = world.resource_mut::<ObjectIdAllocator>().task_force();
    world
        .resource_mut::<Navy>()
        .create_task_force(id, location, nation, ship);
    id
}

pub(crate) fn free_task_force(force: TaskForceId, world: &mut World) {
    let Some(nation) = world
        .access(|navy_state: Res<Navy>| task_force(force, &navy_state).map(|entry| entry.nation))
    else {
        return;
    };
    world.access(
        |turn: Res<TurnState>, mut map: ResMut<MapMgr>, mut navy_state: ResMut<Navy>| {
            if nation == turn.active_nation {
                destroy_order_marker(force, &mut map, &mut navy_state);
            }
        },
    );
    let Some(removed) = world.resource_mut::<Navy>().release_task_force(force) else {
        return;
    };
    // `TTaskForce::Free` calls `TOcean::ForgetForce` after detaching the ships.
    world.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         ocean: Res<Ocean>,
         navy_state: Res<Navy>| {
            if nation == turn.active_nation {
                refresh_zone_focus(
                    removed.location,
                    removed.nation,
                    &mut map,
                    &ocean,
                    &navy_state,
                );
            }
        },
    );
    for mission in world.resource_mut::<Missions>().values_mut() {
        if let Some(navy) = mission.data.navy_mut()
            && navy.task_force == Some(force)
        {
            navy.task_force = None;
        }
    }
}
