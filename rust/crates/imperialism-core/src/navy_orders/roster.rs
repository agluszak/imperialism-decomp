//! Task-force membership, selection and flagship rules shared by player and automatic orders.

use super::*;
use crate::military::ships_in_zone_for_nation;
use crate::navy_orders::player::{destroy_order_marker, refresh_zone_focus};
use bevy_ecs::prelude::{Res, ResMut, World};

/// MaxOut and DropShips visit the primary list newest first. Reserved
/// ships still belong in the roster, but start with their selection off.
pub(super) fn loose_ships_at(
    zone: OceanZoneId,
    nation: NationId,
    navy: &Navy,
) -> impl Iterator<Item = ShipId> {
    ships_in_zone_for_nation(zone, nation, navy).filter(|&id| navy.task_force_of_ship(id).is_none())
}

pub(super) fn fill_task_force_from_loose_ships(
    zone: OceanZoneId,
    nation: NationId,
    existing: Option<TaskForceId>,
    world: &mut World,
) -> Option<TaskForceId> {
    let loose = world.access(|navy: Navy| loose_ships_at(zone, nation, &navy).collect());
    let force = add_loose_ships(existing, loose, world)?;
    world.access(|mut navy: NavyMut| {
        navy.select_ships(force, |ship| ship.selection == ShipSelection::Available)
    });
    Some(force)
}

/// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
pub(super) fn democratically_determine_aggression(force: TaskForceId, navy: &mut NavyMut) {
    let navy_state = navy.as_readonly();
    let Some(entry) = navy_state.find_task_force(force) else {
        return;
    };
    let mut sum = 0;
    let mut count = 0;
    for ship in entry.ship_ids() {
        sum += navy_state.ship(ship).aggression.retail();
        count += 1;
    }
    *navy.task_force_mut(force).aggression = if count == 0 {
        NavalAggression::Cautious
    } else {
        NavalAggression::from_retail((count / 2 + sum) / count)
            .expect("average of valid navy aggression levels remains valid")
    };
}

/// Build or extend one zone's force. Allocate an ID only on the first arrival.
pub(super) fn add_loose_ships(
    mut force: Option<TaskForceId>,
    ships: Vec<ShipId>,
    world: &mut World,
) -> Option<TaskForceId> {
    for ship in ships {
        if let Some(id) = force {
            crate::navy::assign_ship(ship, id, world);
        } else {
            force = Some(create_task_force_for(ship, world));
        }
    }
    force
}

pub(super) fn demand_exclusive_task_force(ship: ShipId, world: &mut World) -> TaskForceId {
    if let Some(force) = world.access(|navy: Navy| {
        navy.task_force_of_ship(ship)
            .filter(|&force| navy.task_force(force).ships().len() == 1)
    }) {
        world.access(|mut navy: NavyMut| navy.select_ships(force, |_| true));
        return force;
    }
    create_task_force_for(ship, world)
}

/// Start a force with one ship where it lies.
fn create_task_force_for(ship: ShipId, world: &mut World) -> TaskForceId {
    let (location, nation) = world.access(|navy: Navy| {
        let ship = navy.ship(ship);
        (ship.location, ship.nation)
    });
    create_task_force(location, nation, ship, world)
}

pub(super) fn create_task_force(
    location: OceanZoneId,
    nation: NationId,
    ship: ShipId,
    world: &mut World,
) -> TaskForceId {
    let id = world.resource_mut::<ObjectIdAllocator>().task_force();
    crate::navy::create_task_force(id, location, nation, ship, world);
    id
}

pub(crate) fn free_task_force(force: TaskForceId, world: &mut World) {
    let Some((location, nation)) = world.access(|navy: Navy| {
        let force = navy.find_task_force(force)?;
        Some((force.location, force.nation))
    }) else {
        return;
    };
    world.access(
        |turn: Res<TurnState>, mut map: ResMut<MapMgr>, mut navy_state: NavyMut| {
            if nation == turn.active_nation {
                destroy_order_marker(force, &mut map, &mut navy_state);
            }
        },
    );
    crate::navy::release_task_force(force, world);
    // `TTaskForce::Free` calls `TOcean::ForgetForce` after detaching the ships.
    world.access(
        |turn: Res<TurnState>, mut map: ResMut<MapMgr>, ocean: Res<Ocean>, navy_state: Navy| {
            if nation == turn.active_nation {
                refresh_zone_focus(location, nation, &mut map, &ocean, &navy_state);
            }
        },
    );
    world.access(|mut missions: MissionsMut| {
        for mut mission in missions.iter_mut() {
            if mission
                .data
                .navy()
                .is_some_and(|navy| navy.task_force == Some(force))
                && let Some(navy) = mission.data.navy_mut()
            {
                navy.task_force = None;
            }
        }
    });
}
