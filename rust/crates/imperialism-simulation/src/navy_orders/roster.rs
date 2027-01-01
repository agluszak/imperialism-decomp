//! Task-force membership, selection and flagship rules shared by player and automatic orders.

use super::*;
use crate::navy::{AssignShips, NewTaskForces};
use imperialism_model::{
    FleetMembers, FleetRoster, JoinsOrder, NationId, NavalAggression, NavyAssignment, OceanZoneId,
    ShipSelection, TaskForceId,
};

#[derive(Event)]
pub(crate) struct AssembleTaskForce {
    zone: OceanZoneId,
    nation: NationId,
    force: Option<Entity>,
}

pub(super) fn fill_task_force_from_loose_ships(
    zone: OceanZoneId,
    nation: NationId,
    force: Option<Entity>,
    world: &mut World,
) -> Option<Entity> {
    let mut request = AssembleTaskForce {
        zone,
        nation,
        force,
    };
    world.trigger_ref(&mut request);
    world.flush();
    request.force
}

/// MaxOut and DropShips visit the primary list newest first. Reserved
/// ships still belong in the roster, but start with their selection off.
pub(crate) fn assemble_task_force(
    mut request: On<AssembleTaskForce>,
    mut fleets: NewTaskForces,
    loose: LooseShips,
    forces: Query<&FleetMembers>,
    ships: Query<(&ShipSelection, &NavalAggression)>,
) {
    let arrivals: Vec<_> = loose
        .iter_many(fleets.roster.ships().rev())
        .matched()
        .filter(|(_, owner, location, _)| owner.0 == request.nation && location.0 == request.zone)
        .map(|(ship, ..)| ship)
        .collect();
    let entity = if let Some(force) = request.force {
        force
    } else {
        if arrivals.is_empty() {
            return;
        }
        // `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
        let count = arrivals.len() as i16;
        let sum: i16 = ships
            .iter_many(&arrivals)
            .matched()
            .map(|(_, aggression)| aggression.retail() as i16)
            .sum();
        let aggression = NavalAggression::from_retail(i32::from((count / 2 + sum) / count))
            .expect("average of valid navy aggression levels remains valid");
        let force = fleets.spawn(request.zone, request.nation);
        fleets.commands.entity(force).insert(aggression);
        request.event_mut().force = Some(force);
        force
    };

    let selection: Vec<_> = forces
        .get(entity)
        .into_iter()
        .flat_map(FleetMembers::iter)
        .chain(arrivals.iter().copied())
        .map(|ship| {
            (
                ship,
                JoinsOrder(*ships.get(ship).unwrap().0 == ShipSelection::Available),
            )
        })
        .collect();
    fleets.commands.trigger(AssignShips {
        entity,
        ships: arrivals,
    });
    fleets.commands.insert_batch(selection);
}

#[cfg(test)]
pub(super) fn create_task_force(
    location: OceanZoneId,
    nation: NationId,
    ship: Entity,
    world: &mut World,
) -> Entity {
    let id = world.resource_mut::<ObjectIdAllocator>().task_force();
    let entity = world
        .spawn(crate::navy::task_force(id, location, nation))
        .id();
    world
        .resource_mut::<FleetRoster>()
        .task_forces
        .insert(id, entity);
    crate::navy::assign_ship(ship, entity, world);
    entity
}

/// `TTaskForce::Free` releases every mission sharing the force.
pub(crate) fn retire_task_force(
    removed: On<Despawn<TaskForceId>>,
    roster: Option<ResMut<FleetRoster>>,
    forces: Query<&TaskForceId>,
    mut missions: Query<&mut NavyAssignment>,
) {
    // Unloading a game removes the entire roster before despawning its forces.
    let Some(mut roster) = roster else { return };
    roster
        .task_forces
        .shift_remove(forces.get(removed.entity).unwrap());
    for mut navy in &mut missions {
        if navy.task_force == Some(removed.entity) {
            navy.task_force = None;
        }
    }
}
