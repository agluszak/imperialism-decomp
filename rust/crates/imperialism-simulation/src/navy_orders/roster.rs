//! Task-force membership, selection and flagship rules shared by player and automatic orders.

use super::*;
use crate::navy_orders::player::{destroy_order_marker, refresh_zone_focus};
use imperialism_model::{
    FleetMembers, FleetRoster, JoinsOrder, MapMgr, MemberOf, NationId, NavalAggression,
    NavyAssignment, ObjectIdAllocator, Ocean, OceanZoneId, OrderMarker, Owner, SeaZone, ShipId,
    ShipSelection, TaskForceId, TurnState,
};

/// MaxOut and DropShips visit the primary list newest first. Reserved
/// ships still belong in the roster, but start with their selection off.
pub(super) fn loose_ships_at(
    zone: OceanZoneId,
    nation: NationId,
    roster: &FleetRoster,
    loose: &LooseShips,
) -> Vec<Entity> {
    loose
        .iter_many(roster.ships().rev())
        .flatten()
        .filter(|(_, owner, location, _)| owner.0 == nation && location.0 == zone)
        .map(|(ship, ..)| ship)
        .collect()
}

pub(super) fn fill_task_force_from_loose_ships(
    zone: OceanZoneId,
    nation: NationId,
    existing: Option<Entity>,
    world: &mut World,
) -> Option<Entity> {
    let ships = world.access(|roster: Res<FleetRoster>, loose: LooseShips| {
        loose_ships_at(zone, nation, &roster, &loose)
    });
    let force = add_loose_ships(existing, ships, world)?;
    world.access(
        |forces: Query<&FleetMembers>, mut ships: Query<(&ShipSelection, &mut JoinsOrder)>| {
            for ship in forces.get(force).into_iter().flat_map(FleetMembers::iter) {
                let (&selection, mut joins) = ships.get_mut(ship).expect("a member is a ship");
                joins.set_if_neq(JoinsOrder(selection == ShipSelection::Available));
            }
        },
    );
    Some(force)
}

/// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
pub(super) fn democratically_determine_aggression(
    In(force): In<Entity>,
    ships: Query<&NavalAggression, With<ShipId>>,
    mut forces: Query<(&FleetMembers, &mut NavalAggression), Without<ShipId>>,
) {
    let Ok((members, mut aggression)) = forces.get_mut(force) else {
        return;
    };
    let count = members.len() as i16;
    let sum: i16 = ships
        .iter_many(members.iter())
        .flatten()
        .map(|aggression| aggression.retail() as i16)
        .sum();
    aggression.set_if_neq(
        NavalAggression::from_retail(i32::from((count / 2 + sum) / count))
            .expect("average of valid navy aggression levels remains valid"),
    );
}

/// Build or extend one zone's force. Allocate an ID only on the first arrival.
pub(super) fn add_loose_ships(
    mut force: Option<Entity>,
    ships: Vec<Entity>,
    world: &mut World,
) -> Option<Entity> {
    for ship in ships {
        if let Some(force) = force {
            crate::navy::assign_ship(ship, force, world);
        } else {
            force = Some(create_task_force_for(ship, world));
        }
    }
    force
}

pub(super) fn demand_exclusive_task_force(ship: Entity, world: &mut World) -> Entity {
    let alone = world
        .get::<MemberOf>(ship)
        .map(MemberOf::get)
        .filter(|&force| {
            world
                .get::<FleetMembers>(force)
                .is_some_and(|members| members.len() == 1)
        });
    if let Some(force) = alone {
        world.entity_mut(ship).insert(JoinsOrder(true));
        return force;
    }
    create_task_force_for(ship, world)
}

/// Start a force with one ship where it lies.
fn create_task_force_for(ship: Entity, world: &mut World) -> Entity {
    let ship_state = world.entity(ship);
    let nation = ship_state.get::<Owner>().expect("a ship has a nation").0;
    let location = ship_state.get::<SeaZone>().expect("a ship has a zone").0;
    create_task_force(location, nation, ship, world)
}

pub(super) fn create_task_force(
    location: OceanZoneId,
    nation: NationId,
    ship: Entity,
    world: &mut World,
) -> Entity {
    let id = world.resource_mut::<ObjectIdAllocator>().task_force();
    crate::navy::create_task_force(id, location, nation, ship, world)
}

pub(crate) fn free_task_force(force: Entity, world: &mut World) {
    let Ok((&Owner(nation), &SeaZone(location))) = world
        .query_filtered::<(&Owner, &SeaZone), With<TaskForceId>>()
        .get(world, force)
    else {
        return;
    };
    let shown = nation == world.resource::<TurnState>().active_nation;
    if shown {
        world.access(
            |mut map: ResMut<MapMgr>, mut markers: Query<&mut OrderMarker>| {
                destroy_order_marker(force, &mut map, &mut markers);
            },
        );
    }
    crate::navy::release_task_force(force, world);
    // `TTaskForce::Free` calls `TOcean::ForgetForce` after detaching the ships.
    if shown {
        world.access(
            |mut map: ResMut<MapMgr>, ocean: Res<Ocean>, loose: LooseShips| {
                refresh_zone_focus(location, nation, &mut map, &ocean, &loose);
            },
        );
    }
    world.access(|mut missions: Query<&mut NavyAssignment>| {
        for mut navy in &mut missions {
            if navy.task_force == Some(force) {
                navy.task_force = None;
            }
        }
    });
}
