//! Fleet assembly uses the primary ship roster, including ships set aside
//! by Done and Defend. The force keeps its own toolbar order.

use super::*;
use crate::navy::{AssignShips, NewTaskForces};
use bevy_ecs::system::SystemParam;

#[derive(SystemParam)]
pub(crate) struct FleetAssembly<'w, 's> {
    fleets: NewTaskForces<'w, 's>,
    loose: LooseShips<'w, 's>,
    forces: Query<
        'w,
        's,
        (
            &'static Owner,
            &'static SeaZone,
            &'static TaskForceOrder,
            Option<&'static FleetMembers>,
        ),
        With<TaskForceId>,
    >,
    ships: Query<'w, 's, (&'static ShipSelection, &'static NavalAggression)>,
}

impl FleetAssembly<'_, '_> {
    pub(super) fn forces_newest_first(&self) -> impl Iterator<Item = Entity> + '_ {
        self.fleets.roster.task_forces().rev()
    }

    pub(crate) fn next(
        &mut self,
        nation: NationId,
        after: Option<OceanZoneId>,
        ocean: &Ocean,
    ) -> Option<NavyFocus> {
        let zone = next_navy_order_zone(nation, after, ocean, self.loose.iter())?;
        Some(self.focus(zone, nation, None))
    }

    /// `TOcean::AssembleUIForce` keeps the selected temporary force and its
    /// aggression across zones. A committed force stays with its orders.
    pub(crate) fn focus(
        &mut self,
        zone: OceanZoneId,
        nation: NationId,
        current: Option<NavyFocus>,
    ) -> NavyFocus {
        let reusable = current.and_then(NavyFocus::force).filter(|&force| {
            self.forces.get(force).is_ok_and(|(owner, _, order, _)| {
                owner.0 == nation && *order == TaskForceOrder::None
            })
        });
        let arrivals: Vec<_> = self
            .loose
            .iter_many(self.fleets.roster.ships().rev())
            .matched()
            .filter(|(_, owner, location, _)| owner.0 == nation && location.0 == zone)
            .map(|(ship, ..)| ship)
            .collect();
        let (entity, existing) = if let Some(force) = reusable {
            let (_, location, _, members) = self.forces.get(force).unwrap();
            if location.0 == zone {
                (force, members)
            } else {
                self.fleets
                    .commands
                    .entity(force)
                    .detach_all_related::<MemberOf>()
                    .insert((SeaZone(zone), Flagship(None)));
                (force, None)
            }
        } else {
            if arrivals.is_empty() {
                return NavyFocus::Zone(zone);
            }
            // `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
            let count = arrivals.len() as i16;
            let sum: i16 = self
                .ships
                .iter_many(&arrivals)
                .matched()
                .map(|(_, aggression)| aggression.retail() as i16)
                .sum();
            let aggression = NavalAggression::from_retail(i32::from((count / 2 + sum) / count))
                .expect("average of valid navy aggression levels remains valid");
            let force = self.fleets.spawn(zone, nation);
            self.fleets.commands.entity(force).insert(aggression);
            (force, None)
        };

        // MaxOut selects only available ships, including on an existing force.
        let selection: Vec<_> = existing
            .into_iter()
            .flat_map(FleetMembers::iter)
            .chain(arrivals.iter().copied())
            .map(|ship| {
                (
                    ship,
                    JoinsOrder(*self.ships.get(ship).unwrap().0 == ShipSelection::Available),
                )
            })
            .collect();
        self.fleets.commands.trigger(AssignShips {
            entity,
            ships: arrivals,
        });
        self.fleets.commands.insert_batch(selection);
        NavyFocus::Force(entity)
    }
}

/// Retail walks the zones backwards. Find the greatest eligible predecessor
/// directly from loose ships, without rescanning every ship for each zone.
pub fn next_navy_order_zone<'a>(
    nation: NationId,
    from: Option<OceanZoneId>,
    ocean: &Ocean,
    loose: impl Iterator<Item = (Entity, &'a Owner, &'a SeaZone, &'a ShipSelection)>,
) -> Option<OceanZoneId> {
    let end = from.map_or(ocean.zones.len(), |zone| usize::from(zone.get()));
    if end > ocean.zones.len() {
        return None;
    }
    loose
        .filter(|(_, owner, location, selection)| {
            owner.0 == nation
                && usize::from(location.0.get()) < end
                && **selection == ShipSelection::Available
        })
        .map(|(_, _, location, _)| location.0)
        .max_by_key(|zone| zone.get())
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

#[derive(Event)]
pub struct SelectRosterShip {
    pub from: StrategicSelection,
    pub ship: Entity,
}

/// Resolve the chosen ship on dismissal. A committed fleet shows its order
/// marker. Only a temporary fleet or a loose ship can receive new orders.
pub(crate) fn select_roster_ship(
    selected: On<SelectRosterShip>,
    turn: Res<TurnState>,
    ships: Query<(&Owner, &SeaZone, Option<&MemberOf>), With<ShipId>>,
    markers: Query<&OrderMarker>,
    mut assembly: FleetAssembly,
    mut commands: Commands,
) {
    let Ok((owner, location, member)) = ships.get(selected.ship) else {
        return;
    };
    if owner.0 != turn.active_nation {
        return;
    }
    let from = selected.from;
    let mut focus = from.navy();
    let mut zone = location.0;
    if let Some(MemberOf(force)) = member {
        let Ok((_, location, order, _)) = assembly.forces.get(*force) else {
            return;
        };
        if *order != TaskForceOrder::None {
            commands.trigger(crate::strategic_orders::SelectionChanged {
                from,
                selection: StrategicSelection::None,
                marker: markers.get(*force).unwrap().0,
                center: true,
            });
            return;
        }
        focus = Some(NavyFocus::Force(*force));
        zone = location.0;
    }
    let next = assembly.focus(zone, owner.0, focus);
    commands.trigger(crate::strategic_orders::SelectionChanged {
        from,
        selection: StrategicSelection::Navy(Some(next)),
        marker: None,
        center: true,
    });
}
