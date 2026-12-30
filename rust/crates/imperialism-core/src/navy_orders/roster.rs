//! Task-force membership, selection and flagship rules shared by player and automatic orders.

use super::*;

impl GameState {
    /// MaxOut and DropShips visit the primary list newest first. Reserved
    /// ships still belong in the roster, but start with their selection off.
    pub(super) fn loose_ships_at(
        &self,
        zone: OceanZoneId,
        nation: NationId,
    ) -> impl Iterator<Item = ShipId> + '_ {
        self.ships_in_zone_for_nation(zone, nation)
            .filter(|&id| self.task_force_of_ship(id).is_none())
    }

    pub(super) fn fill_task_force_from_loose_ships(
        &mut self,
        zone: OceanZoneId,
        nation: NationId,
        existing: Option<TaskForceId>,
    ) -> Option<TaskForceId> {
        let loose = self.loose_ships_at(zone, nation).collect();
        let force = self.add_loose_ships(existing, loose)?;
        for (ship, selected) in &mut self.task_forces[&force].ships {
            *selected = self.ships[ship].selection == ShipSelection::Available;
        }
        Some(force)
    }

    /// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
    pub(super) fn democratically_determine_aggression(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let mut sum = 0;
        let mut count = 0;
        for (&ship_id, _) in &entry.ships {
            let Some(ship) = self.ship(ship_id) else {
                continue;
            };
            sum += ship.aggression.retail();
            count += 1;
        }
        if let Some(entry) = self.task_force_mut(force) {
            entry.aggression = if count == 0 {
                NavalAggression::Cautious
            } else {
                NavalAggression::from_retail((count / 2 + sum) / count)
                    .expect("average of valid navy aggression levels remains valid")
            };
        }
    }

    /// Build or extend one zone's force. Allocate an ID only on the first arrival.
    pub(super) fn add_loose_ships(
        &mut self,
        mut force: Option<TaskForceId>,
        ships: Vec<ShipId>,
    ) -> Option<TaskForceId> {
        for ship in ships {
            if let Some(id) = force {
                self.add_ship_to_force(ship, id);
            } else {
                let first = &self.ships[&ship];
                force = Some(self.create_force_from_loose_ship(first.location, first.nation, ship));
            }
        }
        force
    }

    /// `TTaskForce::FreeAvailables`.
    pub(super) fn prune_inactive_ships(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force_mut(force) else {
            return;
        };
        entry.ships.retain(|_, selected| *selected);
        self.elect_task_force_flagship(force);
    }

    pub(super) fn demand_exclusive_task_force(&mut self, ship: ShipId) -> TaskForceId {
        if let Some(force) = self.task_force_of_ship(ship) {
            let members = &mut self.task_forces[&force].ships;
            if members.len() == 1 {
                members[&ship] = true;
                return force;
            }
            self.remove_ship_from_force(ship, force);
        }
        let state = self.ship(ship).expect("exclusive task-force ship exists");
        let location = state.location;
        let nation = state.nation;
        self.create_force_from_loose_ship(location, nation, ship)
    }

    /// The first ship of a mission, like its companions, may already be
    /// assigned. Detach it and update its old flagship before transferring it.
    pub(super) fn create_task_force(
        &mut self,
        location: OceanZoneId,
        nation: NationId,
        ship: ShipId,
    ) -> TaskForceId {
        if let Some(previous) = self.task_force_of_ship(ship) {
            self.remove_ship_from_force(ship, previous);
        }
        self.create_force_from_loose_ship(location, nation, ship)
    }

    fn create_force_from_loose_ship(
        &mut self,
        location: OceanZoneId,
        nation: NationId,
        ship: ShipId,
    ) -> TaskForceId {
        let id = self.object_ids.task_force();
        self.task_forces.insert(
            id,
            TaskForceState {
                // `TTaskForce(TZone*, short)` seeds aggression at 1, then
                // `DemocraticallyDetermineAggressionLevel` may overwrite it.
                aggression: NavalAggression::Balanced,
                order: TaskForceOrder::None,
                target: TaskForceTarget::None,
                location,
                nation,
                defeated: false,
                order_marker: None,
                flagship: Some(ship),
                ships: [(ship, true)].into_iter().collect(),
            },
        );
        id
    }

    pub(super) fn reassign_ship_to_force(&mut self, ship: ShipId, force: TaskForceId) {
        if let Some(previous) = self.task_force_of_ship(ship) {
            if previous == force {
                return;
            }
            self.remove_ship_from_force(ship, previous);
        }
        self.add_ship_to_force(ship, force);
    }

    /// TTaskForce::Add inserts before the first ship of equal or higher
    /// toolbar class. The roster, order execution and save writer all walk
    /// this same sequence.
    fn add_ship_to_force(&mut self, ship: ShipId, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let slot = |id: &ShipId| NAVY_DESCRIPTORS[self.ships[id].ship_type].toolbar_class;
        let incoming = slot(&ship);
        let index = entry
            .ships
            .keys()
            .position(|id| slot(id) >= incoming)
            .unwrap_or(entry.ships.len());
        let flagship = entry
            .flagship
            .into_iter()
            .chain([ship])
            .max_by_key(|&id| self.flagship_rank(id));
        let entry = &mut self.task_forces[&force];
        entry.ships.shift_insert(index, ship, true);
        entry.flagship = flagship;
    }

    pub(super) fn remove_ship_from_force(&mut self, ship: ShipId, force: TaskForceId) {
        if let Some(entry) = self.task_force_mut(force) {
            entry.ships.shift_remove(&ship);
            if entry.flagship == Some(ship) {
                self.elect_task_force_flagship(force);
            }
        }
    }

    pub(crate) fn elect_task_force_flagship(&mut self, force: TaskForceId) {
        if let Some(entry) = self.task_force(force) {
            self.task_forces[&force].flagship = entry
                .ships
                .keys()
                .copied()
                .max_by_key(|&id| self.flagship_rank(id));
        }
    }

    pub(super) fn flagship_rank(&self, id: ShipId) -> impl Ord {
        // Keep the creation-order tie break independent of toolbar ordering.
        (self.ship_rank(id), id)
    }

    pub(crate) fn free_task_force(&mut self, force: TaskForceId) {
        let Some(removed) = self.task_forces.shift_remove(&force) else {
            return;
        };
        // `TTaskForce::Free` calls `TOcean::ForgetForce` after detaching the ships.
        if removed.nation == self.turn.active_nation {
            if let Some(tile) = removed.order_marker {
                self.map[tile].action = None;
            }
            self.refresh_zone_focus(removed.location, removed.nation);
        }
        for mission in self.missions.values_mut() {
            if let Some(navy) = mission.data.navy_mut()
                && navy.task_force == Some(force)
            {
                navy.task_force = None;
            }
        }
    }
}
