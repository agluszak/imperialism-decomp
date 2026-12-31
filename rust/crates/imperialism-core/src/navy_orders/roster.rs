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
            .filter(|&id| self.navy.task_force_of_ship(id).is_none())
    }

    pub(super) fn fill_task_force_from_loose_ships(
        &mut self,
        zone: OceanZoneId,
        nation: NationId,
        existing: Option<TaskForceId>,
    ) -> Option<TaskForceId> {
        let loose = self.loose_ships_at(zone, nation).collect();
        let force = self.add_loose_ships(existing, loose)?;
        self.navy
            .select_ships(force, |ship| ship.selection == ShipSelection::Available);
        Some(force)
    }

    /// `TTaskForce::DemocraticallyDetermineAggressionLevel` (0x005548e0).
    pub(super) fn democratically_determine_aggression(&mut self, force: TaskForceId) {
        let Some(entry) = self.task_force(force) else {
            return;
        };
        let mut sum = 0;
        let mut count = 0;
        for ship_id in entry.ship_ids() {
            let Some(ship) = self.ship(ship_id) else {
                continue;
            };
            sum += ship.aggression.retail();
            count += 1;
        }
        if let Some(entry) = self.navy.task_force_mut(force) {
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
        &mut self,
        mut force: Option<TaskForceId>,
        ships: Vec<ShipId>,
    ) -> Option<TaskForceId> {
        for ship in ships {
            if let Some(id) = force {
                self.navy.assign_ship(ship, id);
            } else {
                let first = &self.navy[ship];
                force = Some(self.create_task_force(first.location, first.nation, ship));
            }
        }
        force
    }

    pub(super) fn demand_exclusive_task_force(&mut self, ship: ShipId) -> TaskForceId {
        if let Some(force) = self.navy.task_force_of_ship(ship)
            && self.navy[force].ships().len() == 1
        {
            self.navy.select_ships(force, |_| true);
            return force;
        }
        let state = &self.navy[ship];
        self.create_task_force(state.location, state.nation, ship)
    }

    pub(super) fn create_task_force(
        &mut self,
        location: OceanZoneId,
        nation: NationId,
        ship: ShipId,
    ) -> TaskForceId {
        let id = self.object_ids.task_force();
        self.navy.create_task_force(id, location, nation, ship);
        id
    }

    pub(crate) fn free_task_force(&mut self, force: TaskForceId) {
        let Some(nation) = self.task_force(force).map(|entry| entry.nation) else {
            return;
        };
        if nation == self.turn.active_nation {
            self.destroy_order_marker(force);
        }
        let Some(removed) = self.navy.release_task_force(force) else {
            return;
        };
        // `TTaskForce::Free` calls `TOcean::ForgetForce` after detaching the ships.
        if nation == self.turn.active_nation {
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
