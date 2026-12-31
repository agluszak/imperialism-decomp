//! The fleet: ships, their admirals and the task forces they sail in.
//!
//! A ship belongs to at most one force, a force's flagship is one of its
//! members, and an admiral commands a ship that exists. Only this module can
//! change those links; loaders supply the initial ones. Orders, missions, the map and combat belong to
//! [`GameState`](crate::GameState).

use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{
    AdmiralId, AdmiralState, NationId, NavalAggression, OceanZoneId, ShipId, ShipSelection,
    ShipState, TaskForceId, TaskForceOrder, TaskForceTarget, TileId,
};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::ops::{Index, IndexMut};

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TaskForceState {
    pub aggression: NavalAggression,
    pub order: TaskForceOrder,
    pub target: TaskForceTarget,
    pub location: OceanZoneId,
    pub nation: NationId,
    pub defeated: bool,
    pub order_marker: Option<TileId>,
    flagship: Option<ShipId>,
    ships: IndexMap<ShipId, bool>,
}

impl TaskForceState {
    /// The fleet elects the flagship when it receives the force.
    #[allow(clippy::too_many_arguments)]
    pub fn from_parts(
        aggression: NavalAggression,
        order: TaskForceOrder,
        target: TaskForceTarget,
        location: OceanZoneId,
        nation: NationId,
        defeated: bool,
        order_marker: Option<TileId>,
        ships: IndexMap<ShipId, bool>,
    ) -> Self {
        Self {
            aggression,
            order,
            target,
            location,
            nation,
            defeated,
            order_marker,
            flagship: None,
            ships,
        }
    }

    pub const fn flagship(&self) -> Option<ShipId> {
        self.flagship
    }

    /// The current selection flag, or None if this ship left the force.
    pub fn ship_selected(&self, ship: ShipId) -> Option<bool> {
        self.ships.get(&ship).copied()
    }

    pub fn ships(&self) -> impl ExactSizeIterator<Item = (ShipId, bool)> + '_ {
        self.ships.iter().map(|(&ship, &selected)| (ship, selected))
    }

    pub(crate) fn ship_ids(&self) -> impl ExactSizeIterator<Item = ShipId> + '_ {
        self.ships.keys().copied()
    }

    pub(crate) fn selected_ships(&self) -> impl Iterator<Item = ShipId> + '_ {
        self.ships()
            .filter_map(|(ship, selected)| selected.then_some(ship))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.ships.is_empty()
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct Navy {
    ships: IndexMap<ShipId, ShipState>,
    admirals: IndexMap<AdmiralId, AdmiralState>,
    task_forces: IndexMap<TaskForceId, TaskForceState>,
}

impl Navy {
    /// Saves store the members of a force but not its flagship.
    pub fn from_parts(
        ships: impl IntoIterator<Item = (ShipId, ShipState)>,
        admirals: impl IntoIterator<Item = (AdmiralId, AdmiralState)>,
        task_forces: impl IntoIterator<Item = (TaskForceId, TaskForceState)>,
    ) -> Self {
        let mut navy = Self {
            ships: ships.into_iter().collect(),
            admirals: admirals.into_iter().collect(),
            task_forces: IndexMap::new(),
        };
        for (id, force) in task_forces {
            navy.insert_task_force(id, force);
        }
        navy
    }

    pub fn ships(
        &self,
    ) -> impl DoubleEndedIterator<Item = (ShipId, &ShipState)> + ExactSizeIterator {
        self.ships.iter().map(|(&id, ship)| (id, ship))
    }

    pub(crate) fn ships_mut(&mut self) -> impl Iterator<Item = &mut ShipState> {
        self.ships.values_mut()
    }

    pub(crate) fn ship(&self, id: ShipId) -> Option<&ShipState> {
        self.ships.get(&id)
    }

    pub(crate) fn ship_mut(&mut self, id: ShipId) -> Option<&mut ShipState> {
        self.ships.get_mut(&id)
    }

    /// Ships are listed in creation order. Retail visits the newest first.
    pub fn insert_ship(&mut self, id: ShipId, ship: ShipState) {
        self.ships.insert(id, ship);
    }

    /// Remove a ship from its force and leave its admiral ashore.
    pub(crate) fn remove_ship(&mut self, ship: ShipId) {
        self.detach(ship);
        self.ships.shift_remove(&ship);
        for admiral in self.admirals.values_mut() {
            if admiral.ship == Some(ship) {
                admiral.ship = None;
            }
        }
    }

    pub fn admirals(
        &self,
    ) -> impl DoubleEndedIterator<Item = (AdmiralId, &AdmiralState)> + ExactSizeIterator {
        self.admirals.iter().map(|(&id, admiral)| (id, admiral))
    }

    pub fn insert_admiral(&mut self, id: AdmiralId, admiral: AdmiralState) {
        self.admirals.insert(id, admiral);
    }

    pub(crate) fn admiral_assigned_to(&self, ship: ShipId) -> Option<(AdmiralId, &AdmiralState)> {
        self.admirals()
            .find(|(_, admiral)| admiral.ship == Some(ship))
    }

    /// Move an admiral to the nation's finest ship without one. The admiral
    /// retires when there is no such ship.
    pub(crate) fn reassign_admiral(&mut self, id: AdmiralId) {
        let nation = self.admirals[&id].nation;
        let assigned = self
            .admirals
            .values()
            .filter_map(|admiral| admiral.ship)
            .collect::<HashSet<_>>();
        let replacement = self
            .ships()
            .rev()
            .filter_map(|(id, ship)| {
                (ship.nation == nation && !assigned.contains(&id)).then_some(id)
            })
            .max_by_key(|&ship| self.flagship_rank(ship));
        let Some(replacement) = replacement else {
            self.admirals.shift_remove(&id);
            return;
        };
        self.admirals[&id].ship = Some(replacement);
        if let Some(force) = self.task_force_of_ship(replacement) {
            self.elect_flagship(force);
        }
    }

    pub fn task_forces(
        &self,
    ) -> impl DoubleEndedIterator<Item = (TaskForceId, &TaskForceState)> + ExactSizeIterator {
        self.task_forces.iter().map(|(&id, force)| (id, force))
    }

    /// A snapshot, for passes that can release forces as they go.
    pub(crate) fn task_force_ids(&self) -> Vec<TaskForceId> {
        self.task_forces.keys().copied().collect()
    }

    pub(crate) fn task_force(&self, id: TaskForceId) -> Option<&TaskForceState> {
        self.task_forces.get(&id)
    }

    /// Members and flagship stay read-only through this reference.
    pub(crate) fn task_force_mut(&mut self, id: TaskForceId) -> Option<&mut TaskForceState> {
        self.task_forces.get_mut(&id)
    }

    pub(crate) fn task_forces_mut(&mut self) -> impl Iterator<Item = &mut TaskForceState> {
        self.task_forces.values_mut()
    }

    pub(crate) fn task_force_of_ship(&self, ship: ShipId) -> Option<TaskForceId> {
        self.task_forces()
            .find_map(|(id, force)| force.ships.contains_key(&ship).then_some(id))
    }

    /// Start a force with one ship, which leaves its previous force.
    pub(crate) fn create_task_force(
        &mut self,
        id: TaskForceId,
        location: OceanZoneId,
        nation: NationId,
        ship: ShipId,
    ) {
        self.detach(ship);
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
    }

    pub fn insert_task_force(&mut self, id: TaskForceId, force: TaskForceState) {
        self.task_forces.insert(id, force);
        self.elect_flagship(id);
    }

    /// The ships become loose. The caller settles the force's marker and mission.
    pub(crate) fn release_task_force(&mut self, id: TaskForceId) -> Option<TaskForceState> {
        self.task_forces.shift_remove(&id)
    }

    /// Release the ships but keep the force, ready to assemble in another zone.
    pub(crate) fn empty_task_force_into(&mut self, id: TaskForceId, zone: OceanZoneId) {
        let force = &mut self.task_forces[&id];
        force.ships.clear();
        force.flagship = None;
        force.location = zone;
    }

    /// TTaskForce::Add inserts before the first ship of equal or higher
    /// toolbar class. The roster, order execution and save writer all walk
    /// this same sequence.
    pub(crate) fn assign_ship(&mut self, ship: ShipId, id: TaskForceId) {
        if self.task_force_of_ship(ship) == Some(id) {
            return;
        }
        self.detach(ship);
        let Some(force) = self.task_force(id) else {
            return;
        };
        let slot = |id: ShipId| NAVY_DESCRIPTORS[self[id].ship_type].toolbar_class;
        let incoming = slot(ship);
        let index = force
            .ship_ids()
            .position(|id| slot(id) >= incoming)
            .unwrap_or(force.ships.len());
        let flagship = force
            .flagship
            .into_iter()
            .chain([ship])
            .max_by_key(|&id| self.flagship_rank(id));
        let force = &mut self.task_forces[&id];
        force.ships.shift_insert(index, ship, true);
        force.flagship = flagship;
    }

    fn detach(&mut self, ship: ShipId) {
        let Some(id) = self.task_force_of_ship(ship) else {
            return;
        };
        let force = &mut self.task_forces[&id];
        force.ships.shift_remove(&ship);
        if force.flagship == Some(ship) {
            self.elect_flagship(id);
        }
    }

    /// Set the selection of every ship in a force, in roster order.
    pub(crate) fn select_ships(
        &mut self,
        id: TaskForceId,
        mut select: impl FnMut(&ShipState) -> bool,
    ) {
        for (ship, selected) in &mut self.task_forces[&id].ships {
            *selected = select(&self.ships[ship]);
        }
    }

    /// Change one ship's selection. Selecting a reserved ship frees it.
    pub(crate) fn update_ship_selection(
        &mut self,
        id: TaskForceId,
        ship: ShipId,
        update: impl FnOnce(bool) -> bool,
    ) -> Option<bool> {
        let node = self.task_force_mut(id)?.ships.get_mut(&ship)?;
        let selected = update(*node);
        *node = selected;
        if selected && let Some(state) = self.ship_mut(ship) {
            state.selection = ShipSelection::Available;
        }
        Some(selected)
    }

    /// `TTaskForce::FreeAvailables`.
    pub(crate) fn detach_unselected_ships(&mut self, id: TaskForceId) {
        if let Some(force) = self.task_force_mut(id) {
            force.ships.retain(|_, selected| *selected);
            self.elect_flagship(id);
        }
    }

    pub(crate) fn elect_flagship(&mut self, id: TaskForceId) {
        if let Some(force) = self.task_force(id) {
            self.task_forces[&id].flagship = force
                .ship_ids()
                .max_by_key(|&ship| self.flagship_rank(ship));
        }
    }

    /// TShip::Finest compares these fields in order. Callers break exact
    /// ties according to the list they are traversing.
    pub(crate) fn ship_rank(&self, id: ShipId) -> impl Ord {
        let ship = &self[id];
        (
            self.admiral_assigned_to(id)
                .map(|(_, admiral)| admiral.experience),
            ship.ship_type.retail(),
            ship.experience / 100,
            ship.strength,
        )
    }

    fn flagship_rank(&self, id: ShipId) -> impl Ord {
        // Keep the creation-order tie break independent of toolbar ordering.
        (self.ship_rank(id), id)
    }

    /// The flagship's admiral takes the full award. The ships share theirs.
    pub(crate) fn award_experience(&mut self, id: TaskForceId, points: i32) {
        let force = &self.task_forces[&id];
        if force.is_empty() {
            return;
        }
        if let Some(flagship) = force.flagship
            && let Some(admiral) = self
                .admirals
                .values_mut()
                .find(|admiral| admiral.ship == Some(flagship))
        {
            admiral.experience = admiral.experience.wrapping_add(points as i16).min(499);
        }
        let gain = (points * 3 / force.ships.len() as i32) as i16;
        for ship in force.ships.keys() {
            let ship = &mut self.ships[ship];
            ship.experience = ship.experience.wrapping_add(gain).min(499);
        }
    }
}

impl Index<ShipId> for Navy {
    type Output = ShipState;

    fn index(&self, id: ShipId) -> &ShipState {
        &self.ships[&id]
    }
}

impl IndexMut<ShipId> for Navy {
    fn index_mut(&mut self, id: ShipId) -> &mut ShipState {
        &mut self.ships[&id]
    }
}

impl Index<TaskForceId> for Navy {
    type Output = TaskForceState;

    fn index(&self, id: TaskForceId) -> &TaskForceState {
        &self.task_forces[&id]
    }
}

impl IndexMut<TaskForceId> for Navy {
    fn index_mut(&mut self, id: TaskForceId) -> &mut TaskForceState {
        &mut self.task_forces[&id]
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShipType;

    const NATION: NationId = NationId::new(0);
    const ZONE: OceanZoneId = OceanZoneId::new(0);

    #[test]
    fn every_change_keeps_membership_flagships_and_admirals_consistent() {
        let ship = |ship_type| ShipState {
            ship_type,
            location: ZONE,
            aggression: NavalAggression::Balanced,
            nation: NATION,
            name: String::new(),
            strength: 100,
            experience: 0,
            selection: ShipSelection::Available,
        };
        let [liner, frigate, spare] = [0, 1, 2].map(ShipId::new);
        let [first, second] = [0, 1].map(TaskForceId::new);
        let admiral = crate::ObjectIdAllocator::default().admiral();
        let mut navy = Navy::default();
        navy.insert_ship(liner, ship(ShipType::ShipOfTheLine));
        navy.insert_ship(frigate, ship(ShipType::Frigate));
        navy.insert_ship(spare, ship(ShipType::Frigate));
        navy.insert_admiral(
            admiral,
            AdmiralState {
                nation: NATION,
                name: String::new(),
                experience: 100,
                ship: Some(liner),
            },
        );

        navy.create_task_force(first, ZONE, NATION, frigate);
        navy.assign_ship(liner, first);
        assert_eq!(navy[first].flagship(), Some(liner));

        // A transfer leaves the old force with a flagship of its own.
        navy.create_task_force(second, ZONE, NATION, liner);
        assert_eq!(navy.task_force_of_ship(liner), Some(second));
        assert!(navy[first].ships().eq([(frigate, true)]));
        assert_eq!(navy[first].flagship(), Some(frigate));

        navy.remove_ship(liner);
        assert!(navy[second].is_empty());
        assert_eq!(navy[second].flagship(), None);
        assert!(navy.admirals().all(|(_, admiral)| admiral.ship.is_none()));

        // The force follows its new admiral.
        navy.assign_ship(spare, first);
        navy.reassign_admiral(admiral);
        assert!(
            navy.admiral_assigned_to(navy[first].flagship().unwrap())
                .is_some()
        );

        navy.release_task_force(first);
        assert_eq!(navy.task_force_of_ship(spare), None);
        navy.remove_ship(frigate);
        navy.remove_ship(spare);
        navy.reassign_admiral(admiral);
        assert_eq!(navy.admirals().len(), 0);
    }
}
