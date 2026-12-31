//! The fleet: ships, their admirals and the task forces they sail in.
//!
//! A ship belongs to at most one force, a force's flagship is one of its
//! members, and an admiral commands a ship that exists. Only this module can
//! change those links, and it refuses initial ones that break them. Orders,
//! missions, the map and combat belong to [`GameSnapshot`](crate::GameSnapshot).

use crate::navy_orders::NAVY_DESCRIPTORS;
use crate::{
    AdmiralId, AdmiralState, NationId, NavalAggression, OceanZoneId, ShipId, ShipSelection,
    ShipState, TaskForceId, TaskForceOrder, TaskForceTarget, TileId,
};
use bevy_ecs::prelude::Resource;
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

/// The orders and standing of a force, for writing. Its members and flagship
/// only change through [`Navy`].
pub(crate) struct TaskForceMut<'a> {
    pub aggression: &'a mut NavalAggression,
    pub order: &'a mut TaskForceOrder,
    pub target: &'a mut TaskForceTarget,
    pub defeated: &'a mut bool,
    pub order_marker: &'a mut Option<TileId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum InvalidNavy {
    #[error("task force {0:?} appears twice")]
    RepeatedForce(TaskForceId),
    #[error("task force {0:?} contains the unknown ship {1:?}")]
    UnknownMember(TaskForceId, ShipId),
    #[error("ship {0:?} belongs to two task forces")]
    SharedShip(ShipId),
    #[error("the flagship of task force {0:?} is not one of its ships")]
    ForeignFlagship(TaskForceId),
    #[error("admiral {0:?} commands an unknown ship")]
    UnknownCommand(AdmiralId),
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Resource, Serialize)]
#[serde(try_from = "NavyParts")]
pub struct Navy {
    ships: IndexMap<ShipId, ShipState>,
    admirals: IndexMap<AdmiralId, AdmiralState>,
    task_forces: IndexMap<TaskForceId, TaskForceState>,
}

#[derive(Deserialize)]
struct NavyParts {
    ships: IndexMap<ShipId, ShipState>,
    admirals: IndexMap<AdmiralId, AdmiralState>,
    task_forces: IndexMap<TaskForceId, TaskForceState>,
}

impl TryFrom<NavyParts> for Navy {
    type Error = InvalidNavy;

    fn try_from(parts: NavyParts) -> Result<Self, InvalidNavy> {
        let flagships = parts
            .task_forces
            .iter()
            .map(|(&id, force)| (id, force.flagship))
            .collect::<Vec<_>>();
        let mut navy = Self::from_parts(parts.ships, parts.admirals, parts.task_forces)?;
        // Battle damage changes a ship's rank without electing a new flagship.
        for (id, flagship) in flagships {
            let force = &mut navy.task_forces[&id];
            let valid = match flagship {
                Some(ship) => force.ships.contains_key(&ship),
                None => force.ships.is_empty(),
            };
            if !valid {
                return Err(InvalidNavy::ForeignFlagship(id));
            }
            force.flagship = flagship;
        }
        Ok(navy)
    }
}

impl Navy {
    /// Saves store the members of a force but not its flagship.
    pub fn from_parts(
        ships: impl IntoIterator<Item = (ShipId, ShipState)>,
        admirals: impl IntoIterator<Item = (AdmiralId, AdmiralState)>,
        task_forces: impl IntoIterator<Item = (TaskForceId, TaskForceState)>,
    ) -> Result<Self, InvalidNavy> {
        let mut navy = Self {
            ships: ships.into_iter().collect(),
            ..Self::default()
        };
        // Admirals come first because they decide which ship leads a force.
        for (id, admiral) in admirals {
            navy.insert_admiral(id, admiral)?;
        }
        for (id, force) in task_forces {
            navy.insert_task_force(id, force)?;
        }
        Ok(navy)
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

    pub fn insert_admiral(
        &mut self,
        id: AdmiralId,
        admiral: AdmiralState,
    ) -> Result<(), InvalidNavy> {
        if admiral
            .ship
            .is_some_and(|ship| !self.ships.contains_key(&ship))
        {
            return Err(InvalidNavy::UnknownCommand(id));
        }
        self.admirals.insert(id, admiral);
        Ok(())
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

    pub(crate) fn task_force_mut(&mut self, id: TaskForceId) -> Option<TaskForceMut<'_>> {
        let force = self.task_forces.get_mut(&id)?;
        Some(TaskForceMut {
            aggression: &mut force.aggression,
            order: &mut force.order,
            target: &mut force.target,
            defeated: &mut force.defeated,
            order_marker: &mut force.order_marker,
        })
    }

    /// The writable part of a force known to exist.
    pub(crate) fn force_mut(&mut self, id: TaskForceId) -> TaskForceMut<'_> {
        self.task_force_mut(id).expect("the task force exists")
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
        assert!(self.ships.contains_key(&ship), "{ship:?} exists");
        self.detach(ship);
        let previous = self.task_forces.insert(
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
        assert!(previous.is_none(), "{id:?} is a new force");
    }

    /// Add a force of loose ships and elect its flagship.
    pub fn insert_task_force(
        &mut self,
        id: TaskForceId,
        force: TaskForceState,
    ) -> Result<(), InvalidNavy> {
        if self.task_forces.contains_key(&id) {
            return Err(InvalidNavy::RepeatedForce(id));
        }
        for ship in force.ship_ids() {
            if !self.ships.contains_key(&ship) {
                return Err(InvalidNavy::UnknownMember(id, ship));
            }
            if self.task_force_of_ship(ship).is_some() {
                return Err(InvalidNavy::SharedShip(ship));
            }
        }
        self.task_forces.insert(id, force);
        self.elect_flagship(id);
        Ok(())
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
    /// this same sequence. The ship stays where it is if the force is gone.
    pub(crate) fn assign_ship(&mut self, ship: ShipId, id: TaskForceId) {
        if self.task_force_of_ship(ship) == Some(id) || !self.task_forces.contains_key(&id) {
            return;
        }
        self.detach(ship);
        let force = &self[id];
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
        let node = self.task_forces.get_mut(&id)?.ships.get_mut(&ship)?;
        let selected = update(*node);
        *node = selected;
        if selected && let Some(state) = self.ship_mut(ship) {
            state.selection = ShipSelection::Available;
        }
        Some(selected)
    }

    /// `TTaskForce::FreeAvailables`.
    pub(crate) fn detach_unselected_ships(&mut self, id: TaskForceId) {
        if let Some(force) = self.task_forces.get_mut(&id) {
            force.ships.retain(|_, selected| *selected);
            self.elect_flagship(id);
        }
    }

    /// Mark every force ready to fight again.
    pub(crate) fn clear_defeats(&mut self) {
        for force in self.task_forces.values_mut() {
            force.defeated = false;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ShipType;

    const NATION: NationId = NationId::new(0);
    const ZONE: OceanZoneId = OceanZoneId::new(0);
    const LINER: ShipId = ShipId::new(0);
    const FRIGATE: ShipId = ShipId::new(1);
    const SPARE: ShipId = ShipId::new(2);
    const MISSING: ShipId = ShipId::new(9);
    const FIRST: TaskForceId = TaskForceId::new(0);
    const SECOND: TaskForceId = TaskForceId::new(1);

    fn ship(ship_type: ShipType) -> ShipState {
        ShipState {
            ship_type,
            location: ZONE,
            aggression: NavalAggression::Balanced,
            nation: NATION,
            name: String::new(),
            strength: 100,
            experience: 0,
            selection: ShipSelection::Available,
        }
    }

    fn ships() -> [(ShipId, ShipState); 3] {
        [
            (LINER, ship(ShipType::ShipOfTheLine)),
            (FRIGATE, ship(ShipType::Frigate)),
            (SPARE, ship(ShipType::Frigate)),
        ]
    }

    fn force(ships: impl IntoIterator<Item = ShipId>) -> TaskForceState {
        TaskForceState::from_parts(
            NavalAggression::Balanced,
            TaskForceOrder::None,
            TaskForceTarget::None,
            ZONE,
            NATION,
            false,
            None,
            ships.into_iter().map(|ship| (ship, true)).collect(),
        )
    }

    fn admiral(ship: ShipId) -> (AdmiralId, AdmiralState) {
        (
            crate::ObjectIdAllocator::default().admiral(),
            AdmiralState {
                nation: NATION,
                name: String::new(),
                experience: 100,
                ship: Some(ship),
            },
        )
    }

    fn assert_consistent(navy: &Navy) {
        let mut members = HashSet::new();
        for (id, force) in navy.task_forces() {
            for ship in force.ship_ids() {
                assert!(navy.ship(ship).is_some(), "{id:?} lists {ship:?}");
                assert!(members.insert(ship), "{ship:?} is in two forces");
            }
            assert_eq!(force.flagship().is_none(), force.is_empty());
            assert!(
                force
                    .flagship()
                    .is_none_or(|ship| force.ship_selected(ship).is_some())
            );
        }
        for (_, admiral) in navy.admirals() {
            assert!(admiral.ship.is_none_or(|ship| navy.ship(ship).is_some()));
        }
    }

    #[test]
    fn every_operation_keeps_membership_flagships_and_admirals_consistent() {
        let admiral = admiral(LINER);
        let commander = admiral.0;
        let mut navy = Navy::from_parts(ships(), [admiral], [(FIRST, force([FRIGATE]))]).unwrap();
        let mut run = |operation: &dyn Fn(&mut Navy)| {
            operation(&mut navy);
            assert_consistent(&navy);
        };

        run(&|navy| {
            navy.assign_ship(LINER, FIRST);
            assert_eq!(navy[FIRST].flagship(), Some(LINER));
        });
        run(&|navy| {
            // A ship sent to a force that is gone stays where it was.
            navy.assign_ship(LINER, SECOND);
            assert_eq!(navy.task_force_of_ship(LINER), Some(FIRST));
        });
        run(&|navy| {
            // A transfer leaves the old force with a flagship of its own.
            navy.create_task_force(SECOND, ZONE, NATION, LINER);
            assert_eq!(navy.task_force_of_ship(LINER), Some(SECOND));
            assert_eq!(navy[FIRST].flagship(), Some(FRIGATE));
        });
        run(&|navy| {
            navy.remove_ship(LINER);
            assert!(navy[SECOND].is_empty());
        });
        run(&|navy| {
            // The force follows its new admiral.
            navy.assign_ship(SPARE, FIRST);
            navy.reassign_admiral(commander);
            let flagship = navy[FIRST].flagship().unwrap();
            assert!(navy.admiral_assigned_to(flagship).is_some());
        });
        run(&|navy| {
            let flagship = navy[FIRST].flagship().unwrap();
            navy.update_ship_selection(FIRST, flagship, |_| false);
            navy.detach_unselected_ships(FIRST);
            assert_eq!(navy[FIRST].ships().len(), 1);
            assert_eq!(navy.task_force_of_ship(flagship), None);
        });
        run(&|navy| {
            navy.empty_task_force_into(FIRST, ZONE);
            assert_eq!(navy.task_force_of_ship(FRIGATE), None);
        });
        run(&|navy| {
            navy.assign_ship(FRIGATE, FIRST);
            navy.release_task_force(FIRST);
            assert_eq!(navy.task_force_of_ship(FRIGATE), None);
        });
        run(&|navy| {
            navy.remove_ship(FRIGATE);
            navy.remove_ship(SPARE);
            navy.reassign_admiral(commander);
            assert_eq!(navy.admirals().len(), 0);
        });
    }

    #[test]
    fn a_fleet_with_broken_links_cannot_be_built() {
        let build = |forces: Vec<_>| Navy::from_parts(ships(), [], forces);
        assert_eq!(
            build(vec![(FIRST, force([LINER])), (SECOND, force([LINER]))]),
            Err(InvalidNavy::SharedShip(LINER))
        );
        assert_eq!(
            build(vec![(FIRST, force([MISSING]))]),
            Err(InvalidNavy::UnknownMember(FIRST, MISSING))
        );
        assert_eq!(
            build(vec![(FIRST, force([LINER])), (FIRST, force([SPARE]))]),
            Err(InvalidNavy::RepeatedForce(FIRST))
        );
        let admiral = admiral(MISSING);
        let id = admiral.0;
        assert_eq!(
            Navy::from_parts(ships(), [admiral], []),
            Err(InvalidNavy::UnknownCommand(id))
        );
    }

    #[test]
    fn a_deserialized_fleet_keeps_its_flagship_and_is_checked() {
        let mut navy = Navy::from_parts(ships(), [], [(FIRST, force([LINER, FRIGATE]))]).unwrap();
        // Damage alone does not replace the flagship.
        navy[LINER].ship_type = ShipType::Frigate;
        navy[LINER].strength = 1;
        let mut json = serde_json::to_value(&navy).unwrap();
        assert_eq!(serde_json::from_value::<Navy>(json.clone()).unwrap(), navy);

        let flagship = json
            .pointer_mut("/task_forces/0/flagship")
            .expect("the first force");
        *flagship = serde_json::to_value(SPARE).unwrap();
        assert!(serde_json::from_value::<Navy>(json).is_err());
    }
}
