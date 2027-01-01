//! The fleet as plain data, for saves, comparisons and test setup.
//!
//! A ship belongs to at most one force, a force's flagship is one of its
//! members, and an admiral commands a ship that exists. A record refuses links
//! that break this.

use super::*;
use crate::game::GamePart;
use bevy_ecs::query::{ReadOnlyQueryData, ReleaseStateQueryData, SingleEntityQueryData};
use serde::{Deserialize, Serialize};
use std::ops::{Index, IndexMut};

/// A ship outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShipRecord {
    pub ship_type: ShipType,
    pub location: OceanZoneId,
    pub aggression: NavalAggression,
    pub nation: NationId,
    pub name: String,
    pub strength: i16,
    pub experience: i16,
    pub selection: ShipSelection,
}

/// An admiral outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdmiralRecord {
    pub nation: NationId,
    pub name: String,
    pub experience: i16,
    pub ship: Option<ShipId>,
}

/// A task force outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TaskForceRecord {
    pub aggression: NavalAggression,
    pub order: TaskForceOrder,
    pub target: TaskForceTarget,
    pub location: OceanZoneId,
    pub nation: NationId,
    pub defeated: bool,
    pub order_marker: Option<TileId>,
    pub flagship: Option<ShipId>,
    /// Every member in toolbar order, and whether it joins the next order.
    pub(super) ships: IndexMap<ShipId, bool>,
}

impl TaskForceRecord {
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

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(try_from = "NavyParts")]
pub struct NavyRecord {
    ships: IndexMap<ShipId, ShipRecord>,
    admirals: IndexMap<AdmiralId, AdmiralRecord>,
    task_forces: IndexMap<TaskForceId, TaskForceRecord>,
}

#[derive(Deserialize)]
struct NavyParts {
    ships: IndexMap<ShipId, ShipRecord>,
    admirals: IndexMap<AdmiralId, AdmiralRecord>,
    task_forces: IndexMap<TaskForceId, TaskForceRecord>,
}

impl TryFrom<NavyParts> for NavyRecord {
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

impl NavyRecord {
    /// Saves store the members of a force but not its flagship.
    pub fn from_parts(
        ships: impl IntoIterator<Item = (ShipId, ShipRecord)>,
        admirals: impl IntoIterator<Item = (AdmiralId, AdmiralRecord)>,
        task_forces: impl IntoIterator<Item = (TaskForceId, TaskForceRecord)>,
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
    ) -> impl DoubleEndedIterator<Item = (ShipId, &ShipRecord)> + ExactSizeIterator {
        self.ships.iter().map(|(&id, ship)| (id, ship))
    }

    /// Ships are listed in creation order. Retail visits the newest first.
    pub fn insert_ship(&mut self, id: ShipId, ship: ShipRecord) {
        self.ships.insert(id, ship);
    }

    pub fn admirals(
        &self,
    ) -> impl DoubleEndedIterator<Item = (AdmiralId, &AdmiralRecord)> + ExactSizeIterator {
        self.admirals.iter().map(|(&id, admiral)| (id, admiral))
    }

    pub fn insert_admiral(
        &mut self,
        id: AdmiralId,
        admiral: AdmiralRecord,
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

    pub fn task_forces(
        &self,
    ) -> impl DoubleEndedIterator<Item = (TaskForceId, &TaskForceRecord)> + ExactSizeIterator {
        self.task_forces.iter().map(|(&id, force)| (id, force))
    }

    pub(crate) fn task_force_of_ship(&self, ship: ShipId) -> Option<TaskForceId> {
        self.task_forces()
            .find_map(|(id, force)| force.ships.contains_key(&ship).then_some(id))
    }

    /// Add a force of loose ships and elect its flagship.
    pub fn insert_task_force(
        &mut self,
        id: TaskForceId,
        force: TaskForceRecord,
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

    fn elect_flagship(&mut self, id: TaskForceId) {
        self.task_forces[&id].flagship = self[id].ship_ids().max_by_key(|&id| {
            let admiral = self
                .admirals
                .values()
                .find(|admiral| admiral.ship == Some(id));
            let ship = &self[id];
            (
                finest(
                    admiral.map(|admiral| admiral.experience),
                    ship.ship_type,
                    ship.experience,
                    ship.strength,
                ),
                id,
            )
        });
    }
}

impl GamePart for NavyRecord {
    fn install(self, world: &mut World) {
        Self::remove(world);
        world.init_resource::<FleetRoster>();
        // A fleet can be read before anything in it has a link.
        world.register_component::<MemberOf>();
        world.register_component::<FleetMembers>();
        world.register_component::<Leads>();
        world.register_component::<LedBy>();
        for (id, ship) in self.ships {
            insert_ship(id, ship, world);
        }
        for (id, admiral) in self.admirals {
            insert_admiral(id, admiral, world);
        }
        for (id, force) in self.task_forces {
            insert_task_force(id, force, world);
        }
    }

    fn capture(world: &World) -> Self {
        fn read<D: ReadOnlyQueryData + ReleaseStateQueryData + SingleEntityQueryData>(
            world: &World,
            entity: Entity,
        ) -> D::Item<'_, 'static> {
            world
                .entity(entity)
                .get_components::<D>()
                .expect("the roster lists complete entities")
        }
        let ship_id = |entity| *read::<&ShipId>(world, entity);
        let roster = world.resource::<FleetRoster>();
        type Ship = (
            &'static ShipType,
            &'static SeaZone,
            &'static NavalAggression,
            &'static Owner,
            &'static UnitName,
            &'static Strength,
            &'static Experience,
            &'static ShipSelection,
        );
        let ships = roster.ships.iter().map(|(&id, &entity)| {
            let (ship_type, zone, aggression, owner, name, strength, experience, selection) =
                read::<Ship>(world, entity);
            let record = ShipRecord {
                ship_type: *ship_type,
                location: zone.0,
                aggression: *aggression,
                nation: owner.0,
                name: name.0.clone(),
                strength: strength.0,
                experience: experience.0,
                selection: *selection,
            };
            (id, record)
        });
        type Admiral = (
            &'static Owner,
            &'static UnitName,
            &'static Experience,
            Option<&'static Leads>,
        );
        let admirals = roster.admirals.iter().map(|(&id, &entity)| {
            let (owner, name, experience, leads) = read::<Admiral>(world, entity);
            let record = AdmiralRecord {
                nation: owner.0,
                name: name.0.clone(),
                experience: experience.0,
                ship: leads.map(|ship| ship_id(ship.0)),
            };
            (id, record)
        });
        type TaskForce = (
            &'static NavalAggression,
            &'static TaskForceOrder,
            &'static TaskForceTarget,
            &'static SeaZone,
            &'static Owner,
            &'static Defeated,
            &'static OrderMarker,
            &'static Flagship,
            Option<&'static FleetMembers>,
        );
        let task_forces = roster.task_forces.iter().map(|(&id, &entity)| {
            let (aggression, order, target, zone, owner, defeated, marker, flagship, members) =
                read::<TaskForce>(world, entity);
            let record = TaskForceRecord {
                aggression: *aggression,
                order: *order,
                target: *target,
                location: zone.0,
                nation: owner.0,
                defeated: defeated.0,
                order_marker: marker.0,
                flagship: flagship.0.map(ship_id),
                ships: members
                    .into_iter()
                    .flat_map(FleetMembers::iter)
                    .map(|ship| (ship_id(ship), read::<&JoinsOrder>(world, ship).0))
                    .collect(),
            };
            (id, record)
        });
        Self {
            ships: ships.collect(),
            admirals: admirals.collect(),
            task_forces: task_forces.collect(),
        }
    }

    fn remove(world: &mut World) {
        let Some(roster) = world.remove_resource::<FleetRoster>() else {
            return;
        };
        for entity in roster
            .task_forces
            .into_values()
            .chain(roster.admirals.into_values())
            .chain(roster.ships.into_values())
        {
            world.despawn(entity);
        }
    }
}

impl Index<ShipId> for NavyRecord {
    type Output = ShipRecord;

    fn index(&self, id: ShipId) -> &ShipRecord {
        &self.ships[&id]
    }
}

impl IndexMut<ShipId> for NavyRecord {
    fn index_mut(&mut self, id: ShipId) -> &mut ShipRecord {
        &mut self.ships[&id]
    }
}

impl Index<TaskForceId> for NavyRecord {
    type Output = TaskForceRecord;

    fn index(&self, id: TaskForceId) -> &TaskForceRecord {
        &self.task_forces[&id]
    }
}

impl IndexMut<TaskForceId> for NavyRecord {
    fn index_mut(&mut self, id: TaskForceId) -> &mut TaskForceRecord {
        &mut self.task_forces[&id]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NATION: NationId = NationId::new(0);
    const ZONE: OceanZoneId = OceanZoneId::new(0);
    const LINER: ShipId = ShipId::new(0);
    const FRIGATE: ShipId = ShipId::new(1);
    const SPARE: ShipId = ShipId::new(2);
    const MISSING: ShipId = ShipId::new(9);
    const FIRST: TaskForceId = TaskForceId::new(0);
    const SECOND: TaskForceId = TaskForceId::new(1);

    fn ship(ship_type: ShipType) -> ShipRecord {
        ShipRecord {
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

    fn ships() -> [(ShipId, ShipRecord); 3] {
        [
            (LINER, ship(ShipType::ShipOfTheLine)),
            (FRIGATE, ship(ShipType::Frigate)),
            (SPARE, ship(ShipType::Frigate)),
        ]
    }

    fn force(ships: impl IntoIterator<Item = ShipId>) -> TaskForceRecord {
        TaskForceRecord::from_parts(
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

    fn admiral(ship: ShipId) -> (AdmiralId, AdmiralRecord) {
        (
            crate::ObjectIdAllocator::default().admiral(),
            AdmiralRecord {
                nation: NATION,
                name: String::new(),
                experience: 100,
                ship: Some(ship),
            },
        )
    }

    #[test]
    fn a_fleet_with_broken_links_cannot_be_built() {
        let build = |forces: Vec<_>| NavyRecord::from_parts(ships(), [], forces);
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
            NavyRecord::from_parts(ships(), [admiral], []),
            Err(InvalidNavy::UnknownCommand(id))
        );
    }

    #[test]
    fn a_deserialized_fleet_keeps_its_flagship_and_is_checked() {
        let mut navy =
            NavyRecord::from_parts(ships(), [], [(FIRST, force([LINER, FRIGATE]))]).unwrap();
        // Damage alone does not replace the flagship.
        navy[LINER].ship_type = ShipType::Frigate;
        navy[LINER].strength = 1;
        let mut json = serde_json::to_value(&navy).unwrap();
        assert_eq!(
            serde_json::from_value::<NavyRecord>(json.clone()).unwrap(),
            navy
        );

        let flagship = json
            .pointer_mut("/task_forces/0/flagship")
            .expect("the first force");
        *flagship = serde_json::to_value(SPARE).unwrap();
        assert!(serde_json::from_value::<NavyRecord>(json).is_err());
    }
}
