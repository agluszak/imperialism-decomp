pub(crate) mod record;
use crate::components::{Experience, Owner, Strength, UnitName};
use crate::{
    AdmiralId, NationId, NavalAggression, OceanZoneId, ShipId, ShipSelection, ShipType,
    TaskForceId, TaskForceOrder, TaskForceTarget, TileId,
};
use bevy_ecs::prelude::*;
use indexmap::IndexMap;
pub use record::{AdmiralRecord, ShipRecord, TaskForceRecord};

/// The sea zone of a ship or task force.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct SeaZone(pub OceanZoneId);

/// The task force a ship sails in.
#[derive(Component)]
#[relationship(relationship_target = FleetMembers)]
pub struct MemberOf(pub Entity);

impl MemberOf {
    pub fn get(&self) -> Entity {
        self.0
    }
}

/// The ships of a task force in toolbar order. A force without ships has none.
#[derive(Component)]
#[relationship_target(relationship = MemberOf)]
pub struct FleetMembers(Vec<Entity>);

/// Whether a ship takes part in the next order given to its task force.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct JoinsOrder(pub bool);

/// The ship an admiral leads. An admiral without one waits ashore.
#[derive(Component)]
#[relationship(relationship_target = LedBy)]
pub struct Leads(pub Entity);

/// The admirals of a ship. The first one leads.
#[derive(Component)]
#[relationship_target(relationship = Leads)]
pub struct LedBy(Vec<Entity>);

/// The ship that leads a task force. Battle damage does not replace it.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Flagship(pub Option<Entity>);

/// Whether a task force lost a battle this turn.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Defeated(pub bool);

/// The map tile that shows a task force's order.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct OrderMarker(pub Option<TileId>);

/// Every ship, admiral and task force in the order it was created.
#[derive(Default, Resource)]
pub struct FleetRoster {
    pub ships: IndexMap<ShipId, Entity>,
    pub admirals: IndexMap<AdmiralId, Entity>,
    pub task_forces: IndexMap<TaskForceId, Entity>,
}

impl FleetRoster {
    /// The ship that saves and captures call by this number.
    pub fn ship(&self, id: ShipId) -> Option<Entity> {
        self.ships.get(&id).copied()
    }

    pub fn task_force(&self, id: TaskForceId) -> Option<Entity> {
        self.task_forces.get(&id).copied()
    }

    pub fn task_force_ids(&self) -> impl Iterator<Item = TaskForceId> + '_ {
        self.task_forces.keys().copied()
    }

    /// Ships in creation order. Retail visits the newest first.
    pub fn ships(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.ships.values().copied()
    }

    pub fn admirals(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.admirals.values().copied()
    }

    pub fn task_forces(&self) -> impl DoubleEndedIterator<Item = Entity> + '_ {
        self.task_forces.values().copied()
    }
}

/// `TShip::Finest` compares these facts in order. Callers break exact ties
/// according to the list they are traversing.
pub fn finest(
    admiral_experience: Option<i16>,
    ship_type: ShipType,
    experience: i16,
    strength: i16,
) -> impl Ord {
    (
        admiral_experience,
        ship_type.retail(),
        experience / 100,
        strength,
    )
}

pub fn insert_ship(id: ShipId, ship: ShipRecord, world: &mut World) -> Entity {
    let entity = world
        .spawn((
            id,
            ship.ship_type,
            Owner(ship.nation),
            UnitName(ship.name),
            SeaZone(ship.location),
            JoinsOrder(true),
            ship.aggression,
            Strength(ship.strength),
            Experience(ship.experience),
            ship.selection,
        ))
        .id();
    world.resource_mut::<FleetRoster>().ships.insert(id, entity);
    entity
}

fn insert_admiral(id: AdmiralId, admiral: AdmiralRecord, world: &mut World) {
    let roster = world.resource::<FleetRoster>();
    let ship = admiral.ship.map(|ship| roster.ships[&ship]);
    let entity = hire_admiral(id, admiral.nation, admiral.name, ship, world);
    world
        .entity_mut(entity)
        .insert(Experience(admiral.experience));
}

pub fn hire_admiral(
    id: AdmiralId,
    nation: NationId,
    name: String,
    ship: Option<Entity>,
    world: &mut World,
) -> Entity {
    let mut admiral = world.spawn((id, Owner(nation), UnitName(name), Experience(0)));
    if let Some(ship) = ship {
        admiral.insert(Leads(ship));
    }
    let admiral = admiral.id();
    world
        .resource_mut::<FleetRoster>()
        .admirals
        .insert(id, admiral);
    admiral
}

/// Load a force of loose ships that has already elected its flagship.
pub fn insert_task_force(id: TaskForceId, force: TaskForceRecord, world: &mut World) {
    let roster = world.resource::<FleetRoster>();
    assert!(
        !roster.task_forces.contains_key(&id),
        "{id:?} is a new force"
    );
    let flagship = force.flagship.map(|ship| roster.ships[&ship]);
    let members = force
        .ships
        .iter()
        .map(|(ship, &selected)| (roster.ships[ship], JoinsOrder(selected)))
        .collect::<Vec<_>>();
    let entity = world
        .spawn((
            id,
            Owner(force.nation),
            SeaZone(force.location),
            Flagship(flagship),
            force.aggression,
            force.order,
            force.target,
            Defeated(force.defeated),
            OrderMarker(force.order_marker),
        ))
        .id();
    for (ship, joins_order) in members {
        world
            .entity_mut(ship)
            .insert((MemberOf(entity), joins_order));
    }
    world
        .resource_mut::<FleetRoster>()
        .task_forces
        .insert(id, entity);
}
