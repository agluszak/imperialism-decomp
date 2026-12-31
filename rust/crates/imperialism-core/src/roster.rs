//! Game objects that are listed in one fixed order, as entities and as records.

use crate::game::GamePart;
use bevy_ecs::entity::EntityIndexSet;
use bevy_ecs::prelude::{Bundle, Component, Entity, EntityRef, Mut, Resource, World};
use indexmap::IndexMap;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;
use std::hash::Hash;

/// The stable identifier of a kind of game object. Saves and other objects
/// refer to it. Each entity of the kind has it as a component.
pub trait GameObject: Component + Copy + Debug + DeserializeOwned + Eq + Hash + Serialize {
    /// The object outside a running game.
    type Record: Clone + Debug + DeserializeOwned + PartialEq + Serialize;

    fn components(record: Self::Record) -> impl Bundle;

    /// # Panics
    ///
    /// Panics if the entity lacks one of the object's components.
    fn record(entity: EntityRef<'_>) -> Self::Record;
}

/// Every object of one kind in the order retail lists them, which never depends
/// on the order that a query finds them in.
#[derive(Resource)]
pub struct Roster<Id: GameObject>(IndexMap<Id, Entity>);

impl<Id: GameObject> Default for Roster<Id> {
    fn default() -> Self {
        Self(IndexMap::new())
    }
}

impl<Id: GameObject> Roster<Id> {
    pub(crate) fn get(&self, id: Id) -> Option<Entity> {
        self.0.get(&id).copied()
    }

    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    pub(crate) fn entities(&self) -> impl DoubleEndedIterator<Item = Entity> + ExactSizeIterator {
        self.0.values().copied()
    }

    /// The listed entities in the form that a query visits mutably in order.
    pub(crate) fn entity_set(&self) -> EntityIndexSet {
        self.entities().collect()
    }
}

/// Add an object to the end of its roster.
pub(crate) fn insert_object<Id: GameObject>(id: Id, record: Id::Record, world: &mut World) {
    let position = world.resource::<Roster<Id>>().len();
    insert_object_at(position, id, record, world);
}

pub(crate) fn insert_object_at<Id: GameObject>(
    position: usize,
    id: Id,
    record: Id::Record,
    world: &mut World,
) {
    let entity = world.spawn((id, Id::components(record))).id();
    let replaced = world
        .resource_mut::<Roster<Id>>()
        .0
        .shift_insert(position, id, entity);
    assert!(replaced.is_none(), "{id:?} is a new object");
}

/// Remove an object. The others keep their order.
pub(crate) fn remove_object<Id: GameObject>(id: Id, world: &mut World) -> Option<Id::Record> {
    let entity = world.resource_mut::<Roster<Id>>().0.shift_remove(&id)?;
    let record = Id::record(world.entity(entity));
    world.despawn(entity);
    Some(record)
}

/// Order every object of one kind by a key, keeping the order of equal ones.
pub(crate) fn sort_objects_by_key<Id: GameObject, K: Ord>(
    world: &mut World,
    mut key: impl FnMut(EntityRef<'_>) -> K,
) {
    world.resource_scope(|world, mut roster: Mut<Roster<Id>>| {
        roster
            .0
            .sort_by_cached_key(|_, &entity| key(world.entity(entity)));
    });
}

/// Every object of one kind as plain data in roster order, for saves,
/// comparisons and test setup.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(transparent, bound = "")]
pub struct Records<Id: GameObject>(IndexMap<Id, Id::Record>);

impl<Id: GameObject> Records<Id> {
    pub fn entries(&self) -> impl ExactSizeIterator<Item = (Id, &Id::Record)> {
        self.0.iter().map(|(&id, record)| (id, record))
    }
}

impl<Id: GameObject> Default for Records<Id> {
    fn default() -> Self {
        Self(IndexMap::new())
    }
}

impl<Id: GameObject> std::ops::Deref for Records<Id> {
    type Target = IndexMap<Id, Id::Record>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<Id: GameObject> std::ops::DerefMut for Records<Id> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl<Id: GameObject> FromIterator<(Id, Id::Record)> for Records<Id> {
    fn from_iter<I: IntoIterator<Item = (Id, Id::Record)>>(objects: I) -> Self {
        Self(objects.into_iter().collect())
    }
}

impl<Id: GameObject> GamePart for Records<Id> {
    fn install(self, world: &mut World) {
        Self::remove(world);
        world.init_resource::<Roster<Id>>();
        for (id, record) in self.0 {
            insert_object(id, record, world);
        }
    }

    fn capture(world: &World) -> Self {
        let roster = world.resource::<Roster<Id>>();
        roster
            .0
            .iter()
            .map(|(&id, &entity)| (id, Id::record(world.entity(entity))))
            .collect()
    }

    fn remove(world: &mut World) {
        let Some(roster) = world.remove_resource::<Roster<Id>>() else {
            return;
        };
        for entity in roster.0.into_values() {
            world.despawn(entity);
        }
    }
}
