//! Provinces. Each one is an entity that carries the facts a game can change.
//!
//! Where a province lies never changes, so that part stays in the dense tables
//! of [`MapMgr`](crate::MapMgr) beside the tiles.

use crate::game::GamePart;
use crate::{
    FortLevel, MajorNationTable, MapMgr, NationId, ProvinceDevelopmentStage, ProvinceId,
    ProvinceTable, ResourceTable, TileId,
};
use bevy_ecs::component::Mutable;
use bevy_ecs::prelude::*;
use serde::{Deserialize, Serialize};
use std::ops::Index;

/// The entity of each province.
#[derive(Debug, Resource)]
pub struct ProvinceEntities(ProvinceTable<Entity>);

impl Index<ProvinceId> for ProvinceEntities {
    type Output = Entity;

    fn index(&self, province: ProvinceId) -> &Entity {
        &self.0[province]
    }
}

impl ProvinceEntities {
    /// One fact about a province.
    pub fn read<'a, C: Component>(&self, province: ProvinceId, facts: &'a Query<&C>) -> &'a C {
        facts
            .get(self[province])
            .expect("a province has all its components")
    }

    pub(crate) fn write<'a, C: Component<Mutability = Mutable>>(
        &self,
        province: ProvinceId,
        facts: &'a mut Query<&mut C>,
    ) -> Mut<'a, C> {
        facts
            .get_mut(self[province])
            .expect("a province has all its components")
    }
}

/// The nation that holds a province.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct ProvinceOwner(pub Option<NationId>);

pub type ProvinceOwners<'w, 's> = Query<'w, 's, &'static ProvinceOwner>;

#[derive(Clone, Component, Debug, Eq, PartialEq)]
pub struct ProvinceName(pub String);

#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Fortification(pub FortLevel);

impl Fortification {
    pub(crate) fn increment(&mut self) {
        self.0 = self
            .0
            .next()
            .expect("cannot build beyond the maximum retail fort level");
    }
}

/// How far a province's town and the industry around it have grown.
#[derive(Clone, Component, Debug, Eq, PartialEq)]
pub struct Development {
    pub stage: ProvinceDevelopmentStage,
    pub by_resource: ResourceTable<i16>,
    /// The turn that growth last looked at the province.
    pub last_turn_tick: i16,
}

/// What a province is worth to a nation that considers taking it.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct CityScore(pub i32);

/// The great powers whose fleets explored a province.
#[derive(Clone, Component, Debug, Eq, PartialEq)]
pub struct ExploredBy(pub MajorNationTable<bool>);

pub(crate) fn has_nation_neighbor(
    province: ProvinceId,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
) -> bool {
    map.provinces[province]
        .adjacency
        .iter()
        .any(|&neighbor| provinces.read(neighbor, owners).0 == Some(nation))
}

/// `TMapMgr::CollectSecondaryLinks` (0x00517f80) checks ownership of the
/// original province and whether any neighbor has an onward link.
pub(crate) fn has_second_degree_link(
    province: ProvinceId,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
) -> bool {
    provinces.read(province, owners).0 == Some(nation)
        && map.provinces[province]
            .adjacency
            .iter()
            .any(|&neighbor| !map.provinces[neighbor].adjacency.is_empty())
}

/// Where one entry in retail's fixed 384-record province table lies.
///
/// The optional fields are independent: retail has no separate active-record bit.
/// Adjacency preserves the stored prefix order and is limited to the twelve slots
/// present in each retail record.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProvinceLand {
    /// The nation that the map gave the province to.
    pub former_owner: Option<NationId>,
    pub adjacency: Vec<ProvinceId>,
    pub adjacency_anchor_tiles: Vec<TileId>,
    pub region_class: Option<u8>,
    pub city_tile: Option<TileId>,
    pub secondary_neighbor_tile: Option<TileId>,
    pub primary_neighbor_tile: Option<TileId>,
    /// Retail `Province::linkedTileIndices42`, in table-construction order.
    pub linked_tiles: Vec<TileId>,
    pub navy_order_reachable: bool,
    pub resource_presence_mask: i8,
}

/// The changing facts of a province outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProvinceRecord {
    pub owner: Option<NationId>,
    pub name: String,
    pub fort_level: FortLevel,
    pub development_stage: ProvinceDevelopmentStage,
    pub resource_development_by_type: ResourceTable<i16>,
    pub last_turn_tick: i16,
    pub city_score: i32,
    pub explored_by_majors: MajorNationTable<bool>,
}

pub type ProvinceRecords = ProvinceTable<ProvinceRecord>;

impl Default for ProvinceRecord {
    fn default() -> Self {
        Self {
            owner: None,
            name: String::new(),
            fort_level: FortLevel::None,
            development_stage: ProvinceDevelopmentStage::None,
            resource_development_by_type: ResourceTable::default(),
            last_turn_tick: 999,
            city_score: 0,
            explored_by_majors: MajorNationTable::default(),
        }
    }
}

impl GamePart for ProvinceRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        let mut ids = ProvinceId::all();
        let entities = self.map(|province| {
            world
                .spawn((
                    ids.next().expect("the table has one record per province"),
                    ProvinceOwner(province.owner),
                    ProvinceName(province.name),
                    Fortification(province.fort_level),
                    Development {
                        stage: province.development_stage,
                        by_resource: province.resource_development_by_type,
                        last_turn_tick: province.last_turn_tick,
                    },
                    CityScore(province.city_score),
                    ExploredBy(province.explored_by_majors),
                ))
                .id()
        });
        world.insert_resource(ProvinceEntities(entities));
    }

    fn capture(world: &World) -> Self {
        let entities = world.resource::<ProvinceEntities>();
        ProvinceTable::from_fn(|id| {
            let (owner, name, fort, development, score, explored) = world
                .entity(entities[id])
                .get_components::<(
                    &ProvinceOwner,
                    &ProvinceName,
                    &Fortification,
                    &Development,
                    &CityScore,
                    &ExploredBy,
                )>()
                .expect("a province has all its components");
            ProvinceRecord {
                owner: owner.0,
                name: name.0.clone(),
                fort_level: fort.0,
                development_stage: development.stage,
                resource_development_by_type: development.by_resource,
                last_turn_tick: development.last_turn_tick,
                city_score: score.0,
                explored_by_majors: explored.0,
            }
        })
    }

    fn remove(world: &mut World) {
        if let Some(ProvinceEntities(entities)) = world.remove_resource() {
            for &province in entities.as_array() {
                world.despawn(province);
            }
        }
    }
}
