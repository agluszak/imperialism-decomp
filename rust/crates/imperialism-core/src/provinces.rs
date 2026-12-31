//! Provinces. Each one is an entity in a table of fixed size.
//!
//! [`Provinces`] reads the provinces and [`ProvincesMut`] changes the facts that
//! can change during a game. The land of a province is settled with the map.

use crate::game::GamePart;
use crate::{
    FortLevel, MajorNationTable, NationId, ProvinceDevelopmentStage, ProvinceId, ProvinceTable,
    ResourceTable, TileId,
};
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::system::SystemParam;
use serde::{Deserialize, Serialize};

/// The entity of each province.
#[derive(Resource)]
struct ProvinceEntities(ProvinceTable<Entity>);

#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct ProvinceOwner {
    pub owner: Option<NationId>,
    /// The nation that the map gave the province to.
    pub former_owner: Option<NationId>,
}

/// What a province consists of and where it lies.
#[derive(Clone, Component, Debug, Eq, PartialEq)]
#[component(immutable)]
pub struct ProvinceLand {
    pub adjacency: Vec<ProvinceId>,
    pub adjacency_anchor_tiles: Vec<TileId>,
    pub region_class: Option<u8>,
    pub city_tile: Option<TileId>,
    pub secondary_neighbor_tile: Option<TileId>,
    pub primary_neighbor_tile: Option<TileId>,
    pub linked_tiles: Vec<TileId>,
    pub navy_order_reachable: bool,
    pub resource_presence_mask: i8,
}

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

/// How far a province's city and the resources around it have grown.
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

#[derive(QueryData)]
#[query_data(mutable)]
pub struct ProvinceParts {
    pub(crate) ownership: &'static mut ProvinceOwner,
    pub(crate) land: &'static ProvinceLand,
    pub(crate) name: &'static mut ProvinceName,
    pub(crate) fort_level: &'static mut Fortification,
    pub(crate) development: &'static mut Development,
    pub(crate) city_score: &'static mut CityScore,
    pub(crate) explored_by_majors: &'static mut ExploredBy,
}

/// What the rules read about one province.
#[derive(Clone, Copy, Debug)]
pub struct Province<'a> {
    pub owner: Option<NationId>,
    pub former_owner: Option<NationId>,
    pub development_stage: ProvinceDevelopmentStage,
    pub adjacency: &'a [ProvinceId],
    pub region_class: Option<u8>,
    pub fort_level: FortLevel,
    pub city_tile: Option<TileId>,
    pub last_turn_tick: i16,
    pub linked_tiles: &'a [TileId],
    pub resource_development_by_type: &'a ResourceTable<i16>,
    pub explored_by_majors: &'a MajorNationTable<bool>,
    pub city_score: i32,
    pub navy_order_reachable: bool,
    pub resource_presence_mask: i8,
    pub name: &'a str,
}

/// Reads the provinces.
#[derive(SystemParam)]
pub struct Provinces<'w, 's> {
    entities: Res<'w, ProvinceEntities>,
    provinces: Query<'w, 's, ProvincePartsReadOnly>,
}

/// Changes facts about the provinces.
#[derive(SystemParam)]
pub struct ProvincesMut<'w, 's> {
    entities: Res<'w, ProvinceEntities>,
    provinces: Query<'w, 's, ProvinceParts>,
}

macro_rules! read_provinces {
    ($param:ident) => {
        impl $param<'_, '_> {
            pub fn province(&self, id: ProvinceId) -> Province<'_> {
                let province = self
                    .provinces
                    .get(self.entities.0[id])
                    .expect("the table lists provinces");
                Province {
                    owner: province.ownership.owner,
                    former_owner: province.ownership.former_owner,
                    development_stage: province.development.stage,
                    adjacency: &province.land.adjacency,
                    region_class: province.land.region_class,
                    fort_level: province.fort_level.0,
                    city_tile: province.land.city_tile,
                    last_turn_tick: province.development.last_turn_tick,
                    linked_tiles: &province.land.linked_tiles,
                    resource_development_by_type: &province.development.by_resource,
                    explored_by_majors: &province.explored_by_majors.0,
                    city_score: province.city_score.0,
                    navy_order_reachable: province.land.navy_order_reachable,
                    resource_presence_mask: province.land.resource_presence_mask,
                    name: &province.name.0,
                }
            }
        }
    };
}

read_provinces!(Provinces);
read_provinces!(ProvincesMut);

impl Provinces<'_, '_> {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = Province<'_>> + ExactSizeIterator {
        ProvinceId::all().map(|id| self.province(id))
    }

    pub(crate) fn are_adjacent(&self, a: ProvinceId, b: ProvinceId) -> bool {
        self.province(a).adjacency.contains(&b)
    }

    pub(crate) fn has_nation_neighbor(&self, province: ProvinceId, nation: NationId) -> bool {
        self.province(province)
            .adjacency
            .iter()
            .any(|&neighbor| self.province(neighbor).owner == Some(nation))
    }

    /// `TMapMgr::CollectSecondaryLinks` (0x00517f80) checks ownership of the
    /// original province and whether any neighbor has an onward link.
    pub(crate) fn has_second_degree_link(&self, province: ProvinceId, nation: NationId) -> bool {
        let province = self.province(province);
        province.owner == Some(nation)
            && province
                .adjacency
                .iter()
                .any(|&neighbor| !self.province(neighbor).adjacency.is_empty())
    }
}

impl<'s> ProvincesMut<'_, 's> {
    pub fn as_readonly(&self) -> Provinces<'_, 's> {
        Provinces {
            entities: Res::clone(&self.entities),
            provinces: self.provinces.as_readonly(),
        }
    }

    pub(crate) fn province_mut(&mut self, id: ProvinceId) -> ProvincePartsItem<'_, 's> {
        self.provinces
            .get_mut(self.entities.0[id])
            .expect("the table lists provinces")
    }
}

/// Tells a view whether any province changed since the view last looked.
#[derive(SystemParam)]
pub struct ProvinceChanges<'w, 's> {
    provinces: Query<'w, 's, (), ProvinceChanged>,
}

type ProvinceChanged = Or<(
    Changed<ProvinceOwner>,
    Added<ProvinceLand>,
    Changed<ProvinceName>,
    Changed<Fortification>,
    Changed<Development>,
    Changed<CityScore>,
    Changed<ExploredBy>,
)>;

impl ProvinceChanges<'_, '_> {
    pub fn is_changed(&self) -> bool {
        !self.provinces.is_empty()
    }
}

/// One entry in retail's fixed 384-record province table, outside a running game.
///
/// The optional fields are independent: retail has no separate active-record bit.
/// Adjacency preserves the stored prefix order and is limited to the twelve slots
/// present in each retail record.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProvinceRecord {
    #[serde(deserialize_with = "deserialize_required_option")]
    pub owner: Option<NationId>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub former_owner: Option<NationId>,
    pub development_stage: ProvinceDevelopmentStage,
    pub adjacency: Vec<ProvinceId>,
    pub adjacency_anchor_tiles: Vec<TileId>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub region_class: Option<u8>,
    pub fort_level: FortLevel,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub city_tile: Option<TileId>,
    pub last_turn_tick: i16,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub secondary_neighbor_tile: Option<TileId>,
    #[serde(deserialize_with = "deserialize_required_option")]
    pub primary_neighbor_tile: Option<TileId>,
    /// Retail `Province::linkedTileIndices42`, in table-construction order.
    pub linked_tiles: Vec<TileId>,
    pub resource_development_by_type: ResourceTable<i16>,
    pub explored_by_majors: MajorNationTable<bool>,
    pub city_score: i32,
    pub navy_order_reachable: bool,
    pub resource_presence_mask: i8,
    pub name: String,
}

pub type ProvinceRecords = ProvinceTable<ProvinceRecord>;

impl Default for ProvinceRecord {
    fn default() -> Self {
        Self {
            owner: None,
            former_owner: None,
            development_stage: ProvinceDevelopmentStage::None,
            adjacency: Vec::new(),
            adjacency_anchor_tiles: Vec::new(),
            region_class: None,
            fort_level: FortLevel::None,
            city_tile: None,
            last_turn_tick: 999,
            secondary_neighbor_tile: None,
            primary_neighbor_tile: None,
            linked_tiles: Vec::new(),
            resource_development_by_type: ResourceTable::default(),
            explored_by_majors: MajorNationTable::default(),
            city_score: 0,
            navy_order_reachable: false,
            resource_presence_mask: 0,
            name: String::new(),
        }
    }
}

fn deserialize_required_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

impl GamePart for ProvinceRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        let entities = self.map(|province| {
            world
                .spawn((
                    ProvinceOwner {
                        owner: province.owner,
                        former_owner: province.former_owner,
                    },
                    ProvinceLand {
                        adjacency: province.adjacency,
                        adjacency_anchor_tiles: province.adjacency_anchor_tiles,
                        region_class: province.region_class,
                        city_tile: province.city_tile,
                        secondary_neighbor_tile: province.secondary_neighbor_tile,
                        primary_neighbor_tile: province.primary_neighbor_tile,
                        linked_tiles: province.linked_tiles,
                        navy_order_reachable: province.navy_order_reachable,
                        resource_presence_mask: province.resource_presence_mask,
                    },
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
        let entities = &world.resource::<ProvinceEntities>().0;
        ProvinceTable::from_fn(|id| {
            let province = world.entity(entities[id]);
            let (ownership, land, name, fort, development, score, explored) = province
                .get_components::<(
                    &ProvinceOwner,
                    &ProvinceLand,
                    &ProvinceName,
                    &Fortification,
                    &Development,
                    &CityScore,
                    &ExploredBy,
                )>()
                .expect("a province has all its components");
            let land = land.clone();
            ProvinceRecord {
                owner: ownership.owner,
                former_owner: ownership.former_owner,
                development_stage: development.stage,
                adjacency: land.adjacency,
                adjacency_anchor_tiles: land.adjacency_anchor_tiles,
                region_class: land.region_class,
                fort_level: fort.0,
                city_tile: land.city_tile,
                last_turn_tick: development.last_turn_tick,
                secondary_neighbor_tile: land.secondary_neighbor_tile,
                primary_neighbor_tile: land.primary_neighbor_tile,
                linked_tiles: land.linked_tiles,
                resource_development_by_type: development.by_resource,
                explored_by_majors: explored.0,
                city_score: score.0,
                navy_order_reachable: land.navy_order_reachable,
                resource_presence_mask: land.resource_presence_mask,
                name: name.0.clone(),
            }
        })
    }

    fn remove(world: &mut World) {
        if let Some(ProvinceEntities(entities)) = world.remove_resource() {
            for id in ProvinceId::all() {
                world.despawn(entities[id]);
            }
        }
    }
}
