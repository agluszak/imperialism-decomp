//! Nations, their cities and their towns. Each one is an entity, and every
//! component holds the facts that a rule or a screen uses together.

use crate::game::GamePart;
use crate::*;
use bevy_ecs::component::Mutable;
use bevy_ecs::prelude::*;
use bevy_ecs::query::{QueryData, QueryFilter, ROQueryItem};
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

/// The entities of the nations that are left in the game, and of the cities of
/// its great powers. Going through them follows retail's country slots.
#[derive(Debug, Resource)]
pub struct NationEntities {
    nations: NationTable<Option<Entity>>,
    cities: MajorNationTable<Option<Entity>>,
}

impl NationEntities {
    pub fn contains(&self, nation: impl Into<NationId>) -> bool {
        self.nations[nation.into()].is_some()
    }

    /// The nations in slot order.
    pub fn ids(&self) -> impl Iterator<Item = NationId> + use<'_> {
        NationId::all().filter(|&nation| self.contains(nation))
    }

    /// The great powers in slot order.
    pub fn majors(&self) -> impl Iterator<Item = MajorNationId> + use<'_> {
        MajorNationId::all().filter(|&nation| self.contains(nation))
    }

    /// The minor nations in slot order.
    pub fn minors(&self) -> impl Iterator<Item = MinorNationId> + use<'_> {
        MinorNationId::all().filter(|&nation| self.contains(nation))
    }

    pub fn nation(&self, nation: impl Into<NationId>) -> Option<Entity> {
        self.nations[nation.into()]
    }

    pub fn capital(&self, nation: MajorNationId) -> Option<Entity> {
        self.cities[nation]
    }

    /// Facts about a nation, unless it is gone or has none of the kind.
    pub fn get<'a, 's, D: QueryData, F: QueryFilter>(
        &self,
        nation: impl Into<NationId>,
        facts: &'a Query<'_, 's, D, F>,
    ) -> Option<ROQueryItem<'a, 's, D>> {
        facts.get(self.nation(nation)?).ok()
    }

    pub(crate) fn get_mut<'a, C: Component<Mutability = Mutable>>(
        &self,
        nation: impl Into<NationId>,
        facts: &'a mut Query<&mut C>,
    ) -> Option<Mut<'a, C>> {
        facts.get_mut(self.nation(nation)?).ok()
    }

    /// Facts that every nation of this kind has, about one that is in the game.
    pub fn read<'a, 's, D: QueryData, F: QueryFilter>(
        &self,
        nation: impl Into<NationId>,
        facts: &'a Query<'_, 's, D, F>,
    ) -> ROQueryItem<'a, 's, D> {
        self.get(nation, facts)
            .expect("the nation is in the game and has all its components")
    }

    pub(crate) fn write<'a, C: Component<Mutability = Mutable>>(
        &self,
        nation: impl Into<NationId>,
        facts: &'a mut Query<&mut C>,
    ) -> Mut<'a, C> {
        self.get_mut(nation, facts)
            .expect("the nation is in the game and has all its components")
    }

    /// Facts about the city of a great power that is in the game.
    pub fn city<'a, 's, D: QueryData, F: QueryFilter>(
        &self,
        nation: MajorNationId,
        facts: &'a Query<'_, 's, D, F>,
    ) -> ROQueryItem<'a, 's, D> {
        let city = self.capital(nation).expect("the nation is in the game");
        facts.get(city).expect("a city has all its components")
    }

    pub(crate) fn city_mut<'a, C: Component<Mutability = Mutable>>(
        &self,
        nation: MajorNationId,
        facts: &'a mut Query<&mut C>,
    ) -> Mut<'a, C> {
        let city = self.capital(nation).expect("the nation is in the game");
        facts.get_mut(city).expect("a city has all its components")
    }
}

/// The normalized name that screens show for a nation.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct CountryName(pub String);

/// The provinces of a nation in the order it gained them.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Holdings(pub Vec<ProvinceId>);

impl Holdings {
    pub(crate) fn add(&mut self, province: ProvinceId) {
        self.0.push(province);
    }

    pub(crate) fn lose(&mut self, province: ProvinceId) {
        let position = self
            .0
            .iter()
            .position(|&owned| owned == province)
            .expect("owned province requires one ordered-index entry");
        self.0.remove(position);
    }
}

/// A nation's cash.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Treasury(pub i32);

/// The tile of a nation's capital.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct HomeTile(pub Option<TileId>);

/// `TCountry::overlayAnchorTileCache8c`: the lazily computed anchor of the
/// diplomacy map's overlay, which saves keep. `None` is the retail `-1`
/// sentinel for one that is not computed yet.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct OverlayAnchor(pub Option<TileId>);

/// How a nation trades with each other one.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct TradePolicies(pub NationTable<TradePolicyScore>);

/// The counters that name a nation's new units.
#[derive(Clone, Component, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UnitNaming {
    pub unit_name_ordinal_by_type: MilitaryUnitTable<i16>,
    pub unit_name_counter: i16,
}

impl Default for UnitNaming {
    fn default() -> Self {
        Self {
            unit_name_ordinal_by_type: MilitaryUnitTable::from_array([1; MilitaryUnitKind::LENGTH]),
            unit_name_counter: 1,
        }
    }
}

/// What the computer plans for a great power that it plays. The human's nation
/// has none.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AutoGreatPowerState {
    #[serde(default)]
    pub defense_minister: DefenseMinisterPersonality,
    pub province_targets: ProvinceTable<AiTargetState>,
    pub zone_targets: Vec<AiTargetState>,
    pub trade: AiTradeState,
}

/// The minor nations of a minor nation's consortium.
#[derive(Clone, Component, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Consortium(pub [MinorNationId; 4]);

/// The great power a town belongs to.
#[derive(Component)]
#[relationship(relationship_target = Towns)]
pub struct TownOf(pub(crate) Entity);

/// The towns of a great power. Retail `TGreatPower::townMarkerList`, in its
/// observable order.
#[derive(Component)]
#[relationship_target(relationship = TownOf, linked_spawn)]
pub struct Towns(Vec<Entity>);

/// Where a town stands.
#[derive(Clone, Component, Copy, Debug, Eq, PartialEq)]
#[component(immutable)]
pub struct TownTile(pub TileId);

/// The towns of a nation with their tiles, in order.
pub fn towns_of(
    nation: MajorNationId,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
) -> Vec<(TileId, Entity)> {
    nations
        .get(nation, towns)
        .into_iter()
        .flat_map(|towns| towns.iter())
        .map(|town| {
            (
                town_tiles.get(town).expect("a town stands on a tile").0,
                town,
            )
        })
        .collect()
}

/// The town of a nation on a tile.
pub(crate) fn town_at(
    tile: TileId,
    nation: MajorNationId,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
) -> Option<Entity> {
    towns_of(nation, nations, towns, town_tiles)
        .into_iter()
        .find_map(|(other, town)| (other == tile).then_some(town))
}

/// Takes a great power, its city and its towns out of the game.
pub(crate) fn remove_major(nation: MajorNationId, world: &mut World) {
    let mut nations = world.resource_mut::<NationEntities>();
    let country = nations.nations[nation.nation()].take();
    let city = nations.cities[nation].take();
    world.despawn(country.expect("removed major must exist"));
    world.despawn(city.expect("a great power has a city"));
}

/// Direct access to one fact about a nation or its city, for operations that
/// reach the whole game.
pub trait NationAccess {
    fn nation<C: Component>(&self, nation: impl Into<NationId>) -> &C;
    fn nation_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: impl Into<NationId>,
    ) -> Mut<'_, C>;
    fn city<C: Component>(&self, nation: MajorNationId) -> &C;
    fn city_mut<C: Component<Mutability = Mutable>>(&mut self, nation: MajorNationId)
    -> Mut<'_, C>;
}

impl NationAccess for World {
    fn nation<C: Component>(&self, nation: impl Into<NationId>) -> &C {
        let nation = self.resource::<NationEntities>().nation(nation);
        self.get(nation.expect("the nation is in the game"))
            .expect("the nation has the component")
    }

    fn nation_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: impl Into<NationId>,
    ) -> Mut<'_, C> {
        let nation = self.resource::<NationEntities>().nation(nation);
        self.get_mut(nation.expect("the nation is in the game"))
            .expect("the nation has the component")
    }

    fn city<C: Component>(&self, nation: MajorNationId) -> &C {
        let city = self.resource::<NationEntities>().capital(nation);
        self.get(city.expect("the nation is in the game"))
            .expect("the city has the component")
    }

    fn city_mut<C: Component<Mutability = Mutable>>(
        &mut self,
        nation: MajorNationId,
    ) -> Mut<'_, C> {
        let city = self.resource::<NationEntities>().capital(nation);
        self.get_mut(city.expect("the nation is in the game"))
            .expect("the city has the component")
    }
}

/// Every nation outside a running game, in slot order without the eliminated ones.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct NationRecords {
    pub(crate) majors: IndexMap<MajorNationId, MajorNation>,
    pub(crate) minors: IndexMap<MinorNationId, MinorNation>,
}

/// A great power outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MajorNation {
    pub auto: Option<AutoGreatPowerState>,
    pub common: NationCommonState,
    pub economy: GreatPowerState,
    pub city: CityState,
    pub towns: IndexMap<TileId, TownState>,
}

/// A minor nation outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinorNation {
    pub common: NationCommonState,
    pub consortium_members: Consortium,
    pub trade: MinorTradeState,
}

/// The components that every nation has.
#[derive(Bundle, Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NationCommonState {
    pub display_name: CountryName,
    pub status: CountryStatus,
    pub owned_regions: Holdings,
    pub treasury: Treasury,
    pub home_tile: HomeTile,
    pub overlay_anchor_tile: OverlayAnchor,
    pub trade_policy_by_nation: TradePolicies,
    #[serde(flatten)]
    pub unit_naming: UnitNaming,
}

impl NationCommonState {
    pub fn from_parts(
        display_name: String,
        status: CountryStatus,
        owned_regions: Vec<ProvinceId>,
        treasury: i32,
        home_tile: Option<TileId>,
        trade_policy_by_nation: NationTable<TradePolicyScore>,
    ) -> Self {
        Self {
            display_name: CountryName(display_name),
            status,
            owned_regions: Holdings(owned_regions),
            treasury: Treasury(treasury),
            home_tile: HomeTile(home_tile),
            overlay_anchor_tile: OverlayAnchor(None),
            trade_policy_by_nation: TradePolicies(trade_policy_by_nation),
            unit_naming: UnitNaming::default(),
        }
    }
}

impl NationRecords {
    pub fn new(
        majors: impl Into<IndexMap<MajorNationId, MajorNation>>,
        minors: impl Into<IndexMap<MinorNationId, MinorNation>>,
    ) -> Self {
        Self {
            majors: majors.into(),
            minors: minors.into(),
        }
    }

    pub fn try_major(&self, nation: MajorNationId) -> Option<&MajorNation> {
        self.majors.get(&nation)
    }

    pub fn major(&self, nation: MajorNationId) -> &MajorNation {
        &self.majors[&nation]
    }

    pub(crate) fn major_mut(&mut self, nation: MajorNationId) -> &mut MajorNation {
        &mut self.majors[&nation]
    }

    pub fn majors(&self) -> impl ExactSizeIterator<Item = &MajorNation> {
        self.majors.values()
    }

    pub fn minor(&self, nation: MinorNationId) -> Option<&MinorNation> {
        self.minors.get(&nation)
    }

    pub fn minor_count(&self) -> usize {
        self.minors.len()
    }

    pub fn common(&self, nation: NationId) -> Option<&NationCommonState> {
        if let Some(nation) = MajorNationId::from_nation(nation) {
            self.try_major(nation).map(|nation| &nation.common)
        } else {
            self.minor(MinorNationId::new(nation.get()))
                .map(|nation| &nation.common)
        }
    }

    pub(crate) fn common_mut(&mut self, nation: NationId) -> Option<&mut NationCommonState> {
        if let Some(nation) = MajorNationId::from_nation(nation) {
            let major = self.majors.get_mut(&nation)?;
            Some(&mut major.common)
        } else {
            let minor = self.minors.get_mut(&MinorNationId::new(nation.get()))?;
            Some(&mut minor.common)
        }
    }
}

impl GamePart for NationRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        let mut entities = NationEntities {
            nations: NationTable::default(),
            cities: MajorNationTable::default(),
        };
        for (id, record) in self.majors {
            let mut nation = world.spawn((id.nation(), record.common, record.economy));
            if let Some(auto) = record.auto {
                nation.insert(auto);
            }
            let nation = nation.id();
            for (tile, town) in record.towns {
                world.spawn((TownOf(nation), TownTile(tile), town));
            }
            entities.nations[id.nation()] = Some(nation);
            entities.cities[id] = Some(world.spawn(record.city).id());
        }
        for (id, record) in self.minors {
            let nation = world.spawn((
                id.nation(),
                record.common,
                record.consortium_members,
                record.trade,
            ));
            entities.nations[id.nation()] = Some(nation.id());
        }
        world.insert_resource(entities);
    }

    fn capture(world: &World) -> Self {
        let nations = world.resource::<NationEntities>();
        let entity = |nation: NationId| nations.nation(nation).expect("a listed nation exists");
        Self {
            majors: nations
                .majors()
                .map(|id| {
                    let nation = entity(id.nation());
                    let city = nations.capital(id).expect("a great power has a city");
                    let record = MajorNation {
                        auto: world.get(nation).cloned(),
                        common: NationCommonState::capture(nation, world),
                        economy: GreatPowerState::capture(nation, world),
                        city: CityState::capture(city, world),
                        towns: world
                            .get::<Towns>(nation)
                            .into_iter()
                            .flat_map(|towns| towns.iter())
                            .map(|town| (copy::<TownTile>(town, world).0, copy(town, world)))
                            .collect(),
                    };
                    (id, record)
                })
                .collect(),
            minors: nations
                .minors()
                .map(|id| {
                    let nation = entity(id.nation());
                    let record = MinorNation {
                        common: NationCommonState::capture(nation, world),
                        consortium_members: copy(nation, world),
                        trade: copy(nation, world),
                    };
                    (id, record)
                })
                .collect(),
        }
    }

    fn remove(world: &mut World) {
        if let Some(entities) = world.remove_resource::<NationEntities>() {
            let nations = NationId::all().map(|nation| &entities.nations[nation]);
            for &entity in nations.chain(entities.cities.iter()).flatten() {
                world.despawn(entity);
            }
        }
    }
}

fn copy<C: Clone + Component>(entity: Entity, world: &World) -> C {
    world
        .get::<C>(entity)
        .expect("a nation, city or town has all its components")
        .clone()
}

impl NationCommonState {
    fn capture(nation: Entity, world: &World) -> Self {
        Self {
            display_name: copy(nation, world),
            status: copy(nation, world),
            owned_regions: copy(nation, world),
            treasury: copy(nation, world),
            home_tile: copy(nation, world),
            overlay_anchor_tile: copy(nation, world),
            trade_policy_by_nation: copy(nation, world),
            unit_naming: copy(nation, world),
        }
    }
}

impl GreatPowerState {
    fn capture(nation: Entity, world: &World) -> Self {
        Self {
            diplomacy_eligible: copy(nation, world),
            ministers: copy(nation, world),
            foreign_trade: copy(nation, world),
            capacities: copy(nation, world),
            needs: copy(nation, world),
            ledger: copy(nation, world),
            deal_book: copy(nation, world),
            aid: copy(nation, world),
            development_grant_by_nation: copy(nation, world),
            foreign_policies: copy(nation, world),
            colony_boycott_flags: copy(nation, world),
            candidate_nation_flags: copy(nation, world),
            credit: copy(nation, world),
            budget: copy(nation, world),
            military_budget: copy(nation, world),
            interior_civilian: copy(nation, world),
            pending_actions: copy(nation, world),
            pending_ship: copy(nation, world),
            progress: copy(nation, world),
        }
    }
}

impl CityState {
    fn capture(city: Entity, world: &World) -> Self {
        Self {
            orders: copy(city, world),
            tasks: copy(city, world),
            stockpile: copy(city, world),
            production: copy(city, world),
            population: copy(city, world),
            output_counts: copy(city, world),
            condition: copy(city, world),
            phase: copy(city, world),
        }
    }
}
