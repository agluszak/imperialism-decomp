use crate::*;
use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use std::sync::Arc;

/// Immutable retail catalogs used by simulation.
///
/// Loaded once for a session and owned beside the mutable [`GameState`]. Not
/// written to `.imp` saves; restore from retail data after load.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct GameData {
    pub(crate) news: Arc<crate::news::NewsTemplates>,
    pub(crate) capital_name_affixes: Option<Arc<(String, String)>>,
}

impl GameData {
    pub fn from_news_story_ids(news_story_ids: Vec<i32>) -> Self {
        Self {
            news: crate::news::NewsTemplates::new(news_story_ids).into(),
            ..Self::default()
        }
    }

    /// Localized text surrounding the country's name in a random capital name.
    pub fn with_capital_name_affixes(mut self, prefix: &str, suffix: &str) -> Self {
        self.capital_name_affixes = Some(Arc::new((prefix.to_owned(), suffix.to_owned())));
        self
    }

    pub fn news_story_ids(&self) -> &[i32] {
        self.news.story_ids()
    }
}

/// Declares the simulation once. `GameState` owns it with private fields and the
/// immutable catalogs. `GameStateParts` exposes the same fields to loaders.
macro_rules! game_state {
    ($($(#[doc = $doc:literal])* $(#[serde($serde:ident)])? $field:ident: $ty:ty,)*) => {
        #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
        pub struct GameState {
            $($(#[doc = $doc])* $(#[serde($serde)])? pub(crate) $field: $ty,)*
            /// Immutable catalogs for this session. Restored from retail data on load.
            #[serde(skip)]
            pub(crate) data: GameData,
        }

        /// Construction-only parameter object for assembling [`GameState`].
        ///
        /// Formats loaders consume this immediately. It is not a second long-lived game
        /// representation and must not be serialized or retained beside `GameState`.
        #[derive(Clone, Debug)]
        pub struct GameStateParts {
            $($(#[doc = $doc])* pub $field: $ty,)*
        }

        impl GameState {
            fn assemble(parts: GameStateParts) -> Self {
                Self {
                    $($field: parts.$field,)*
                    data: GameData::default(),
                }
            }
        }
    };
}

game_state! {
    turn: TurnState,
    unit_ids: UnitIdAllocator,
    map: MapMgr,
    ocean: Ocean,
    rng: RngState,
    market: TradeMarketState,
    technology: TechnologyState,
    diplomacy: DiplomacyState,
    nations: Nations,
    military_units: IndexMap<MilitaryUnitId, MilitaryUnitState>,
    civilian_units: IndexMap<CivilianUnitId, CivilianUnitState>,
    object_ids: ObjectIdAllocator,
    ships: IndexMap<ShipId, ShipState>,
    admirals: IndexMap<AdmiralId, AdmiralState>,
    task_forces: IndexMap<TaskForceId, TaskForceState>,
    missions: IndexMap<MissionId, MissionState>,
    news: NewsState,
    pending: PendingWorkState,
    /// `TArmyMgr::mapContextActionRecordList04`. Marker fields are omitted from `.imp`.
    #[serde(default)]
    battle_reports: Vec<crate::BattleReport>,
    /// Live interruptible-phase resume state. Not written to `.imp`.
    #[serde(default)]
    continuation: crate::turn_flow::TurnContinuation,
}

/// A player order that the game declines without a reason to show, such as one
/// for a unit that is already gone. A refused order changes nothing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OrderRefused;

/// Whether an operation changed the game, for operations whose result alone does
/// not say. `Unchanged` is a guarantee. `Changed` can be conservative.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<T> {
    Unchanged(T),
    Changed(T),
}

impl<T> Change<T> {
    pub fn into_inner(self) -> T {
        match self {
            Self::Unchanged(value) | Self::Changed(value) => value,
        }
    }

    pub(crate) fn when(changed: bool, value: T) -> Self {
        if changed {
            Self::Changed(value)
        } else {
            Self::Unchanged(value)
        }
    }
}

impl GameState {
    /// Assembles authoritative state from loader-built parts.
    pub fn from_parts(mut parts: GameStateParts) -> Self {
        // Loading places each civilian at the front of its tile in file order.
        // Subsequent movement changes tile order independently of the roster.
        let mut depths = std::collections::HashMap::new();
        for unit in parts.civilian_units.values_mut().rev() {
            if let Some(tile) = unit.location.tile() {
                let depth = depths.entry(tile).or_insert(0);
                unit.stack_depth = *depth;
                *depth += 1;
            }
        }
        let mut state = Self::assemble(parts);
        for force in state.task_forces.keys().copied().collect::<Vec<_>>() {
            if state.task_forces[&force].flagship.is_none() {
                state.elect_task_force_flagship(force);
            }
        }
        state
    }

    pub const fn game_data(&self) -> &GameData {
        &self.data
    }

    pub fn set_game_data(&mut self, data: GameData) {
        self.data = data;
    }

    pub const fn turn(&self) -> &TurnState {
        &self.turn
    }

    pub const fn unit_ids(&self) -> &UnitIdAllocator {
        &self.unit_ids
    }

    pub const fn rng(&self) -> &RngState {
        &self.rng
    }

    /// Retail UI animations consume the same process-global CRT `rand()` stream
    /// as gameplay code rather than owning a presentation-only generator.
    pub fn next_civilian_animation_rand(&mut self) -> i32 {
        self.rng.next_crt_rand()
    }

    pub const fn market(&self) -> &TradeMarketState {
        &self.market
    }

    pub const fn technology(&self) -> &TechnologyState {
        &self.technology
    }

    pub const fn diplomacy(&self) -> &DiplomacyState {
        &self.diplomacy
    }

    pub const fn nations(&self) -> &Nations {
        &self.nations
    }

    pub fn nation(&self, id: NationId) -> Option<&NationCommonState> {
        self.nations.common(id)
    }

    pub fn city(&self, id: MajorNationId) -> &CityState {
        self.nations.city(id)
    }

    pub fn military_units(
        &self,
    ) -> impl ExactSizeIterator<Item = (MilitaryUnitId, &MilitaryUnitState)> {
        self.military_units.iter().map(|(&id, unit)| (id, unit))
    }

    pub fn military_unit(&self, id: MilitaryUnitId) -> Option<&MilitaryUnitState> {
        self.military_units.get(&id)
    }

    pub fn civilian_units(
        &self,
    ) -> impl ExactSizeIterator<Item = (CivilianUnitId, &CivilianUnitState)> {
        self.civilian_units.iter().map(|(&id, unit)| (id, unit))
    }

    pub fn civilian_unit(&self, id: CivilianUnitId) -> Option<&CivilianUnitState> {
        self.civilian_units.get(&id)
    }

    pub fn ships(&self) -> impl ExactSizeIterator<Item = (ShipId, &ShipState)> {
        self.ships.iter().map(|(&id, ship)| (id, ship))
    }

    /// Retail's primary ship list, whose newest link is visited first.
    pub fn ships_in_retail_order(&self) -> impl ExactSizeIterator<Item = (ShipId, &ShipState)> {
        self.ships.iter().rev().map(|(&id, ship)| (id, ship))
    }

    pub fn admirals(&self) -> impl ExactSizeIterator<Item = (AdmiralId, &AdmiralState)> {
        self.admirals.iter().map(|(&id, admiral)| (id, admiral))
    }

    /// Retail's secondary admiral list, whose newest link is visited first.
    pub fn admirals_in_retail_order(
        &self,
    ) -> impl ExactSizeIterator<Item = (AdmiralId, &AdmiralState)> {
        self.admirals
            .iter()
            .rev()
            .map(|(&id, admiral)| (id, admiral))
    }

    pub fn task_forces(&self) -> impl ExactSizeIterator<Item = (TaskForceId, &TaskForceState)> {
        self.task_forces.iter().map(|(&id, force)| (id, force))
    }

    /// Retail's order queue, whose newest force is traversed first.
    pub fn task_forces_in_retail_order(
        &self,
    ) -> impl ExactSizeIterator<Item = (TaskForceId, &TaskForceState)> {
        self.task_forces
            .iter()
            .rev()
            .map(|(&id, force)| (id, force))
    }

    pub fn missions(&self) -> impl ExactSizeIterator<Item = (MissionId, &MissionState)> {
        self.missions.iter().map(|(&id, mission)| (id, mission))
    }

    pub const fn news(&self) -> &NewsState {
        &self.news
    }

    pub const fn pending(&self) -> &PendingWorkState {
        &self.pending
    }

    pub const fn map(&self) -> &MapMgr {
        &self.map
    }

    pub const fn ocean(&self) -> &Ocean {
        &self.ocean
    }

    /// `ComputeRepresentativeTileIndexForNation` used by the strategic `X` key and mode-3 `C`.
    pub fn representative_tile_for_nation(&self, nation: NationId) -> Option<TileId> {
        self.map
            .representative_tile_index_for_nation(nation, self.nations.home_tile(nation), false)
    }

    /// `TCountry::GetOrComputeOverlayAnchorTileIndex`: the country's diplomacy-map
    /// overlay anchor. Computed once (from the wrapped-world representative tile)
    /// and cached in `NationCommonState`, matching retail's lazy, serialized cache.
    /// The original fills this serialized cache once, on the first screen that
    /// labels countries. Later changes of territory keep the old anchors.
    pub fn remember_overlay_anchors(&mut self) {
        for nation in NationId::all() {
            self.overlay_anchor_for_nation(nation);
        }
    }

    pub fn overlay_anchor_for_nation(&mut self, nation: NationId) -> Option<TileId> {
        if let Some(anchor) = self.nations.common(nation)?.overlay_anchor_tile {
            return Some(anchor);
        }
        let home = self.nations.home_tile(nation);
        let computed = self
            .map
            .representative_tile_index_for_nation(nation, home, true);
        if let Some(common) = self.nations.common_mut(nation) {
            common.overlay_anchor_tile = computed;
        }
        computed
    }

    /// First idle civilian for `nation` that is on the map, if any.
    pub fn first_idle_civilian_tile(&self, nation: NationId) -> Option<TileId> {
        self.first_idle_civilian(nation)
            .and_then(|(_, unit)| unit.location().tile())
    }

    /// First idle, on-map candidate in `TCivMgr::SelectFirstAvailableCivilianForNation` list order.
    pub fn first_idle_civilian(
        &self,
        nation: NationId,
    ) -> Option<(CivilianUnitId, &CivilianUnitState)> {
        self.civilian_units.iter().find_map(|(&id, unit)| {
            (unit.nation() == nation
                && *unit.order() == CivilianWorkOrder::Idle
                && unit.location().tile().is_some())
            .then_some((id, unit))
        })
    }
}
