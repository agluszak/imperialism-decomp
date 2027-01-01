pub(crate) mod interior;

use crate::*;
use bevy_ecs::prelude::Component;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AiTradeState {
    /// Temporary stock synthesized for resources food through fuel during AI bidding.
    pub temporary_processed_stock: ProcessedTradeCommodityTable<i16>,
}

/// Persistent inputs and pending work owned by retail's city interior minister.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct InteriorCivilianState {
    pub pending_recruitment: Option<CivilianUnitKind>,
    pub railhead_target: Option<TileId>,
    pub resource_order_metrics: ResourceTable<i16>,
    pub city_order_demand: AiCityOrderDemand,
    pub deferred_labor_shortfall: i16,
    pub production_deficit_by_slot: ProductionTable<i16>,
    pub temporarily_reserved_ship_arms: i16,
    /// Retail `temporaryFurnitureSubstituteLumber1c2`. This survives city passes but is
    /// omitted from `TCityInteriorMinister::WriteTo` and resets when a save is loaded.
    #[serde(skip)]
    pub(crate) temporary_furniture_substitute_lumber: i16,
    pub railhead_priority_by_resource: ResourceTable<i16>,
    pub exterior_need_by_resource: ResourceTable<i16>,
    pub historical_need_by_resource: ResourceTable<i16>,
    pub civilian_order_demand_by_resource: ResourceTable<i16>,
    pub(crate) average_development_order_allocation: i32,
    pub pending_development_actions: Vec<PendingDevelopmentAction>,
    /// Retail `orderShortTableBA`, which is not saved and is rebuilt after an
    /// automated city pass before it can constrain the next pass.
    #[serde(skip)]
    pub(crate) previous_item_allocation_by_facility: Option<ProductionTable<i16>>,
}

/// Persistent production quantities requested by an automated interior minister.
///
/// These are planning inputs for the authoritative [`CityOrders`], not a second
/// set of city orders. Retail keeps them after an order has been partially
/// accepted so the next city pass can retry the remaining request.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AiCityOrderDemand {
    pub training: TrainingOrderTable<i16>,
    pub military_recruitment: MilitaryRecruitOrderTable<i16>,
    pub civilian_recruitment: CivilianUnitTable<i16>,
    pub ships: ShipOrderTable<i16>,
    pub transport_capacity: i16,
    pub expansions: ExpansionOrderTable<i16>,
    pub population_growth: i16,
}

/// One ordered city-development request retained by an AI interior minister.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum PendingDevelopmentAction {
    Industry { slot: CityFacilitySlot },
    LandUnit { unit_type: MilitaryUnitKind },
}

impl InteriorCivilianState {
    pub(crate) fn for_random_start(human: bool) -> Self {
        let mut state = Self::default();
        if !human {
            state.city_order_demand = initial_ai_city_order_demand();
        }
        state
    }
}

/// Demand retained after `TCityInteriorMinister::MakeNewCity` binds an AI Frog City.
pub(crate) fn initial_ai_city_order_demand() -> AiCityOrderDemand {
    let mut demand = AiCityOrderDemand::default();
    demand.expansions[ExpandableFacility::TextileMill] = 2;
    demand.expansions[ExpandableFacility::ClothingFactory] = 1;
    demand.expansions[ExpandableFacility::SteelMill] = 2;
    demand.expansions[ExpandableFacility::LumberMill] = 2;
    demand
}

/// An AI major's current use of one province or live sea/port-zone target.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AiTargetState {
    #[default]
    Unmarked,
    Candidate,
    MissionQueued,
}

/// The AI defense minister's personality is selected at setup, separately
/// from the minister skill index used for treaty thresholds.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DefenseMinisterPersonality {
    #[default]
    Napoleon,
    Bismarck,
    Pirate,
    Defender,
    Bully,
}

impl DefenseMinisterPersonality {
    /// Military and mission multipliers for a friendly peer in `AssessExpansion`.
    pub(crate) const fn escalation_multipliers(self) -> (f64, f64) {
        match self {
            Self::Napoleon | Self::Pirate => (0.5, 1.0),
            Self::Bismarck => (0.9, 0.6),
            Self::Defender => (0.75, 0.75),
            Self::Bully => (0.7, 0.8),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct AiMinisterProfile {
    pub foreign: ForeignMinisterPersonality,
    pub defense: DefenseMinisterPersonality,
}

/// The exact foreign-minister behavior selected for a major nation.
///
/// Retail constructs the base minister for human and proxy nations. AI nations
/// receive one of the six personality implementations selected by map setup.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ForeignMinisterPersonality {
    Base,
    Arms,
    Trader,
    Textile,
    Diplomat,
    Bill,
    Ted,
}

impl ForeignMinisterPersonality {
    pub(crate) const fn initial_skill_index(self) -> i16 {
        match self {
            Self::Base | Self::Arms => 0,
            Self::Trader => 1,
            Self::Textile => 2,
            Self::Diplomat => 3,
            Self::Bill => 4,
            Self::Ted => 5,
        }
    }
}
