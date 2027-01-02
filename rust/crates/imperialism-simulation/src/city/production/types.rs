use imperialism_model::*;
use serde::{Deserialize, Serialize};

/// Retail `TNavyOrderResourceDescriptor::StockCap`.
pub(crate) fn ship_stock_cap(ship_type: ShipType) -> i16 {
    crate::navy_orders::ship_stock_cap(ship_type)
}

/// Retail toolbar bucket ≥ 0. Merchants are -1 and `CreateNavy` returns no ship.
pub(crate) fn ship_creates_navy_object(ship_type: ShipType) -> bool {
    crate::navy_orders::ship_creates_navy_object(ship_type)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ShipCapabilities {
    pub resolve_weight: i16,
    pub calculation_weight: i16,
    pub task_force_weight: i16,
    pub stock_capacity: i16,
    pub navy_priority_weight: i16,
    pub resource_weight: i16,
}

pub fn ship_capabilities(ship_type: ShipType) -> ShipCapabilities {
    crate::navy_orders::ship_capabilities(ship_type)
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CityOrderId {
    Item(ManufacturedItem),
    CivilianRecruit(CivilianUnitKind),
    MilitaryRecruit(MilitaryRecruitmentCategory),
    Ship(ShipOrderSlot),
    Training(TrainingLevel),
    Expansion(ExpandableFacility),
    FoodProcessing,
    PowerPlant,
    TransportCapacity,
    PopulationGrowth,
}
