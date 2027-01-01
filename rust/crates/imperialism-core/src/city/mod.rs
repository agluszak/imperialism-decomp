//! City state, buildings, and production orders.

pub(crate) mod buildings;
pub(crate) mod production;
pub(crate) mod state;

pub use buildings::{
    CityFacilitySlot, FacilityExpansion, IndustryCapabilitySlot, IndustryCapabilityTable,
    POWER_PLANT_UPGRADE_COST,
};
pub use production::{
    CIVILIAN_RESOURCE_SPECIALTIES, CityOrderId, CityOrders, ExpandableFacility,
    ExpansionOrderTable, ItemInputs, ItemOrderTable, ManufacturedItem, MilitaryRecruitOrderState,
    MilitaryRecruitOrderTable, MilitaryRecruitmentCategory, OrderLimit, PowerPlantOrderState,
    ProductionConstraint, ProductionProgress, RecruitmentOrderSpec, RequestedCityOrderState,
    ResourceCost, ShipCapabilities, ShipMaterials, ShipOrderSlot, ShipOrderState, ShipOrderTable,
    TrainingLevel, TrainingOrderTable, civilian_recruitment_spec, military_recruitment_spec,
    resource_development_yield, ship_capabilities, ship_order_costs,
};
pub(crate) use production::{
    EXPANSION_INPUTS, resource_yield_at_offset, ship_creates_navy_object, ship_stock_cap,
};
pub use state::{
    CityCondition, CityPhase, CityState, CityTaskOperation, CityTaskState, CityTasks,
    CityTransportRequest, OutputCounts, Production, Stockpile, TownState,
};
