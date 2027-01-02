//! City buildings and production orders.

pub(crate) mod buildings;
pub(crate) mod production;

pub use buildings::{FacilityExpansion, POWER_PLANT_UPGRADE_COST};
pub use production::{
    CIVILIAN_RESOURCE_SPECIALTIES, CityOrderId, ShipCapabilities, resource_development_yield,
    ship_capabilities, ship_order_costs,
};
pub(crate) use production::{ship_creates_navy_object, ship_stock_cap};

#[cfg(test)]
pub(crate) fn player_city(
    world: &mut bevy_ecs::world::World,
) -> crate::CityEconomyItem<'_, 'static> {
    use crate::CityEconomy;
    use imperialism_model::{NationEntities, TurnState};

    let player = world.resource::<TurnState>().active_nation;
    let entity = world.resource::<NationEntities>().nation(player).unwrap();
    world
        .entity_mut(entity)
        .into_components_mut::<CityEconomy>()
        .unwrap()
}
