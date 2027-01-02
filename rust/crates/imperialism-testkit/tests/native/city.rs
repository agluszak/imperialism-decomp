//! Native transition differentials for city production rules.

use super::NationCase;
use bevy_ecs::prelude::World;
use imperialism_model::*;
use imperialism_simulation::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct CityItemOrderCase {
    nation: MajorNationId,
    output: ManufacturedItem,
    quantity: i16,
}

#[derive(Debug, Deserialize)]
struct PowerPlantUpgradeCase {
    nation: MajorNationId,
    enabled: bool,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct CityItemOrderResult {
    applied: u8,
    quantity: i16,
    requested: i16,
    fabric_tracking: i16,
}

fn set_item_order(world: &mut World, case: CityItemOrderCase) -> CityItemOrderResult {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let mut city = world
        .entity_mut(entity)
        .into_components_mut::<CityEconomy>()
        .unwrap();
    let result = city.set_quantity(CityOrderId::Item(case.output), case.quantity);
    let order = &city.orders.items[case.output];
    CityItemOrderResult {
        applied: u8::from(result.is_ok()),
        quantity: order.progress.quantity,
        requested: order.requested_quantity,
        fabric_tracking: order.tracking_by_resource[ResourceKind::Fabric],
    }
}

native!(
    [city_item_order_increase, city_item_order_decrease],
    set_item_order
);

native!(power_plant_upgrade, |world, case: PowerPlantUpgradeCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut treasury, mut production) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut Treasury, &mut Production)>()
        .unwrap();
    set_power_plant_upgrade(case.enabled, &mut treasury, &mut production);
});

native!(created_items_phase, |world, case: NationCase| {
    let entity = world
        .resource::<NationEntities>()
        .nation(case.nation)
        .unwrap();
    let (mut treasury, needs, mut stockpile) = world
        .entity_mut(entity)
        .into_components_mut::<(&mut Treasury, &TransportNeeds, &mut Stockpile)>()
        .unwrap();
    add_created_items(&mut treasury, needs, &mut stockpile);
});
