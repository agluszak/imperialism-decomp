//! Native transition differentials for city production rules.

use super::NationCase;
use bevy_ecs::prelude::World;
use imperialism_core::*;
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
    let result = set_city_order_quantity(
        case.nation,
        CityOrderId::Item(case.output),
        case.quantity,
        &mut world.resource_mut(),
    );
    let order = &world
        .resource::<Nations>()
        .major(case.nation)
        .city
        .orders
        .items[case.output];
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
    set_power_plant_upgrade(case.nation, case.enabled, &mut world.resource_mut());
});

native!(created_items_phase, |world, case: NationCase| {
    add_created_items(case.nation, &mut world.resource_mut());
});
