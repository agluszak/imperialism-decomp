//! Native transition differentials for city production rules.

use imperialism_core::*;
use imperialism_testkit::compare_native;
use serde::Deserialize;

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

#[derive(Debug, Deserialize)]
struct NationCase {
    nation: MajorNationId,
}

#[derive(Debug, Deserialize, Eq, PartialEq)]
struct CityItemOrderResult {
    applied: u8,
    quantity: i16,
    requested: i16,
    fabric_tracking: i16,
}

fn set_item_order(state: &mut GameState, case: CityItemOrderCase) -> CityItemOrderResult {
    let update =
        state.set_city_order_quantity(case.nation, CityOrderId::Item(case.output), case.quantity);
    let order = &state.city(case.nation).orders.items[case.output];
    CityItemOrderResult {
        applied: u8::from(update == CityOrderUpdate::Applied),
        quantity: order.progress.quantity,
        requested: order.requested_quantity,
        fabric_tracking: order.tracking_by_resource[ResourceKind::Fabric],
    }
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn city_item_order_increase() {
    compare_native("city_item_order_increase", set_item_order).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn city_item_order_decrease() {
    compare_native("city_item_order_decrease", set_item_order).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn power_plant_upgrade() {
    compare_native(
        "power_plant_upgrade",
        |state, case: PowerPlantUpgradeCase| {
            state.set_power_plant_upgrade(case.nation, case.enabled);
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn created_items_phase() {
    compare_native("created_items_phase", |state, case: NationCase| {
        state.add_created_items(case.nation);
    })
    .unwrap();
}
