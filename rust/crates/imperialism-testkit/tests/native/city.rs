//! Native transition differentials for city production rules.

use super::NationCase;
use bevy_ecs::prelude::{Query, Res, World};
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
    let result = world.access(
        |nations: Res<NationEntities>, mut cities: Query<CityEconomy>| {
            cities
                .get_mut(nations.nation(case.nation).unwrap())
                .unwrap()
                .set_quantity(CityOrderId::Item(case.output), case.quantity)
        },
    );
    let order = &world.nation::<CityOrders>(case.nation).items[case.output];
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
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut production: Query<&mut Production>| {
            set_power_plant_upgrade(
                case.nation,
                case.enabled,
                &nations,
                &mut treasuries,
                &mut production,
            )
        },
    );
});

native!(created_items_phase, |world, case: NationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut cities: Query<(&mut Treasury, &TransportNeeds, &mut Stockpile)>| {
            let (mut treasury, needs, mut stockpile) = cities
                .get_mut(nations.nation(case.nation).unwrap())
                .unwrap();
            add_created_items(&mut treasury, needs, &mut stockpile);
        },
    );
});
