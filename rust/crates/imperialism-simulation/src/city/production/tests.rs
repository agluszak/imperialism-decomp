use super::*;
use crate::city::player_city;
use crate::test_support::game_state;
use crate::*;
use imperialism_model::*;

#[test]
fn steel_order_reserves_both_inputs_and_releases_them() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let steel = CityOrderId::Item(ManufacturedItem::Steel);
    city.production.production_accum[CityFacilitySlot::SteelMill] = 1;
    city.stockpile[ResourceKind::Iron] = 1;
    city.stockpile[ResourceKind::Coal] = 1;

    assert_eq!(city.set_quantity(steel, 1), Ok(()));
    assert_eq!(city.quantity(steel), 1);
    assert_eq!(city.stockpile[ResourceKind::Iron], 0);
    assert_eq!(city.stockpile[ResourceKind::Coal], 0);
    assert_eq!(city.workforce.strength, 10);
    assert_eq!(
        city.production.production_accum[CityFacilitySlot::SteelMill],
        0
    );

    assert_eq!(city.set_quantity(steel, 0), Ok(()));
    assert_eq!(city.quantity(steel), 0);
    assert_eq!(city.stockpile[ResourceKind::Iron], 1);
    assert_eq!(city.stockpile[ResourceKind::Coal], 1);
    assert_eq!(city.workforce.strength, 12);
    assert_eq!(
        city.production.production_accum[CityFacilitySlot::SteelMill],
        1
    );
}

#[test]
fn fabric_order_shifts_a_wool_shortfall_onto_cotton() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let fabric = CityOrderId::Item(ManufacturedItem::Fabric);
    city.production.production_accum[CityFacilitySlot::TextileMill] = 10;
    city.stockpile[ResourceKind::Wool] = 1;
    city.stockpile[ResourceKind::Cotton] = 10;

    assert_eq!(city.limit(fabric).maximum, 5);
    assert_eq!(city.set_quantity(fabric, 3), Ok(()));
    let order = &city.orders.items[ManufacturedItem::Fabric];
    assert_eq!(city.stockpile[ResourceKind::Wool], 0);
    assert_eq!(city.stockpile[ResourceKind::Cotton], 5);
    assert_eq!(order.tracking_by_resource[ResourceKind::Wool], 1);
    assert_eq!(order.tracking_by_resource[ResourceKind::Cotton], 5);

    assert_eq!(city.set_quantity(fabric, 1), Ok(()));
    let order = &city.orders.items[ManufacturedItem::Fabric];
    assert_eq!(city.stockpile[ResourceKind::Wool], 1);
    assert_eq!(city.stockpile[ResourceKind::Cotton], 8);
    assert_eq!(order.tracking_by_resource[ResourceKind::Wool], 0);
    assert_eq!(order.tracking_by_resource[ResourceKind::Cotton], 2);
}

#[test]
fn food_processing_rounds_odd_orders_up_and_spends_livestock_before_fish() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    assert_eq!(city.set_quantity(CityOrderId::FoodProcessing, -1), Ok(()));
    assert_eq!(city.quantity(CityOrderId::FoodProcessing), 0);

    let stockpile = &mut city.stockpile;
    stockpile[ResourceKind::Grain] = 10;
    stockpile[ResourceKind::Fruit] = 5;
    stockpile[ResourceKind::Fish] = 3;
    stockpile[ResourceKind::Livestock] = 1;
    city.workforce.strength = 10;

    assert_eq!(city.set_quantity(CityOrderId::FoodProcessing, 3), Ok(()));
    assert_eq!(city.quantity(CityOrderId::FoodProcessing), 4);
    assert_eq!(city.stockpile[ResourceKind::Grain], 6);
    assert_eq!(city.stockpile[ResourceKind::Fruit], 3);
    assert_eq!(city.stockpile[ResourceKind::Livestock], 0);
    assert_eq!(city.stockpile[ResourceKind::Fish], 2);

    assert_eq!(city.set_quantity(CityOrderId::FoodProcessing, 1), Ok(()));
    assert_eq!(city.quantity(CityOrderId::FoodProcessing), 2);
    assert_eq!(city.stockpile[ResourceKind::Grain], 8);
    assert_eq!(city.stockpile[ResourceKind::Fruit], 4);
    assert_eq!(city.stockpile[ResourceKind::Livestock], 1);
    assert_eq!(city.stockpile[ResourceKind::Fish], 2);
}

#[test]
fn population_growth_order_spends_furniture_clothing_and_food() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    city.stockpile[ResourceKind::Furniture] = 3;
    city.stockpile[ResourceKind::Clothing] = 3;
    city.stockpile[ResourceKind::Food] = 3;
    city.production.production_accum[CityFacilitySlot::RegionalPopulation] = 3;

    assert_eq!(city.set_quantity(CityOrderId::PopulationGrowth, 2), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Furniture], 1);
    assert_eq!(city.stockpile[ResourceKind::Clothing], 1);
    assert_eq!(city.stockpile[ResourceKind::Food], 1);
    assert_eq!(
        city.production.production_accum[CityFacilitySlot::RegionalPopulation],
        1
    );
}

#[test]
fn transport_reserves_like_an_item_but_completes_only_once() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let transport = CityOrderId::TransportCapacity;
    let slot = CityFacilitySlot::Transport;
    city.production.production_orders[slot] = 2;
    city.production.production_accum[slot] = 2;
    city.workforce.strength = 4;
    city.stockpile[ResourceKind::Lumber] = 2;
    city.stockpile[ResourceKind::Steel] = 2;
    city.stockpile[ResourceKind::Food] = 20;

    // All three limits tie. Capacity wins even on a rejected change.
    let limit = OrderLimit {
        maximum: 2,
        constraint: ProductionConstraint::Capacity,
    };
    assert_eq!(city.set_quantity(transport, 3), Err(limit));
    let rejected = &city.orders.transport_capacity;
    assert_eq!(rejected.progress.limiting_constraint, limit.constraint);
    assert_eq!(rejected.requested_quantity, 0);
    assert_eq!(city.set_quantity(transport, 2), Ok(()));
    assert_eq!(city.limit(transport), limit);
    assert_eq!(city.adjust(transport, -1), Ok(()));

    assert_eq!(city.workforce.strength, 2);
    assert_eq!(city.production.production_accum[slot], 1);
    let tracked = &city.orders.transport_capacity.tracking_by_resource;
    for input in [ResourceKind::Lumber, ResourceKind::Steel] {
        assert_eq!(city.stockpile[input], 1);
        assert_eq!(tracked[input], 1);
    }

    world.run_schedule(crate::RetailStep::City);
    let nation = world.resource::<TurnState>().active_major_nation();

    assert_eq!(world.nation::<NationCapacities>(nation).transport, 1);
    assert_eq!(world.nation::<Production>(nation).production_accum[slot], 2);
    let completed = &world.nation::<CityOrders>(nation).transport_capacity;
    assert_eq!(completed.progress.quantity, 0);
    assert_eq!(completed.requested_quantity, 0);
    assert_eq!(completed.tracking_by_resource, ResourceTable::default());
}

#[test]
fn expansion_order_spends_only_lumber_and_steel() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let expansion = CityOrderId::Expansion(ExpandableFacility::SteelMill);
    city.stockpile[ResourceKind::Lumber] = 3;
    city.stockpile[ResourceKind::Steel] = 2;
    city.production.production_accum[CityFacilitySlot::SteelMill] = 9;

    assert_eq!(city.limit(expansion).maximum, 2);
    assert_eq!(city.set_quantity(expansion, 2), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Lumber], 1);
    assert_eq!(city.stockpile[ResourceKind::Steel], 0);
    assert_eq!(city.workforce.strength, 12);
    assert_eq!(
        city.production.production_accum[CityFacilitySlot::SteelMill],
        9
    );

    assert_eq!(city.set_quantity(expansion, 1), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Lumber], 2);
    assert_eq!(city.stockpile[ResourceKind::Steel], 1);
}

#[test]
fn power_plant_order_uses_truncating_fuel_division() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    city.stockpile[ResourceKind::Fuel] = 3;

    assert_eq!(city.set_quantity(CityOrderId::PowerPlant, 13), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Fuel], 1);
    assert_eq!(city.orders.power_plant.desired_quantity, 13);
    assert_eq!(city.production.power_available, 13);
    assert_eq!(city.workforce.extra, 13);
    assert_eq!(city.workforce.strength, 25);

    assert_eq!(city.set_quantity(CityOrderId::PowerPlant, 6), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Fuel], 2);
    assert_eq!(city.orders.power_plant.desired_quantity, 6);
    assert_eq!(city.production.power_available, 6);
    assert_eq!(city.workforce.extra, 6);
    assert_eq!(city.workforce.strength, 18);
}

#[test]
fn training_order_spends_paper_cash_and_workers() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let medium = CityOrderId::Training(TrainingLevel::Medium);
    city.stockpile[ResourceKind::Paper] = 10;

    assert_eq!(city.set_quantity(medium, 2), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Paper], 8);
    assert_eq!(city.treasury.0, 800);
    assert_eq!(city.workforce.production_labor.low, 2);
    assert_eq!(city.workforce.strength, 10);

    assert_eq!(city.set_quantity(medium, 1), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Paper], 9);
    assert_eq!(city.treasury.0, 900);
    assert_eq!(city.workforce.production_labor.low, 3);
    assert_eq!(city.workforce.strength, 11);

    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let high = CityOrderId::Training(TrainingLevel::High);
    city.stockpile[ResourceKind::Paper] = 6;
    city.treasury.0 = 3_000;
    assert_eq!(city.set_quantity(high, 2), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Paper], 2);
    assert_eq!(city.treasury.0, 1_000);
    assert_eq!(city.workforce.production_labor.medium, 0);
    assert_eq!(city.workforce.strength, 8);
}

#[test]
fn recruit_order_removes_population_and_refunds_it() {
    let mut world = game_state().start();
    let mut city = player_city(&mut world);
    let skirmishers = CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::LightInfantry);
    city.stockpile[ResourceKind::Arms] = 10;

    assert_eq!(city.set_quantity(skirmishers, 2), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Arms], 8);
    assert_eq!(city.treasury.0, 600);
    assert_eq!(city.workforce.baseline_labor.low, 2);
    assert_eq!(city.workforce.count, 5);
    assert_eq!(city.workforce.strength, 10);

    assert_eq!(city.set_quantity(skirmishers, 1), Ok(()));
    assert_eq!(city.stockpile[ResourceKind::Arms], 9);
    assert_eq!(city.treasury.0, 800);
    assert_eq!(city.workforce.baseline_labor.low, 3);
    assert_eq!(city.workforce.count, 6);
    assert_eq!(city.workforce.strength, 11);
}
