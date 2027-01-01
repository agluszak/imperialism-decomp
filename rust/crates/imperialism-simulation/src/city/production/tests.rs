#![cfg(test)]

use super::*;
use crate::city::production::api::adjust_city_order;
use crate::city::production::pipeline::end_city_phase;
use crate::test_support::nation_records;
use crate::*;
use bevy_ecs::prelude::{Query, Res, World};
use imperialism_model::*;

fn city_order_limit(nation: MajorNationId, order: CityOrderId, world: &mut World) -> OrderLimit {
    world.access(
        |nations: Res<NationEntities>,
         treasuries: Query<&Treasury>,
         eligible: Query<&DiplomacyEligible>,
         credits: Query<&Credit>,
         city_orders: Query<&CityOrders>,
         production: Query<&Production>,
         stockpiles: Query<&Stockpile>,
         workforces: Query<&Workforce>| {
            crate::city::production::api::city_order_limit(
                nation,
                order,
                &nations,
                &treasuries,
                &eligible,
                &credits,
                &city_orders,
                &production,
                &stockpiles,
                &workforces,
            )
        },
    )
}

fn city_order_quantity(nation: MajorNationId, order: CityOrderId, world: &mut World) -> i16 {
    world.access(
        |nations: Res<NationEntities>, city_orders: Query<&CityOrders>| {
            crate::city::production::api::city_order_quantity(nation, order, &nations, &city_orders)
        },
    )
}

fn set_city_order_quantity(
    nation: MajorNationId,
    order: CityOrderId,
    quantity: i16,
    world: &mut World,
) -> Result<(), OrderLimit> {
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         credits: Query<&Credit>,
         mut city_orders: Query<&mut CityOrders>,
         mut production: Query<&mut Production>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>| {
            crate::city::production::api::set_city_order_quantity(
                nation,
                order,
                quantity,
                &nations,
                &mut treasuries,
                &eligible,
                &credits,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            )
        },
    )
}

fn fresh_game() -> (GameSnapshot, MajorNationId) {
    (crate::test_support::game_state(), MajorNationId::new(0))
}

fn city(world: &World, nation: MajorNationId) -> CityState {
    nation_records(world).major(nation).city.clone()
}

fn city_mut(game: &mut GameSnapshot, nation: MajorNationId) -> &mut CityState {
    &mut game.nations.major_mut(nation).city
}

#[test]
fn steel_order_reserves_both_inputs_and_releases_them() {
    let (mut game, nation) = fresh_game();
    let steel = CityOrderId::Item(ManufacturedItem::Steel);
    {
        let city = city_mut(&mut game, nation);
        city.production.production_accum[CityFacilitySlot::SteelMill] = 1;
        city.stockpile[ResourceKind::Iron] = 1;
        city.stockpile[ResourceKind::Coal] = 1;
    }

    let world = &mut game.start();
    assert_eq!(set_city_order_quantity(nation, steel, 1, world), Ok(()));
    let after_order = city(world, nation);
    assert_eq!(city_order_quantity(nation, steel, world), 1);
    assert_eq!(after_order.stockpile[ResourceKind::Iron], 0);
    assert_eq!(after_order.stockpile[ResourceKind::Coal], 0);
    assert_eq!(after_order.population.strength, 10);
    assert_eq!(
        after_order.production.production_accum[CityFacilitySlot::SteelMill],
        0
    );

    assert_eq!(set_city_order_quantity(nation, steel, 0, world), Ok(()));
    let after_release = city(world, nation);
    assert_eq!(city_order_quantity(nation, steel, world), 0);
    assert_eq!(after_release.stockpile[ResourceKind::Iron], 1);
    assert_eq!(after_release.stockpile[ResourceKind::Coal], 1);
    assert_eq!(after_release.population.strength, 12);
    assert_eq!(
        after_release.production.production_accum[CityFacilitySlot::SteelMill],
        1
    );
}

#[test]
fn fabric_order_shifts_a_wool_shortfall_onto_cotton() {
    let (mut game, nation) = fresh_game();
    let fabric = CityOrderId::Item(ManufacturedItem::Fabric);
    {
        let city = city_mut(&mut game, nation);
        city.production.production_accum[CityFacilitySlot::TextileMill] = 10;
        city.stockpile[ResourceKind::Wool] = 1;
        city.stockpile[ResourceKind::Cotton] = 10;
    }

    let world = &mut game.start();
    assert_eq!(city_order_limit(nation, fabric, world).maximum, 5);
    assert_eq!(set_city_order_quantity(nation, fabric, 3, world), Ok(()));
    let reserved = city(world, nation);
    let order = &reserved.orders.items[ManufacturedItem::Fabric];
    assert_eq!(reserved.stockpile[ResourceKind::Wool], 0);
    assert_eq!(reserved.stockpile[ResourceKind::Cotton], 5);
    assert_eq!(order.tracking_by_resource[ResourceKind::Wool], 1);
    assert_eq!(order.tracking_by_resource[ResourceKind::Cotton], 5);

    assert_eq!(set_city_order_quantity(nation, fabric, 1, world), Ok(()));
    let released = city(world, nation);
    let order = &released.orders.items[ManufacturedItem::Fabric];
    assert_eq!(released.stockpile[ResourceKind::Wool], 1);
    assert_eq!(released.stockpile[ResourceKind::Cotton], 8);
    assert_eq!(order.tracking_by_resource[ResourceKind::Wool], 0);
    assert_eq!(order.tracking_by_resource[ResourceKind::Cotton], 2);
}

#[test]
fn food_processing_rounds_odd_orders_up_and_spends_livestock_before_fish() {
    let (game, nation) = fresh_game();
    let world = &mut game.start();
    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::FoodProcessing, -1, world),
        Ok(())
    );
    assert_eq!(
        city_order_quantity(nation, CityOrderId::FoodProcessing, world),
        0
    );

    {
        let mut stockpile = world.city_mut::<Stockpile>(nation);
        stockpile[ResourceKind::Grain] = 10;
        stockpile[ResourceKind::Fruit] = 5;
        stockpile[ResourceKind::Fish] = 3;
        stockpile[ResourceKind::Livestock] = 1;
        world.city_mut::<Workforce>(nation).strength = 10;
    }

    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::FoodProcessing, 3, world),
        Ok(())
    );
    let reserved = city(world, nation);
    assert_eq!(
        city_order_quantity(nation, CityOrderId::FoodProcessing, world),
        4
    );
    assert_eq!(reserved.stockpile[ResourceKind::Grain], 6);
    assert_eq!(reserved.stockpile[ResourceKind::Fruit], 3);
    assert_eq!(reserved.stockpile[ResourceKind::Livestock], 0);
    assert_eq!(reserved.stockpile[ResourceKind::Fish], 2);

    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::FoodProcessing, 1, world),
        Ok(())
    );
    let released = city(world, nation);
    assert_eq!(
        city_order_quantity(nation, CityOrderId::FoodProcessing, world),
        2
    );
    assert_eq!(released.stockpile[ResourceKind::Grain], 8);
    assert_eq!(released.stockpile[ResourceKind::Fruit], 4);
    assert_eq!(released.stockpile[ResourceKind::Livestock], 1);
    assert_eq!(released.stockpile[ResourceKind::Fish], 2);
}

#[test]
fn population_growth_order_spends_furniture_clothing_and_food() {
    let (mut game, nation) = fresh_game();
    {
        let city = city_mut(&mut game, nation);
        city.stockpile[ResourceKind::Furniture] = 3;
        city.stockpile[ResourceKind::Clothing] = 3;
        city.stockpile[ResourceKind::Food] = 3;
        city.production.production_accum[CityFacilitySlot::RegionalPopulation] = 3;
    }

    let world = &mut game.start();
    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::PopulationGrowth, 2, world),
        Ok(())
    );
    let city = city(world, nation);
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
    let (mut game, nation) = fresh_game();
    let transport = CityOrderId::TransportCapacity;
    let slot = CityFacilitySlot::Transport;
    let city = &mut game.nations.major_mut(nation).city;
    city.production.production_orders[slot] = 2;
    city.production.production_accum[slot] = 2;
    city.population.strength = 4;
    city.stockpile[ResourceKind::Lumber] = 2;
    city.stockpile[ResourceKind::Steel] = 2;
    city.stockpile[ResourceKind::Food] = 20;

    // All three limits tie. Capacity wins even on a rejected change.
    let limit = OrderLimit {
        maximum: 2,
        constraint: ProductionConstraint::Capacity,
    };
    let game = &mut game.start();
    assert_eq!(
        set_city_order_quantity(nation, transport, 3, game),
        Err(limit)
    );
    let rejected = &game.city::<CityOrders>(nation).transport_capacity;
    assert_eq!(rejected.progress.limiting_constraint, limit.constraint);
    assert_eq!(rejected.requested_quantity, 0);
    assert_eq!(set_city_order_quantity(nation, transport, 2, game), Ok(()));
    assert_eq!(city_order_limit(nation, transport, game), limit);
    assert_eq!(
        game.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| adjust_city_order(
                nation,
                transport,
                -1,
                &nations,
                &mut treasuries,
                &eligible,
                &credits,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces
            )
        ),
        Ok(())
    );

    assert_eq!(game.city::<Workforce>(nation).strength, 2);
    assert_eq!(game.city::<Production>(nation).production_accum[slot], 1);
    let tracked = &game
        .city::<CityOrders>(nation)
        .transport_capacity
        .tracking_by_resource;
    for input in [ResourceKind::Lumber, ResourceKind::Steel] {
        assert_eq!(game.city::<Stockpile>(nation)[input], 1);
        assert_eq!(tracked[input], 1);
    }

    end_city_phase(nation, game);

    assert_eq!(game.nation::<NationCapacities>(nation).transport, 1);
    assert_eq!(game.city::<Production>(nation).production_accum[slot], 2);
    let completed = &game.city::<CityOrders>(nation).transport_capacity;
    assert_eq!(completed.progress.quantity, 0);
    assert_eq!(completed.requested_quantity, 0);
    assert_eq!(completed.tracking_by_resource, ResourceTable::default());
}

#[test]
fn expansion_order_spends_only_lumber_and_steel() {
    let (mut game, nation) = fresh_game();
    let expansion = CityOrderId::Expansion(ExpandableFacility::SteelMill);
    {
        let city = city_mut(&mut game, nation);
        city.stockpile[ResourceKind::Lumber] = 3;
        city.stockpile[ResourceKind::Steel] = 2;
        city.production.production_accum[CityFacilitySlot::SteelMill] = 9;
    }

    let world = &mut game.start();
    assert_eq!(city_order_limit(nation, expansion, world).maximum, 2);
    assert_eq!(set_city_order_quantity(nation, expansion, 2, world), Ok(()));
    let reserved = city(world, nation);
    assert_eq!(reserved.stockpile[ResourceKind::Lumber], 1);
    assert_eq!(reserved.stockpile[ResourceKind::Steel], 0);
    assert_eq!(reserved.population.strength, 12);
    assert_eq!(
        reserved.production.production_accum[CityFacilitySlot::SteelMill],
        9
    );

    assert_eq!(set_city_order_quantity(nation, expansion, 1, world), Ok(()));
    let released = city(world, nation);
    assert_eq!(released.stockpile[ResourceKind::Lumber], 2);
    assert_eq!(released.stockpile[ResourceKind::Steel], 1);
}

#[test]
fn power_plant_order_uses_truncating_fuel_division() {
    let (mut game, nation) = fresh_game();
    city_mut(&mut game, nation).stockpile[ResourceKind::Fuel] = 3;

    let world = &mut game.start();
    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::PowerPlant, 13, world),
        Ok(())
    );
    let reserved = city(world, nation);
    assert_eq!(reserved.stockpile[ResourceKind::Fuel], 1);
    assert_eq!(reserved.orders.power_plant.desired_quantity, 13);
    assert_eq!(reserved.production.power_available, 13);
    assert_eq!(reserved.population.extra, 13);
    assert_eq!(reserved.population.strength, 25);

    assert_eq!(
        set_city_order_quantity(nation, CityOrderId::PowerPlant, 6, world),
        Ok(())
    );
    let released = city(world, nation);
    assert_eq!(released.stockpile[ResourceKind::Fuel], 2);
    assert_eq!(released.orders.power_plant.desired_quantity, 6);
    assert_eq!(released.production.power_available, 6);
    assert_eq!(released.population.extra, 6);
    assert_eq!(released.population.strength, 18);
}

#[test]
fn training_order_spends_paper_cash_and_workers() {
    let (mut game, nation) = fresh_game();
    let medium = CityOrderId::Training(TrainingLevel::Medium);
    city_mut(&mut game, nation).stockpile[ResourceKind::Paper] = 10;

    let world = &mut game.start();
    assert_eq!(set_city_order_quantity(nation, medium, 2, world), Ok(()));
    {
        let city = city(world, nation);
        assert_eq!(city.stockpile[ResourceKind::Paper], 8);
        assert_eq!(world.nation::<Treasury>(nation).0, 800);
        assert_eq!(city.population.production_labor.low, 2);
        assert_eq!(city.population.strength, 10);
    }

    assert_eq!(set_city_order_quantity(nation, medium, 1, world), Ok(()));
    {
        let city = city(world, nation);
        assert_eq!(city.stockpile[ResourceKind::Paper], 9);
        assert_eq!(world.nation::<Treasury>(nation).0, 900);
        assert_eq!(city.population.production_labor.low, 3);
        assert_eq!(city.population.strength, 11);
    }

    let (mut game, nation) = fresh_game();
    let high = CityOrderId::Training(TrainingLevel::High);
    city_mut(&mut game, nation).stockpile[ResourceKind::Paper] = 6;
    game.nations.major_mut(nation).common.treasury.0 = 3_000;
    let world = &mut game.start();
    assert_eq!(set_city_order_quantity(nation, high, 2, world), Ok(()));
    let city = city(world, nation);
    assert_eq!(city.stockpile[ResourceKind::Paper], 2);
    assert_eq!(world.nation::<Treasury>(nation).0, 1_000);
    assert_eq!(city.population.production_labor.medium, 0);
    assert_eq!(city.population.strength, 8);
}

#[test]
fn recruit_order_removes_population_and_refunds_it() {
    let (mut game, nation) = fresh_game();
    let skirmishers = CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::LightInfantry);
    city_mut(&mut game, nation).stockpile[ResourceKind::Arms] = 10;

    let world = &mut game.start();
    assert_eq!(
        set_city_order_quantity(nation, skirmishers, 2, world),
        Ok(())
    );
    {
        let city = city(world, nation);
        assert_eq!(city.stockpile[ResourceKind::Arms], 8);
        assert_eq!(world.nation::<Treasury>(nation).0, 600);
        assert_eq!(city.population.baseline_labor.low, 2);
        assert_eq!(city.population.count, 5);
        assert_eq!(city.population.strength, 10);
    }

    assert_eq!(
        set_city_order_quantity(nation, skirmishers, 1, world),
        Ok(())
    );
    let city = city(world, nation);
    assert_eq!(city.stockpile[ResourceKind::Arms], 9);
    assert_eq!(world.nation::<Treasury>(nation).0, 800);
    assert_eq!(city.population.baseline_labor.low, 3);
    assert_eq!(city.population.count, 6);
    assert_eq!(city.population.strength, 11);
}
