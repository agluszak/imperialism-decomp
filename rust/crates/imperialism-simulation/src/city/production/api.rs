//! `GameSnapshot` city-order query and mutation API.

use super::*;
use bevy_ecs::prelude::Query;
use imperialism_model::*;

/// Calculates the current retail maximum without changing authoritative state.
pub fn city_order_limit(
    nation: MajorNationId,
    order: CityOrderId,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
) -> OrderLimit {
    let treasury = nations.read(nation, treasuries);
    let eligible = nations.read(nation, eligible);
    let credit = nations.read(nation, credits);
    let orders = nations.city(nation, city_orders);
    let production = nations.city(nation, production);
    let stockpile = nations.city(nation, stockpiles);
    let workforce = nations.city(nation, workforces);
    match order {
        CityOrderId::Item(output) => orders.items[output].limit(
            ProductionRecipe::Item(output),
            production,
            stockpile,
            workforce,
        ),
        CityOrderId::CivilianRecruit(kind) => recruit_limit(
            &orders.civilian_recruitment[kind],
            civilian_recruitment_spec(kind),
            treasury,
            eligible,
            credit,
            stockpile,
            workforce,
        ),
        CityOrderId::MilitaryRecruit(category) => {
            let state = &orders.military_recruitment[category];
            let spec = military_recruitment_spec(state.unit_kind)
                .expect("military order has a recruitable retail unit recipe");
            recruit_limit(
                &state.progress,
                spec,
                treasury,
                eligible,
                credit,
                stockpile,
                workforce,
            )
        }
        CityOrderId::Ship(track) => {
            let state = &orders.ships[track];
            OrderLimit {
                maximum: ship_max_order(state, stockpile),
                constraint: state.progress.limiting_constraint,
            }
        }
        CityOrderId::Training(level) => training_limit(
            level,
            &orders.training[level],
            treasury,
            eligible,
            credit,
            stockpile,
            workforce,
        ),
        CityOrderId::Expansion(facility) => orders.expansions[facility].limit(
            ProductionRecipe::Expansion,
            production,
            stockpile,
            workforce,
        ),
        CityOrderId::FoodProcessing => OrderLimit {
            maximum: food_processing_max_order(&orders.food_processing, stockpile, workforce),
            constraint: orders.food_processing.limiting_constraint,
        },
        CityOrderId::PowerPlant => OrderLimit {
            maximum: power_plant_max_order(&orders.power_plant, stockpile),
            constraint: orders.power_plant.progress.limiting_constraint,
        },
        CityOrderId::TransportCapacity => orders.transport_capacity.limit(
            ProductionRecipe::Transport,
            production,
            stockpile,
            workforce,
        ),
        CityOrderId::PopulationGrowth => {
            population_growth_limit(&orders.population_growth, production, stockpile)
        }
    }
}

/// Current ordered quantity for a city production row.
pub fn city_order_quantity(
    nation: MajorNationId,
    order: CityOrderId,
    nations: &NationEntities,
    city_orders: &Query<&CityOrders>,
) -> i16 {
    city_order_progress(order, nations.city(nation, city_orders)).quantity
}

fn city_order_progress(order: CityOrderId, orders: &CityOrders) -> ProductionProgress {
    match order {
        CityOrderId::Item(output) => orders.items[output].progress,
        CityOrderId::CivilianRecruit(kind) => orders.civilian_recruitment[kind],
        CityOrderId::MilitaryRecruit(category) => orders.military_recruitment[category].progress,
        CityOrderId::Ship(track) => orders.ships[track].progress,
        CityOrderId::Training(level) => orders.training[level],
        CityOrderId::Expansion(facility) => orders.expansions[facility].progress,
        CityOrderId::FoodProcessing => orders.food_processing,
        CityOrderId::PowerPlant => orders.power_plant.progress,
        CityOrderId::TransportCapacity => orders.transport_capacity.progress,
        CityOrderId::PopulationGrowth => orders.population_growth,
    }
}

/// Applies an absolute retail city-order quantity and reports whether retail accepted it.
/// Like retail, a rejected quantity can still record a new limiting constraint.
pub fn set_city_order_quantity(
    nation: MajorNationId,
    order: CityOrderId,
    quantity: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> Result<(), OrderLimit> {
    let limit = city_order_limit(
        nation,
        order,
        nations,
        &treasuries.as_readonly(),
        eligible,
        credits,
        &city_orders.as_readonly(),
        &production.as_readonly(),
        &stockpiles.as_readonly(),
        &workforces.as_readonly(),
    );
    let treasury = &mut *nations.write(nation, treasuries);
    let orders = &mut *nations.city_mut(nation, city_orders);
    let production = &mut *nations.city_mut(nation, production);
    let stockpile = &mut *nations.city_mut(nation, stockpiles);
    let workforce = &mut *nations.city_mut(nation, workforces);
    let mut set_production = |state: &mut RequestedCityOrderState, recipe| {
        state.set_quantity(recipe, production, stockpile, workforce, limit, quantity)
    };
    let accepted = match order {
        CityOrderId::Item(output) => {
            set_production(&mut orders.items[output], ProductionRecipe::Item(output))
        }
        CityOrderId::CivilianRecruit(kind) => set_recruit_quantity(
            &mut orders.civilian_recruitment[kind],
            civilian_recruitment_spec(kind),
            stockpile,
            workforce,
            treasury,
            limit,
            quantity,
        ),
        CityOrderId::MilitaryRecruit(category) => {
            let state = &mut orders.military_recruitment[category];
            let spec = military_recruitment_spec(state.unit_kind)
                .expect("military order has a recruitable retail unit recipe");
            set_recruit_quantity(
                &mut state.progress,
                spec,
                stockpile,
                workforce,
                treasury,
                limit,
                quantity,
            )
        }
        CityOrderId::Ship(track) => {
            set_ship_quantity(&mut orders.ships[track], stockpile, limit.maximum, quantity)
        }
        CityOrderId::Training(level) => set_training_quantity(
            level,
            &mut orders.training[level],
            stockpile,
            workforce,
            treasury,
            limit,
            quantity,
        ),
        CityOrderId::Expansion(facility) => set_production(
            &mut orders.expansions[facility],
            ProductionRecipe::Expansion,
        ),
        CityOrderId::FoodProcessing => set_food_processing_quantity(
            &mut orders.food_processing,
            stockpile,
            workforce,
            limit.maximum,
            quantity,
        ),
        CityOrderId::PowerPlant => set_power_plant_quantity(
            &mut orders.power_plant,
            production,
            stockpile,
            workforce,
            limit.maximum,
            quantity,
        ),
        CityOrderId::TransportCapacity => {
            set_production(&mut orders.transport_capacity, ProductionRecipe::Transport)
        }
        CityOrderId::PopulationGrowth => set_population_growth_quantity(
            &mut orders.population_growth,
            production,
            stockpile,
            limit,
            quantity,
        ),
    };
    accepted.then_some(()).ok_or(limit)
}

/// Applies a signed quantity step through the same absolute retail setter.
pub fn adjust_city_order(
    nation: MajorNationId,
    order: CityOrderId,
    delta: i16,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    production: &mut Query<&mut Production>,
    stockpiles: &mut Query<&mut Stockpile>,
    workforces: &mut Query<&mut Workforce>,
) -> Result<(), OrderLimit> {
    let quantity = city_order_quantity(nation, order, nations, &city_orders.as_readonly());
    set_city_order_quantity(
        nation,
        order,
        quantity + delta,
        nations,
        treasuries,
        eligible,
        credits,
        city_orders,
        production,
        stockpiles,
        workforces,
    )
}
