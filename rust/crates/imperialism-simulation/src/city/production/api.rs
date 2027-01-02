//! Production orders borrow their budget and inputs from one great power.
use super::*;
use bevy_ecs::query::QueryData;
use imperialism_model::*;

/// The accounts shared by a city's production rows. Planning, task retries
/// and player commands all reserve resources against the same live balances.
#[derive(QueryData)]
#[query_data(mutable)]
pub struct CityEconomy {
    pub orders: &'static mut CityOrders,
    pub treasury: &'static mut Treasury,
    pub eligible: &'static DiplomacyEligible,
    pub credit: &'static Credit,
    pub production: &'static mut Production,
    pub stockpile: &'static mut Stockpile,
    pub workforce: &'static mut Workforce,
}

impl CityEconomyReadOnlyItem<'_, '_> {
    pub fn quantity(&self, order: CityOrderId) -> i16 {
        city_order_progress(order, self.orders).quantity
    }

    /// The current retail maximum without changing authoritative state.
    pub fn limit(&self, order: CityOrderId) -> OrderLimit {
        let Self {
            orders,
            treasury,
            eligible,
            credit,
            production,
            stockpile,
            workforce,
        } = *self;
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

impl CityEconomyItem<'_, '_> {
    pub fn quantity(&self, order: CityOrderId) -> i16 {
        city_order_progress(order, &self.orders).quantity
    }

    pub fn limit(&self, order: CityOrderId) -> OrderLimit {
        self.as_readonly().limit(order)
    }

    pub(crate) fn as_readonly(&self) -> CityEconomyReadOnlyItem<'_, '_> {
        CityEconomyReadOnlyItem {
            orders: &self.orders,
            treasury: &self.treasury,
            eligible: self.eligible,
            credit: self.credit,
            production: &self.production,
            stockpile: &self.stockpile,
            workforce: &self.workforce,
        }
    }

    /// Rejected quantities can still update the limiting constraint.
    pub fn set_quantity(&mut self, order: CityOrderId, quantity: i16) -> Result<(), OrderLimit> {
        let limit = self.limit(order);
        let treasury = &mut *self.treasury;
        let orders = &mut *self.orders;
        let production = &mut *self.production;
        let stockpile = &mut *self.stockpile;
        let workforce = &mut *self.workforce;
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

    pub fn adjust(&mut self, order: CityOrderId, delta: i16) -> Result<(), OrderLimit> {
        self.set_quantity(order, self.quantity(order) + delta)
    }
}
