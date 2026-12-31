//! `GameState` city-order query and mutation API.

use super::*;
use crate::*;

impl GameState {
    /// Calculates the current retail maximum without changing authoritative state.
    pub fn city_order_limit(&self, nation: MajorNationId, order: CityOrderId) -> OrderLimit {
        let major = self.nations.major(nation);
        let city = &major.city;
        let owner = &major.economy;
        let treasury = major.common.treasury;
        match order {
            CityOrderId::Item(output) => {
                city.orders.items[output].limit(city, ProductionRecipe::Item(output))
            }
            CityOrderId::CivilianRecruit(kind) => recruit_limit(
                &city.orders.civilian_recruitment[kind],
                civilian_recruitment_spec(kind),
                city,
                owner,
                treasury,
            ),
            CityOrderId::MilitaryRecruit(category) => {
                let state = &city.orders.military_recruitment[category];
                let spec = military_recruitment_spec(state.unit_kind)
                    .expect("military order has a recruitable retail unit recipe");
                recruit_limit(&state.progress, spec, city, owner, treasury)
            }
            CityOrderId::Ship(track) => {
                let state = &city.orders.ships[track];
                OrderLimit {
                    maximum: ship_max_order(state, city),
                    constraint: state.progress.limiting_constraint,
                }
            }
            CityOrderId::Training(level) => {
                training_limit(level, &city.orders.training[level], city, owner, treasury)
            }
            CityOrderId::Expansion(facility) => {
                city.orders.expansions[facility].limit(city, ProductionRecipe::Expansion)
            }
            CityOrderId::FoodProcessing => OrderLimit {
                maximum: food_processing_max_order(&city.orders.food_processing, city),
                constraint: city.orders.food_processing.limiting_constraint,
            },
            CityOrderId::PowerPlant => OrderLimit {
                maximum: power_plant_max_order(&city.orders.power_plant, city),
                constraint: city.orders.power_plant.progress.limiting_constraint,
            },
            CityOrderId::TransportCapacity => city
                .orders
                .transport_capacity
                .limit(city, ProductionRecipe::Transport),
            CityOrderId::PopulationGrowth => {
                population_growth_limit(&city.orders.population_growth, city)
            }
        }
    }

    /// Current ordered quantity for a city production row.
    pub fn city_order_quantity(&self, nation: MajorNationId, order: CityOrderId) -> i16 {
        self.city_order_progress(nation, order).quantity
    }

    fn city_order_progress(&self, nation: MajorNationId, order: CityOrderId) -> ProductionProgress {
        let orders = &self.nations.city(nation).orders;
        match order {
            CityOrderId::Item(output) => orders.items[output].progress,
            CityOrderId::CivilianRecruit(kind) => orders.civilian_recruitment[kind],
            CityOrderId::MilitaryRecruit(category) => {
                orders.military_recruitment[category].progress
            }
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
    pub(crate) fn set_city_order_quantity(
        &mut self,
        nation: MajorNationId,
        order: CityOrderId,
        quantity: i16,
    ) -> Change<Result<(), OrderLimit>> {
        let limit = self.city_order_limit(nation, order);
        let before = self.city_order_progress(nation, order);
        let MajorNation { common, city, .. } = self.nations.major_mut(nation);
        let CityState {
            orders,
            stockpile,
            population,
            production_accum,
            power_available,
            ..
        } = city;
        let mut set_production = |state: &mut RequestedCityOrderState, recipe| {
            state.set_quantity(
                recipe,
                stockpile,
                population,
                production_accum,
                limit,
                quantity,
            )
        };
        let accepted = match order {
            CityOrderId::Item(output) => {
                set_production(&mut orders.items[output], ProductionRecipe::Item(output))
            }
            CityOrderId::CivilianRecruit(kind) => set_recruit_quantity(
                &mut orders.civilian_recruitment[kind],
                civilian_recruitment_spec(kind),
                stockpile,
                population,
                &mut common.treasury,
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
                    population,
                    &mut common.treasury,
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
                population,
                &mut common.treasury,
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
                population,
                limit.maximum,
                quantity,
            ),
            CityOrderId::PowerPlant => set_power_plant_quantity(
                &mut orders.power_plant,
                stockpile,
                population,
                power_available,
                limit.maximum,
                quantity,
            ),
            CityOrderId::TransportCapacity => {
                set_production(&mut orders.transport_capacity, ProductionRecipe::Transport)
            }
            CityOrderId::PopulationGrowth => set_population_growth_quantity(
                &mut orders.population_growth,
                stockpile,
                production_accum,
                limit,
                quantity,
            ),
        };
        Change::when(
            accepted || self.city_order_progress(nation, order) != before,
            accepted.then_some(()).ok_or(limit),
        )
    }

    /// Applies a signed quantity step through the same absolute retail setter.
    pub(crate) fn adjust_city_order(
        &mut self,
        nation: MajorNationId,
        order: CityOrderId,
        delta: i16,
    ) -> Change<Result<(), OrderLimit>> {
        let quantity = self.city_order_quantity(nation, order);
        self.set_city_order_quantity(nation, order, quantity + delta)
    }
}
