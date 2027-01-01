//! Material reservations for production and construction orders.

use super::*;
use crate::*;

#[derive(Clone, Copy)]
pub(super) enum ProductionRecipe {
    Item(ManufacturedItem),
    Transport,
    Expansion,
}

impl ProductionRecipe {
    /// Expansion only reserves materials. Items and transport additionally
    /// reserve two labor and one unit of facility capacity per unit produced.
    fn requirements(self) -> (ItemInputs, Option<CityFacilitySlot>) {
        match self {
            Self::Item(item) => (item.inputs(), Some(item.facility())),
            Self::Transport => (ItemInputs::CONSTRUCTION, Some(CityFacilitySlot::Transport)),
            Self::Expansion => (ItemInputs::CONSTRUCTION, None),
        }
    }
}

impl ItemInputs {
    pub const CONSTRUCTION: Self = Self::Both(EXPANSION_INPUTS.0, EXPANSION_INPUTS.1);

    fn available(self, order: &RequestedCityOrderState, stockpile: &Stockpile) -> i16 {
        let tracked = &order.tracking_by_resource;
        let total = |resource| tracked[resource] + stockpile[resource];
        match self {
            Self::Double(primary) => total(primary) / 2,
            Self::Both(primary, secondary) => total(primary).min(total(secondary)),
            Self::Either(primary, secondary) => {
                (tracked[secondary] + tracked[primary] + stockpile[secondary] + stockpile[primary])
                    / 2
            }
        }
    }

    /// Positive deltas draw from stock, negative deltas release the material
    /// actually reserved. Fabric prefers an even split in both directions.
    fn reserve(self, order: &mut RequestedCityOrderState, stockpile: &mut Stockpile, delta: i16) {
        match self {
            Self::Double(primary) => order.reserve_input(stockpile, primary, delta * 2),
            Self::Both(primary, secondary) => {
                order.reserve_input(stockpile, primary, delta);
                order.reserve_input(stockpile, secondary, delta);
            }
            Self::Either(primary, secondary) => {
                let available = |resource| {
                    if delta > 0 {
                        stockpile[resource]
                    } else {
                        order.tracking_by_resource[resource]
                    }
                };
                let mut first = delta.abs();
                let mut second = first;
                if available(primary) < first {
                    second += first - available(primary);
                    first = available(primary);
                } else if available(secondary) < second {
                    first += second - available(secondary);
                    second = available(secondary);
                }
                if delta < 0 {
                    first = -first;
                    second = -second;
                }
                order.reserve_input(stockpile, primary, first);
                order.reserve_input(stockpile, secondary, second);
            }
        }
    }

    fn consume(self, order: &mut RequestedCityOrderState) {
        let tracked = &mut order.tracking_by_resource;
        match self {
            Self::Double(primary) => tracked[primary] = 0,
            Self::Both(primary, secondary) | Self::Either(primary, secondary) => {
                tracked[primary] = 0;
                tracked[secondary] = 0;
            }
        }
    }
}

impl RequestedCityOrderState {
    fn reserve_input(&mut self, stockpile: &mut Stockpile, resource: ResourceKind, change: i16) {
        stockpile.wrapping_add_and_verify(resource, change.wrapping_neg());
        let tracked = &mut self.tracking_by_resource[resource];
        *tracked = tracked.wrapping_add(change);
    }

    pub(super) fn limit(
        &self,
        recipe: ProductionRecipe,
        production: &Production,
        stockpile: &Stockpile,
        workforce: &Workforce,
    ) -> OrderLimit {
        let (inputs, facility) = recipe.requirements();
        let resources = inputs.available(self, stockpile);
        let Some(slot) = facility else {
            return OrderLimit {
                maximum: resources,
                constraint: self.progress.limiting_constraint,
            };
        };

        let mut limit = OrderLimit {
            maximum: production.production_accum[slot] + self.progress.quantity,
            constraint: ProductionConstraint::Capacity,
        };
        limit.min_with(
            workforce.strength / 2 + self.progress.quantity,
            ProductionConstraint::Workforce,
        );
        limit.min_with(resources, ProductionConstraint::Resources);
        limit
    }

    pub(super) fn set_quantity(
        &mut self,
        recipe: ProductionRecipe,
        production: &mut Production,
        stockpile: &mut Stockpile,
        workforce: &mut Workforce,
        limit: OrderLimit,
        quantity: i16,
    ) -> bool {
        let Some(delta) = self.progress.try_set(limit, quantity) else {
            return false;
        };

        self.requested_quantity = quantity;
        let (inputs, facility) = recipe.requirements();
        inputs.reserve(self, stockpile, delta);
        if let Some(slot) = facility {
            workforce.strength -= delta * 2;
            production.production_accum[slot] -= delta;
        }
        true
    }

    /// Transport and expansions are one-shot orders. Idle rows are untouched.
    pub(super) fn finish_construction(&mut self) -> i16 {
        let quantity = self.progress.quantity;
        if quantity != 0 {
            self.requested_quantity = 0;
            self.progress.quantity = 0;
            ItemInputs::CONSTRUCTION.consume(self);
        }
        quantity
    }
}

pub(super) fn produce_item(
    item: ManufacturedItem,
    orders: &mut CityOrders,
    production: &mut Production,
    stockpile: &mut Stockpile,
) {
    let order = &mut orders.items[item];
    let quantity = order.progress.quantity;
    production.production_accum[item.facility()] += quantity;
    stockpile.wrapping_add_and_verify(item.resource(), quantity);
    production.rolling_item_production_score += i32::from(quantity);
    item.inputs().consume(order);
    order.accumulated_value += i32::from(quantity);
}

pub(super) fn restock_item(
    item: ManufacturedItem,
    orders: &mut CityOrders,
    production: &mut Production,
    stockpile: &mut Stockpile,
    workforce: &mut Workforce,
) {
    let recipe = ProductionRecipe::Item(item);
    let order = &mut orders.items[item];
    let limit = order.limit(recipe, production, stockpile, workforce);
    let desired = order.requested_quantity;
    let quantity = if limit.constraint == ProductionConstraint::Resources {
        desired.min(limit.maximum)
    } else {
        desired
    };

    // Re-evaluate the limit without the completed order's capacity and
    // labor credit. A resource shortage must not overwrite future demand.
    order.progress.quantity = 0;
    let reset_limit = order.limit(recipe, production, stockpile, workforce);
    order.set_quantity(
        recipe,
        production,
        stockpile,
        workforce,
        reset_limit,
        quantity,
    );
    order.requested_quantity = desired;
}
