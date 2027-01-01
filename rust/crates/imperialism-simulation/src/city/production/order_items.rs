use imperialism_model::*;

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
