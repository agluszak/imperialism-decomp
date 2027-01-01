use imperialism_model::{NationCapacities, ResourceKind, Stockpile, TransportNeeds};

/// Mirrors `TCity::DirectTransport`, including surplus and remaining-capacity
/// limits and the target/reservation update.
pub(crate) fn transport_directly(
    resource: ResourceKind,
    requested: i16,
    capacities: &mut NationCapacities,
    needs: &mut TransportNeeds,
    stockpile: &mut Stockpile,
) -> i16 {
    let mut amount = requested;
    let surplus = needs.need_current_by_type[resource] - needs.need_target_by_type[resource];
    if surplus < amount {
        amount = surplus;
    }
    let available_capacity = capacities.transport - capacities.reserved_transport;
    if available_capacity < amount {
        amount = available_capacity;
    }

    stockpile.wrapping_add(resource, amount);
    let target = needs.need_target_by_type[resource] + amount;
    needs.update_need_target(resource, target, capacities);
    amount
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{city, trading_nation};
    use imperialism_model::*;

    fn slot(value: u8) -> CityFacilitySlot {
        CityFacilitySlot::from_index(value).unwrap()
    }

    #[test]
    fn transported_items_cover_all_resources_then_clear_precious_metals() {
        let mut state = city();
        state.stockpile = imperialism_model::Stockpile::from_table(ResourceTable::from_fn(|_| 1));
        state
            .stockpile
            .add_transported_items(&ResourceTable::from_fn(|_| 2));
        assert_eq!(state.stockpile[ResourceKind::Cotton], 3);
        assert_eq!(state.stockpile[ResourceKind::Livestock], 3);
        assert_eq!(state.stockpile[ResourceKind::Gems], 0);
        assert_eq!(state.stockpile[ResourceKind::Gold], 0);
    }

    #[test]
    fn merchant_marine_requires_three_lumber_and_one_fabric() {
        let mut state = city();
        let mut owner = trading_nation();
        state.stockpile[ResourceKind::Lumber] = 2;
        state.stockpile[ResourceKind::Fabric] = 1;
        assert!(
            !state
                .stockpile
                .increase_merchant_marine(&mut owner.capacities)
        );

        state.stockpile[ResourceKind::Lumber] = 3;
        assert!(
            state
                .stockpile
                .increase_merchant_marine(&mut owner.capacities)
        );
        assert_eq!(state.stockpile[ResourceKind::Lumber], 0);
        assert_eq!(state.stockpile[ResourceKind::Fabric], 0);
        assert_eq!(owner.capacities.trade_offer, 1);
    }

    #[test]
    fn city_summary_subtracts_both_animal_food_reservations() {
        let mut state = city();
        state.phase.reserved_by_type[ResourceKind::Grain] = 1;
        state.phase.reserved_by_type[ResourceKind::Fruit] = 3;
        state.phase.reserved_by_type[ResourceKind::Fish] = 1;
        let summary = state
            .population
            .refresh_unreserved_needs(&state.orders, &state.phase);
        assert_eq!(summary[ResourceKind::Grain], 3);
        assert_eq!(summary[ResourceKind::Fruit], 0);
        assert_eq!(summary[ResourceKind::Fish], 0);
        assert_eq!(summary[ResourceKind::Livestock], 0);
    }

    #[test]
    fn projected_needs_match_the_next_refresh_without_changing_the_cache() {
        let mut state = city();
        state.orders.population_growth.quantity = 5;
        state.population.predicted_need_by_resource = ResourceTable::from_fn(|_| 9);
        state.phase.reserved_by_type[ResourceKind::Grain] = 2;
        state.phase.reserved_by_type[ResourceKind::Fruit] = 4;
        state.phase.reserved_by_type[ResourceKind::Fish] = 1;
        state.phase.reserved_by_type[ResourceKind::Livestock] = 1;
        state.phase.reserved_by_type[ResourceKind::Arms] = 2;
        state.phase.reserved_by_type[ResourceKind::Hardware] = -1;

        let projected = ResourceTable::from_fn(|kind| {
            state
                .population
                .unreserved_need(kind, &state.orders, &state.phase)
        });
        assert_eq!(projected[ResourceKind::Grain], 4);
        assert_eq!(projected[ResourceKind::Fruit], 0);
        assert_eq!(projected[ResourceKind::Livestock], 1);
        assert_eq!(projected[ResourceKind::Hardware], 0);
        assert_eq!(projected[ResourceKind::Arms], 7);
        assert!(
            state
                .population
                .predicted_need_by_resource()
                .values()
                .all(|&need| need == 9)
        );
        assert_eq!(
            state
                .population
                .refresh_unreserved_needs(&state.orders, &state.phase),
            &projected
        );

        // Only food and the strike resources are rebuilt. Reservations on
        // other resources continue to apply to the previously published need.
        let second = state
            .population
            .refresh_unreserved_needs(&state.orders, &state.phase);
        assert_eq!(second[ResourceKind::Grain], 4);
        assert_eq!(second[ResourceKind::Livestock], 1);
        assert_eq!(second[ResourceKind::Arms], 5);
    }

    #[test]
    fn refreshes_the_retail_local_summary_flags() {
        let mut state = city();
        state.population.strength = 1;
        state.production.production_accum[slot(4)] = 1;
        state.production.production_accum[slot(2)] = 1;
        state
            .condition
            .refresh_summary_flags(&state.production, &state.population);
        assert!(!state.condition.low_stock);
        assert!(state.condition.low_production);

        state.population.strength = 2;
        state.production.production_accum = imperialism_model::ProductionTable::default();
        state
            .condition
            .refresh_summary_flags(&state.production, &state.population);
        assert!(state.condition.low_stock);
        assert!(!state.condition.low_production);
    }
}
