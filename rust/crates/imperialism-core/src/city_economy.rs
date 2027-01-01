use crate::{
    CityCondition, CityFacilitySlot, CityOrders, CityPhase, NationCapacities, Production,
    ResourceKind, ResourceTable, Stockpile, TransportNeeds, Workforce,
};

impl Stockpile {
    /// Mirrors both `TCity::AddTransportedItems` overloads.
    pub fn add_transported_items(&mut self, amounts: &ResourceTable<i16>) {
        for (resource, amount) in amounts {
            self.wrapping_add(resource, *amount);
        }
        self[ResourceKind::Gold] = 0;
        self[ResourceKind::Gems] = 0;
    }

    /// Mirrors `TGreatPower::IncreaseRollingStock` against the owning city's
    /// lumber and steel stockpile.
    pub(crate) fn increase_rolling_stock(&mut self, capacities: &mut NationCapacities) -> bool {
        if self[ResourceKind::Lumber] == 0 || self[ResourceKind::Steel] == 0 {
            return false;
        }

        self.wrapping_add_and_verify(ResourceKind::Lumber, -1);
        self.wrapping_add_and_verify(ResourceKind::Steel, -1);
        capacities.transport += 1;
        true
    }

    /// Mirrors `TGreatPower::IncreaseMerchantMarine` against the owning
    /// city's lumber and fabric stockpile.
    pub(crate) fn increase_merchant_marine(&mut self, capacities: &mut NationCapacities) -> bool {
        if self[ResourceKind::Lumber] <= 2 || self[ResourceKind::Fabric] == 0 {
            return false;
        }

        self.wrapping_add_and_verify(ResourceKind::Lumber, -3);
        self.wrapping_add_and_verify(ResourceKind::Fabric, -1);
        capacities.trade_offer += 1;
        true
    }
}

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

impl Workforce {
    /// One projected TCity::GetUnmetNeeds entry, without publishing a new
    /// population summary to transport or the save file.
    pub(crate) fn unreserved_need(
        &self,
        resource: ResourceKind,
        orders: &CityOrders,
        phase: &CityPhase,
    ) -> i16 {
        let predicted =
            self.predicted_need_after_refresh(resource, orders.population_growth.quantity);
        after_reservations(resource, predicted, &phase.reserved_by_type)
    }

    /// The AI needs the full summary and leaves it in the population's cache.
    pub(crate) fn refresh_unreserved_needs(
        &mut self,
        orders: &CityOrders,
        phase: &CityPhase,
    ) -> &ResourceTable<i16> {
        let summary = self.refresh_predicted_needs(orders.population_growth.quantity);
        for (resource, need) in summary.iter_mut() {
            *need = after_reservations(resource, *need, &phase.reserved_by_type);
        }
        summary
    }
}

impl CityCondition {
    /// Ports the local flag calculation in `TCity::PredictedNeeds`. The
    /// original's subsequent nation-stockpile publication belongs to the event
    /// boundary that will call this method.
    pub fn refresh_summary_flags(&mut self, production: &Production, workforce: &Workforce) {
        self.low_stock = workforce.strength >= 2;
        let mut shortage_count = if production.production_accum[CityFacilitySlot::LumberMill] > 0 {
            2_i16
        } else {
            3_i16
        };
        if production.production_accum[CityFacilitySlot::SteelMill] > 0 {
            shortage_count -= 1;
        }
        if production.production_accum[CityFacilitySlot::TextileMill] > 0 {
            shortage_count -= 1;
        }
        self.low_production = shortage_count < 2;
    }
}

fn after_reservations(
    resource: ResourceKind,
    predicted: i16,
    reserved: &ResourceTable<i16>,
) -> i16 {
    if predicted == 0 {
        return 0;
    }
    let mut remaining = predicted - reserved[resource];
    if resource == ResourceKind::Livestock {
        remaining -= reserved[ResourceKind::Fish];
    }
    remaining.max(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{city, trading_nation};

    fn slot(value: u8) -> CityFacilitySlot {
        CityFacilitySlot::from_index(value).unwrap()
    }

    #[test]
    fn transported_items_cover_all_resources_then_clear_precious_metals() {
        let mut state = city();
        state.stockpile = crate::Stockpile::from_table(ResourceTable::from_fn(|_| 1));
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
        state.production.production_accum = crate::ProductionTable::default();
        state
            .condition
            .refresh_summary_flags(&state.production, &state.population);
        assert!(state.condition.low_stock);
        assert!(!state.condition.low_production);
    }
}
