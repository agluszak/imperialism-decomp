use crate::{
    CityCondition, CityFacilitySlot, CityOrders, CityPhase, NationCapacities, Production,
    ResourceKind, ResourceTable, Stockpile, Workforce,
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
    pub fn increase_rolling_stock(&mut self, capacities: &mut NationCapacities) -> bool {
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
    pub fn increase_merchant_marine(&mut self, capacities: &mut NationCapacities) -> bool {
        if self[ResourceKind::Lumber] <= 2 || self[ResourceKind::Fabric] == 0 {
            return false;
        }

        self.wrapping_add_and_verify(ResourceKind::Lumber, -3);
        self.wrapping_add_and_verify(ResourceKind::Fabric, -1);
        capacities.trade_offer += 1;
        true
    }
}

impl Workforce {
    /// One projected TCity::GetUnmetNeeds entry, without publishing a new
    /// population summary to transport or the save file.
    pub fn unreserved_need(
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
    pub fn refresh_unreserved_needs(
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
