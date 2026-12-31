//! Delivery of national production and the player's transport ledger.

use crate::*;

/// One row in retail's transport-allocation ledger.
///
/// Cotton and wool share a row, as do fish and livestock. The remaining
/// visible rows each address one resource directly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportAllocation {
    CottonAndWool,
    Timber,
    Coal,
    Iron,
    Horses,
    Oil,
    Fabric,
    Lumber,
    Steel,
    Fuel,
    Clothing,
    Furniture,
    Hardware,
    Grain,
    Fruit,
    FishAndLivestock,
    Gems,
    Gold,
}

/// The authoritative values displayed by one retail transport-ledger row.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TransportRowStatus {
    pub allocated: i16,
    pub available: i16,
    pub stock: i16,
    pub requirement: Option<i16>,
    capacity_full: bool,
}

impl TransportRowStatus {
    pub fn limit(self) -> Option<i16> {
        self.requirement.map(|need| (need - self.stock).max(0))
    }

    pub fn can_decrease(self) -> bool {
        self.available != 0 && self.allocated > 0
    }

    pub fn can_increase(self) -> bool {
        self.available != 0 && self.allocated < self.available && !self.capacity_full
    }
}

impl TransportAllocation {
    pub const fn resources(self) -> (ResourceKind, Option<ResourceKind>) {
        match self {
            Self::CottonAndWool => (ResourceKind::Cotton, Some(ResourceKind::Wool)),
            Self::Timber => (ResourceKind::Timber, None),
            Self::Coal => (ResourceKind::Coal, None),
            Self::Iron => (ResourceKind::Iron, None),
            Self::Horses => (ResourceKind::Horses, None),
            Self::Oil => (ResourceKind::Oil, None),
            Self::Fabric => (ResourceKind::Fabric, None),
            Self::Lumber => (ResourceKind::Lumber, None),
            Self::Steel => (ResourceKind::Steel, None),
            Self::Fuel => (ResourceKind::Fuel, None),
            Self::Clothing => (ResourceKind::Clothing, None),
            Self::Furniture => (ResourceKind::Furniture, None),
            Self::Hardware => (ResourceKind::Hardware, None),
            Self::Grain => (ResourceKind::Grain, None),
            Self::Fruit => (ResourceKind::Fruit, None),
            Self::FishAndLivestock => (ResourceKind::Fish, Some(ResourceKind::Livestock)),
            Self::Gems => (ResourceKind::Gems, None),
            Self::Gold => (ResourceKind::Gold, None),
        }
    }
}

/// Settles the nation's transported-item ledger into city stock.
pub fn settle_transported_items(nation: MajorNationId, nations: &mut Nations) {
    let MajorNation { economy, city, .. } = &mut nations.majors[&nation];
    economy.settle_transported_items(city);
}

/// Mirrors `TGreatPower::AddCreatedItems` at the city-and-transport phase
/// boundary. Commodity targets remain available for the rest of the phase;
/// only the city's settled stock changes here.
pub fn add_created_items(nation: MajorNationId, nations: &mut Nations) {
    let MajorNation {
        common,
        economy: major,
        city,
        ..
    } = &mut nations.majors[&nation];

    // AddCreatedItems settles gems first and verifies stocks after each credit.
    for (resource, value) in ResourceKind::PRECIOUS_METALS.into_iter().rev() {
        common.treasury += i32::from(major.need_target_by_type[resource]) * value;
        city.stockpile[resource] = 0;
        city.stockpile.verify_stocks();
    }

    for resource in all_resources() {
        city.stockpile
            .wrapping_add_and_verify(resource, major.need_target_by_type[resource]);
    }
}

/// Moves one resource into city stock, limited by both the resource need
/// and unused transport capacity.
pub fn direct_transport(
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
    nations: &mut Nations,
) -> i16 {
    let MajorNation {
        economy: major,
        city,
        ..
    } = &mut nations.majors[&nation];
    city.direct_transport(major, resource, requested)
}

/// Steps one retail transport-ledger row down or up by one unit.
///
/// This changes the allocation that will be delivered during city and
/// transport resolution. It deliberately does not credit city stock now.
pub fn step_transport_allocation(
    nation: MajorNationId,
    allocation: TransportAllocation,
    delta: i16,
    market: &TradeMarketState,
    nations: &mut Nations,
) -> Result<(), OrderRefused> {
    assert!(
        delta == -1 || delta == 1,
        "transport ledger steps are one unit"
    );

    let status = transport_row_status(nation, allocation, nations);
    if (delta > 0 && !status.can_increase()) || (delta < 0 && !status.can_decrease()) {
        return Err(OrderRefused);
    }

    let target = status.allocated + delta;
    let economy = &mut nations.majors[&nation].economy;
    let (primary, secondary) = allocation.resources();
    if let Some(secondary) = secondary {
        // Fish always goes first. Textiles favor the higher price, with wool winning ties.
        let (first, second) = if allocation == TransportAllocation::CottonAndWool
            && market.rows[TradeCommodity::Wool].price >= market.rows[TradeCommodity::Cotton].price
        {
            (secondary, primary)
        } else {
            (primary, secondary)
        };
        let first_target = economy.need_current_by_type[first].min(target);
        economy.update_need_target(first, first_target);
        economy.update_need_target(second, target - first_target);
    } else {
        economy.update_need_target(primary, target);
    }
    Ok(())
}

pub fn transport_row_status(
    nation: MajorNationId,
    allocation: TransportAllocation,
    nations: &Nations,
) -> TransportRowStatus {
    let major = &nations.majors[&nation];
    let economy = &major.economy;
    TransportRowStatus {
        allocated: allocation.total(&economy.need_target_by_type),
        available: allocation.total(&economy.need_current_by_type),
        stock: allocation.total(&major.city.stockpile),
        requirement: allocation.requirement(major),
        capacity_full: economy.capacities.reserved_transport == economy.capacities.transport,
    }
}

/// Spends one lumber and one steel to add one transport-capacity unit.
pub fn increase_rolling_stock(nation: MajorNationId, nations: &mut Nations) -> bool {
    let MajorNation {
        economy: major,
        city,
        ..
    } = &mut nations.majors[&nation];
    city.increase_rolling_stock(major)
}

/// Allocates the next transport capacity across the retail city-policy
/// priority list.
pub fn allocate_transport_needs(nation: MajorNationId, nations: &mut Nations) {
    nations.majors[&nation].economy.allocate_transport_needs();
}

impl TransportAllocation {
    pub(crate) fn total(self, amounts: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        let (primary, secondary) = self.resources();
        amounts[primary].wrapping_add(secondary.map_or(0, |resource| amounts[resource]))
    }

    /// The transport panel uses GetUnmetNeeds for food, including current
    /// growth orders and reservations. Reading the panel leaves the save cache intact.
    pub(crate) fn requirement(self, major: &MajorNation) -> Option<i16> {
        let city = &major.city;
        let building =
            |slot| city.building_type(slot, &major.economy, major.common.owned_region_count());
        Some(match self {
            TransportAllocation::CottonAndWool => building(CityFacilitySlot::TextileMill) * 2,
            TransportAllocation::Timber => building(CityFacilitySlot::LumberMill) * 2,
            TransportAllocation::Coal | TransportAllocation::Iron => {
                building(CityFacilitySlot::SteelMill)
            }
            TransportAllocation::Oil => building(CityFacilitySlot::OilRefinery) * 2,
            TransportAllocation::Fabric => building(CityFacilitySlot::ClothingFactory) * 2,
            TransportAllocation::Lumber => building(CityFacilitySlot::FurnitureFactory) * 2,
            TransportAllocation::Steel => building(CityFacilitySlot::Metalworks) * 2,
            TransportAllocation::Fuel => building(CityFacilitySlot::PowerPlant) * 2,
            TransportAllocation::Grain => city.unreserved_need(ResourceKind::Grain),
            TransportAllocation::Fruit => city.unreserved_need(ResourceKind::Fruit),
            TransportAllocation::FishAndLivestock => city.unreserved_need(ResourceKind::Livestock),
            TransportAllocation::Horses
            | TransportAllocation::Clothing
            | TransportAllocation::Furniture
            | TransportAllocation::Hardware
            | TransportAllocation::Gems
            | TransportAllocation::Gold => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;

    #[test]
    fn transport_ledger_steps_grouped_rows_without_settling_city_stock() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let city_before = game.nations.majors[&nation].city.stockpile;
        let major = &mut game.nations.majors[&nation].economy;
        major.capacities.transport = 10;
        major.need_current_by_type[ResourceKind::Cotton] = 2;
        major.need_current_by_type[ResourceKind::Wool] = 2;
        major.need_current_by_type[ResourceKind::Fish] = 1;
        major.need_current_by_type[ResourceKind::Livestock] = 2;

        let status =
            transport_row_status(nation, TransportAllocation::CottonAndWool, &game.nations);
        assert_eq!(status.allocated, 0);
        assert_eq!(status.available, 4);
        assert_eq!(status.stock, 0);
        assert!(!status.can_decrease());
        assert!(status.can_increase());

        // Equal prices prioritize wool in the recovered ledger.
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::CottonAndWool,
                1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Cotton], 0);
        assert_eq!(major.need_target_by_type[ResourceKind::Wool], 1);

        game.market.rows[TradeCommodity::Cotton].price += 1;
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::CottonAndWool,
                1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Cotton], 2);
        assert_eq!(major.need_target_by_type[ResourceKind::Wool], 0);
        let status =
            transport_row_status(nation, TransportAllocation::CottonAndWool, &game.nations);
        assert_eq!(status.allocated, 2);
        assert!(status.can_decrease());

        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::FishAndLivestock,
                1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::FishAndLivestock,
                1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::FishAndLivestock,
                -1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Fish], 1);
        assert_eq!(major.need_target_by_type[ResourceKind::Livestock], 0);
        assert_eq!(major.capacities.reserved_transport, 3);
        assert_eq!(game.nations.majors[&nation].city.stockpile, city_before);

        let major = &mut game.nations.majors[&nation].economy;
        major.need_current_by_type[ResourceKind::Hardware] = 2;
        major.capacities.transport = 3;
        major.capacities.reserved_transport = 3;
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::Hardware,
                1,
                &game.market,
                &mut game.nations
            )
            .is_err()
        );
        game.nations.majors[&nation]
            .economy
            .capacities
            .reserved_transport = 4;
        assert!(
            step_transport_allocation(
                nation,
                TransportAllocation::Hardware,
                1,
                &game.market,
                &mut game.nations
            )
            .is_ok()
        );
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Hardware], 1);
        assert_eq!(major.capacities.reserved_transport, 5);
    }

    #[test]
    fn created_items_credit_precious_metals_and_settle_targets_into_city_stock() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let major = &mut game.nations.majors[&nation].economy;
        major.need_target_by_type[ResourceKind::Cotton] = 2;
        major.need_target_by_type[ResourceKind::Food] = 7;
        major.need_target_by_type[ResourceKind::Fabric] = 1;
        major.need_target_by_type[ResourceKind::Gems] = 3;
        major.need_target_by_type[ResourceKind::Gold] = 4;

        let city = game.nations.city_mut(MajorNationId::new(6));
        city.stockpile[ResourceKind::Cotton] = -5;
        city.stockpile[ResourceKind::Food] = 3;
        city.stockpile[ResourceKind::Fabric] = 5;
        city.stockpile[ResourceKind::Steel] = -1;
        city.stockpile[ResourceKind::Gems] = 99;
        city.stockpile[ResourceKind::Gold] = 99;

        add_created_items(nation, &mut game.nations);

        let state = &game.nations.majors[&nation];
        let major = &state.economy;
        let city = &game.nations.majors[&MajorNationId::new(6)].city;
        assert_eq!(state.common.treasury, 3_300);
        assert_eq!(city.stockpile[ResourceKind::Cotton], 2);
        assert_eq!(city.stockpile[ResourceKind::Food], 10);
        assert_eq!(city.stockpile[ResourceKind::Fabric], 6);
        assert_eq!(city.stockpile[ResourceKind::Steel], 0);
        assert_eq!(city.stockpile[ResourceKind::Gems], 3);
        assert_eq!(city.stockpile[ResourceKind::Gold], 4);
        assert_eq!(major.need_target_by_type[ResourceKind::Gems], 3);
        assert_eq!(major.need_target_by_type[ResourceKind::Gold], 4);
    }

    #[test]
    fn transport_limits_pool_stock_in_the_same_rows_as_available_goods() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let city = game.nations.city_mut(nation);
        city.production_orders[CityFacilitySlot::TextileMill] = 3;
        city.stockpile[ResourceKind::Cotton] = 2;
        city.stockpile[ResourceKind::Wool] = 3;
        city.population.count = 32;
        city.stockpile[ResourceKind::Fish] = 2;
        city.stockpile[ResourceKind::Livestock] = 3;
        city.stockpile[ResourceKind::Grain] = 17;

        let limit = |row| transport_row_status(nation, row, &game.nations).limit();
        assert_eq!(limit(TransportAllocation::CottonAndWool), Some(1));
        assert_eq!(limit(TransportAllocation::FishAndLivestock), Some(3));
        assert_eq!(limit(TransportAllocation::Grain), Some(0));
        assert_eq!(limit(TransportAllocation::Gold), None);
    }

    #[test]
    fn transport_requirement_follows_facility_capacity_and_population_need() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations.city_mut(nation).production_orders[CityFacilitySlot::TextileMill] = 3;
        game.nations.city_mut(nation).production_orders[CityFacilitySlot::SteelMill] = 5;
        let need = |row| transport_row_status(nation, row, &game.nations).requirement;
        assert_eq!(need(TransportAllocation::CottonAndWool), Some(6));
        assert_eq!(need(TransportAllocation::Coal), Some(5));
        assert_eq!(need(TransportAllocation::Iron), Some(5));
        assert_eq!(need(TransportAllocation::Grain), Some(4));
        assert_eq!(need(TransportAllocation::Gold), None);
    }

    #[test]
    fn ledger_projects_growth_and_reservations_without_changing_saved_needs() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let city = game.nations.city_mut(nation);
        city.orders.population_growth.quantity = 5; // 12 people
        city.reserved_by_type[ResourceKind::Fish] = 1;
        city.reserved_by_type[ResourceKind::Livestock] = 1;
        city.reserved_by_type[ResourceKind::Grain] = 2;
        city.population.predicted_need_by_resource = ResourceTable::from_fn(|_| 99);
        city.stockpile[ResourceKind::Grain] = 1;
        let before = game.clone();
        let grain = transport_row_status(nation, TransportAllocation::Grain, &game.nations);
        assert_eq!(
            (grain.requirement, grain.stock, grain.limit()),
            (Some(4), 1, Some(3))
        );
        assert_eq!(
            transport_row_status(nation, TransportAllocation::Fruit, &game.nations).requirement,
            Some(3)
        );
        assert_eq!(
            transport_row_status(nation, TransportAllocation::FishAndLivestock, &game.nations)
                .requirement,
            Some(1)
        );
        assert_eq!(game, before);
    }

    #[test]
    fn arrow_availability_matches_orders_at_supply_and_capacity_boundaries() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let row = TransportAllocation::Timber;
        for (supply, allocated, capacity) in [(0, 0, 2), (1, 0, 1), (2, 1, 1), (2, 1, 3), (2, 2, 3)]
        {
            let economy = &mut game.nations.major_mut(nation).economy;
            economy.need_current_by_type[ResourceKind::Timber] = supply;
            economy.need_target_by_type[ResourceKind::Timber] = allocated;
            economy.capacities.transport = capacity;
            economy.capacities.reserved_transport = allocated;
            let status = transport_row_status(nation, row, &game.nations);
            for (step, enabled) in [(-1, status.can_decrease()), (1, status.can_increase())] {
                let mut next = game.clone();
                assert_eq!(
                    step_transport_allocation(nation, row, step, &next.market, &mut next.nations)
                        .is_ok(),
                    enabled
                );
                if enabled {
                    assert_eq!(
                        transport_row_status(nation, row, &next.nations).allocated,
                        allocated + step
                    );
                } else {
                    assert_eq!(next, game);
                }
            }
        }
    }
}
