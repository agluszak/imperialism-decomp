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
    pub limit: Option<i16>,
    pub adjustable: bool,
    pub can_decrease: bool,
    pub can_increase: bool,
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

impl GameState {
    /// Settles the nation's transported-item ledger into city stock.
    pub fn settle_transported_items(&mut self, nation: MajorNationId) {
        let MajorNation { economy, city, .. } = &mut self.nations.majors[&nation];
        economy.settle_transported_items(city);
    }

    /// Mirrors `TGreatPower::AddCreatedItems` at the city-and-transport phase
    /// boundary. Commodity targets remain available for the rest of the phase;
    /// only the city's settled stock changes here.
    pub fn add_created_items(&mut self, nation: MajorNationId) {
        let MajorNation {
            common,
            economy: major,
            city,
            ..
        } = &mut self.nations.majors[&nation];

        common.treasury += i32::from(major.need_target_by_type[ResourceKind::Gems]) * 500;
        city.stockpile[ResourceKind::Gems] = 0;
        city.stockpile.verify_stocks();

        common.treasury += i32::from(major.need_target_by_type[ResourceKind::Gold]) * 200;
        city.stockpile[ResourceKind::Gold] = 0;
        city.stockpile.verify_stocks();

        for resource in all_resources() {
            city.stockpile
                .wrapping_add_and_verify(resource, major.need_target_by_type[resource]);
        }
    }

    /// Moves one resource into city stock, limited by both the resource need
    /// and unused transport capacity.
    pub fn direct_transport(
        &mut self,
        nation: MajorNationId,
        resource: ResourceKind,
        requested: i16,
    ) -> i16 {
        let MajorNation {
            economy: major,
            city,
            ..
        } = &mut self.nations.majors[&nation];
        city.direct_transport(major, resource, requested)
    }

    /// Steps one retail transport-ledger row down or up by one unit.
    ///
    /// This changes the allocation that will be delivered during city and
    /// transport resolution. It deliberately does not credit city stock now.
    pub fn step_transport_allocation(
        &mut self,
        nation: MajorNationId,
        allocation: TransportAllocation,
        delta: i16,
    ) -> bool {
        assert!(
            delta == -1 || delta == 1,
            "transport ledger steps are one unit"
        );

        let cotton_first = self.market.rows[TradeCommodity::Cotton].price
            > self.market.rows[TradeCommodity::Wool].price;
        let major = &mut self.nations.majors[&nation].economy;
        let current = transport_allocation_total(&major.need_current_by_type, allocation);
        let target = transport_allocation_total(&major.need_target_by_type, allocation);
        if current == 0
            || (delta > 0
                && (target >= current
                    || major.capacities.reserved_transport == major.capacities.transport))
            || (delta < 0 && target <= 0)
        {
            return false;
        }

        let new_target = target + delta;
        if allocation == TransportAllocation::CottonAndWool {
            let (primary, secondary) = if cotton_first {
                (ResourceKind::Cotton, ResourceKind::Wool)
            } else {
                (ResourceKind::Wool, ResourceKind::Cotton)
            };
            split_transport_allocation(major, primary, secondary, new_target);
        } else if allocation == TransportAllocation::FishAndLivestock {
            split_transport_allocation(
                major,
                ResourceKind::Fish,
                ResourceKind::Livestock,
                new_target,
            );
        } else {
            major.update_need_target(allocation.resources().0, new_target);
        }
        true
    }

    pub fn transport_row_status(
        &self,
        nation: MajorNationId,
        allocation: TransportAllocation,
    ) -> TransportRowStatus {
        let major = &self.nations.majors[&nation];
        let economy = &major.economy;
        let available = transport_allocation_total(&economy.need_current_by_type, allocation);
        let allocated = transport_allocation_total(&economy.need_target_by_type, allocation);
        let adjustable = available != 0;
        TransportRowStatus {
            allocated,
            available,
            limit: transport_row_limit(major, allocation),
            adjustable,
            can_decrease: adjustable && allocated > 0,
            can_increase: adjustable
                && allocated < available
                && economy.capacities.reserved_transport != economy.capacities.transport,
        }
    }

    /// Units of this transport row a nation's production currently consumes.
    ///
    /// Facility rows use building capacity (×2 except coal/iron). Food rows use
    /// predicted population need. Precious metals and finished goods have none.
    pub fn transport_requirement(
        &self,
        nation: MajorNationId,
        allocation: TransportAllocation,
    ) -> Option<i16> {
        nation_transport_requirement(self.nations.major(nation), allocation)
    }

    /// Spends one lumber and one steel to add one transport-capacity unit.
    ///
    pub fn increase_rolling_stock(&mut self, nation: MajorNationId) -> bool {
        let MajorNation {
            economy: major,
            city,
            ..
        } = &mut self.nations.majors[&nation];
        city.increase_rolling_stock(major)
    }

    /// Allocates the next transport capacity across the retail city-policy
    /// priority list.
    pub fn allocate_transport_needs(&mut self, nation: MajorNationId) {
        self.nations.majors[&nation]
            .economy
            .allocate_transport_needs();
    }
}

fn transport_allocation_total(
    amounts: &impl std::ops::Index<ResourceKind, Output = i16>,
    allocation: TransportAllocation,
) -> i16 {
    let (primary, secondary) = allocation.resources();
    amounts[primary] + secondary.map_or(0, |resource| amounts[resource])
}

fn nation_transport_requirement(
    major: &MajorNation,
    allocation: TransportAllocation,
) -> Option<i16> {
    let city = &major.city;
    let building =
        |slot| city.building_type(slot, &major.economy, major.common.owned_region_count());
    Some(match allocation {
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
        TransportAllocation::Grain => city.population.predicted_need(ResourceKind::Grain),
        TransportAllocation::Fruit => city.population.predicted_need(ResourceKind::Fruit),
        TransportAllocation::FishAndLivestock => {
            city.population.predicted_need(ResourceKind::Livestock)
        }
        TransportAllocation::Horses
        | TransportAllocation::Clothing
        | TransportAllocation::Furniture
        | TransportAllocation::Hardware
        | TransportAllocation::Gems
        | TransportAllocation::Gold => return None,
    })
}

fn transport_row_limit(major: &MajorNation, allocation: TransportAllocation) -> Option<i16> {
    Some(
        (nation_transport_requirement(major, allocation)?
            - transport_allocation_total(&major.city.stockpile, allocation))
        .max(0),
    )
}

fn split_transport_allocation(
    major: &mut GreatPowerState,
    primary: ResourceKind,
    secondary: ResourceKind,
    total: i16,
) {
    let primary_target = major.need_current_by_type[primary].min(total);
    major.update_need_target(primary, primary_target);
    major.update_need_target(secondary, total - primary_target);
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

        let status = game.transport_row_status(nation, TransportAllocation::CottonAndWool);
        assert_eq!(status.allocated, 0);
        assert_eq!(status.available, 4);
        assert!(status.adjustable);
        assert!(!status.can_decrease);
        assert!(status.can_increase);

        // Equal prices prioritize wool in the recovered ledger.
        assert!(game.step_transport_allocation(nation, TransportAllocation::CottonAndWool, 1));
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Cotton], 0);
        assert_eq!(major.need_target_by_type[ResourceKind::Wool], 1);

        game.market.rows[TradeCommodity::Cotton].price += 1;
        assert!(game.step_transport_allocation(nation, TransportAllocation::CottonAndWool, 1));
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Cotton], 2);
        assert_eq!(major.need_target_by_type[ResourceKind::Wool], 0);
        let status = game.transport_row_status(nation, TransportAllocation::CottonAndWool);
        assert_eq!(status.allocated, 2);
        assert!(status.can_decrease);

        assert!(game.step_transport_allocation(nation, TransportAllocation::FishAndLivestock, 1));
        assert!(game.step_transport_allocation(nation, TransportAllocation::FishAndLivestock, 1));
        assert!(game.step_transport_allocation(nation, TransportAllocation::FishAndLivestock, -1));
        let major = &game.nations.majors[&nation].economy;
        assert_eq!(major.need_target_by_type[ResourceKind::Fish], 1);
        assert_eq!(major.need_target_by_type[ResourceKind::Livestock], 0);
        assert_eq!(major.capacities.reserved_transport, 3);
        assert_eq!(game.nations.majors[&nation].city.stockpile, city_before);

        let major = &mut game.nations.majors[&nation].economy;
        major.need_current_by_type[ResourceKind::Hardware] = 2;
        major.capacities.transport = 3;
        major.capacities.reserved_transport = 3;
        assert!(!game.step_transport_allocation(nation, TransportAllocation::Hardware, 1));
        game.nations.majors[&nation]
            .economy
            .capacities
            .reserved_transport = 4;
        assert!(game.step_transport_allocation(nation, TransportAllocation::Hardware, 1));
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

        game.add_created_items(nation);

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
        city.population.predicted_need_by_resource[ResourceKind::Livestock] = 8;
        city.stockpile[ResourceKind::Fish] = 2;
        city.stockpile[ResourceKind::Livestock] = 3;
        city.population.predicted_need_by_resource[ResourceKind::Grain] = 4;
        city.stockpile[ResourceKind::Grain] = 5;

        let limit = |row| game.transport_row_status(nation, row).limit;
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
        game.nations
            .city_mut(nation)
            .population
            .predicted_need_by_resource[ResourceKind::Grain] = 4;

        assert_eq!(
            game.transport_requirement(nation, TransportAllocation::CottonAndWool),
            Some(6)
        );
        assert_eq!(
            game.transport_requirement(nation, TransportAllocation::Coal),
            Some(5)
        );
        assert_eq!(
            game.transport_requirement(nation, TransportAllocation::Iron),
            Some(5)
        );
        assert_eq!(
            game.transport_requirement(nation, TransportAllocation::Grain),
            Some(4)
        );
        assert_eq!(
            game.transport_requirement(nation, TransportAllocation::Gold),
            None
        );
    }
}
