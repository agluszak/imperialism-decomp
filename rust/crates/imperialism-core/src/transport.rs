//! Delivery of national production and the player's transport ledger.

use crate::city_economy::transport_directly;
use crate::*;
use bevy_ecs::prelude::Query;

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
pub fn settle_transported_items(
    nation: MajorNationId,
    nations: &NationEntities,
    ledgers: &mut Query<&mut TradeLedger>,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    nations
        .write(nation, ledgers)
        .settle_transported_items(&mut nations.city_mut(nation, stockpiles));
}

/// Mirrors `TGreatPower::AddCreatedItems` at the city-and-transport phase
/// boundary. Commodity targets remain available for the rest of the phase;
/// only the city's settled stock changes here.
pub fn add_created_items(
    nation: MajorNationId,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    needs: &Query<&TransportNeeds>,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    // AddCreatedItems settles gems first and verifies stocks after each credit.
    for (resource, value) in ResourceKind::PRECIOUS_METALS.into_iter().rev() {
        nations.write(nation, treasuries).0 +=
            i32::from(nations.read(nation, needs).need_target_by_type[resource]) * value;
        nations.city_mut(nation, stockpiles)[resource] = 0;
        nations.city_mut(nation, stockpiles).verify_stocks();
    }

    for resource in all_resources() {
        nations
            .city_mut(nation, stockpiles)
            .wrapping_add_and_verify(
                resource,
                nations.read(nation, needs).need_target_by_type[resource],
            );
    }
}

/// Moves one resource into city stock, limited by both the resource need
/// and unused transport capacity.
pub fn direct_transport(
    nation: MajorNationId,
    resource: ResourceKind,
    requested: i16,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> i16 {
    transport_directly(
        resource,
        requested,
        &mut nations.write(nation, capacities),
        &mut nations.write(nation, needs),
        &mut nations.city_mut(nation, stockpiles),
    )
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
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> Result<(), OrderRefused> {
    assert!(
        delta == -1 || delta == 1,
        "transport ledger steps are one unit"
    );

    let status = transport_row_status(
        nation,
        allocation,
        nations,
        holdings,
        &capacities.as_readonly(),
        &needs.as_readonly(),
        pending_actions,
        city_orders,
        production,
        stockpiles,
        workforces,
        city_phases,
    );
    if (delta > 0 && !status.can_increase()) || (delta < 0 && !status.can_decrease()) {
        return Err(OrderRefused);
    }

    let target = status.allocated + delta;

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
        let first_target = nations.read(nation, needs).need_current_by_type[first].min(target);
        nations.write(nation, needs).update_need_target(
            first,
            first_target,
            &mut nations.write(nation, capacities),
        );
        nations.write(nation, needs).update_need_target(
            second,
            target - first_target,
            &mut nations.write(nation, capacities),
        );
    } else {
        nations.write(nation, needs).update_need_target(
            primary,
            target,
            &mut nations.write(nation, capacities),
        );
    }
    Ok(())
}

pub fn transport_row_status(
    nation: MajorNationId,
    allocation: TransportAllocation,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    capacities: &Query<&NationCapacities>,
    needs: &Query<&TransportNeeds>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> TransportRowStatus {
    TransportRowStatus {
        allocated: allocation.total(&nations.read(nation, needs).need_target_by_type),
        available: allocation.total(&nations.read(nation, needs).need_current_by_type),
        stock: allocation.total(nations.city(nation, stockpiles)),
        requirement: transport_requirement(
            nation,
            allocation,
            nations,
            holdings,
            pending_actions,
            city_orders,
            production,
            workforces,
            city_phases,
        ),
        capacity_full: nations.read(nation, capacities).reserved_transport
            == nations.read(nation, capacities).transport,
    }
}

/// Spends one lumber and one steel to add one transport-capacity unit.
pub fn increase_rolling_stock(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> bool {
    nations
        .city_mut(nation, stockpiles)
        .increase_rolling_stock(&mut nations.write(nation, capacities))
}

/// Allocates the next transport capacity across the retail city-policy
/// priority list.
pub fn allocate_transport_needs(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &mut Query<&mut NationCapacities>,
    needs: &mut Query<&mut TransportNeeds>,
) {
    nations
        .write(nation, needs)
        .allocate_transport_needs(&mut nations.write(nation, capacities));
}

impl TransportAllocation {
    pub(crate) fn total(self, amounts: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        let (primary, secondary) = self.resources();
        amounts[primary].wrapping_add(secondary.map_or(0, |resource| amounts[resource]))
    }
}

/// The transport panel uses GetUnmetNeeds for food, including current
/// growth orders and reservations. Reading the panel leaves the save cache intact.
pub(crate) fn transport_requirement(
    nation: MajorNationId,
    allocation: TransportAllocation,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> Option<i16> {
    let building = |slot| {
        nations.city(nation, production).building_type(
            slot,
            nations.read(nation, pending_actions),
            nations.read(nation, holdings).0.len(),
        )
    };
    let food = |resource| {
        nations.city(nation, workforces).unreserved_need(
            resource,
            nations.city(nation, city_orders),
            nations.city(nation, city_phases),
        )
    };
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
        TransportAllocation::Grain => food(ResourceKind::Grain),
        TransportAllocation::Fruit => food(ResourceKind::Fruit),
        TransportAllocation::FishAndLivestock => food(ResourceKind::Livestock),
        TransportAllocation::Horses
        | TransportAllocation::Clothing
        | TransportAllocation::Furniture
        | TransportAllocation::Hardware
        | TransportAllocation::Gems
        | TransportAllocation::Gold => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::{Res, World};

    fn step_transport_allocation(
        nation: MajorNationId,
        allocation: TransportAllocation,
        delta: i16,
        world: &mut World,
    ) -> Result<(), OrderRefused> {
        world.access(
            |market: Res<TradeMarketState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             pending_actions: Query<&PendingActions>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
             city_phases: Query<&CityPhase>| {
                super::step_transport_allocation(
                    nation,
                    allocation,
                    delta,
                    &market,
                    &nations,
                    &holdings,
                    &mut capacities,
                    &mut needs,
                    &pending_actions,
                    &city_orders,
                    &production,
                    &stockpiles,
                    &workforces,
                    &city_phases,
                )
            },
        )
    }

    fn transport_row_status(
        nation: MajorNationId,
        allocation: TransportAllocation,
        world: &mut World,
    ) -> TransportRowStatus {
        world.access(
            |nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             capacities: Query<&NationCapacities>,
             needs: Query<&TransportNeeds>,
             pending_actions: Query<&PendingActions>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
             city_phases: Query<&CityPhase>| {
                super::transport_row_status(
                    nation,
                    allocation,
                    &nations,
                    &holdings,
                    &capacities,
                    &needs,
                    &pending_actions,
                    &city_orders,
                    &production,
                    &stockpiles,
                    &workforces,
                    &city_phases,
                )
            },
        )
    }

    #[test]
    fn transport_ledger_steps_grouped_rows_without_settling_city_stock() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let city_before = game.nations.majors[&nation].city.stockpile;
        let major = &mut game.nations.majors[&nation].economy;
        major.capacities.transport = 10;
        major.needs.need_current_by_type[ResourceKind::Cotton] = 2;
        major.needs.need_current_by_type[ResourceKind::Wool] = 2;
        major.needs.need_current_by_type[ResourceKind::Fish] = 1;
        major.needs.need_current_by_type[ResourceKind::Livestock] = 2;

        let world = &mut game.start();
        let status = transport_row_status(nation, TransportAllocation::CottonAndWool, world);
        assert_eq!(status.allocated, 0);
        assert_eq!(status.available, 4);
        assert_eq!(status.stock, 0);
        assert!(!status.can_decrease());
        assert!(status.can_increase());

        // Equal prices prioritize wool in the recovered ledger.
        assert!(
            step_transport_allocation(nation, TransportAllocation::CottonAndWool, 1, world).is_ok()
        );

        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Cotton],
            0
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Wool],
            1
        );

        world.resource_mut::<TradeMarketState>().rows[TradeCommodity::Cotton].price += 1;
        assert!(
            step_transport_allocation(nation, TransportAllocation::CottonAndWool, 1, world).is_ok()
        );

        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Cotton],
            2
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Wool],
            0
        );
        let status = transport_row_status(nation, TransportAllocation::CottonAndWool, world);
        assert_eq!(status.allocated, 2);
        assert!(status.can_decrease());

        assert!(
            step_transport_allocation(nation, TransportAllocation::FishAndLivestock, 1, world)
                .is_ok()
        );
        assert!(
            step_transport_allocation(nation, TransportAllocation::FishAndLivestock, 1, world)
                .is_ok()
        );
        assert!(
            step_transport_allocation(nation, TransportAllocation::FishAndLivestock, -1, world)
                .is_ok()
        );

        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Fish],
            1
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Livestock],
            0
        );
        assert_eq!(
            world.nation::<NationCapacities>(nation).reserved_transport,
            3
        );
        assert_eq!(*world.city::<Stockpile>(nation), city_before);

        world
            .nation_mut::<TransportNeeds>(nation)
            .need_current_by_type[ResourceKind::Hardware] = 2;
        world.nation_mut::<NationCapacities>(nation).transport = 3;
        world
            .nation_mut::<NationCapacities>(nation)
            .reserved_transport = 3;
        assert!(
            step_transport_allocation(nation, TransportAllocation::Hardware, 1, world).is_err()
        );
        world
            .nation_mut::<NationCapacities>(nation)
            .reserved_transport = 4;
        assert!(step_transport_allocation(nation, TransportAllocation::Hardware, 1, world).is_ok());

        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Hardware],
            1
        );
        assert_eq!(
            world.nation::<NationCapacities>(nation).reserved_transport,
            5
        );
    }

    #[test]
    fn created_items_credit_precious_metals_and_settle_targets_into_city_stock() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let major = &mut game.nations.majors[&nation].economy;
        major.needs.need_target_by_type[ResourceKind::Cotton] = 2;
        major.needs.need_target_by_type[ResourceKind::Food] = 7;
        major.needs.need_target_by_type[ResourceKind::Fabric] = 1;
        major.needs.need_target_by_type[ResourceKind::Gems] = 3;
        major.needs.need_target_by_type[ResourceKind::Gold] = 4;

        let city = &mut game.nations.major_mut(MajorNationId::new(6)).city;
        city.stockpile[ResourceKind::Cotton] = -5;
        city.stockpile[ResourceKind::Food] = 3;
        city.stockpile[ResourceKind::Fabric] = 5;
        city.stockpile[ResourceKind::Steel] = -1;
        city.stockpile[ResourceKind::Gems] = 99;
        city.stockpile[ResourceKind::Gold] = 99;

        let world = &mut game.start();
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             needs: Query<&TransportNeeds>,
             mut stockpiles: Query<&mut Stockpile>| {
                add_created_items(nation, &nations, &mut treasuries, &needs, &mut stockpiles)
            },
        );

        assert_eq!(world.nation::<Treasury>(nation).0, 3_300);
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Cotton],
            2
        );
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Food],
            10
        );
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Fabric],
            6
        );
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Steel],
            0
        );
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Gems],
            3
        );
        assert_eq!(
            world.city::<Stockpile>(MajorNationId::new(6))[ResourceKind::Gold],
            4
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Gems],
            3
        );
        assert_eq!(
            world.nation::<TransportNeeds>(nation).need_target_by_type[ResourceKind::Gold],
            4
        );
    }

    #[test]
    fn transport_limits_pool_stock_in_the_same_rows_as_available_goods() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        let city = &mut game.nations.major_mut(nation).city;
        city.production.production_orders[CityFacilitySlot::TextileMill] = 3;
        city.stockpile[ResourceKind::Cotton] = 2;
        city.stockpile[ResourceKind::Wool] = 3;
        city.population.count = 32;
        city.stockpile[ResourceKind::Fish] = 2;
        city.stockpile[ResourceKind::Livestock] = 3;
        city.stockpile[ResourceKind::Grain] = 17;

        let world = &mut game.start();
        let mut limit = |row| transport_row_status(nation, row, world).limit();
        assert_eq!(limit(TransportAllocation::CottonAndWool), Some(1));
        assert_eq!(limit(TransportAllocation::FishAndLivestock), Some(3));
        assert_eq!(limit(TransportAllocation::Grain), Some(0));
        assert_eq!(limit(TransportAllocation::Gold), None);
    }

    #[test]
    fn transport_requirement_follows_facility_capacity_and_population_need() {
        let nation = MajorNationId::new(6);
        let mut game = game_state();
        game.nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::TextileMill] = 3;
        game.nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::SteelMill] = 5;
        let world = &mut game.start();
        let mut need = |row| transport_row_status(nation, row, world).requirement;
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
        let city = &mut game.nations.major_mut(nation).city;
        city.orders.population_growth.quantity = 5; // 12 people
        city.phase.reserved_by_type[ResourceKind::Fish] = 1;
        city.phase.reserved_by_type[ResourceKind::Livestock] = 1;
        city.phase.reserved_by_type[ResourceKind::Grain] = 2;
        city.population.predicted_need_by_resource = ResourceTable::from_fn(|_| 99);
        city.stockpile[ResourceKind::Grain] = 1;
        let before = game.clone();
        let world = &mut game.start();
        let grain = transport_row_status(nation, TransportAllocation::Grain, world);
        assert_eq!(
            (grain.requirement, grain.stock, grain.limit()),
            (Some(4), 1, Some(3))
        );
        assert_eq!(
            transport_row_status(nation, TransportAllocation::Fruit, world).requirement,
            Some(3)
        );
        assert_eq!(
            transport_row_status(nation, TransportAllocation::FishAndLivestock, world).requirement,
            Some(1)
        );
        assert_eq!(GameSnapshot::capture(world), before);
    }

    #[test]
    fn arrow_availability_matches_orders_at_supply_and_capacity_boundaries() {
        let game = game_state();
        let nation = MajorNationId::new(0);
        let row = TransportAllocation::Timber;
        let world = &mut game.start();
        for (supply, allocated, capacity) in [(0, 0, 2), (1, 0, 1), (2, 1, 1), (2, 1, 3), (2, 2, 3)]
        {
            world
                .nation_mut::<TransportNeeds>(nation)
                .need_current_by_type[ResourceKind::Timber] = supply;
            world
                .nation_mut::<TransportNeeds>(nation)
                .need_target_by_type[ResourceKind::Timber] = allocated;
            world.nation_mut::<NationCapacities>(nation).transport = capacity;
            world
                .nation_mut::<NationCapacities>(nation)
                .reserved_transport = allocated;
            let status = transport_row_status(nation, row, world);
            for (step, enabled) in [(-1, status.can_decrease()), (1, status.can_increase())] {
                let before = GameSnapshot::capture(world);
                let next = &mut before.clone().start();
                assert_eq!(
                    step_transport_allocation(nation, row, step, next).is_ok(),
                    enabled
                );
                if enabled {
                    assert_eq!(
                        transport_row_status(nation, row, next).allocated,
                        allocated + step
                    );
                } else {
                    assert_eq!(GameSnapshot::capture(next), before);
                }
            }
        }
    }
}
