//! Shortages on the Board of Trade and the foreign minister's assessment of an offer.

use crate::transport::transport_requirement;
use bevy_ecs::prelude::Query;
use imperialism_model::{
    CityOrders, CityPhase, CountryStatus, DiplomacyState, DiplomaticMissionLevel, Holdings,
    MajorNationId, NationEntities, PendingActions, PendingTradeOffer, Production, ResourceKind,
    Stockpile, TradeCommodity, TradeLedger, TransportAllocation, TransportNeeds, Workforce,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TradeAdvice {
    pub mission: DiplomaticMissionLevel,
    pub colony: bool,
    pub industrial_need: i16,
    pub warehouse: i16,
    pub transport: i16,
    pub purchased: i16,
}

impl TradeAdvice {
    pub fn needs_goods(self) -> bool {
        i32::from(self.industrial_need)
            > i32::from(self.warehouse) + i32::from(self.transport) + i32::from(self.purchased)
    }

    pub fn improves_relations(self) -> bool {
        !self.colony && self.mission != DiplomaticMissionLevel::None
    }
}

/// What the trade offer sheet tells the buyer.
pub fn trade_advice(
    offer: PendingTradeOffer,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    needs: &Query<&TransportNeeds>,
    ledgers: &Query<&TradeLedger>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> TradeAdvice {
    let buyer = MajorNationId::from_nation(offer.buyer).expect("a human buyer is a great power");

    TradeAdvice {
        mission: diplomacy.mission_levels[offer.buyer][offer.seller],
        colony: nations.get(offer.seller, statuses).copied()
            == Some(CountryStatus::ColonyOf(offer.buyer)),
        industrial_need: industrial_need(
            buyer,
            offer.commodity,
            nations,
            holdings,
            pending_actions,
            city_orders,
            production,
            stockpiles,
            workforces,
            city_phases,
        ),
        warehouse: offer.commodity.supply(nations.city(buyer, stockpiles)),
        transport: offer
            .commodity
            .supply(&nations.read(buyer, needs).need_target_by_type),
        purchased: offer
            .commodity
            .supply(&nations.read(buyer, ledgers).purchased_items_by_resource),
    }
}

/// The board compares planned deliveries with outstanding demand before
/// any trades settle. Food demand already accounts for warehouse stocks.
pub fn trade_shortage(
    nation: MajorNationId,
    commodity: TradeCommodity,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    needs: &Query<&TransportNeeds>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> bool {
    let planned = &nations.read(nation, needs).need_target_by_type;
    let need = i32::from(industrial_need(
        nation,
        commodity,
        nations,
        holdings,
        pending_actions,
        city_orders,
        production,
        stockpiles,
        workforces,
        city_phases,
    ));
    let supply = if commodity == TradeCommodity::Food {
        [
            ResourceKind::Grain,
            ResourceKind::Fruit,
            ResourceKind::Fish,
            ResourceKind::Livestock,
        ]
        .into_iter()
        .map(|kind| i32::from(planned[kind]))
        .sum()
    } else {
        i32::from(commodity.supply(nations.city(nation, stockpiles)))
            + i32::from(commodity.supply(planned))
    };
    supply < need
}

/// TGreatPower::ComputeProductionMetricForOrderKind uses the same building
/// requirements as transport, including the furniture factory for paper.
fn industrial_need(
    buyer: MajorNationId,
    commodity: TradeCommodity,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    pending_actions: &Query<&PendingActions>,
    city_orders: &Query<&CityOrders>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    city_phases: &Query<&CityPhase>,
) -> i16 {
    use TradeCommodity::*;
    let row = match commodity {
        Cotton | Wool => TransportAllocation::CottonAndWool,
        Timber => TransportAllocation::Timber,
        Coal => TransportAllocation::Coal,
        Iron => TransportAllocation::Iron,
        Oil => TransportAllocation::Oil,
        Fabric => TransportAllocation::Fabric,
        Lumber | Paper => TransportAllocation::Lumber,
        Steel => TransportAllocation::Steel,
        Fuel => TransportAllocation::Fuel,
        Horses | Clothing | Furniture | Hardware | Arms => return 0,
        Food => {
            // Fish reservations satisfy livestock demand, but this trade
            // calculation excludes fish already in the warehouse.
            let mut need = 0_i16;
            for kind in [
                ResourceKind::Grain,
                ResourceKind::Fruit,
                ResourceKind::Livestock,
            ] {
                need = need
                    .wrapping_add(nations.city(buyer, workforces).unreserved_need(
                        kind,
                        nations.city(buyer, city_orders),
                        nations.city(buyer, city_phases),
                    ))
                    .wrapping_sub(nations.city(buyer, stockpiles)[kind]);
            }
            return need
                .wrapping_sub(nations.city(buyer, stockpiles)[ResourceKind::Food])
                .max(0);
        }
    };
    transport_requirement(
        buyer,
        row,
        nations,
        holdings,
        pending_actions,
        city_orders,
        production,
        workforces,
        city_phases,
    )
    .expect("industrial transport row")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use crate::WorldAccess;
    use crate::nations::NationAccess;
    use bevy_ecs::prelude::Res;
    use bevy_ecs::prelude::World;
    use imperialism_model::{CityFacilitySlot, NationId, all_trade_commodities};

    fn industrial_need(buyer: MajorNationId, commodity: TradeCommodity, world: &mut World) -> i16 {
        world.access(
            |nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             pending_actions: Query<&PendingActions>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
             city_phases: Query<&CityPhase>| {
                super::industrial_need(
                    buyer,
                    commodity,
                    &nations,
                    &holdings,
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

    fn trade_advice(offer: PendingTradeOffer, world: &mut World) -> TradeAdvice {
        world.access(
            |diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>,
             needs: Query<&TransportNeeds>,
             ledgers: Query<&TradeLedger>,
             pending_actions: Query<&PendingActions>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
             city_phases: Query<&CityPhase>| {
                super::trade_advice(
                    offer,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &needs,
                    &ledgers,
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

    fn trade_shortage(nation: MajorNationId, commodity: TradeCommodity, world: &mut World) -> bool {
        world.access(
            |nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             needs: Query<&TransportNeeds>,
             pending_actions: Query<&PendingActions>,
             city_orders: Query<&CityOrders>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
             city_phases: Query<&CityPhase>| {
                super::trade_shortage(
                    nation,
                    commodity,
                    &nations,
                    &holdings,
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
    fn trade_advice_counts_unreserved_food_demand_before_stock() {
        let mut game = crate::test_support::game_state();
        let buyer = MajorNationId::new(0);
        let city = &mut game.nations.major_mut(buyer).city;
        city.phase.reserved_by_type[ResourceKind::Fish] = 1;
        city.stockpile[ResourceKind::Fruit] = 1;
        city.stockpile[ResourceKind::Food] = 2;
        city.stockpile[ResourceKind::Fish] = 10;
        city.population.predicted_need_by_resource[ResourceKind::Grain] = 99;
        // Seven people need four grain, two fruit and one livestock.
        // Reserved fish meets the livestock need. Three more units are in stock.
        let world = &mut game.start();
        assert_eq!(industrial_need(buyer, TradeCommodity::Food, world), 3);
        assert_eq!(
            world
                .city::<Workforce>(buyer)
                .predicted_need(ResourceKind::Grain),
            99
        );
        world.city_mut::<Stockpile>(buyer)[ResourceKind::Grain] = 4;
        assert_eq!(industrial_need(buyer, TradeCommodity::Food, world), 0);
    }

    #[test]
    fn board_counts_deliveries_against_current_food_orders_and_reservations() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.city.orders.population_growth.quantity = 5;
        major.city.phase.reserved_by_type[ResourceKind::Fish] = 1;
        // Twelve people need six grain, three fruit, and three livestock.
        // One reserved fish and four generic food leave seven to deliver.
        major.city.stockpile[ResourceKind::Food] = 4;
        major.city.stockpile[ResourceKind::Fish] = 20;
        major.economy.needs.need_target_by_type[ResourceKind::Grain] = 6;
        major.economy.ledger.purchased_items_by_resource[ResourceKind::Food] = 10;
        let world = &mut game.start();
        assert!(trade_shortage(nation, TradeCommodity::Food, world));
        world
            .nation_mut::<TransportNeeds>(nation)
            .need_target_by_type[ResourceKind::Fish] = 1;
        assert!(!trade_shortage(nation, TradeCommodity::Food, world));
    }

    #[test]
    fn board_shares_textile_supply_across_both_advisories() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.city.production.production_orders[CityFacilitySlot::TextileMill] = 3;
        major.city.stockpile[ResourceKind::Wool] = 3;
        major.economy.needs.need_target_by_type[ResourceKind::Cotton] = 2;
        let world = &mut game.start();
        for kind in [TradeCommodity::Wool, TradeCommodity::Cotton] {
            assert!(trade_shortage(nation, kind, world));
        }
        world
            .nation_mut::<TransportNeeds>(nation)
            .need_target_by_type[ResourceKind::Wool] = 1;
        for kind in [TradeCommodity::Wool, TradeCommodity::Cotton] {
            assert!(!trade_shortage(nation, kind, world));
        }
    }

    #[test]
    fn trade_advice_uses_industrial_orders_and_pools_textile_inputs() {
        let mut game = crate::test_support::game_state();
        let buyer = MajorNationId::new(0);
        let major = game.nations.major_mut(buyer);
        for (slot, order) in &mut major.city.production.production_orders {
            *order = i16::from(slot.retail()) + 3;
        }
        let offer = |commodity| PendingTradeOffer {
            buyer: buyer.nation(),
            seller: NationId::new(1),
            amount: 1,
            price: 2,
            commodity,
        };
        for (i, commodity) in all_trade_commodities().enumerate() {
            let resource = commodity.resource();
            major.city.stockpile[resource] = i as i16 + 1;
            major.economy.ledger.purchased_items_by_resource[resource] = i as i16 + 2;
            major.economy.needs.need_target_by_type[resource] = i as i16 + 3;
        }
        // Values at 0x5bfbe2 with successive production orders starting at 3.
        let needs = [6, 6, 14, 5, 5, 0, 18, 0, 8, 16, 16, 12, 28, 0, 0, 0, 0];
        let world = &mut game.start();
        for (commodity, expected) in all_trade_commodities().zip(needs) {
            assert_eq!(
                trade_advice(offer(commodity), world).industrial_need,
                expected,
                "{commodity:?}"
            );
        }
        let cotton = offer(TradeCommodity::Cotton);
        let wool = offer(TradeCommodity::Wool);
        let advice = trade_advice(cotton, world);
        assert_eq!(advice, trade_advice(wool, world));
        assert_eq!(
            (advice.warehouse, advice.purchased, advice.transport),
            (3, 5, 7)
        );
        assert!(!advice.needs_goods());
        world.city_mut::<Production>(buyer).production_orders[CityFacilitySlot::TextileMill] = 8;
        assert!(trade_advice(wool, world).needs_goods());
        world
            .nation_mut::<TradeLedger>(buyer)
            .purchased_items_by_resource[ResourceKind::Cotton] += 1;
        assert!(!trade_advice(wool, world).needs_goods());
        world.resource_mut::<DiplomacyState>().mission_levels[cotton.buyer][cotton.seller] =
            DiplomaticMissionLevel::TradeConsulate;
        assert!(trade_advice(cotton, world).improves_relations());
        *world.nation_mut::<CountryStatus>(cotton.seller) = CountryStatus::ColonyOf(cotton.buyer);
        assert!(!trade_advice(cotton, world).improves_relations());
    }
}
