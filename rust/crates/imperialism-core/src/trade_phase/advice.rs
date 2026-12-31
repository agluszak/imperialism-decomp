//! Shortages on the Board of Trade and the foreign minister's assessment of an offer.

use super::*;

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

impl TradeCommodity {
    fn supply(self, table: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        match self {
            TradeCommodity::Cotton | TradeCommodity::Wool => {
                TransportAllocation::CottonAndWool.total(table)
            }
            commodity => table[commodity.resource()],
        }
    }
}

impl PendingTradeOffer {
    pub fn advice(self, diplomacy: &DiplomacyState, nations: &Nations) -> TradeAdvice {
        let buyer = MajorNationId::from_nation(self.buyer).expect("a human buyer is a great power");
        let major = nations.major(buyer);
        TradeAdvice {
            mission: diplomacy.mission_levels[self.buyer][self.seller],
            colony: nations.country_status(self.seller)
                == Some(CountryStatus::ColonyOf(self.buyer)),
            industrial_need: industrial_need(buyer, self.commodity, nations),
            warehouse: self.commodity.supply(&major.city.stockpile),
            transport: self.commodity.supply(&major.economy.need_target_by_type),
            purchased: self
                .commodity
                .supply(&major.economy.purchased_items_by_resource),
        }
    }
}

/// The board compares planned deliveries with outstanding demand before
/// any trades settle. Food demand already accounts for warehouse stocks.
pub fn trade_shortage(nation: MajorNationId, commodity: TradeCommodity, nations: &Nations) -> bool {
    let major = nations.major(nation);
    let planned = &major.economy.need_target_by_type;
    let need = i32::from(industrial_need(nation, commodity, nations));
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
        i32::from(commodity.supply(&major.city.stockpile)) + i32::from(commodity.supply(planned))
    };
    supply < need
}

/// TGreatPower::ComputeProductionMetricForOrderKind uses the same building
/// requirements as transport, including the furniture factory for paper.
fn industrial_need(buyer: MajorNationId, commodity: TradeCommodity, nations: &Nations) -> i16 {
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
            let city = nations.city(buyer);
            // Fish reservations satisfy livestock demand, but this trade
            // calculation excludes fish already in the warehouse.
            let mut need = 0_i16;
            for kind in [
                ResourceKind::Grain,
                ResourceKind::Fruit,
                ResourceKind::Livestock,
            ] {
                need = need
                    .wrapping_add(city.unreserved_need(kind))
                    .wrapping_sub(city.stockpile[kind]);
            }
            return need.wrapping_sub(city.stockpile[ResourceKind::Food]).max(0);
        }
    };
    row.requirement(nations.major(buyer))
        .expect("industrial transport row")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trade_advice_counts_unreserved_food_demand_before_stock() {
        let mut game = crate::test_support::game_state();
        let buyer = MajorNationId::new(0);
        let city = &mut game.nations.major_mut(buyer).city;
        city.reserved_by_type[ResourceKind::Fish] = 1;
        city.stockpile[ResourceKind::Fruit] = 1;
        city.stockpile[ResourceKind::Food] = 2;
        city.stockpile[ResourceKind::Fish] = 10;
        city.population.predicted_need_by_resource[ResourceKind::Grain] = 99;
        // Seven people need four grain, two fruit and one livestock.
        // Reserved fish meets the livestock need. Three more units are in stock.
        assert_eq!(
            industrial_need(buyer, TradeCommodity::Food, &game.nations),
            3
        );
        assert_eq!(
            game.nations
                .city(buyer)
                .population
                .predicted_need(ResourceKind::Grain),
            99
        );
        game.nations.major_mut(buyer).city.stockpile[ResourceKind::Grain] = 4;
        assert_eq!(
            industrial_need(buyer, TradeCommodity::Food, &game.nations),
            0
        );
    }

    #[test]
    fn board_counts_deliveries_against_current_food_orders_and_reservations() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.city.orders.population_growth.quantity = 5;
        major.city.reserved_by_type[ResourceKind::Fish] = 1;
        // Twelve people need six grain, three fruit, and three livestock.
        // One reserved fish and four generic food leave seven to deliver.
        major.city.stockpile[ResourceKind::Food] = 4;
        major.city.stockpile[ResourceKind::Fish] = 20;
        major.economy.need_target_by_type[ResourceKind::Grain] = 6;
        major.economy.purchased_items_by_resource[ResourceKind::Food] = 10;
        assert!(trade_shortage(nation, TradeCommodity::Food, &game.nations));
        game.nations.major_mut(nation).economy.need_target_by_type[ResourceKind::Fish] = 1;
        assert!(!trade_shortage(nation, TradeCommodity::Food, &game.nations));
    }

    #[test]
    fn board_shares_textile_supply_across_both_advisories() {
        let mut game = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.city.production_orders[CityFacilitySlot::TextileMill] = 3;
        major.city.stockpile[ResourceKind::Wool] = 3;
        major.economy.need_target_by_type[ResourceKind::Cotton] = 2;
        for kind in [TradeCommodity::Wool, TradeCommodity::Cotton] {
            assert!(trade_shortage(nation, kind, &game.nations));
        }
        game.nations.major_mut(nation).economy.need_target_by_type[ResourceKind::Wool] = 1;
        for kind in [TradeCommodity::Wool, TradeCommodity::Cotton] {
            assert!(!trade_shortage(nation, kind, &game.nations));
        }
    }

    #[test]
    fn trade_advice_uses_industrial_orders_and_pools_textile_inputs() {
        let mut game = crate::test_support::game_state();
        let buyer = MajorNationId::new(0);
        let major = game.nations.major_mut(buyer);
        for (slot, order) in &mut major.city.production_orders {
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
            major.economy.purchased_items_by_resource[resource] = i as i16 + 2;
            major.economy.need_target_by_type[resource] = i as i16 + 3;
        }
        // Values at 0x5bfbe2 with successive production orders starting at 3.
        let needs = [6, 6, 14, 5, 5, 0, 18, 0, 8, 16, 16, 12, 28, 0, 0, 0, 0];
        for (commodity, expected) in all_trade_commodities().zip(needs) {
            assert_eq!(
                offer(commodity)
                    .advice(&game.diplomacy, &game.nations)
                    .industrial_need,
                expected,
                "{commodity:?}"
            );
        }
        let cotton = offer(TradeCommodity::Cotton);
        let wool = offer(TradeCommodity::Wool);
        let advice = cotton.advice(&game.diplomacy, &game.nations);
        assert_eq!(advice, wool.advice(&game.diplomacy, &game.nations));
        assert_eq!(
            (advice.warehouse, advice.purchased, advice.transport),
            (3, 5, 7)
        );
        assert!(!advice.needs_goods());
        game.nations.major_mut(buyer).city.production_orders[CityFacilitySlot::TextileMill] = 8;
        assert!(wool.advice(&game.diplomacy, &game.nations).needs_goods());
        game.nations
            .major_mut(buyer)
            .economy
            .purchased_items_by_resource[ResourceKind::Cotton] += 1;
        assert!(!wool.advice(&game.diplomacy, &game.nations).needs_goods());
        game.diplomacy.mission_levels[cotton.buyer][cotton.seller] =
            DiplomaticMissionLevel::TradeConsulate;
        assert!(
            cotton
                .advice(&game.diplomacy, &game.nations)
                .improves_relations()
        );
        game.nations
            .set_country_status(cotton.seller, CountryStatus::ColonyOf(cotton.buyer));
        assert!(
            !cotton
                .advice(&game.diplomacy, &game.nations)
                .improves_relations()
        );
    }
}
