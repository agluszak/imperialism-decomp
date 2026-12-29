//! The foreign minister's assessment in TOfferDeskPicture::ShowAdvice.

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

impl PendingTradeOffer {
    fn supply(self, table: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        match self.commodity {
            TradeCommodity::Cotton | TradeCommodity::Wool => {
                table[ResourceKind::Cotton].wrapping_add(table[ResourceKind::Wool])
            }
            commodity => table[commodity.resource()],
        }
    }

    pub fn advice(self, game: &GameState) -> TradeAdvice {
        let buyer = MajorNationId::from_nation(self.buyer).expect("a human buyer is a great power");
        let major = game.nations.major(buyer);
        TradeAdvice {
            mission: game.diplomacy.mission_levels[self.buyer][self.seller],
            colony: game.nations.country_status(self.seller)
                == Some(CountryStatus::ColonyOf(self.buyer)),
            industrial_need: game.industrial_need(buyer, self.commodity),
            warehouse: self.supply(&major.city.stockpile),
            transport: self.supply(&major.economy.need_target_by_type),
            purchased: self.supply(&major.economy.purchased_items_by_resource),
        }
    }
}

impl GameState {
    /// TGreatPower::ComputeProductionMetricForOrderKind uses the same building
    /// requirements as transport, including the furniture factory for paper.
    fn industrial_need(&self, buyer: MajorNationId, commodity: TradeCommodity) -> i16 {
        use TradeCommodity::*;
        let row = match commodity {
            Cotton | Wool => TransportAllocation::COTTON_AND_WOOL,
            Timber => TransportAllocation::TIMBER,
            Coal => TransportAllocation::COAL,
            Iron => TransportAllocation::IRON,
            Oil => TransportAllocation::OIL,
            Fabric => TransportAllocation::FABRIC,
            Lumber | Paper => TransportAllocation::LUMBER,
            Steel => TransportAllocation::STEEL,
            Fuel => TransportAllocation::FUEL,
            Horses | Clothing | Furniture | Hardware | Arms => return 0,
            Food => {
                let city = self.nations.city(buyer);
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
        self.transport_requirement(buyer, row)
            .expect("industrial transport row")
    }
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
        assert_eq!(game.industrial_need(buyer, TradeCommodity::Food), 3);
        assert_eq!(
            game.transport_requirement(buyer, TransportAllocation::GRAIN),
            Some(99)
        );
        game.nations.major_mut(buyer).city.stockpile[ResourceKind::Grain] = 4;
        assert_eq!(game.industrial_need(buyer, TradeCommodity::Food), 0);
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
                offer(commodity).advice(&game).industrial_need,
                expected,
                "{commodity:?}"
            );
        }
        let cotton = offer(TradeCommodity::Cotton);
        let wool = offer(TradeCommodity::Wool);
        let advice = cotton.advice(&game);
        assert_eq!(advice, wool.advice(&game));
        assert_eq!(
            (advice.warehouse, advice.purchased, advice.transport),
            (3, 5, 7)
        );
        assert!(!advice.needs_goods());
        game.nations.major_mut(buyer).city.production_orders[CityFacilitySlot::TextileMill] = 8;
        assert!(wool.advice(&game).needs_goods());
        game.nations
            .major_mut(buyer)
            .economy
            .purchased_items_by_resource[ResourceKind::Cotton] += 1;
        assert!(!wool.advice(&game).needs_goods());
        game.diplomacy.mission_levels[cotton.buyer][cotton.seller] =
            DiplomaticMissionLevel::TradeConsulate;
        assert!(cotton.advice(&game).improves_relations());
        game.nations
            .set_country_status(cotton.seller, CountryStatus::ColonyOf(cotton.buyer));
        assert!(!cotton.advice(&game).improves_relations());
    }
}
