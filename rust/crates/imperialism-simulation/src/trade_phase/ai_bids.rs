//! A foreign minister chooses both sides of one ledger before the next
//! minister draws. Prices and the capital's stock do not change during bids.
use super::subsidy_from_stock;
use bevy_ecs::query::QueryData;
use imperialism_model::*;

const FINISHED_GOODS: [TradeCommodity; 3] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
];

#[derive(QueryData)]
#[query_data(mutable)]
pub struct MinisterBids {
    ministers: &'static Ministers,
    treasury: &'static Treasury,
    capacities: &'static NationCapacities,
    stock: &'static Stockpile,
    trade: &'static mut ForeignTradeState,
    pending_ship: &'static mut PendingShip,
    ledger: &'static mut TradeLedger,
}

impl MinisterBidsItem<'_, '_> {
    pub(super) fn introductory_orders(&mut self) {
        for resource in [
            ResourceKind::Food,
            ResourceKind::Cotton,
            ResourceKind::Wool,
            ResourceKind::Timber,
        ] {
            self.ledger
                .set_item_potential(resource, -1, self.capacities);
        }
        self.ledger.remember_trade_bids();
    }

    pub(super) fn place_bids(
        &mut self,
        turn: i32,
        rng: &mut SimulationRng,
        market: &TradeMarket,
        oil: bool,
        minor_offers_ore: bool,
        at_war: bool,
    ) {
        let trade = &mut *self.trade;
        trade.trade_partner_enabled = TradePartnerCommodityTable::from_array([true; 7]);
        trade.capability_flag_16 = 0;
        if self.treasury.0 < 0 {
            trade.capability_flag_14 = 1;
        }
        if trade.phase_counter >= trade.refresh_interval
            || FINISHED_GOODS
                .into_iter()
                .any(|good| self.stock[good.resource()] >= self.capacities.trade_offer)
        {
            self.pending_ship.0.get_or_insert(trade.requested_ship);
            trade.phase_counter = 0;
        }

        let personality = self.ministers.foreign_minister_personality;
        if personality != ForeignMinisterPersonality::Base {
            trade.preferred_resources = preferred_goods(
                personality,
                self.stock,
                rng,
                market,
                oil,
                turn,
                minor_offers_ore,
            );
        }
        // The interior minister's priority enters next turn's ranking.
        rank_priorities(trade);
        if let Some(bid) = trade.interior_bid {
            self.ledger
                .set_item_potential(bid.commodity.resource(), -1, self.capacities);
            trade.purchase_priority[bid.commodity] = bid.amount;
        }
        if personality != ForeignMinisterPersonality::Base {
            for good in trade.preferred_resources.into_iter().flatten() {
                self.ledger
                    .set_item_potential(good.resource(), -1, self.capacities);
            }
            self.offer_finished_goods(personality, market);
            if !at_war {
                self.offer_arms(personality, market.rows[TradeCommodity::Arms].price);
            }
        }
        self.subsidize(rng, market, oil);
    }

    fn offer(&mut self, good: TradeCommodity, amount: i16) {
        self.ledger
            .set_item_potential(good.resource(), amount, self.capacities);
    }

    fn offer_finished_goods(
        &mut self,
        personality: ForeignMinisterPersonality,
        market: &TradeMarket,
    ) {
        use ForeignMinisterPersonality::*;
        use TradeCommodity::{Clothing, Furniture, Hardware};
        let cap = self.capacities.trade_offer;
        let debt = self.treasury.0 < 0;
        let stockpile = self.stock;
        let stock = |good: TradeCommodity| stockpile[good.resource()];
        match personality {
            Ted => {
                let hardware = stock(Hardware);
                let hold = !debt && cap > hardware && hardware < 10;
                if !hold {
                    self.offer(Hardware, hardware);
                }
                if hold || cap > cap.min(hardware) * 2 {
                    self.offer(Clothing, stock(Clothing));
                    self.offer(Furniture, stock(Furniture));
                }
            }
            Textile => {
                let clothing = stock(Clothing);
                if debt || clothing >= cap || (clothing > 4 && market.rows[Clothing].price > 1000) {
                    self.offer(Clothing, clothing);
                }
                if debt || self.ledger.item_potentials[ResourceKind::Clothing] == 0 {
                    let [first, second] =
                        if market.rows[Hardware].price > market.rows[Furniture].price {
                            [Hardware, Furniture]
                        } else {
                            [Furniture, Hardware]
                        };
                    let budget = cap / 2;
                    let first_amount = stock(first).min(budget);
                    self.offer(first, first_amount);
                    self.offer(second, stock(second).min(budget - first_amount));
                }
            }
            Bill | Diplomat | Trader | Arms => {
                // In descending price order, an equal price favors the first
                // finished good in retail's list.
                let mut goods = FINISHED_GOODS;
                goods.sort_by_key(|&good| std::cmp::Reverse(market.rows[good].price as i16));
                if matches!(personality, Bill | Diplomat) {
                    let target = if debt { cap } else { cap / 2 };
                    let amounts = round_robin(goods.map(stock), target);
                    for (good, amount) in goods.into_iter().zip(amounts) {
                        if amount > 0 {
                            self.offer(good, amount);
                        }
                    }
                } else {
                    let mut remaining = match personality {
                        Arms => cap / 2,
                        _ if debt => cap,
                        _ => cap / 4,
                    };
                    for good in goods {
                        if remaining <= 0 {
                            break;
                        }
                        // Traders offer the entire last lot even when it
                        // exceeds their target. Arms dealers trim the lot.
                        let amount = if personality == Arms {
                            stock(good).min(remaining)
                        } else {
                            stock(good)
                        };
                        self.offer(good, amount);
                        remaining -= amount;
                    }
                }
            }
            Base => {}
        }
    }

    fn offer_arms(&mut self, personality: ForeignMinisterPersonality, price: i32) {
        use ForeignMinisterPersonality::*;
        let stock = self.stock[ResourceKind::Arms];
        if stock <= 6 {
            return;
        }
        let amount = match personality {
            Ted | Bill | Textile if price > 1500 => (stock / 10).max(2),
            Trader | Diplomat if price > 1200 => 2,
            Arms if self.treasury.0 < 0 => (stock / 10).clamp(2, 10),
            _ => return,
        };
        self.offer(TradeCommodity::Arms, amount);
    }

    fn subsidize(&mut self, rng: &mut SimulationRng, market: &TradeMarket, oil: bool) {
        use TradeCommodity::*;
        // Oil Drilling adds a draw immediately before the final horse roll.
        for good in [Cotton, Wool, Timber, Coal, Iron, Oil, Horses] {
            if good == Oil && !oil {
                continue;
            }
            if rng.next_crt_rand() % 100 + 200 < market.rows[good].price {
                self.offer(good, subsidy_from_stock(self.stock[good.resource()]));
            }
        }
    }
}

/// Bill and the Diplomat sell one item per nonempty bin in price order.
/// Batch complete rounds up to the next empty bin, then issue the last
/// partial round in that same order. Only the final amounts are observed.
fn round_robin(mut stock: [i16; 3], mut target: i16) -> [i16; 3] {
    let mut sold = [0; 3];
    while target > 0 {
        let active = stock.into_iter().filter(|&amount| amount > 0);
        let Some(smallest) = active.clone().min() else {
            break;
        };
        let batch = (target / active.count() as i16).clamp(1, smallest);
        for (available, sold) in stock.iter_mut().zip(&mut sold) {
            if *available > 0 && target > 0 {
                *available -= batch;
                *sold += batch;
                target -= batch;
            }
        }
    }
    sold
}

/// Keep the four highest ranks. Ties retain insertion order, including
/// the minister's own choices appended at rank one.
fn rank_priorities(trade: &mut ForeignTradeState) {
    let mut best: [Option<(TradeCommodity, i16)>; 4] = [None; 4];
    let mut insert = |good, rank| {
        if let Some(index) = best
            .iter()
            .position(|&slot| slot.is_none_or(|(_, previous)| rank > previous))
        {
            best[index..].rotate_right(1);
            best[index] = Some((good, rank));
        }
    };
    for good in all_trade_commodities() {
        let priority = trade.purchase_priority[good];
        if priority != 0 {
            insert(good, priority + 1);
        }
    }
    for (index, &choice) in trade.preferred_resources.iter().enumerate() {
        if let Some(good) = choice
            && trade.purchase_priority[good] == 0
            && !trade.preferred_resources[..index].contains(&choice)
        {
            insert(good, 1);
        }
    }
    trade.preferred_resources = best.map(|slot| slot.map(|(good, _)| good));
}

fn preferred_goods(
    personality: ForeignMinisterPersonality,
    stockpile: &Stockpile,
    rng: &mut SimulationRng,
    market: &TradeMarket,
    oil: bool,
    turn: i32,
    minor_offers_ore: bool,
) -> [Option<TradeCommodity>; 4] {
    use TradeCommodity::*;
    let stock = |good: TradeCommodity| stockpile[good.resource()];
    let [scarce, other] = if stock(Iron) < stock(Coal) {
        [Iron, Coal]
    } else {
        [Coal, Iron]
    };
    let goods = match personality {
        ForeignMinisterPersonality::Ted => {
            let fiber = if rng.next_crt_rand() < 0x3ffe {
                Cotton
            } else {
                Wool
            };
            if !oil {
                [scarce, Timber, other, fiber]
            } else {
                let [second, rest] = if stock(Oil) < stock(other) {
                    [Oil, other]
                } else {
                    [other, Oil]
                };
                let third = if stock(Timber) < stock(rest) {
                    Timber
                } else {
                    rest
                };
                [scarce, second, third, fiber]
            }
        }
        ForeignMinisterPersonality::Bill if oil => [scarce, Timber, Oil, other],
        ForeignMinisterPersonality::Bill => return [Some(scarce), Some(Timber), Some(other), None],
        ForeignMinisterPersonality::Diplomat if oil => {
            let fiber = if rng.next_crt_rand() % 2 == 0 {
                Wool
            } else {
                Cotton
            };
            let third = if stock(Oil) < stock(other) {
                Oil
            } else {
                other
            };
            [Timber, scarce, third, fiber]
        }
        ForeignMinisterPersonality::Diplomat if !minor_offers_ore => {
            let ore = if rng.next_crt_rand() < 0x3ffe {
                Coal
            } else {
                Iron
            };
            [Timber, Cotton, Wool, ore]
        }
        ForeignMinisterPersonality::Diplomat if (turn / 4) & 1 != 0 => {
            let fiber = if market.rows[Cotton].price > market.rows[Wool].price {
                Cotton
            } else {
                Wool
            };
            [Timber, scarce, other, fiber]
        }
        ForeignMinisterPersonality::Diplomat if stock(Cotton) < stock(Wool) => {
            [Timber, Cotton, Wool, scarce]
        }
        ForeignMinisterPersonality::Diplomat => [Timber, Wool, Cotton, scarce],
        // Cheapest first inserts a new equal value ahead of existing ones.
        // Reverse the retail input before a stable ascending sort.
        ForeignMinisterPersonality::Textile => {
            let mut inputs = [Coal, Iron, Timber, Oil];
            let candidates = &mut inputs[..3 + usize::from(oil)];
            candidates.reverse();
            candidates.sort_by_key(|&good| stock(good));
            [Cotton, Wool, candidates[0], candidates[1]]
        }
        ForeignMinisterPersonality::Trader => {
            let mut inputs = [Cotton, Wool, Timber, Coal, Iron, Oil];
            let candidates = &mut inputs[..5 + usize::from(oil)];
            candidates.reverse();
            candidates.sort_by_key(|&good| {
                let price = market.rows[good].price as i16;
                if matches!(good, Coal | Iron | Oil) {
                    price - 15
                } else {
                    price
                }
            });
            [candidates[0], candidates[1], candidates[2], candidates[3]]
        }
        ForeignMinisterPersonality::Arms if oil => [Oil, Timber, Coal, Iron],
        ForeignMinisterPersonality::Arms => {
            let fiber = if rng.next_crt_rand() % 2 != 0 {
                Cotton
            } else {
                Wool
            };
            [Timber, Coal, Iron, fiber]
        }
        ForeignMinisterPersonality::Base => {
            unreachable!("base ministers keep their own preferences")
        }
    };
    goods.map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::trade_phase::prepare::prepare_capital_trade_bids;
    use crate::{NationAccess, StartGame};
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn oil_drilling_inserts_a_subsidy_roll_before_horses() {
        let seller = MajorNationId::new(1);
        for researched in [false, true] {
            let mut state = game_state();
            if researched {
                state.technology.research_status_by_nation[seller][Technology::OilDrilling] =
                    TechnologyResearchStatus::Researched;
            }
            let major = state.nations.major_mut(seller);
            major.auto = Some(Default::default());
            major.economy.capacities.trade_offer = 5;
            major.city.stockpile[ResourceKind::Oil] = 8;
            major.city.stockpile[ResourceKind::Horses] = 6;
            state.market.rows[TradeCommodity::Oil].price = 225;
            state.market.rows[TradeCommodity::Horses].price = 225;
            // Draw six is 24 and draw seven is 78 after taking the remainder.
            state.rng.seed_crt(1);
            let world = &mut state.start();
            world
                .run_system_once_with(prepare_capital_trade_bids, seller)
                .unwrap();
            let offers = &world.nation::<TradeLedger>(seller).item_potentials;
            assert_eq!(offers[ResourceKind::Oil], if researched { 4 } else { 0 });
            assert_eq!(offers[ResourceKind::Horses], if researched { 0 } else { 3 });
            assert_eq!(
                world.resource_mut::<SimulationRng>().next_crt_rand(),
                if researched { 29358 } else { 11478 }
            );
        }
    }

    #[test]
    fn batched_rounds_match_one_at_a_time_even_when_bins_empty_early() {
        for first in 0..=5 {
            for second in 0..=5 {
                for third in 0..=5 {
                    let stock = [first, second, third];
                    for target in 0..=16 {
                        let mut expected = [0; 3];
                        let mut remaining = target;
                        for bin in (0..3).cycle().take(target as usize * 3) {
                            if remaining > 0 && expected[bin] < stock[bin] {
                                expected[bin] += 1;
                                remaining -= 1;
                            }
                        }
                        assert_eq!(
                            round_robin(stock, target),
                            expected,
                            "{stock:?} target {target}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn equal_stock_uses_reverse_input_order_but_equal_priorities_keep_insertion_order() {
        use TradeCommodity::*;
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let major = game.nations.major_mut(nation);
        major.auto = Some(Default::default());
        major.economy.ministers.foreign_minister_personality = ForeignMinisterPersonality::Textile;
        game.technology.research_status_by_nation[nation][Technology::OilDrilling] =
            TechnologyResearchStatus::Researched;
        let world = &mut game.start();
        world
            .run_system_once_with(prepare_capital_trade_bids, nation)
            .unwrap();
        assert_eq!(
            world
                .nation::<ForeignTradeState>(nation)
                .preferred_resources,
            [Cotton, Wool, Oil, Timber].map(Some)
        );
        {
            let mut trade = world.nation_mut::<ForeignTradeState>(nation);
            trade.purchase_priority[Coal] = 3;
            trade.purchase_priority[Iron] = 3;
            trade.purchase_priority[Wool] = 1;
        }
        world
            .run_system_once_with(prepare_capital_trade_bids, nation)
            .unwrap();
        assert_eq!(
            world
                .nation::<ForeignTradeState>(nation)
                .preferred_resources,
            [Coal, Iron, Wool, Cotton].map(Some)
        );
    }
}
