//! Foreign ministers decide how much to buy before the next ranked offer is considered.
//! Only the buyer's priorities, special offer quota and shared Arms counters change here.

use imperialism_model::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct TradeDecision {
    pub amount: i16,
    /// Whether to withdraw the bid after a partial fill.
    pub shortfall: bool,
}

impl TradeDecision {
    pub(super) fn buy(amount: i16) -> Self {
        Self {
            amount,
            shortfall: false,
        }
    }

    fn withdraw_if_short(requested: i16, limit: i16) -> Self {
        Self {
            amount: requested.min(limit),
            shortfall: limit < requested,
        }
    }
}

/// A zero purchase still creates a deal book entry. Ted and Bill silently
/// ignore some commodities, in which case there is no settlement at all.
pub(super) fn decide_purchase(
    offer: PendingTradeOffer,
    personality: ForeignMinisterPersonality,
    trade: &mut ForeignTradeState,
    capacities: &NationCapacities,
    market: &TradeMarket,
    has_oil: bool,
    phase: &mut TradePhase,
) -> Option<TradeDecision> {
    use ForeignMinisterPersonality::*;
    let PendingTradeOffer {
        commodity, amount, ..
    } = offer;
    // All six personalities defer to the base minister for priority bids.
    let personality = if trade.purchase_priority[commodity] != 0 {
        Base
    } else {
        personality
    };
    let available = match personality {
        Arms | Bill => capacities.available_merchant,
        _ => unreserved_capacity(commodity, capacities.available_merchant, trade, market),
    };
    Some(match personality {
        Base => {
            if let Some(bid) = trade.interior_bid.filter(|bid| bid.commodity == commodity) {
                TradeDecision::buy(amount.min(bid.amount).min(available))
            } else {
                let priority = &mut trade.purchase_priority[commodity];
                let take = if *priority < 1 {
                    0
                } else {
                    amount.min(*priority)
                };
                let take = take.min(available);
                *priority -= take;
                TradeDecision::buy(take)
            }
        }
        Diplomat => {
            let limit = match capacities.trade_offer {
                ..12 => 1,
                12..25 => 2,
                _ => 3,
            };
            TradeDecision::buy(amount.min(limit).min(available))
        }
        Textile => TradeDecision::buy(amount.min(available)),
        Trader => TradeDecision::withdraw_if_short(amount, available),
        Ted => match commodity {
            TradeCommodity::Coal => {
                start_quota(trade, TradePartnerCommodity::Coal, available / 2);
                buy_from_quota(trade, amount)
            }
            TradeCommodity::Timber | TradeCommodity::Iron | TradeCommodity::Oil => {
                TradeDecision::buy(amount.min(available))
            }
            TradeCommodity::Cotton | TradeCommodity::Wool => {
                let limit = match capacities.trade_offer {
                    ..15 => 1,
                    15..30 => 2,
                    _ => 3,
                };
                TradeDecision::buy(amount.min(limit).min(available))
            }
            _ => return None,
        },
        Bill => return bill_purchase(commodity, amount, available, trade, market),
        Arms => {
            allocate_arms_quota(commodity, available, trade, has_oil, phase);
            buy_from_quota(trade, amount)
        }
    })
}

/// TGreatPower::GetUnreservedMerchantCapacity checks priorities in this order,
/// reserving space only for the first one with supply on the market.
fn unreserved_capacity(
    proposal: TradeCommodity,
    available: i16,
    trade: &ForeignTradeState,
    market: &TradeMarket,
) -> i16 {
    use TradeCommodity::{Coal, Horses, Iron};
    let priority = [Iron, Horses, Coal]
        .into_iter()
        .find(|&item| trade.purchase_priority[item] != 0 && market.rows[item].amount_offered != 0);
    let Some(priority) = priority else {
        return available;
    };
    if priority == Coal && proposal == Coal && trade.purchase_priority[Iron] != 0 {
        return available.saturating_sub(1).max(0);
    }
    let trades_earlier = DEAL_CATEGORY_ORDER
        .into_iter()
        .take_while(|&item| item != priority)
        .any(|item| item == proposal);
    if trades_earlier {
        available.saturating_sub(2).max(0)
    } else {
        available
    }
}

/// Each partner flag can initialize the minister's shared quota once.
fn start_quota(trade: &mut ForeignTradeState, partner: TradePartnerCommodity, quota: i16) -> bool {
    if !trade.trade_partner_enabled[partner] {
        return false;
    }
    trade.trade_partner_enabled[partner] = false;
    trade.capability_flag_16 = quota;
    true
}

fn buy_from_quota(trade: &mut ForeignTradeState, amount: i16) -> TradeDecision {
    let decision = TradeDecision::withdraw_if_short(amount, trade.capability_flag_16);
    trade.capability_flag_16 -= decision.amount;
    decision
}

fn bill_purchase(
    commodity: TradeCommodity,
    amount: i16,
    available: i16,
    trade: &mut ForeignTradeState,
    market: &TradeMarket,
) -> Option<TradeDecision> {
    use TradeCommodity::{Coal, Iron, Oil, Timber};
    Some(match commodity {
        Timber if market.rows[Coal].price >= 105 && market.rows[Iron].price >= 105 => {
            // The first offer has a minimum of two, but only the original
            // third of cargo capacity carries over to subsequent offers.
            let first = start_quota(trade, TradePartnerCommodity::Timber, available / 3);
            let quota = trade.capability_flag_16;
            let limit = if first { quota.max(2) } else { quota };
            let decision = TradeDecision::withdraw_if_short(amount, limit.min(available));
            trade.capability_flag_16 = if decision.shortfall {
                0
            } else {
                (quota - amount).max(0)
            };
            decision
        }
        Timber | Oil => TradeDecision::buy(amount.min(available)),
        Coal => {
            start_quota(trade, TradePartnerCommodity::Coal, available / 2);
            // Cheap iron lets Bill buy past the quota without withdrawing.
            let take = if market.rows[Iron].price < 105 {
                amount
            } else {
                amount.min(trade.capability_flag_16)
            };
            if available >= take {
                trade.capability_flag_16 -= take;
            } else {
                trade.capability_flag_16 = 0;
            }
            TradeDecision::buy(take.min(available))
        }
        Iron => {
            let decision = TradeDecision::withdraw_if_short(amount, available);
            if decision.shortfall {
                trade.capability_flag_16 = 0;
            } else {
                trade.capability_flag_16 -= amount;
            }
            decision
        }
        _ => return None,
    })
}

fn allocate_arms_quota(
    commodity: TradeCommodity,
    available: i16,
    trade: &mut ForeignTradeState,
    has_oil: bool,
    phase: &mut TradePhase,
) {
    let shared = TradePartnerCommodity::from_commodity(commodity).filter(|partner| match partner {
        TradePartnerCommodity::Timber | TradePartnerCommodity::Coal => true,
        TradePartnerCommodity::Cotton | TradePartnerCommodity::Wool => !has_oil,
        TradePartnerCommodity::Iron => has_oil,
        _ => false,
    });
    let Some(partner) = shared else {
        trade.capability_flag_16 = available;
        return;
    };
    // These counters span every Arms minister in the phase.
    let count = if has_oil {
        &mut phase.arms_advanced_split
    } else {
        &mut phase.arms_basic_split
    };
    let split = if *count == 0 {
        available / 3
    } else {
        available / 2
    };
    if start_quota(trade, partner, split) {
        *count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::trade_phase::{LiveOffer, ResolveTrade, TradeStep};
    use crate::{NationAccess, StartGame};
    use bevy_ecs::prelude::World;

    fn ai_buyer(
        game: &mut GameSnapshot,
        buyer: MajorNationId,
        personality: ForeignMinisterPersonality,
        available: i16,
    ) -> &mut GreatPowerState {
        let power = game.nations.major_mut(buyer);
        power.auto = Some(AutoGreatPowerState::default());
        let economy = &mut power.economy;
        economy.diplomacy_eligible = DiplomacyEligible(false);
        economy.ministers.foreign_minister_personality = personality;
        economy.capacities.available_merchant = available;
        economy
    }

    fn offer(
        world: &mut World,
        buyer: MajorNationId,
        seller: u8,
        commodity: TradeCommodity,
        amount: i16,
    ) {
        world.insert_resource(TradeStep::Offered(LiveOffer::new(
            PendingTradeOffer {
                buyer: buyer.nation(),
                seller: NationId::new(seller),
                amount,
                price: 101,
                commodity,
            },
            world.resource(),
        )));
        world.run_schedule(ResolveTrade);
    }

    #[test]
    fn bill_applies_the_timber_minimum_only_to_the_first_offer() {
        let mut game = game_state();
        let buyer = MajorNationId::new(1);
        game.market.rows[TradeCommodity::Coal].price = 105;
        game.market.rows[TradeCommodity::Iron].price = 105;
        let economy = ai_buyer(&mut game, buyer, ForeignMinisterPersonality::Bill, 2);
        economy.ledger.item_potentials[ResourceKind::Timber] = -1;
        let mut world = game.start();
        for (seller, amount) in [(3, 1), (4, 11)] {
            offer(&mut world, buyer, seller, TradeCommodity::Timber, amount);
            let ledger = world.nation::<TradeLedger>(buyer);
            assert_eq!(ledger.purchased_items_by_resource[ResourceKind::Timber], 1);
            assert_eq!(
                world.nation::<NationCapacities>(buyer).available_merchant,
                1
            );
            assert_eq!(
                world.nation::<ForeignTradeState>(buyer).capability_flag_16,
                0
            );
        }
        // The second decision fills zero and closes the bid.
        let book = &world.nation::<DealBook>(buyer).0[TradeCommodity::Timber];
        assert_eq!((book[1].amount, book[1].unit_price), (0, 101));
        assert_eq!(
            world.nation::<TradeLedger>(buyer).item_potentials[ResourceKind::Timber],
            0
        );
    }

    #[test]
    fn arms_only_consumes_partner_flags_for_shared_quotas() {
        let buyer = MajorNationId::new(1);
        let other = MajorNationId::new(2);
        let commodities = [
            TradeCommodity::Cotton,
            TradeCommodity::Iron,
            TradeCommodity::Steel,
        ];
        for advanced in [false, true] {
            let mut game = game_state();
            for nation in [buyer, other] {
                if advanced {
                    game.technology.research_status_by_nation[nation][Technology::OilDrilling] =
                        TechnologyResearchStatus::Researched;
                }
                let economy = ai_buyer(&mut game, nation, ForeignMinisterPersonality::Arms, 12);
                for commodity in commodities {
                    economy.ledger.item_potentials[commodity.resource()] = -1;
                }
                economy.ledger.item_potentials[ResourceKind::Coal] = -1;
            }
            let mut world = game.start();
            for commodity in commodities {
                offer(&mut world, buyer, 3, commodity, 1);
            }
            let enabled = &world
                .nation::<ForeignTradeState>(buyer)
                .trade_partner_enabled;
            assert_eq!(enabled[TradePartnerCommodity::Cotton], advanced);
            assert_eq!(enabled[TradePartnerCommodity::Iron], !advanced);
            let phase = world.resource::<TradePhase>();
            assert_eq!(
                (phase.arms_basic_split, phase.arms_advanced_split),
                if advanced { (0, 1) } else { (1, 0) }
            );

            // The first shared split has already been used by the other minister.
            offer(&mut world, other, 3, TradeCommodity::Coal, 9);
            assert_eq!(
                world
                    .nation::<TradeLedger>(other)
                    .purchased_items_by_resource[ResourceKind::Coal],
                6
            );
        }
    }

    #[test]
    fn ted_ignores_steel_unless_a_priority_overrides_his_policy() {
        let mut game = game_state();
        let buyer = MajorNationId::new(1);
        game.market.rows[TradeCommodity::Iron].amount_offered = 1;
        let economy = ai_buyer(&mut game, buyer, ForeignMinisterPersonality::Ted, 3);
        economy.ledger.item_potentials[ResourceKind::Steel] = -1;
        economy.foreign_trade.purchase_priority[TradeCommodity::Iron] = 1;
        let mut world = game.start();

        offer(&mut world, buyer, 3, TradeCommodity::Steel, 3);
        assert!(world.nation::<DealBook>(buyer).0[TradeCommodity::Steel].is_empty());
        world
            .nation_mut::<ForeignTradeState>(buyer)
            .purchase_priority[TradeCommodity::Steel] = 2;
        offer(&mut world, buyer, 4, TradeCommodity::Steel, 3);
        // Two cargo spaces stay reserved for iron, which trades after steel.
        let book = &world.nation::<DealBook>(buyer).0[TradeCommodity::Steel];
        assert_eq!((book.len(), book[0].amount), (1, 1));
        assert_eq!(
            world.nation::<ForeignTradeState>(buyer).purchase_priority[TradeCommodity::Steel],
            1
        );
    }
}
