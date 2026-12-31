use super::*;
use crate::*;

pub(super) fn ai_reply_to_trade_offer(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    let resource = commodity.resource();
    if foreign_trade(buyer, nations).purchase_priority[commodity] != 0 {
        base_reply_to_trade_offer(
            buyer, seller, amount, price, commodity, phase, rng, market, diplomacy, nations,
        );
        return;
    }
    match nations.majors[&buyer].economy.foreign_minister_personality {
        ForeignMinisterPersonality::Ted => {
            ted_reply(
                buyer, seller, amount, price, commodity, phase, rng, market, diplomacy, nations,
            );
        }
        ForeignMinisterPersonality::Bill => {
            bill_reply(
                buyer, seller, amount, price, commodity, phase, rng, market, diplomacy, nations,
            );
        }
        ForeignMinisterPersonality::Diplomat => {
            let cap = trade_offer_cap(buyer, nations);
            let mut take = if cap < 12 {
                1
            } else if cap >= 25 {
                3
            } else {
                2
            };
            take = take.min(merchant_capacity_for_proposal(
                buyer, resource, market, nations,
            ));
            accept_offer(
                buyer, seller, amount, take, price, commodity, false, phase, rng, diplomacy,
                nations,
            );
        }
        ForeignMinisterPersonality::Textile => {
            let available = merchant_capacity_for_proposal(buyer, resource, market, nations);
            accept_offer(
                buyer, seller, amount, available, price, commodity, false, phase, rng, diplomacy,
                nations,
            );
        }
        ForeignMinisterPersonality::Trader => {
            let available = merchant_capacity_for_proposal(buyer, resource, market, nations);
            accept_offer(
                buyer, seller, amount, available, price, commodity, true, phase, rng, diplomacy,
                nations,
            );
        }
        ForeignMinisterPersonality::Arms => {
            arms_reply(
                buyer, seller, amount, price, commodity, phase, rng, technology, diplomacy, nations,
            );
        }
        ForeignMinisterPersonality::Base => {
            base_reply_to_trade_offer(
                buyer, seller, amount, price, commodity, phase, rng, market, diplomacy, nations,
            );
        }
    }
}

pub(super) fn base_reply_to_trade_offer(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut RngState,
    market: &TradeMarketState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    let resource = commodity.resource();
    let mut dispatch = amount;
    if foreign_trade(buyer, nations)
        .interior_bid
        .is_some_and(|bid| bid.commodity == commodity)
    {
        let interior_amount = foreign_trade(buyer, nations)
            .interior_bid
            .expect("interior bid")
            .amount;
        if interior_amount < dispatch {
            dispatch = interior_amount;
        }
        let available = merchant_capacity_for_proposal(buyer, resource, market, nations);
        if available < dispatch {
            set_deal_results(
                buyer.nation(),
                seller,
                available,
                price,
                commodity,
                false,
                phase,
                rng,
                diplomacy,
                nations,
            );
            return;
        }
    } else {
        let ledger = foreign_trade(buyer, nations).purchase_priority[commodity];
        if ledger < 1 {
            dispatch = 0;
        } else if ledger < dispatch {
            dispatch = ledger;
        }
        let available = merchant_capacity_for_proposal(buyer, resource, market, nations);
        if available < dispatch {
            dispatch = available;
        }
        foreign_trade_mut(buyer, nations).purchase_priority[commodity] -= dispatch;
    }
    set_deal_results(
        buyer.nation(),
        seller,
        dispatch,
        price,
        commodity,
        false,
        phase,
        rng,
        diplomacy,
        nations,
    );
}

pub(super) fn ted_reply(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut RngState,
    market: &TradeMarketState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    match commodity {
        TradeCommodity::Coal => {
            enable_partner_split(
                buyer,
                TradePartnerCommodity::Coal,
                merchant_capacity_for_proposal(buyer, ResourceKind::Coal, market, nations) / 2,
                nations,
            );
            accept_from_capability_flag(
                buyer, seller, amount, price, commodity, true, phase, rng, diplomacy, nations,
            );
        }
        TradeCommodity::Timber | TradeCommodity::Iron | TradeCommodity::Oil => {
            let available =
                merchant_capacity_for_proposal(buyer, commodity.resource(), market, nations);
            accept_offer(
                buyer, seller, amount, available, price, commodity, false, phase, rng, diplomacy,
                nations,
            );
        }
        TradeCommodity::Cotton | TradeCommodity::Wool => {
            let cap = trade_offer_cap(buyer, nations);
            let mut take = if cap < 15 {
                1
            } else if cap >= 30 {
                3
            } else {
                2
            };
            take = take.min(amount);
            take = take.min(merchant_capacity_for_proposal(
                buyer,
                commodity.resource(),
                market,
                nations,
            ));
            set_deal_results(
                buyer.nation(),
                seller,
                take,
                price,
                commodity,
                false,
                phase,
                rng,
                diplomacy,
                nations,
            );
        }
        _ => {}
    }
}

pub(super) fn bill_reply(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut RngState,
    market: &TradeMarketState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    match commodity {
        TradeCommodity::Timber => {
            if market.rows[TradeCommodity::Coal].price >= 105
                && market.rows[TradeCommodity::Iron].price >= 105
            {
                let available = available_merchant(buyer, nations);
                let split = available / 3;
                // The minimum applies only to the first deal. Later offers draw
                // on what remains of the original third of the cargo capacity.
                let quota =
                    if enable_partner_split(buyer, TradePartnerCommodity::Timber, split, nations) {
                        split.max(2)
                    } else {
                        foreign_trade(buyer, nations).capability_flag_16
                    };
                let take = quota.min(available);
                if take >= amount {
                    set_deal_results(
                        buyer.nation(),
                        seller,
                        amount,
                        price,
                        commodity,
                        false,
                        phase,
                        rng,
                        diplomacy,
                        nations,
                    );
                    let flag = &mut foreign_trade_mut(buyer, nations).capability_flag_16;
                    *flag -= amount;
                    if *flag < 0 {
                        *flag = 0;
                    }
                } else {
                    set_deal_results(
                        buyer.nation(),
                        seller,
                        take,
                        price,
                        commodity,
                        true,
                        phase,
                        rng,
                        diplomacy,
                        nations,
                    );
                    foreign_trade_mut(buyer, nations).capability_flag_16 = 0;
                }
            } else {
                accept_offer(
                    buyer,
                    seller,
                    amount,
                    available_merchant(buyer, nations),
                    price,
                    commodity,
                    false,
                    phase,
                    rng,
                    diplomacy,
                    nations,
                );
            }
        }
        TradeCommodity::Coal => {
            enable_partner_split(
                buyer,
                TradePartnerCommodity::Coal,
                available_merchant(buyer, nations) / 2,
                nations,
            );
            let mut take = if market.rows[TradeCommodity::Iron].price < 105 {
                amount
            } else {
                foreign_trade(buyer, nations).capability_flag_16
            };
            take = take.min(amount);
            let available = available_merchant(buyer, nations);
            if available >= take {
                set_deal_results(
                    buyer.nation(),
                    seller,
                    take,
                    price,
                    commodity,
                    false,
                    phase,
                    rng,
                    diplomacy,
                    nations,
                );
                foreign_trade_mut(buyer, nations).capability_flag_16 -= take;
            } else {
                set_deal_results(
                    buyer.nation(),
                    seller,
                    available,
                    price,
                    commodity,
                    false,
                    phase,
                    rng,
                    diplomacy,
                    nations,
                );
                foreign_trade_mut(buyer, nations).capability_flag_16 = 0;
            }
        }
        TradeCommodity::Iron | TradeCommodity::Oil => {
            let take = accept_offer(
                buyer,
                seller,
                amount,
                available_merchant(buyer, nations),
                price,
                commodity,
                commodity == TradeCommodity::Iron,
                phase,
                rng,
                diplomacy,
                nations,
            );
            if commodity == TradeCommodity::Iron {
                if take == amount {
                    foreign_trade_mut(buyer, nations).capability_flag_16 -= amount;
                } else {
                    foreign_trade_mut(buyer, nations).capability_flag_16 = 0;
                }
            }
        }
        _ => {}
    }
}

pub(super) fn arms_reply(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut RngState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    let cap = available_merchant(buyer, nations);
    let advanced = has_oil(buyer, technology);
    let shared = TradePartnerCommodity::from_commodity(commodity).filter(|partner| match partner {
        TradePartnerCommodity::Timber | TradePartnerCommodity::Coal => true,
        TradePartnerCommodity::Cotton | TradePartnerCommodity::Wool => !advanced,
        TradePartnerCommodity::Iron => advanced,
        _ => false,
    });
    if let Some(partner) = shared {
        let count = if advanced {
            &mut phase.arms_advanced_split
        } else {
            &mut phase.arms_basic_split
        };
        let split = if *count == 0 { cap / 3 } else { cap / 2 };
        if enable_partner_split(buyer, partner, split, nations) {
            *count += 1;
        }
    } else {
        foreign_trade_mut(buyer, nations).capability_flag_16 = cap;
    }
    accept_from_capability_flag(
        buyer, seller, amount, price, commodity, true, phase, rng, diplomacy, nations,
    );
}

pub(super) fn merchant_capacity_for_proposal(
    nation: MajorNationId,
    resource: ResourceKind,
    market: &TradeMarketState,
    nations: &Nations,
) -> i16 {
    let proposal = TradeCommodity::from_resource(resource)
        .expect("merchant-capacity proposal is a market commodity");
    if let Some(capacity) =
        reserved_capacity_for_priority(nation, proposal, TradeCommodity::Iron, market, nations)
    {
        return capacity;
    }
    if let Some(capacity) =
        reserved_capacity_for_priority(nation, proposal, TradeCommodity::Horses, market, nations)
    {
        return capacity;
    }
    if let Some(capacity) =
        reserved_capacity_for_priority(nation, proposal, TradeCommodity::Coal, market, nations)
    {
        if proposal == TradeCommodity::Coal
            && foreign_trade(nation, nations).purchase_priority[TradeCommodity::Iron] != 0
        {
            return (i32::from(available_merchant(nation, nations)) - 1).max(0) as i16;
        }
        return capacity;
    }
    available_merchant(nation, nations)
}

fn reserved_capacity_for_priority(
    nation: MajorNationId,
    proposal: TradeCommodity,
    commodity: TradeCommodity,
    market: &TradeMarketState,
    nations: &Nations,
) -> Option<i16> {
    if foreign_trade(nation, nations).purchase_priority[commodity] == 0
        || market.rows[commodity].amount_offered == 0
    {
        return None;
    }
    let available = available_merchant(nation, nations);
    Some(if proposal == commodity {
        available
    } else if trades_first(proposal, commodity) == proposal {
        (i32::from(available) - 2).max(0) as i16
    } else {
        available
    })
}
