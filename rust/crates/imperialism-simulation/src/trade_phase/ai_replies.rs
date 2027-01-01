use super::*;
use bevy_ecs::prelude::Query;
use imperialism_model::*;

pub(super) fn ai_reply_to_trade_offer(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut SimulationRng,
    market: &TradeMarket,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    let resource = commodity.resource();
    if nations.read(buyer, foreign_trade).purchase_priority[commodity] != 0 {
        base_reply_to_trade_offer(
            buyer,
            seller,
            amount,
            price,
            commodity,
            phase,
            rng,
            market,
            diplomacy,
            nations,
            statuses,
            treasuries,
            foreign_trade,
            capacities,
            ledgers,
            deal_books,
            aid,
            budgets,
            autos,
            minor_trade,
        );
        return;
    }
    match nations.read(buyer, ministers).foreign_minister_personality {
        ForeignMinisterPersonality::Ted => {
            ted_reply(
                buyer,
                seller,
                amount,
                price,
                commodity,
                phase,
                rng,
                market,
                diplomacy,
                nations,
                statuses,
                treasuries,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Bill => {
            bill_reply(
                buyer,
                seller,
                amount,
                price,
                commodity,
                phase,
                rng,
                market,
                diplomacy,
                nations,
                statuses,
                treasuries,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Diplomat => {
            let cap = trade_offer_cap(buyer, nations, &capacities.as_readonly());
            let mut take = if cap < 12 {
                1
            } else if cap >= 25 {
                3
            } else {
                2
            };
            take = take.min(merchant_capacity_for_proposal(
                buyer,
                resource,
                market,
                nations,
                &foreign_trade.as_readonly(),
                &capacities.as_readonly(),
            ));
            accept_offer(
                buyer,
                seller,
                amount,
                take,
                price,
                commodity,
                false,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Textile => {
            let available = merchant_capacity_for_proposal(
                buyer,
                resource,
                market,
                nations,
                &foreign_trade.as_readonly(),
                &capacities.as_readonly(),
            );
            accept_offer(
                buyer,
                seller,
                amount,
                available,
                price,
                commodity,
                false,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Trader => {
            let available = merchant_capacity_for_proposal(
                buyer,
                resource,
                market,
                nations,
                &foreign_trade.as_readonly(),
                &capacities.as_readonly(),
            );
            accept_offer(
                buyer,
                seller,
                amount,
                available,
                price,
                commodity,
                true,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Arms => {
            arms_reply(
                buyer,
                seller,
                amount,
                price,
                commodity,
                phase,
                rng,
                technology,
                diplomacy,
                nations,
                statuses,
                treasuries,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        ForeignMinisterPersonality::Base => {
            base_reply_to_trade_offer(
                buyer,
                seller,
                amount,
                price,
                commodity,
                phase,
                rng,
                market,
                diplomacy,
                nations,
                statuses,
                treasuries,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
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
    rng: &mut SimulationRng,
    market: &TradeMarket,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    let resource = commodity.resource();
    let mut dispatch = amount;
    if nations
        .read(buyer, foreign_trade)
        .interior_bid
        .is_some_and(|bid| bid.commodity == commodity)
    {
        let interior_amount = nations
            .read(buyer, foreign_trade)
            .interior_bid
            .expect("interior bid")
            .amount;
        if interior_amount < dispatch {
            dispatch = interior_amount;
        }
        let available = merchant_capacity_for_proposal(
            buyer,
            resource,
            market,
            nations,
            &foreign_trade.as_readonly(),
            &capacities.as_readonly(),
        );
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
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
            return;
        }
    } else {
        let ledger = nations.read(buyer, foreign_trade).purchase_priority[commodity];
        if ledger < 1 {
            dispatch = 0;
        } else if ledger < dispatch {
            dispatch = ledger;
        }
        let available = merchant_capacity_for_proposal(
            buyer,
            resource,
            market,
            nations,
            &foreign_trade.as_readonly(),
            &capacities.as_readonly(),
        );
        if available < dispatch {
            dispatch = available;
        }
        nations.write(buyer, foreign_trade).purchase_priority[commodity] -= dispatch;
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
        statuses,
        treasuries,
        capacities,
        ledgers,
        deal_books,
        aid,
        budgets,
        autos,
        minor_trade,
    );
}

pub(super) fn ted_reply(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    phase: &mut TradePhase,
    rng: &mut SimulationRng,
    market: &TradeMarket,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    match commodity {
        TradeCommodity::Coal => {
            enable_partner_split(
                buyer,
                TradePartnerCommodity::Coal,
                merchant_capacity_for_proposal(
                    buyer,
                    ResourceKind::Coal,
                    market,
                    nations,
                    &foreign_trade.as_readonly(),
                    &capacities.as_readonly(),
                ) / 2,
                nations,
                foreign_trade,
            );
            accept_from_capability_flag(
                buyer,
                seller,
                amount,
                price,
                commodity,
                true,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        TradeCommodity::Timber | TradeCommodity::Iron | TradeCommodity::Oil => {
            let available = merchant_capacity_for_proposal(
                buyer,
                commodity.resource(),
                market,
                nations,
                &foreign_trade.as_readonly(),
                &capacities.as_readonly(),
            );
            accept_offer(
                buyer,
                seller,
                amount,
                available,
                price,
                commodity,
                false,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
        }
        TradeCommodity::Cotton | TradeCommodity::Wool => {
            let cap = trade_offer_cap(buyer, nations, &capacities.as_readonly());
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
                &foreign_trade.as_readonly(),
                &capacities.as_readonly(),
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
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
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
    rng: &mut SimulationRng,
    market: &TradeMarket,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    match commodity {
        TradeCommodity::Timber => {
            if market.rows[TradeCommodity::Coal].price >= 105
                && market.rows[TradeCommodity::Iron].price >= 105
            {
                let available = available_merchant(buyer, nations, &capacities.as_readonly());
                let split = available / 3;
                // The minimum applies only to the first deal. Later offers draw
                // on what remains of the original third of the cargo capacity.
                let quota = if enable_partner_split(
                    buyer,
                    TradePartnerCommodity::Timber,
                    split,
                    nations,
                    foreign_trade,
                ) {
                    split.max(2)
                } else {
                    nations.read(buyer, foreign_trade).capability_flag_16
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
                        statuses,
                        treasuries,
                        capacities,
                        ledgers,
                        deal_books,
                        aid,
                        budgets,
                        autos,
                        minor_trade,
                    );
                    let flag = &mut nations.write(buyer, foreign_trade).capability_flag_16;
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
                        statuses,
                        treasuries,
                        capacities,
                        ledgers,
                        deal_books,
                        aid,
                        budgets,
                        autos,
                        minor_trade,
                    );
                    nations.write(buyer, foreign_trade).capability_flag_16 = 0;
                }
            } else {
                accept_offer(
                    buyer,
                    seller,
                    amount,
                    available_merchant(buyer, nations, &capacities.as_readonly()),
                    price,
                    commodity,
                    false,
                    phase,
                    rng,
                    diplomacy,
                    nations,
                    statuses,
                    treasuries,
                    capacities,
                    ledgers,
                    deal_books,
                    aid,
                    budgets,
                    autos,
                    minor_trade,
                );
            }
        }
        TradeCommodity::Coal => {
            enable_partner_split(
                buyer,
                TradePartnerCommodity::Coal,
                available_merchant(buyer, nations, &capacities.as_readonly()) / 2,
                nations,
                foreign_trade,
            );
            let mut take = if market.rows[TradeCommodity::Iron].price < 105 {
                amount
            } else {
                nations.read(buyer, foreign_trade).capability_flag_16
            };
            take = take.min(amount);
            let available = available_merchant(buyer, nations, &capacities.as_readonly());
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
                    statuses,
                    treasuries,
                    capacities,
                    ledgers,
                    deal_books,
                    aid,
                    budgets,
                    autos,
                    minor_trade,
                );
                nations.write(buyer, foreign_trade).capability_flag_16 -= take;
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
                    statuses,
                    treasuries,
                    capacities,
                    ledgers,
                    deal_books,
                    aid,
                    budgets,
                    autos,
                    minor_trade,
                );
                nations.write(buyer, foreign_trade).capability_flag_16 = 0;
            }
        }
        TradeCommodity::Iron | TradeCommodity::Oil => {
            let take = accept_offer(
                buyer,
                seller,
                amount,
                available_merchant(buyer, nations, &capacities.as_readonly()),
                price,
                commodity,
                commodity == TradeCommodity::Iron,
                phase,
                rng,
                diplomacy,
                nations,
                statuses,
                treasuries,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            );
            if commodity == TradeCommodity::Iron {
                if take == amount {
                    nations.write(buyer, foreign_trade).capability_flag_16 -= amount;
                } else {
                    nations.write(buyer, foreign_trade).capability_flag_16 = 0;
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
    rng: &mut SimulationRng,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
) {
    let cap = available_merchant(buyer, nations, &capacities.as_readonly());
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
        if enable_partner_split(buyer, partner, split, nations, foreign_trade) {
            *count += 1;
        }
    } else {
        nations.write(buyer, foreign_trade).capability_flag_16 = cap;
    }
    accept_from_capability_flag(
        buyer,
        seller,
        amount,
        price,
        commodity,
        true,
        phase,
        rng,
        diplomacy,
        nations,
        statuses,
        treasuries,
        foreign_trade,
        capacities,
        ledgers,
        deal_books,
        aid,
        budgets,
        autos,
        minor_trade,
    );
}

pub(super) fn merchant_capacity_for_proposal(
    nation: MajorNationId,
    resource: ResourceKind,
    market: &TradeMarket,
    nations: &NationEntities,
    foreign_trade: &Query<&ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
) -> i16 {
    let proposal = TradeCommodity::from_resource(resource)
        .expect("merchant-capacity proposal is a market commodity");
    if let Some(capacity) = reserved_capacity_for_priority(
        nation,
        proposal,
        TradeCommodity::Iron,
        market,
        nations,
        foreign_trade,
        capacities,
    ) {
        return capacity;
    }
    if let Some(capacity) = reserved_capacity_for_priority(
        nation,
        proposal,
        TradeCommodity::Horses,
        market,
        nations,
        foreign_trade,
        capacities,
    ) {
        return capacity;
    }
    if let Some(capacity) = reserved_capacity_for_priority(
        nation,
        proposal,
        TradeCommodity::Coal,
        market,
        nations,
        foreign_trade,
        capacities,
    ) {
        if proposal == TradeCommodity::Coal
            && nations.read(nation, foreign_trade).purchase_priority[TradeCommodity::Iron] != 0
        {
            return (i32::from(available_merchant(nation, nations, capacities)) - 1).max(0) as i16;
        }
        return capacity;
    }
    available_merchant(nation, nations, capacities)
}

fn reserved_capacity_for_priority(
    nation: MajorNationId,
    proposal: TradeCommodity,
    commodity: TradeCommodity,
    market: &TradeMarket,
    nations: &NationEntities,
    foreign_trade: &Query<&ForeignTradeState>,
    capacities: &Query<&NationCapacities>,
) -> Option<i16> {
    if nations.read(nation, foreign_trade).purchase_priority[commodity] == 0
        || market.rows[commodity].amount_offered == 0
    {
        return None;
    }
    let available = available_merchant(nation, nations, capacities);
    Some(if proposal == commodity {
        available
    } else if trades_first(proposal, commodity) == proposal {
        (i32::from(available) - 2).max(0) as i16
    } else {
        available
    })
}
