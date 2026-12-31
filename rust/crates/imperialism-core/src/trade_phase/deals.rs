use super::*;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::diplomacy_phase::status_of;
use crate::market::all_trade_commodities;
use crate::trade::{add_aid_allocation, purchase_item};
use crate::trade_phase::ai_replies::ai_reply_to_trade_offer;
use crate::*;

pub(super) fn calculate_deal_order(
    phase: &mut TradePhase,
    market: &mut TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) {
    for row in 0..7 {
        let commodity = TradeCommodity::from_retail(row).expect("raw commodity");
        pair_deals(phase, commodity, 0..7, 0..7, market, diplomacy, nations);
        pair_deals(
            phase,
            commodity,
            7..NATION_COUNT as u8,
            0..7,
            market,
            diplomacy,
            nations,
        );
    }
    for row in 7..0x0d {
        let commodity = TradeCommodity::from_retail(row).expect("processed commodity");
        pair_deals(phase, commodity, 0..7, 0..7, market, diplomacy, nations);
        if row == 7 {
            pair_deals(
                phase,
                commodity,
                7..NATION_COUNT as u8,
                0..7,
                market,
                diplomacy,
                nations,
            );
        }
    }
    for row in 0x0d..0x11 {
        let commodity = TradeCommodity::from_retail(row).expect("manufactured commodity");
        pair_deals(
            phase,
            commodity,
            0..7,
            0..NATION_COUNT as u8,
            market,
            diplomacy,
            nations,
        );
    }
}

pub(super) fn pair_deals(
    phase: &mut TradePhase,
    commodity: TradeCommodity,
    sellers: std::ops::Range<u8>,
    buyers: std::ops::Range<u8>,
    market: &mut TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) {
    for seller_slot in sellers {
        let seller = NationId::new(seller_slot);
        if !nation_present(seller, nations) {
            continue;
        }
        let cell = market.rows[commodity].current_offer_by_nation[seller];
        if cell <= 0 {
            continue;
        }
        market.rows[commodity].accumulated_offer_by_nation[seller] += cell;
        for buyer_slot in buyers.clone() {
            let buyer = NationId::new(buyer_slot);
            if !nation_present(buyer, nations) {
                continue;
            }
            if market.rows[commodity].current_offer_by_nation[buyer] >= 0 {
                continue;
            }
            if has_boycott(buyer, seller, nations)
                || nations_at_war(buyer, seller, diplomacy, nations)
            {
                continue;
            }
            let deal = RankedDeal {
                buyer,
                seller,
                offer_amount: cell,
                standing: diplomacy.standings[buyer][seller],
                price: deal_price(buyer, seller, commodity, market, diplomacy, nations),
            };
            phase.insert_deal(commodity, deal);
        }
    }
}

pub(super) fn deal_price(
    buyer: NationId,
    seller: NationId,
    commodity: TradeCommodity,
    market: &TradeMarketState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> i32 {
    if nations_at_war(buyer, seller, diplomacy, nations) {
        return -1;
    }
    let price = market.rows[commodity].price;
    let base = market.rows[commodity].base_price;
    if preferred_nation(status_of(seller, nations), seller) == buyer {
        return price.min(base);
    }
    if preferred_nation(status_of(buyer, nations), buyer) == seller {
        return price.max(base);
    }

    if let Some(target) = MajorNationId::from_nation(seller) {
        let relation = nations.majors[&target].common.trade_policy_by_nation[buyer].retail();
        if relation == 100 {
            return price;
        }
        if relation == 300 {
            return -1;
        }
        return (f64::from(price * relation) * 0.01) as i32;
    }
    let Some(source) = MajorNationId::from_nation(buyer) else {
        return price;
    };
    let relation = nations.majors[&source].common.trade_policy_by_nation[seller].retail();
    if relation == 100 {
        return price;
    }
    if relation == 300 {
        return -1;
    }
    let inverse = 200 - relation;
    (f64::from(price) * f64::from(inverse) * 0.01) as i32
}

pub(super) fn settle_or_block_trade_offer(
    phase: &mut TradePhase,
    buyer: NationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) -> Option<PendingTradeOffer> {
    if let Some(major) = MajorNationId::from_nation(buyer) {
        if nations.majors[&major]
            .economy
            .is_still_buying(commodity.resource())
        {
            if is_human(major, nations) {
                return Some(PendingTradeOffer {
                    buyer,
                    seller,
                    amount,
                    price,
                    commodity,
                });
            }
            ai_reply_to_trade_offer(
                major, seller, amount, price, commodity, phase, rng, market, technology, diplomacy,
                nations,
            );
        } else {
            add_to_deal_book(
                major,
                DealBookEntryKind::Offer,
                seller,
                0,
                commodity,
                0,
                rng,
                nations,
            );
        }
        return None;
    }

    let minor = MinorNationId::new(buyer.get());
    if minor_still_buying(minor, commodity.resource(), nations) {
        set_deal_results(
            buyer, seller, amount, price, commodity, true, phase, rng, diplomacy, nations,
        );
    }
    None
}

pub(super) fn amount_unsold(nation: NationId, resource: ResourceKind, nations: &Nations) -> i16 {
    if let Some(major) = MajorNationId::from_nation(nation) {
        nations.majors[&major].economy.amount_unsold(resource)
    } else {
        let minor = MinorNationId::new(nation.get());
        nations
            .minors
            .get(&minor)
            .map(|state| {
                (state.trade.current_supply[resource] + state.trade.grant_deltas[resource]).max(0)
            })
            .unwrap_or(0)
    }
}

pub(super) fn minor_still_buying(
    minor: MinorNationId,
    resource: ResourceKind,
    nations: &Nations,
) -> bool {
    let Some(state) = nations.minors.get(&minor) else {
        return false;
    };
    let Some(commodity) = TradeCommodity::from_resource(resource) else {
        return true;
    };
    if !MANUFACTURED_COMMODITIES.contains(&commodity) {
        return true;
    }
    if state.trade.primary_manufactured_request == Some(commodity) {
        return state.trade.primary_request_fulfilled == 0;
    }
    if state.trade.secondary_manufactured_request == Some(commodity) {
        return state.trade.secondary_request_fulfilled == 0;
    }
    true
}

#[allow(clippy::too_many_arguments)]
pub(super) fn set_deal_results(
    buyer: NationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    shortfall: bool,
    phase: &mut TradePhase,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    if shortfall && let Some(major) = MajorNationId::from_nation(buyer) {
        nations.majors[&major]
            .economy
            .clear_trade_offer(commodity.resource());
    }
    if amount > 0 {
        purchase_for_nation(
            buyer,
            commodity.resource(),
            amount,
            price,
            phase,
            diplomacy,
            nations,
        );
        purchase_for_nation(
            seller,
            commodity.resource(),
            -amount,
            price,
            phase,
            diplomacy,
            nations,
        );
        if let Some(seller_major) = MajorNationId::from_nation(seller)
            && MajorNationId::from_nation(buyer).is_none()
        {
            nations.majors[&seller_major].economy.deliver_item(amount);
        }
        if diplomacy.mission_levels[buyer][seller] != DiplomaticMissionLevel::None {
            let standing = diplomacy.standings[buyer][seller];
            set_relationship(buyer, seller, standing + 1, diplomacy, nations);
        }
        if let Some(seller_major) = MajorNationId::from_nation(seller) {
            add_to_deal_book(
                seller_major,
                DealBookEntryKind::Accept,
                buyer,
                amount,
                commodity,
                i32::from(price),
                rng,
                nations,
            );
        }
        if let Some(buyer_major) = MajorNationId::from_nation(buyer) {
            add_to_deal_book(
                buyer_major,
                DealBookEntryKind::Offer,
                seller,
                amount,
                commodity,
                i32::from(price),
                rng,
                nations,
            );
        }
    } else if let Some(buyer_major) = MajorNationId::from_nation(buyer) {
        add_to_deal_book(
            buyer_major,
            DealBookEntryKind::Offer,
            seller,
            amount,
            commodity,
            i32::from(price),
            rng,
            nations,
        );
    }
}

pub(super) fn purchase_for_nation(
    nation: NationId,
    resource: ResourceKind,
    amount: i16,
    price: i16,
    phase: &TradePhase,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    if let Some(major) = MajorNationId::from_nation(nation) {
        if amount < 0
            && let Some(processed) = ProcessedTradeCommodity::from_resource(resource)
            && let Some(auto) = nations.majors[&major].auto.as_mut()
        {
            auto.trade.temporary_processed_stock[processed] += amount;
        }
        purchase_item(major, resource, amount, price, nations);
        return;
    }

    let minor = MinorNationId::new(nation.get());
    purchase_minor_item(minor, resource, amount, price, phase, diplomacy, nations);
}

pub(super) fn purchase_minor_item(
    minor: MinorNationId,
    resource: ResourceKind,
    amount: i16,
    price: i16,
    phase: &TradePhase,
    diplomacy: &DiplomacyState,
    nations: &mut Nations,
) {
    let Some(state) = nations.minors.get_mut(&minor) else {
        return;
    };
    if amount >= 1
        && let Some(commodity) = TradeCommodity::from_resource(resource)
        && MANUFACTURED_COMMODITIES.contains(&commodity)
    {
        if state.trade.primary_manufactured_request == Some(commodity) {
            state.trade.primary_request_fulfilled = amount;
        } else if state.trade.secondary_manufactured_request == Some(commodity) {
            state.trade.secondary_request_fulfilled = amount;
        }
        return;
    }

    if resource == ResourceKind::Food {
        state.trade.grant_deltas[ResourceKind::Food] += amount;
        return;
    }
    if !RAW_COMMODITIES
        .iter()
        .any(|commodity| commodity.resource() == resource)
    {
        return;
    }

    state.trade.grant_deltas[resource] += amount;
    let need_current = state.trade.current_supply[resource];
    for major in MajorNationId::all() {
        let link = phase.company_yield[minor][resource][major];
        if link == 0 {
            continue;
        }
        let standing = diplomacy.standings[minor.nation()][major.nation()];
        let neg_delta = -i32::from(amount);
        let int_factor = if i32::from(link) < neg_delta {
            i32::from(link)
        } else {
            neg_delta
        };
        let mut float_amount = f32::from(link) / f32::from(need_current);
        float_amount *= f32::from(standing);
        float_amount *= f32::from(price);
        float_amount *= f32::from(amount);
        float_amount *= GRANT_DELTA_SCALE;
        let integer_amount = (int_factor * i32::from(standing) * i32::from(price) / 255) as f32;
        let mut grant_amount = float_amount as i32;
        let integer_grant = integer_amount as i32;
        if integer_grant > grant_amount {
            grant_amount = integer_grant;
        }
        add_aid_allocation(major, minor, resource, grant_amount, nations);
    }
}

pub(super) fn add_to_deal_book(
    owner: MajorNationId,
    kind: DealBookEntryKind,
    counterparty: NationId,
    amount: i16,
    commodity: TradeCommodity,
    price: i32,
    rng: &mut RngState,
    nations: &mut Nations,
) {
    let entry = TradeDealBookEntry {
        kind,
        nation: counterparty,
        amount,
        unit_price: price,
    };

    insert_sorted(
        &mut nations.majors[&owner].economy.deal_book[commodity],
        entry,
        |a, b| compare_by_nation(a, b, rng),
    );
}

pub(super) fn end_trade_offers(market: &mut TradeMarketState, nations: &mut Nations) {
    for nation in MajorNationId::all() {
        if nation_is_eligible_for_optional_phase(nation.nation(), nations) {
            clear_trade_offers(nation, nations);
        }
    }
    for commodity in all_trade_commodities() {
        for nation in NationId::all() {
            let accumulated = market.rows[commodity].accumulated_offer_by_nation[nation];
            let maximum = &mut market.rows[commodity].maximum_offer_by_nation[nation];
            if accumulated > *maximum {
                *maximum = accumulated;
            }
        }
    }
}

pub(super) fn clear_trade_offers(nation: MajorNationId, nations: &mut Nations) {
    if !is_human(nation, nations) {
        end_ai_trade_phase(nation, nations);
        if let Some(auto) = nations.majors[&nation].auto.as_mut() {
            let pending = auto.trade.temporary_processed_stock;
            for processed in [
                ProcessedTradeCommodity::Food,
                ProcessedTradeCommodity::Fabric,
                ProcessedTradeCommodity::Lumber,
                ProcessedTradeCommodity::Paper,
                ProcessedTradeCommodity::Steel,
                ProcessedTradeCommodity::Fuel,
            ] {
                let amount = pending[processed];
                if amount > 0 {
                    let resource = processed.resource();
                    let current = city_stock(nation, resource, nations);
                    let next = if current >= amount {
                        current - amount
                    } else {
                        0
                    };
                    nations
                        .city_mut(nation)
                        .adjust_stock(resource, next - current);
                }
            }
            if let Some(auto) = nations.majors[&nation].auto.as_mut() {
                auto.trade.temporary_processed_stock = ProcessedTradeCommodityTable::default();
            }
        }
    }
    nations.majors[&nation].economy.item_potentials = ResourceTable::default();
}

pub(super) fn end_ai_trade_phase(nation: MajorNationId, nations: &mut Nations) {
    {
        let trade = foreign_trade_mut(nation, nations);
        if let Some(bid) = trade.interior_bid.as_mut() {
            bid.amount = 0;
        }
        trade.capability_flag_14 = 0;
        trade.interior_bid = None;
    }
    if available_merchant(nation, nations) == 0 {
        foreign_trade_mut(nation, nations).phase_counter += 1;
    }
    foreign_trade_mut(nation, nations).purchase_priority = TradeCommodityTable::default();
}
