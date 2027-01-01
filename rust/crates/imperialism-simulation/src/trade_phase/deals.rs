//! Prices and priorities are fixed at market close. Available goods, freight
//! and willingness to buy are live until each offer is resolved.
use super::*;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::military_phase::eligible_great_power;
use crate::trade::add_aid_allocation;

const GRANT_DELTA_SCALE: f32 = -1.0 / 255.0;

#[derive(Clone, Copy)]
struct Participant<'a> {
    id: NationId,
    preferred: NationId,
    policies: &'a TradePolicies,
}

impl Participant<'_> {
    fn price_for(self, buyer: Self, row: &TradeMarketRow) -> i32 {
        if self.preferred == buyer.id {
            return row.price.min(row.base_price);
        }
        if buyer.preferred == self.id {
            return row.price.max(row.base_price);
        }
        if MajorNationId::from_nation(self.id).is_some() {
            let percent = self.policies.0[buyer.id].retail();
            (f64::from(row.price * percent) * 0.01) as i32
        } else {
            let percent = 200 - buyer.policies.0[self.id].retail();
            (f64::from(row.price) * f64::from(percent) * 0.01) as i32
        }
    }
}

/// Gather the participants once. Only cross active sellers with actual bids.
/// A positive cell counts toward the historical maximum even with no buyer.
pub(super) fn rank_market(
    mut phase: ResMut<TradePhase>,
    mut market: ResMut<TradeMarket>,
    diplomacy: Res<DiplomacyState>,
    participants: Query<(&NationId, &CountryStatus, &TradePolicies)>,
) {
    let mut slots = NationTable::default();
    for (&id, &status, policies) in &participants {
        slots[id] = Some(Participant {
            id,
            preferred: match status {
                CountryStatus::ColonyOf(master) | CountryStatus::ProtectorateOf(master) => master,
                CountryStatus::Independent => id,
            },
            policies,
        });
    }
    for (commodity, row) in &mut market.rows {
        let mut buyers = [None; NATION_COUNT];
        let mut count = 0;
        for buyer in NationId::all().filter_map(|id| slots[id]) {
            if row.current_offer_by_nation[buyer.id] < 0
                && (commodity >= TradeCommodity::Clothing
                    || MajorNationId::from_nation(buyer.id).is_some())
            {
                buyers[count] = Some(buyer);
                count += 1;
            }
        }
        for seller in NationId::all().filter_map(|id| slots[id]) {
            let cell = row.current_offer_by_nation[seller.id];
            if cell <= 0
                || (commodity > TradeCommodity::Food
                    && MajorNationId::from_nation(seller.id).is_none())
            {
                continue;
            }
            row.accumulated_offer_by_nation[seller.id] += cell;
            for &buyer in buyers[..count].iter().flatten() {
                if buyer.policies.0[seller.id] == TradePolicyScore::BOYCOTT
                    || seller.policies.0[buyer.id] == TradePolicyScore::BOYCOTT
                    || at_war(buyer.id, seller.id, &diplomacy)
                {
                    continue;
                }
                phase.deals[commodity].push(RankedDeal {
                    buyer: buyer.id,
                    seller: seller.id,
                    offer_amount: cell,
                    standing: diplomacy.standings[buyer.id][seller.id],
                    price: seller.price_for(buyer, row),
                });
            }
        }
    }
    phase.rank_deals();
}

pub(super) fn evaluate_offer(
    mut step: ResMut<TradeStep>,
    mut phase: ResMut<TradePhase>,
    nations: Res<NationEntities>,
    powers: Query<(&TradeLedger, &NationCapacities, &DiplomacyEligible)>,
    minors: Query<&MinorTradeState>,
) {
    if !matches!(*step, TradeStep::Next) {
        return;
    }
    while let Some((commodity, deal)) = phase.next_deal() {
        let RankedDeal {
            seller,
            buyer,
            price,
            ..
        } = deal;
        let resource = commodity.resource();
        let minor_buyer = MajorNationId::from_nation(buyer).is_none();
        let mut offer = LiveOffer::new(
            PendingTradeOffer {
                buyer,
                seller,
                price: price as i16,
                commodity,
                amount: 0,
            },
            &nations,
        );
        let amount = if let Ok((ledger, freight, _)) = powers.get(offer.seller) {
            let unsold = ledger.amount_unsold(resource);
            if minor_buyer {
                unsold.min(freight.available_merchant)
            } else {
                unsold
            }
        } else {
            let state = minors.get(offer.seller).unwrap();
            state.current_supply[resource] + state.grant_deltas[resource]
        };
        if amount <= 0 {
            continue;
        }
        offer.terms.amount = amount;
        *step = if minor_buyer {
            let state = minors.get(offer.buyer).unwrap();
            if !still_requesting(state, commodity) {
                continue;
            }
            TradeStep::Decided(
                offer,
                TradeDecision {
                    amount,
                    shortfall: true,
                },
            )
        } else {
            let (ledger, freight, player) = powers.get(offer.buyer).unwrap();
            if !ledger.is_still_buying(resource, freight) {
                // Out of the market: book a zero-price offer. An explicit
                // rejection instead keeps the actual price.
                offer.terms.price = 0;
                TradeStep::Decided(
                    offer,
                    TradeDecision {
                        amount: 0,
                        shortfall: false,
                    },
                )
            } else if player.0 {
                TradeStep::Waiting(offer.terms)
            } else {
                TradeStep::Offered(offer)
            }
        };
        return;
    }
    *step = TradeStep::Exhausted;
}

fn still_requesting(state: &MinorTradeState, commodity: TradeCommodity) -> bool {
    if state.primary_manufactured_request == Some(commodity) {
        state.primary_request_fulfilled == 0
    } else if state.secondary_manufactured_request == Some(commodity) {
        state.secondary_request_fulfilled == 0
    } else {
        true
    }
}

pub(super) fn decide_offer(
    mut step: ResMut<TradeStep>,
    mut phase: ResMut<TradePhase>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    mut buyers: Query<(&Ministers, &mut ForeignTradeState, &NationCapacities)>,
) {
    let TradeStep::Offered(offer) = *step else {
        return;
    };
    let buyer =
        MajorNationId::from_nation(offer.terms.buyer).expect("only great powers have ministers");
    let (ministers, mut trade, freight) = buyers.get_mut(offer.buyer).unwrap();
    let decision = ai_replies::decide_purchase(
        offer.terms,
        ministers.foreign_minister_personality,
        &mut trade,
        freight,
        &market,
        technology.researched(buyer, Technology::OilDrilling),
        &mut phase,
    );
    *step = match decision {
        Some(decision) => TradeStep::Decided(offer, decision),
        None => TradeStep::Next,
    };
}

/// TTradeMgr::SetDealResults withdraws a short bid even on a refusal.
/// Post the buyer first, then the seller, including freight for a minor.
pub(super) fn settle_purchase(
    step: Res<TradeStep>,
    mut powers: Query<(TradeAccounts, Option<&mut AutoGreatPowerState>)>,
    mut minors: Query<&mut MinorTradeState>,
) {
    let TradeStep::Decided(offer, TradeDecision { amount, shortfall }) = *step else {
        return;
    };
    let PendingTradeOffer {
        commodity, price, ..
    } = offer.terms;
    let resource = commodity.resource();
    if let Ok((mut accounts, _)) = powers.get_mut(offer.buyer) {
        if shortfall {
            accounts.ledger.clear_trade_offer(resource);
        }
        if amount > 0 {
            accounts.purchase(resource, amount, price);
        }
    } else if amount > 0 {
        let mut state = minors.get_mut(offer.buyer).unwrap();
        if state.primary_manufactured_request == Some(commodity) {
            state.primary_request_fulfilled = amount;
        } else if state.secondary_manufactured_request == Some(commodity) {
            state.secondary_request_fulfilled = amount;
        }
    }
    if amount <= 0 {
        return;
    }
    if let Ok((mut accounts, auto)) = powers.get_mut(offer.seller) {
        if let Some(processed) = ProcessedTradeCommodity::from_resource(resource)
            && let Some(mut auto) = auto
        {
            auto.trade.temporary_processed_stock[processed] -= amount;
        }
        accounts.purchase(resource, -amount, price);
        if MajorNationId::from_nation(offer.terms.buyer).is_none() {
            accounts.capacities.deliver_item(amount);
        }
    } else {
        minors.get_mut(offer.seller).unwrap().grant_deltas[resource] -= amount;
    }
}

/// The company's link and the original supply include eliminated investors.
/// Only surviving owners collect income, before the sale changes standings.
pub(super) fn distribute_proceeds(
    step: Res<TradeStep>,
    phase: Res<TradePhase>,
    diplomacy: Res<DiplomacyState>,
    minors: Query<&MinorTradeState>,
    mut investors: Query<(&NationId, &mut Treasury, &mut AidAllocation)>,
) {
    let TradeStep::Decided(offer, TradeDecision { amount, .. }) = *step else {
        return;
    };
    let PendingTradeOffer {
        seller,
        commodity,
        price,
        ..
    } = offer.terms;
    if amount <= 0 || !RAW_COMMODITIES.contains(&commodity) {
        return;
    }
    let Ok(supply) = minors.get(offer.seller) else {
        return;
    };
    let minor = MinorNationId::new(seller.get());
    let resource = commodity.resource();
    for (&id, mut treasury, mut aid) in &mut investors {
        let major = MajorNationId::from_nation(id).expect("only great powers collect aid");
        let link = phase.company_yield[minor][resource][major];
        if link == 0 {
            continue;
        }
        let standing = diplomacy.standings[seller][id];
        let mut share = f32::from(link) / f32::from(supply.current_supply[resource]);
        share *= f32::from(standing);
        share *= f32::from(price);
        share *= f32::from(-amount);
        share *= GRANT_DELTA_SCALE;
        let minimum =
            (i32::from(link.min(amount)) * i32::from(standing) * i32::from(price) / 255) as f32;
        let grant = (share as i32).max(minimum as i32);
        add_aid_allocation(minor, resource, grant, &mut treasury, &mut aid);
    }
}

pub(super) fn record_deal(
    mut step: ResMut<TradeStep>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    mut books: Query<&mut DealBook>,
) {
    let TradeStep::Decided(offer, TradeDecision { amount, .. }) = *step else {
        return;
    };
    let PendingTradeOffer {
        buyer,
        seller,
        commodity,
        price,
        ..
    } = offer.terms;
    let mut record = |owner, kind, nation| {
        if let Ok(mut book) = books.get_mut(owner) {
            let entry = TradeDealBookEntry {
                kind,
                nation,
                amount,
                unit_price: i32::from(price),
            };
            let entries = &mut book.0[commodity];
            // Equal counterparty keys consume a draw in comparison order.
            let index = entries
                .iter()
                .position(|other| {
                    compare_relationship(
                        i16::from(nation.get()),
                        i16::from(other.nation.get()),
                        &mut rng,
                    ) != 1
                })
                .unwrap_or(entries.len());
            entries.insert(index, entry);
        }
    };
    if amount > 0 {
        if diplomacy.mission_levels[buyer][seller] != DiplomaticMissionLevel::None {
            let standing = diplomacy.standings[buyer][seller];
            set_relationship(
                buyer,
                seller,
                standing + 1,
                &mut diplomacy,
                &nations,
                &statuses,
            );
        }
        record(offer.seller, DealBookEntryKind::Accept, buyer);
    }
    record(offer.buyer, DealBookEntryKind::Offer, seller);
    *step = TradeStep::Next;
}

pub(super) fn clear_trade_offers(mut powers: Query<(&CountryStatus, &mut TradeLedger)>) {
    for (status, mut ledger) in &mut powers {
        if eligible_great_power(status) {
            ledger.item_potentials = ResourceTable::default();
        }
    }
}

pub(super) fn close_minister_bids(
    mut powers: Query<(
        &CountryStatus,
        &DiplomacyEligible,
        &NationCapacities,
        &mut ForeignTradeState,
    )>,
) {
    for (status, player, freight, mut trade) in &mut powers {
        if player.0 || !eligible_great_power(status) {
            continue;
        }
        trade.interior_bid = None;
        trade.capability_flag_14 = 0;
        if freight.available_merchant == 0 {
            trade.phase_counter += 1;
        }
        trade.purchase_priority = TradeCommodityTable::default();
    }
}

pub(super) fn return_temporary_stock(
    mut powers: Query<(
        &CountryStatus,
        &DiplomacyEligible,
        &mut AutoGreatPowerState,
        &mut Stockpile,
    )>,
) {
    for (status, player, mut auto, mut stock) in &mut powers {
        if player.0 || !eligible_great_power(status) {
            continue;
        }
        for (processed, amount) in &mut auto.trade.temporary_processed_stock {
            if *amount > 0 {
                let resource = processed.resource();
                stock[resource] = stock[resource].saturating_sub(*amount).max(0);
            }
            *amount = 0;
        }
    }
}

pub(super) fn update_offer_history(mut market: ResMut<TradeMarket>) {
    for row in market.rows.values_mut() {
        for nation in NationId::all() {
            row.maximum_offer_by_nation[nation] =
                row.maximum_offer_by_nation[nation].max(row.accumulated_offer_by_nation[nation]);
        }
    }
}
