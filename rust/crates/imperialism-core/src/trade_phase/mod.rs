//! Retail `TSimMgr::DoTrade` as a resumable trade-phase continuation.

pub(crate) mod advice;
pub(crate) mod ai_bids;
pub(crate) mod ai_replies;
pub(crate) mod bids;
pub(crate) mod deals;
pub(crate) mod prepare;

use crate::diplomacy_phase::{at_war, select_priority_nations_for_minor_relations};
use crate::market::all_trade_commodities;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::trade_phase::bids::{set_minors_trade_bids, tally_major_trade_bids};
use crate::trade_phase::deals::{
    amount_unsold, calculate_deal_order, end_trade_offers, set_deal_results,
    settle_or_block_trade_offer,
};
use crate::trade_phase::prepare::prepare_nations_for_trade;
use crate::*;
pub use advice::TradeAdvice;
use serde::{Deserialize, Serialize};

pub(super) const DEAL_CATEGORY_ORDER: [TradeCommodity; TradeCommodity::LENGTH] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
    TradeCommodity::Arms,
    TradeCommodity::Food,
    TradeCommodity::Fabric,
    TradeCommodity::Lumber,
    TradeCommodity::Paper,
    TradeCommodity::Steel,
    TradeCommodity::Fuel,
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];
pub(super) const GRANT_DELTA_SCALE: f32 = -1.0 / 255.0;
pub(super) const RELATION_SCALE: f64 = 1.0 / 255.0;
pub(super) const RELATION_RAND_SCALE: f64 = 32767.0;

pub(super) const RAW_COMMODITIES: [TradeCommodity; 7] = [
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];
pub(super) const MANUFACTURED_COMMODITIES: [TradeCommodity; 4] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
    TradeCommodity::Arms,
];
pub(super) const PROCESSED_NEED: [ResourceKind; 5] = [
    ResourceKind::Food,
    ResourceKind::Fabric,
    ResourceKind::Lumber,
    ResourceKind::Paper,
    ResourceKind::Steel,
];

/// One Offer Sheet interruption from `TGreatPower::ReplyToTradeOffer`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingTradeOffer {
    pub buyer: NationId,
    pub seller: NationId,
    pub amount: i16,
    pub price: i16,
    pub commodity: TradeCommodity,
}

/// Progress of `TTradeMgr::StartDeals` / `NextTradeDeal`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TradeProgress {
    Offer(PendingTradeOffer),
    Complete,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RankedDeal {
    pub buyer: NationId,
    pub seller: NationId,
    pub offer_amount: i16,
    pub standing: i16,
    pub price: i32,
}

impl RankedDeal {
    fn rank(self, commodity: TradeCommodity) -> (i32, i32) {
        let standing = i32::from(self.standing);
        let score = if MANUFACTURED_COMMODITIES.contains(&commodity) {
            (0xff - standing) * self.price
        } else {
            -self.price * standing
        };
        let tie = (i32::from(self.offer_amount) * i32::from(self.buyer.get())
            + self.price
            + i32::from(self.seller.get()) * standing
            + i32::from(commodity as u8))
            % 7;
        (score, tie)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub(super) struct TradePhase {
    /// Yield from each foreign company's improvements, retained until settlement.
    company_yield: MinorNationTable<ResourceTable<MajorNationTable<i16>>>,
    pub(super) deals: TradeCommodityTable<Vec<RankedDeal>>,
    pub(super) arms_basic_split: i16,
    pub(super) arms_advanced_split: i16,
    category_index: usize,
    entry_index: usize,
}

impl TradePhase {
    fn insert_deal(&mut self, commodity: TradeCommodity, deal: RankedDeal) {
        let deals = &mut self.deals[commodity];
        let rank = deal.rank(commodity);
        // Retail inserts a new deal before any existing deal with equal rank.
        let index = deals.partition_point(|other| other.rank(commodity) < rank);
        deals.insert(index, deal);
    }

    fn skip_empty_categories(&mut self) {
        while let Some(&category) = DEAL_CATEGORY_ORDER.get(self.category_index) {
            if self.entry_index < self.deals[category].len() {
                break;
            }
            self.category_index += 1;
            self.entry_index = 0;
        }
    }

    // An offer suspends execution with the cursor already past the displayed deal.
    fn next_deal(&mut self) -> Option<(TradeCommodity, RankedDeal)> {
        let &category = DEAL_CATEGORY_ORDER.get(self.category_index)?;
        let deal = self.deals[category][self.entry_index];
        self.entry_index += 1;
        self.skip_empty_categories();
        Some((category, deal))
    }
}

/// A trade continuation exists only while a buyer has an offer to answer.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TradeSession {
    phase: Box<TradePhase>,
    pending: PendingTradeOffer,
}

/// At the Offer Sheet, C++ reports the pending offer, cursor and first category's
/// ranked deals in the operation result. Its post-state save omits the session.
#[cfg(feature = "oracle")]
pub fn take_first_category_deals(continuation: &mut TurnContinuation) -> Vec<RankedDeal> {
    let TurnContinuation::Trade(session) = continuation else {
        panic!("expected an Offer Sheet interruption");
    };
    let deals = std::mem::take(&mut session.phase.deals[DEAL_CATEGORY_ORDER[0]]);
    *continuation = TurnContinuation::None;
    deals
}

/// Starts retail `TSimMgr::DoTrade` through `TTradeMgr::StartDeals`.
///
/// Human buyers still in the market return [`TradeProgress::Offer`] instead of
/// settling. The following civilian phase is not started.
pub fn begin_trade_phase(
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    rng: &mut RngState,
    market: &mut TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    military_units: &mut MilitaryUnitsMut,
    civilian_units: &mut CivilianUnits,
    pending: &mut PendingWorkState,
    continuation: &mut TurnContinuation,
) -> TradeProgress {
    select_priority_nations_for_minor_relations(
        turn,
        map,
        provinces,
        ocean,
        rng,
        diplomacy,
        nations,
        military_units,
        civilian_units,
        pending,
    );
    let mut phase = Box::<TradePhase>::default();
    initialize_deal_books(nations);
    reset_market_rows(market);
    prepare_nations_for_trade(
        &mut phase, turn, map, rng, market, technology, diplomacy, nations,
    );
    set_minors_trade_bids(&phase, turn, rng, market, nations);
    tally_major_trade_bids(turn, rng, market, diplomacy, nations, pending);
    market.recalculate_prices();
    calculate_deal_order(&mut phase, market, diplomacy, nations);
    phase.skip_empty_categories();
    continue_trade_deals(
        phase,
        rng,
        market,
        technology,
        diplomacy,
        nations,
        continuation,
    )
}

/// Applies the player's Offer Sheet answer and resumes `TTradeMgr::NextTradeDeal`.
///
/// `amount` is the purchased quantity (`0` rejects). `stop_buying` is the `nomo`
/// checkbox and becomes `SetDealResults` shortfall.
pub fn reply_to_trade_offer(
    amount: i16,
    stop_buying: bool,
    rng: &mut RngState,
    market: &mut TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    continuation: &mut TurnContinuation,
) -> TradeProgress {
    let TradeSession { mut phase, pending } = match std::mem::take(continuation) {
        TurnContinuation::Trade(session) => session,
        other => {
            *continuation = other;
            panic!("Offer Sheet reply requires an active trade session");
        }
    };
    set_deal_results(
        pending.buyer,
        pending.seller,
        amount,
        pending.price,
        pending.commodity,
        stop_buying,
        &mut phase,
        rng,
        diplomacy,
        nations,
    );
    continue_trade_deals(
        phase,
        rng,
        market,
        technology,
        diplomacy,
        nations,
        continuation,
    )
}

/// The offer desk shows every ranked bidder, including buyers still
/// waiting for their turn. Browsing does not consume the active offer.
pub(crate) fn active_trade_ranking(
    commodity: TradeCommodity,
    continuation: &TurnContinuation,
) -> Option<&[RankedDeal]> {
    match continuation {
        TurnContinuation::Trade(session) => Some(&session.phase.deals[commodity]),
        _ => None,
    }
}

pub fn pending_trade_offer(continuation: &TurnContinuation) -> Option<PendingTradeOffer> {
    match continuation {
        TurnContinuation::Trade(session) => Some(session.pending),
        _ => None,
    }
}

pub fn pending_trade_offer_cursor(continuation: &TurnContinuation) -> Option<(usize, usize)> {
    let TurnContinuation::Trade(session) = continuation else {
        return None;
    };
    let phase = &session.phase;
    // Retail reports a zero-based category and a one-based entry ordinal.
    (phase.category_index < DEAL_CATEGORY_ORDER.len())
        .then_some((phase.category_index, phase.entry_index + 1))
}

fn continue_trade_deals(
    mut phase: Box<TradePhase>,
    rng: &mut RngState,
    market: &mut TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
    continuation: &mut TurnContinuation,
) -> TradeProgress {
    while let Some((commodity, deal)) = phase.next_deal() {
        let mut transfer = amount_unsold(deal.seller, commodity.resource(), nations);
        if let Some(seller_major) = MajorNationId::from_nation(deal.seller)
            && MajorNationId::from_nation(deal.buyer).is_none()
        {
            transfer = transfer.min(available_merchant(seller_major, nations));
        }
        if transfer > 0
            && let Some(pending) = settle_or_block_trade_offer(
                &mut phase,
                deal.buyer,
                deal.seller,
                transfer,
                deal.price as i16,
                commodity,
                rng,
                market,
                technology,
                diplomacy,
                nations,
            )
        {
            *continuation = TurnContinuation::Trade(TradeSession { phase, pending });
            return TradeProgress::Offer(pending);
        }
    }
    end_trade_offers(market, nations);
    TradeProgress::Complete
}

fn initialize_deal_books(nations: &mut Nations) {
    for major in nations.majors.values_mut() {
        major.economy.deal_book = TradeCommodityTable::default();
    }
}

fn reset_market_rows(market: &mut TradeMarketState) {
    for commodity in all_trade_commodities() {
        let row = &mut market.rows[commodity];
        row.request_count = 0;
        row.offer_count = 0;
        row.amount_offered = 0;
        row.adjusted_offer_count = 0.0;
        row.current_offer_by_nation = NationTable::from_array([0; NATION_COUNT]);
        row.accumulated_offer_by_nation = NationTable::from_array([0; NATION_COUNT]);
    }
}

fn is_human(nation: MajorNationId, nations: &Nations) -> bool {
    nations.majors[&nation].economy.diplomacy_eligible
}

fn city_stock(nation: MajorNationId, resource: ResourceKind, nations: &Nations) -> i16 {
    nations.majors[&nation].city.stockpile[resource]
}

fn trade_offer_cap(nation: MajorNationId, nations: &Nations) -> i16 {
    nations.majors[&nation].economy.capacities.trade_offer
}

fn available_merchant(nation: MajorNationId, nations: &Nations) -> i16 {
    nations.majors[&nation]
        .economy
        .capacities
        .available_merchant
}

fn foreign_trade(nation: MajorNationId, nations: &Nations) -> &ForeignTradeState {
    &nations.majors[&nation].economy.foreign_trade
}

fn foreign_trade_mut(nation: MajorNationId, nations: &mut Nations) -> &mut ForeignTradeState {
    &mut nations.majors[&nation].economy.foreign_trade
}

fn set_trade_potential(
    nation: MajorNationId,
    resource: ResourceKind,
    value: i16,
    nations: &mut Nations,
) {
    nations.majors[&nation]
        .economy
        .set_item_potential(resource, value);
}

fn nation_present(nation: NationId, nations: &Nations) -> bool {
    nations.common(nation).is_some()
}

fn nations_at_war(
    source: NationId,
    target: NationId,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    nation_present(source, nations)
        && nation_present(target, nations)
        && at_war(source, target, diplomacy)
}

fn has_boycott(source: NationId, target: NationId, nations: &Nations) -> bool {
    let source_policy = nations
        .common(source)
        .map(|common| common.trade_policy_by_nation[target])
        .unwrap_or_default();
    let target_policy = nations
        .common(target)
        .map(|common| common.trade_policy_by_nation[source])
        .unwrap_or_default();
    source_policy == TradePolicyScore::BOYCOTT || target_policy == TradePolicyScore::BOYCOTT
}

fn has_any_war(nation: NationId, diplomacy: &DiplomacyState, nations: &Nations) -> bool {
    NationId::all().any(|target| nations_at_war(nation, target, diplomacy, nations))
}

fn has_oil(nation: MajorNationId, technology: &TechnologyState) -> bool {
    technology.researched(nation, Technology::OilDrilling)
}

fn horse_supplier(
    nation: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> Option<MajorNationId> {
    let eligible = MajorNationTable::from_fn(|candidate| {
        candidate != nation
            && nation_is_eligible_for_optional_phase(candidate.nation(), nations)
            && !at_war(candidate.nation(), nation.nation(), diplomacy)
    });
    let human = is_human(nation, nations);
    // The human fallback retries until it finds a supplier. A war or
    // elimination can leave no valid draw. Ministers always try up to 20.
    if human && !MajorNationId::all().any(|slot| eligible[slot]) {
        return None;
    }
    let mut draws = std::iter::repeat_with(|| {
        MajorNationId::new((rng.next_crt_rand() % MAJOR_NATION_COUNT as i32) as u8)
    });
    if human {
        draws.find(|&slot| eligible[slot])
    } else {
        draws.take(20).find(|&slot| eligible[slot])
    }
}

#[allow(clippy::too_many_arguments)]
fn accept_offer(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    available: i16,
    price: i16,
    commodity: TradeCommodity,
    shortfall_if_short: bool,
    phase: &mut TradePhase,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) -> i16 {
    let take = amount.min(available);
    set_deal_results(
        buyer.nation(),
        seller,
        take,
        price,
        commodity,
        shortfall_if_short && take < amount,
        phase,
        rng,
        diplomacy,
        nations,
    );
    take
}

fn enable_partner_split(
    buyer: MajorNationId,
    commodity: TradePartnerCommodity,
    split: i16,
    nations: &mut Nations,
) -> bool {
    let trade = foreign_trade_mut(buyer, nations);
    if !trade.trade_partner_enabled[commodity] {
        return false;
    }
    trade.capability_flag_16 = split;
    trade.trade_partner_enabled[commodity] = false;
    true
}

#[allow(clippy::too_many_arguments)]
fn accept_from_capability_flag(
    buyer: MajorNationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: TradeCommodity,
    shortfall_if_short: bool,
    phase: &mut TradePhase,
    rng: &mut RngState,
    diplomacy: &mut DiplomacyState,
    nations: &mut Nations,
) {
    let available = foreign_trade(buyer, nations).capability_flag_16;
    if available >= amount {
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
        foreign_trade_mut(buyer, nations).capability_flag_16 -= amount;
    } else {
        set_deal_results(
            buyer.nation(),
            seller,
            available,
            price,
            commodity,
            shortfall_if_short,
            phase,
            rng,
            diplomacy,
            nations,
        );
        foreign_trade_mut(buyer, nations).capability_flag_16 = 0;
    }
}

pub(super) fn trade_commodity(resource: ResourceKind) -> TradeCommodity {
    TradeCommodity::from_resource(resource).expect("market commodity")
}

pub(super) fn preferred_nation(status: CountryStatus, own: NationId) -> NationId {
    match status {
        CountryStatus::ColonyOf(nation) | CountryStatus::ProtectorateOf(nation) => nation,
        CountryStatus::Independent => own,
    }
}

pub(super) fn offer_base(turn: i32, steps: &[(i32, f64)]) -> f64 {
    let bucket = (turn + (turn >> 31 & 3)) >> 2;
    for &(threshold, value) in steps {
        if bucket < threshold {
            return value;
        }
    }
    1.01
}

pub(super) fn major_offer_base(turn: i32) -> f64 {
    offer_base(
        turn,
        &[
            (0x0b, 1.1),
            (0x15, 1.08),
            (0x1f, 1.06),
            (0x29, 1.04),
            (0x33, 1.03),
            (0x3d, 1.02),
        ],
    )
}

pub(super) fn minor_offer_base(turn: i32) -> f64 {
    offer_base(
        turn,
        &[
            (0x0b, 1.1),
            (0x15, 1.09),
            (0x1f, 1.08),
            (0x29, 1.07),
            (0x33, 1.06),
            (0x3d, 1.05),
            (0x47, 1.04),
            (0x51, 1.03),
            (0x5b, 1.02),
        ],
    )
}

pub(super) fn trade_power(base: f64, exponent: i16) -> f64 {
    let mut result = 1.0;
    for _ in 0..exponent.max(0) {
        result *= base;
    }
    result
}

pub(super) fn offer_factor(base: f64, amount: i16) -> f64 {
    if amount == 1 {
        1.0
    } else {
        let exponent = if amount < 0x19 { amount - 1 } else { 0x17 };
        trade_power(base, exponent)
    }
}

pub(super) fn subsidy_from_stock(stock: i16) -> i16 {
    if stock == 0 {
        0
    } else {
        (i32::from(stock) / 2).min(5) as i16
    }
}

pub(super) fn trades_first(proposal: TradeCommodity, category: TradeCommodity) -> TradeCommodity {
    for &commodity in &DEAL_CATEGORY_ORDER {
        if commodity == proposal {
            return proposal;
        }
        if commodity == category {
            return category;
        }
    }
    proposal
}

pub(super) fn insert_sorted<T>(list: &mut Vec<T>, item: T, mut cmp: impl FnMut(&T, &T) -> i16) {
    if let Some(index) = list.iter().position(|existing| cmp(&item, existing) != 1) {
        list.insert(index, item);
    } else {
        list.push(item);
    }
}

pub(super) fn compare_by_nation(
    a: &TradeDealBookEntry,
    b: &TradeDealBookEntry,
    rng: &mut RngState,
) -> i16 {
    compare_relationship(i16::from(a.nation.get()), i16::from(b.nation.get()), rng)
}

pub(super) fn compare_relationship(a_key: i16, b_key: i16, rng: &mut RngState) -> i16 {
    if b_key < a_key {
        1
    } else if a_key < b_key {
        -1
    } else if rng.next_crt_rand() % 2 != 0 {
        1
    } else {
        -1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::deal_book::deal_book_category;
    use crate::territory::set_country_status;
    use crate::test_support::game_state;
    use crate::trade_phase::ai_bids::do_usual_subsidy_rule;
    use crate::trade_phase::ai_replies::ai_reply_to_trade_offer;
    use crate::trade_phase::bids::assign_fallback_trade_offers;
    use crate::turn_tail::do_elimination_phase;
    use bevy_ecs::prelude::{Res, ResMut};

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
            major.economy.capacities.trade_offer = 5;
            major.city.stockpile[ResourceKind::Oil] = 8;
            major.city.stockpile[ResourceKind::Horses] = 6;
            state.market.rows[TradeCommodity::Oil].price = 225;
            state.market.rows[TradeCommodity::Horses].price = 225;
            // Draw six is 24 and draw seven is 78 after taking the remainder.
            state.rng.seed_crt(1);
            do_usual_subsidy_rule(
                seller,
                &mut state.rng,
                &state.market,
                &state.technology,
                &mut state.nations,
            );
            let offers = &state.nations.major(seller).economy.item_potentials;
            assert_eq!(offers[ResourceKind::Oil], if researched { 4 } else { 0 });
            assert_eq!(offers[ResourceKind::Horses], if researched { 0 } else { 3 });
            assert_eq!(
                state.rng.next_crt_rand(),
                if researched { 29358 } else { 11478 }
            );
        }
    }

    #[test]
    fn bill_applies_the_timber_minimum_only_to_the_first_offer() {
        let mut state = game_state();
        let buyer = MajorNationId::new(1);
        let mut phase = TradePhase::default();
        state.market.rows[TradeCommodity::Coal].price = 105;
        state.market.rows[TradeCommodity::Iron].price = 105;
        let economy = &mut state.nations.major_mut(buyer).economy;
        economy.foreign_minister_personality = ForeignMinisterPersonality::Bill;
        economy.capacities.available_merchant = 2;
        for (seller, amount) in [(17, 1), (19, 11)] {
            ai_reply_to_trade_offer(
                buyer,
                NationId::new(seller),
                amount,
                101,
                TradeCommodity::Timber,
                &mut phase,
                &mut state.rng,
                &state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
            );
            let economy = &state.nations.major(buyer).economy;
            assert_eq!(economy.purchased_items_by_resource[ResourceKind::Timber], 1);
            assert_eq!(economy.capacities.available_merchant, 1);
            assert_eq!(economy.foreign_trade.capability_flag_16, 0);
        }
    }

    #[test]
    fn arms_only_consumes_partner_flags_for_shared_quotas() {
        let buyer = MajorNationId::new(1);
        for advanced in [false, true] {
            let mut state = game_state();
            let mut phase = TradePhase::default();
            if advanced {
                state.technology.research_status_by_nation[buyer][Technology::OilDrilling] =
                    TechnologyResearchStatus::Researched;
            }
            let economy = &mut state.nations.major_mut(buyer).economy;
            economy.foreign_minister_personality = ForeignMinisterPersonality::Arms;
            economy.capacities.available_merchant = 12;
            for commodity in [
                TradeCommodity::Cotton,
                TradeCommodity::Iron,
                TradeCommodity::Steel,
            ] {
                ai_reply_to_trade_offer(
                    buyer,
                    NationId::new(17),
                    1,
                    101,
                    commodity,
                    &mut phase,
                    &mut state.rng,
                    &state.market,
                    &state.technology,
                    &mut state.diplomacy,
                    &mut state.nations,
                );
            }
            let enabled = &foreign_trade(buyer, &state.nations).trade_partner_enabled;
            assert_eq!(enabled[TradePartnerCommodity::Cotton], advanced);
            assert_eq!(enabled[TradePartnerCommodity::Iron], !advanced);
            assert_eq!(
                (phase.arms_basic_split, phase.arms_advanced_split),
                if advanced { (0, 1) } else { (1, 0) }
            );
        }
    }

    #[test]
    fn deal_order_breaks_exact_ties_newest_first_and_skips_empty_categories() {
        let mut phase = TradePhase::default();
        let deal = RankedDeal {
            buyer: NationId::new(0),
            seller: NationId::new(1),
            offer_amount: 1,
            standing: 100,
            price: 30,
        };
        // Same standing, price and tie-breaker, even though the seller changed.
        let tied = RankedDeal {
            seller: NationId::new(8),
            ..deal
        };
        let cheaper = RankedDeal { price: 20, ..deal };
        for commodity in [TradeCommodity::Furniture, TradeCommodity::Cotton] {
            for entry in [deal, tied, cheaper] {
                phase.insert_deal(commodity, entry);
            }
        }
        phase.skip_empty_categories();
        let ordered = std::iter::from_fn(|| phase.next_deal()).collect::<Vec<_>>();
        assert_eq!(
            ordered,
            [
                (TradeCommodity::Furniture, cheaper),
                (TradeCommodity::Furniture, tied),
                (TradeCommodity::Furniture, deal),
                (TradeCommodity::Cotton, tied),
                (TradeCommodity::Cotton, deal),
                (TradeCommodity::Cotton, cheaper),
            ]
        );
    }

    fn seed_merchant_capacity(city: &mut CityState) {
        city.ship_order_count_by_type[ShipType::Trader] = 2;
        city.ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
        city.ship_order_count_by_type[ShipType::Freighter] = 1;
    }

    fn human_clothing_offer_state() -> GameSnapshot {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        for nation in MajorNationId::all() {
            seed_merchant_capacity(&mut state.nations.majors[&nation].city);
            state.nations.majors[&nation].city.stockpile[ResourceKind::Clothing] = 10;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Timber] = 12;
            state.nations.majors[&nation].common.treasury = 20_000;
        }
        state.nations.majors[&buyer]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        state.nations.majors[&buyer]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
        state.nations.majors[&seller]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
        state
    }

    #[test]
    fn protectorates_skip_trade_but_a_colony_can_still_make_an_offer() {
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        let mut state = human_clothing_offer_state();
        set_country_status(
            seller.nation(),
            CountryStatus::ProtectorateOf(buyer.nation()),
            &mut state.nations,
        );
        let mut colony = state.clone();
        set_country_status(
            seller.nation(),
            CountryStatus::ColonyOf(buyer.nation()),
            &mut colony.nations,
        );
        assert_eq!(state.nations.independent_major_count(), 6);
        assert_eq!(colony.nations.independent_major_count(), 6);
        assert_eq!(
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut military_units: MilitaryUnitsMut,
                 mut civilian_units: ResMut<CivilianUnits>,
                 mut pending: ResMut<PendingWorkState>,
                 mut continuation: ResMut<TurnContinuation>| begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation
                )
            ),
            TradeProgress::Complete
        );
        let TradeProgress::Offer(offer) = colony.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("colony should offer clothing");
        };
        assert_eq!(offer.seller, seller.nation());
    }

    #[test]
    fn horse_demand_after_elimination_respects_the_two_retry_rules() {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let rival = MajorNationId::new(1);
        for id in MajorNationId::all().skip(2) {
            state.nations.remove_major(id);
        }
        state.diplomacy.relationships[rival.nation()][buyer.nation()] = DiplomaticRelationship::War;
        let mut expected = state.rng;
        state.nations.major_mut(buyer).economy.item_potentials[ResourceKind::Horses] = -1;
        assign_fallback_trade_offers(
            buyer,
            &mut state.rng,
            &state.diplomacy,
            &mut state.nations,
            &mut state.pending,
        );
        assert_eq!(state.rng, expected);
        assert!(state.pending.newspaper_events.is_empty());

        state.nations.major_mut(buyer).economy.diplomacy_eligible = false;
        assert_eq!(
            horse_supplier(buyer, &mut state.rng, &state.diplomacy, &state.nations),
            None
        );
        for _ in 0..20 {
            expected.next_crt_rand();
        }
        assert_eq!(state.rng, expected);

        state.diplomacy.relationships[rival.nation()][buyer.nation()] =
            DiplomaticRelationship::Peace;
        state.nations.major_mut(buyer).economy.diplomacy_eligible = true;
        while expected.next_crt_rand() % 7 != i32::from(rival.get()) {}
        assert_eq!(
            horse_supplier(buyer, &mut state.rng, &state.diplomacy, &state.nations),
            Some(rival)
        );
        assert_eq!(state.rng, expected);
    }

    #[test]
    fn begin_trade_phase_interrupts_for_a_human_buyer() {
        let mut state = human_clothing_offer_state();
        let progress = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        );
        let TradeProgress::Offer(offer) = progress else {
            panic!("human buyer must be interrupted by the Offer Sheet, got {progress:?}");
        };
        assert_eq!(offer.buyer, NationId::new(0));
        assert_eq!(offer.seller, NationId::new(1));
        assert_eq!(offer.commodity, TradeCommodity::Clothing);
        assert!(offer.amount > 0);
        assert_eq!(pending_trade_offer(&state.continuation), Some(offer));
        assert_eq!(
            state.nations.majors[&MajorNationId::new(0)]
                .economy
                .purchased_items_by_resource[ResourceKind::Clothing],
            0
        );
    }

    #[test]
    fn pending_offer_book_preserves_ranked_bidders_and_the_trade_cursor() {
        let mut state = human_clothing_offer_state();
        let TradeProgress::Offer(offer) = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("expected an offer");
        };
        let TurnContinuation::Trade(session) = &mut state.continuation else {
            unreachable!()
        };
        let deals = &mut session.phase.deals[offer.commodity];
        let first = deals[0];
        deals.insert(
            0,
            RankedDeal {
                buyer: NationId::new(4),
                ..first
            },
        );
        deals.insert(
            1,
            RankedDeal {
                seller: NationId::new(3),
                ..first
            },
        );
        let previous = state.clone();
        let category = deal_book_category(
            MajorNationId::new(0),
            offer.commodity,
            &state.market,
            &state.nations,
            &state.continuation,
        );
        let row = category
            .offers
            .iter()
            .find(|row| row.nation == offer.seller)
            .unwrap();
        assert_eq!(&row.bidder_nations[..2], &[NationId::new(4), offer.buyer]);
        assert_eq!(state, previous);
    }

    #[test]
    #[cfg(feature = "oracle")]
    fn offer_sheet_projection_retains_ranked_deals_and_only_removes_the_session() {
        let mut state = human_clothing_offer_state();
        assert!(matches!(
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut military_units: MilitaryUnitsMut,
                 mut civilian_units: ResMut<CivilianUnits>,
                 mut pending: ResMut<PendingWorkState>,
                 mut continuation: ResMut<TurnContinuation>| begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation
                )
            ),
            TradeProgress::Offer(_)
        ));
        let mut expected = state.clone();
        let TurnContinuation::Trade(session) = std::mem::take(&mut expected.continuation) else {
            panic!("expected a trade session");
        };
        let deals = take_first_category_deals(&mut state.continuation);
        assert!(!deals.is_empty());
        assert_eq!(deals, session.phase.deals[TradeCommodity::Clothing]);
        assert_eq!(state, expected);
    }

    #[test]
    fn trade_skips_eliminated_nations_during_setup_and_settlement() {
        let mut state = human_clothing_offer_state();
        state.nations.remove_major(MajorNationId::new(6));
        let TradeProgress::Offer(offer) = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("expected clothing offer");
        };
        assert_eq!(
            reply_to_trade_offer(
                offer.amount,
                false,
                &mut state.rng,
                &mut state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
                &mut state.continuation
            ),
            TradeProgress::Complete
        );
    }

    #[test]
    fn eliminated_investor_still_contributes_supply_but_receives_no_trade_payments() {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let investor = MajorNationId::new(1);
        let eliminated = MajorNationId::new(4);
        for id in [buyer, investor] {
            state.nations.append_owned_region_during_construction(
                id.nation(),
                ProvinceId::new(u16::from(id.get())),
            );
        }
        let minor = MinorNationId::new(7);
        state.nations.minors.insert(
            minor,
            MinorNation {
                common: NationCommonState::from_parts(
                    String::new(),
                    CountryStatus::Independent,
                    vec![ProvinceId::new(7)],
                    0,
                    None,
                    NationTable::default(),
                ),
                consortium_members: [minor; 4],
                trade: MinorTradeState::default(),
            },
        );
        for (index, company) in [(2, eliminated), (3, investor)] {
            let tile = &mut state.map.tiles[index];
            tile.owner_nation = Some(TileOwnerTag::from_nation(minor.nation()));
            tile.secondary_owner_nation = Some(company);
            tile.edge_resources = [Some(ResourceKind::Gold), Some(ResourceKind::Coal)];
            tile.development.extractive = DevelopmentLevel::new(2);
        }
        state.diplomacy.standings[minor.nation()][investor.nation()] = 255;
        let player = state.nations.major_mut(buyer);
        seed_merchant_capacity(&mut player.city);
        player.economy.remembered_trade_offers_by_resource[ResourceKind::Coal] = -1;

        assert_eq!(
            state.run(do_elimination_phase),
            EliminationOutcome::Continue
        );
        assert!(!state.nations.major_is_present(eliminated));
        let TradeProgress::Offer(offer) = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("expected the minor's coal offer");
        };
        assert_eq!(offer.commodity, TradeCommodity::Coal);
        assert_eq!(offer.amount, 8);
        assert_eq!(
            state.nations.minors[&minor].trade.current_supply[ResourceKind::Gold],
            4
        );
        assert_eq!(
            reply_to_trade_offer(
                offer.amount,
                false,
                &mut state.rng,
                &mut state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
                &mut state.continuation
            ),
            TradeProgress::Complete
        );
        let payments = &state
            .nations
            .major(investor)
            .economy
            .aid_allocation_by_minor_nation[minor];
        assert_eq!(payments[ResourceKind::Gold], 400);
        assert_eq!(payments[ResourceKind::Coal], 4 * i32::from(offer.price));
        assert_eq!(
            state.nations.minors[&minor].trade.grant_deltas[ResourceKind::Coal],
            -8
        );
    }

    #[test]
    fn rejecting_a_human_offer_resumes_and_can_complete() {
        let mut state = human_clothing_offer_state();
        let TradeProgress::Offer(_) = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("expected a pending human offer");
        };
        assert_eq!(
            reply_to_trade_offer(
                0,
                false,
                &mut state.rng,
                &mut state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
                &mut state.continuation
            ),
            TradeProgress::Complete
        );
        assert_eq!(pending_trade_offer(&state.continuation), None);
        assert!(!matches!(
            state.continuation,
            crate::turn_flow::TurnContinuation::Trade(_)
        ));
        assert_eq!(
            state.nations.majors[&MajorNationId::new(0)]
                .economy
                .purchased_items_by_resource[ResourceKind::Clothing],
            0
        );
    }

    #[test]
    fn accepting_the_posed_amount_settles_then_completes() {
        let mut state = human_clothing_offer_state();
        let TradeProgress::Offer(offer) = state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                begin_trade_phase(
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                    &mut continuation,
                )
            },
        ) else {
            panic!("expected a pending human offer");
        };
        assert_eq!(
            reply_to_trade_offer(
                offer.amount,
                false,
                &mut state.rng,
                &mut state.market,
                &state.technology,
                &mut state.diplomacy,
                &mut state.nations,
                &mut state.continuation
            ),
            TradeProgress::Complete
        );
        assert_eq!(pending_trade_offer(&state.continuation), None);
        assert_eq!(
            state.nations.majors[&MajorNationId::new(0)]
                .economy
                .purchased_items_by_resource[ResourceKind::Clothing],
            offer.amount
        );
    }
}
