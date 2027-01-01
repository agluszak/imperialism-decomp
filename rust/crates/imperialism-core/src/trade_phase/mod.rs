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
use bevy_ecs::prelude::{Query, Res, ResMut, World};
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
pub fn begin_trade_phase(world: &mut World) -> TradeProgress {
    select_priority_nations_for_minor_relations(world);
    let mut phase = Box::<TradePhase>::default();
    world.access(
        |mut market: ResMut<TradeMarketState>, mut deal_books: Query<&mut DealBook>| {
            initialize_deal_books(&mut deal_books);
            reset_market_rows(&mut market);
        },
    );
    prepare_nations_for_trade(&mut phase, world);
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         mut market: ResMut<TradeMarketState>,
         diplomacy: Res<DiplomacyState>,
         mut pending: ResMut<PendingWorkState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         trade_policies: Query<&TradePolicies>,
         eligible: Query<&DiplomacyEligible>,
         foreign_trade: Query<&ForeignTradeState>,
         capacities: Query<&NationCapacities>,
         mut ledgers: Query<&mut TradeLedger>,
         mut autos: Query<&mut AutoGreatPowerState>,
         mut minor_trade: Query<&mut MinorTradeState>,
         mut stockpiles: Query<&mut Stockpile>| {
            set_minors_trade_bids(
                &phase,
                &turn,
                &mut rng,
                &mut market,
                &nations,
                &statuses,
                &mut minor_trade,
            );
            tally_major_trade_bids(
                &turn,
                &mut rng,
                &mut market,
                &diplomacy,
                &nations,
                &statuses,
                &eligible,
                &foreign_trade,
                &capacities,
                &mut ledgers,
                &mut autos,
                &mut stockpiles,
                &mut pending,
            );
            market.recalculate_prices();
            calculate_deal_order(
                &mut phase,
                &mut market,
                &diplomacy,
                &nations,
                &statuses,
                &trade_policies,
            );
        },
    );
    phase.skip_empty_categories();
    world.access(
        |mut rng: ResMut<RngState>,
         mut market: ResMut<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut continuation: ResMut<TurnContinuation>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut aid: Query<&mut AidAllocation>,
         mut budgets: Query<&mut BudgetPool>,
         (statuses, eligible, ministers): (
            Query<&CountryStatus>,
            Query<&DiplomacyEligible>,
            Query<&Ministers>,
        ),
         (mut foreign_trade, mut capacities): (
            Query<&mut ForeignTradeState>,
            Query<&mut NationCapacities>,
        ),
         (mut ledgers, mut deal_books, mut autos): (
            Query<&mut TradeLedger>,
            Query<&mut DealBook>,
            Query<&mut AutoGreatPowerState>,
        ),
         (mut minor_trade, mut stockpiles): (
            Query<&mut MinorTradeState>,
            Query<&mut Stockpile>,
        )| {
            continue_trade_deals(
                phase,
                &mut rng,
                &mut market,
                &technology,
                &mut diplomacy,
                &nations,
                &statuses,
                &mut treasuries,
                &eligible,
                &ministers,
                &mut foreign_trade,
                &mut capacities,
                &mut ledgers,
                &mut deal_books,
                &mut aid,
                &mut budgets,
                &mut autos,
                &mut minor_trade,
                &mut stockpiles,
                &mut continuation,
            )
        },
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
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
    stockpiles: &mut Query<&mut Stockpile>,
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
    continue_trade_deals(
        phase,
        rng,
        market,
        technology,
        diplomacy,
        nations,
        statuses,
        treasuries,
        eligible,
        ministers,
        foreign_trade,
        capacities,
        ledgers,
        deal_books,
        aid,
        budgets,
        autos,
        minor_trade,
        stockpiles,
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
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    ministers: &Query<&Ministers>,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
    stockpiles: &mut Query<&mut Stockpile>,
    continuation: &mut TurnContinuation,
) -> TradeProgress {
    while let Some((commodity, deal)) = phase.next_deal() {
        let mut transfer = amount_unsold(
            deal.seller,
            commodity.resource(),
            nations,
            &ledgers.as_readonly(),
            &minor_trade.as_readonly(),
        );
        if let Some(seller_major) = MajorNationId::from_nation(deal.seller)
            && MajorNationId::from_nation(deal.buyer).is_none()
        {
            transfer = transfer.min(available_merchant(
                seller_major,
                nations,
                &capacities.as_readonly(),
            ));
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
                statuses,
                treasuries,
                eligible,
                ministers,
                foreign_trade,
                capacities,
                ledgers,
                deal_books,
                aid,
                budgets,
                autos,
                minor_trade,
            )
        {
            *continuation = TurnContinuation::Trade(TradeSession { phase, pending });
            return TradeProgress::Offer(pending);
        }
    }
    end_trade_offers(
        market,
        nations,
        statuses,
        eligible,
        foreign_trade,
        &capacities.as_readonly(),
        ledgers,
        autos,
        stockpiles,
    );
    TradeProgress::Complete
}

fn initialize_deal_books(deal_books: &mut Query<&mut DealBook>) {
    for mut deals in deal_books.iter_mut() {
        *deals = DealBook::default();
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

fn is_human(
    nation: MajorNationId,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
) -> bool {
    nations.read(nation, eligible).0
}

fn city_stock(
    nation: MajorNationId,
    resource: ResourceKind,
    nations: &NationEntities,
    stockpiles: &Query<&Stockpile>,
) -> i16 {
    nations.city(nation, stockpiles)[resource]
}

fn trade_offer_cap(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
) -> i16 {
    nations.read(nation, capacities).trade_offer
}

fn available_merchant(
    nation: MajorNationId,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
) -> i16 {
    nations.read(nation, capacities).available_merchant
}

fn set_trade_potential(
    nation: MajorNationId,
    resource: ResourceKind,
    value: i16,
    nations: &NationEntities,
    capacities: &Query<&NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
) {
    nations.write(nation, ledgers).set_item_potential(
        resource,
        value,
        nations.read(nation, capacities),
    );
}

fn nation_present(nation: NationId, nations: &NationEntities) -> bool {
    nations.contains(nation)
}

fn nations_at_war(
    source: NationId,
    target: NationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
) -> bool {
    nation_present(source, nations)
        && nation_present(target, nations)
        && at_war(source, target, diplomacy)
}

fn has_boycott(
    source: NationId,
    target: NationId,
    nations: &NationEntities,
    trade_policies: &Query<&TradePolicies>,
) -> bool {
    let source_policy = nations
        .get(source, trade_policies)
        .map(|common| common.0[target])
        .unwrap_or_default();
    let target_policy = nations
        .get(target, trade_policies)
        .map(|common| common.0[source])
        .unwrap_or_default();
    source_policy == TradePolicyScore::BOYCOTT || target_policy == TradePolicyScore::BOYCOTT
}

fn has_any_war(nation: NationId, diplomacy: &DiplomacyState, nations: &NationEntities) -> bool {
    NationId::all().any(|target| nations_at_war(nation, target, diplomacy, nations))
}

fn has_oil(nation: MajorNationId, technology: &TechnologyState) -> bool {
    technology.researched(nation, Technology::OilDrilling)
}

fn horse_supplier(
    nation: MajorNationId,
    rng: &mut RngState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    eligible: &Query<&DiplomacyEligible>,
) -> Option<MajorNationId> {
    let suppliers = MajorNationTable::from_fn(|candidate| {
        candidate != nation
            && nation_is_eligible_for_optional_phase(candidate.nation(), nations, statuses)
            && !at_war(candidate.nation(), nation.nation(), diplomacy)
    });
    let human = is_human(nation, nations, eligible);
    // The human fallback retries until it finds a supplier. A war or
    // elimination can leave no valid draw. Ministers always try up to 20.
    if human && !MajorNationId::all().any(|slot| suppliers[slot]) {
        return None;
    }
    let mut draws = std::iter::repeat_with(|| {
        MajorNationId::new((rng.next_crt_rand() % MAJOR_NATION_COUNT as i32) as u8)
    });
    if human {
        draws.find(|&slot| suppliers[slot])
    } else {
        draws.take(20).find(|&slot| suppliers[slot])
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
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    capacities: &mut Query<&mut NationCapacities>,
    ledgers: &mut Query<&mut TradeLedger>,
    deal_books: &mut Query<&mut DealBook>,
    aid: &mut Query<&mut AidAllocation>,
    budgets: &mut Query<&mut BudgetPool>,
    autos: &mut Query<&mut AutoGreatPowerState>,
    minor_trade: &mut Query<&mut MinorTradeState>,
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
    take
}

fn enable_partner_split(
    buyer: MajorNationId,
    commodity: TradePartnerCommodity,
    split: i16,
    nations: &NationEntities,
    foreign_trade: &mut Query<&mut ForeignTradeState>,
) -> bool {
    let mut trade = nations.write(buyer, foreign_trade);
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
    let available = nations.read(buyer, foreign_trade).capability_flag_16;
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
        nations.write(buyer, foreign_trade).capability_flag_16 -= amount;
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

    use crate::test_support::game_state;
    use crate::trade_phase::ai_bids::do_usual_subsidy_rule;

    use crate::trade_phase::bids::assign_fallback_trade_offers;
    use crate::turn_tail::do_elimination_phase;
    use bevy_ecs::prelude::ResMut;

    fn ai_reply_to_trade_offer(
        buyer: MajorNationId,
        seller: NationId,
        amount: i16,
        price: i16,
        commodity: TradeCommodity,
        phase: &mut TradePhase,
        world: &mut World,
    ) {
        world.access(
            |mut rng: ResMut<RngState>,
             market: Res<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             nations: Res<NationEntities>,
             (statuses, mut treasuries, ministers, mut foreign_trade): (
                Query<&CountryStatus>,
                Query<&mut Treasury>,
                Query<&Ministers>,
                Query<&mut ForeignTradeState>,
            ),
             (mut capacities, mut ledgers): (
                Query<&mut NationCapacities>,
                Query<&mut TradeLedger>,
            ),
             (mut deal_books, mut aid, mut budgets): (
                Query<&mut DealBook>,
                Query<&mut AidAllocation>,
                Query<&mut BudgetPool>,
            ),
             (mut autos, mut minor_trade): (
                Query<&mut AutoGreatPowerState>,
                Query<&mut MinorTradeState>,
            )| {
                crate::trade_phase::ai_replies::ai_reply_to_trade_offer(
                    buyer,
                    seller,
                    amount,
                    price,
                    commodity,
                    phase,
                    &mut rng,
                    &market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                )
            },
        )
    }

    fn horse_supplier(nation: MajorNationId, world: &mut World) -> Option<MajorNationId> {
        world.access(
            |mut rng: ResMut<RngState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             eligible: Query<&DiplomacyEligible>| {
                super::horse_supplier(nation, &mut rng, &diplomacy, &nations, &statuses, &eligible)
            },
        )
    }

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
            let world = &mut state.start();
            world.access(
                |mut rng: ResMut<RngState>,
                 market: Res<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 capacities: Query<&NationCapacities>,
                 mut ledgers: Query<&mut TradeLedger>,
                 stockpiles: Query<&Stockpile>| {
                    do_usual_subsidy_rule(
                        seller,
                        &mut rng,
                        &market,
                        &technology,
                        &nations,
                        &capacities,
                        &mut ledgers,
                        &stockpiles,
                    )
                },
            );
            let offers = &world.nation::<TradeLedger>(seller).item_potentials;
            assert_eq!(offers[ResourceKind::Oil], if researched { 4 } else { 0 });
            assert_eq!(offers[ResourceKind::Horses], if researched { 0 } else { 3 });
            assert_eq!(
                world.resource_mut::<RngState>().next_crt_rand(),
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
        economy.ministers.foreign_minister_personality = ForeignMinisterPersonality::Bill;
        economy.capacities.available_merchant = 2;
        let world = &mut state.start();
        for (seller, amount) in [(17, 1), (19, 11)] {
            ai_reply_to_trade_offer(
                buyer,
                NationId::new(seller),
                amount,
                101,
                TradeCommodity::Timber,
                &mut phase,
                world,
            );

            assert_eq!(
                world
                    .nation::<TradeLedger>(buyer)
                    .purchased_items_by_resource[ResourceKind::Timber],
                1
            );
            assert_eq!(
                world.nation::<NationCapacities>(buyer).available_merchant,
                1
            );
            assert_eq!(
                world.nation::<ForeignTradeState>(buyer).capability_flag_16,
                0
            );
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
            economy.ministers.foreign_minister_personality = ForeignMinisterPersonality::Arms;
            economy.capacities.available_merchant = 12;
            let world = &mut state.start();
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
                    world,
                );
            }
            let enabled = &world
                .nation::<ForeignTradeState>(buyer)
                .trade_partner_enabled;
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
        city.output_counts.ship_order_count_by_type[ShipType::Trader] = 2;
        city.output_counts.ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
        city.output_counts.ship_order_count_by_type[ShipType::Freighter] = 1;
    }

    fn human_clothing_offer_state() -> GameSnapshot {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        for nation in MajorNationId::all() {
            seed_merchant_capacity(&mut state.nations.majors[&nation].city);
            state.nations.majors[&nation].city.stockpile[ResourceKind::Clothing] = 10;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Timber] = 12;
            state.nations.majors[&nation].common.treasury.0 = 20_000;
        }
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
        state.nations.majors[&seller]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
        state
    }

    #[test]
    fn protectorates_skip_trade_but_a_colony_can_still_make_an_offer() {
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        let mut state = human_clothing_offer_state();
        state.nations.common_mut(seller.nation()).unwrap().status =
            CountryStatus::ProtectorateOf(buyer.nation());
        let mut colony = state.clone();
        colony.nations.common_mut(seller.nation()).unwrap().status =
            CountryStatus::ColonyOf(buyer.nation());
        let state = &mut state.start();
        assert_eq!(begin_trade_phase(state), TradeProgress::Complete);
        let colony = &mut colony.start();
        let TradeProgress::Offer(offer) = begin_trade_phase(colony) else {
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
            state.nations.majors.shift_remove(&id);
        }
        state.diplomacy.relationships[rival.nation()][buyer.nation()] = DiplomaticRelationship::War;
        let mut expected = state.rng;
        state
            .nations
            .major_mut(buyer)
            .economy
            .ledger
            .item_potentials[ResourceKind::Horses] = -1;
        let world = &mut state.start();
        world.access(
            |mut rng: ResMut<RngState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             eligible: Query<&DiplomacyEligible>,
             foreign_trade: Query<&ForeignTradeState>,
             capacities: Query<&NationCapacities>,
             mut ledgers: Query<&mut TradeLedger>,
             mut autos: Query<&mut AutoGreatPowerState>,
             mut stockpiles: Query<&mut Stockpile>,
             mut pending: ResMut<PendingWorkState>| {
                assign_fallback_trade_offers(
                    buyer,
                    &mut rng,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &eligible,
                    &foreign_trade,
                    &capacities,
                    &mut ledgers,
                    &mut autos,
                    &mut stockpiles,
                    &mut pending,
                )
            },
        );
        assert_eq!(*world.resource::<RngState>(), expected);
        assert!(
            world
                .resource::<PendingWorkState>()
                .newspaper_events
                .is_empty()
        );

        world.nation_mut::<DiplomacyEligible>(buyer).0 = false;
        assert_eq!(horse_supplier(buyer, world), None);
        for _ in 0..20 {
            expected.next_crt_rand();
        }
        assert_eq!(*world.resource::<RngState>(), expected);

        world.resource_mut::<DiplomacyState>().relationships[rival.nation()][buyer.nation()] =
            DiplomaticRelationship::Peace;
        world.nation_mut::<DiplomacyEligible>(buyer).0 = true;
        while expected.next_crt_rand() % 7 != i32::from(rival.get()) {}
        assert_eq!(horse_supplier(buyer, world), Some(rival));
        assert_eq!(*world.resource::<RngState>(), expected);
    }

    #[test]
    fn begin_trade_phase_interrupts_for_a_human_buyer() {
        let state = &mut human_clothing_offer_state().start();
        let progress = begin_trade_phase(state);
        let TradeProgress::Offer(offer) = progress else {
            panic!("human buyer must be interrupted by the Offer Sheet, got {progress:?}");
        };
        assert_eq!(offer.buyer, NationId::new(0));
        assert_eq!(offer.seller, NationId::new(1));
        assert_eq!(offer.commodity, TradeCommodity::Clothing);
        assert!(offer.amount > 0);
        assert_eq!(pending_trade_offer(state.resource()), Some(offer));
        assert_eq!(
            state
                .nation::<TradeLedger>(MajorNationId::new(0))
                .purchased_items_by_resource[ResourceKind::Clothing],
            0
        );
    }

    #[test]
    fn pending_offer_book_preserves_ranked_bidders_and_the_trade_cursor() {
        let state = &mut human_clothing_offer_state().start();
        let TradeProgress::Offer(offer) = begin_trade_phase(state) else {
            panic!("expected an offer");
        };
        let TurnContinuation::Trade(session) = &mut *state.resource_mut::<TurnContinuation>()
        else {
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
        let previous = GameSnapshot::capture(state);
        let category = state.access(
            |market: Res<TradeMarketState>,
             nations: Res<NationEntities>,
             deal_books: Query<&DealBook>,
             continuation: Res<TurnContinuation>| {
                deal_book_category(
                    MajorNationId::new(0),
                    offer.commodity,
                    &market,
                    &nations,
                    &deal_books,
                    &continuation,
                )
            },
        );
        let row = category
            .offers
            .iter()
            .find(|row| row.nation == offer.seller)
            .unwrap();
        assert_eq!(&row.bidder_nations[..2], &[NationId::new(4), offer.buyer]);
        assert_eq!(GameSnapshot::capture(state), previous);
    }

    #[test]
    #[cfg(feature = "oracle")]
    fn offer_sheet_projection_retains_ranked_deals_and_only_removes_the_session() {
        let state = &mut human_clothing_offer_state().start();
        assert!(matches!(begin_trade_phase(state), TradeProgress::Offer(_)));
        let mut expected = GameSnapshot::capture(state);
        let TurnContinuation::Trade(session) = std::mem::take(&mut expected.continuation) else {
            panic!("expected a trade session");
        };
        let deals = take_first_category_deals(&mut state.resource_mut());
        assert!(!deals.is_empty());
        assert_eq!(deals, session.phase.deals[TradeCommodity::Clothing]);
        assert_eq!(GameSnapshot::capture(state), expected);
    }

    #[test]
    fn trade_skips_eliminated_nations_during_setup_and_settlement() {
        let mut state = human_clothing_offer_state();
        state.nations.majors.shift_remove(&MajorNationId::new(6));
        let state = &mut state.start();
        let TradeProgress::Offer(offer) = begin_trade_phase(state) else {
            panic!("expected clothing offer");
        };
        assert_eq!(
            state.access(
                |mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>
                ),
                 (mut foreign_trade, mut capacities): (
                    Query<&mut ForeignTradeState>,
                    Query<&mut NationCapacities>
                ),
                 (mut ledgers, mut deal_books, mut autos): (
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>
                ),
                 mut continuation: ResMut<TurnContinuation>,
                 mut rng: ResMut<RngState>| reply_to_trade_offer(
                    offer.amount,
                    false,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation
                )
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
            state
                .nations
                .common_mut(id.nation())
                .unwrap()
                .owned_regions
                .0
                .push(ProvinceId::new(u16::from(id.get())));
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
                consortium_members: Consortium([minor; 4]),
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
        player.economy.ledger.remembered_trade_offers_by_resource[ResourceKind::Coal] = -1;

        let world = &mut state.start();
        assert_eq!(do_elimination_phase(world), EliminationOutcome::Continue);
        assert!(!world.resource::<NationEntities>().contains(eliminated));
        let TradeProgress::Offer(offer) = begin_trade_phase(world) else {
            panic!("expected the minor's coal offer");
        };
        assert_eq!(offer.commodity, TradeCommodity::Coal);
        assert_eq!(offer.amount, 8);
        assert_eq!(
            world.nation::<MinorTradeState>(minor).current_supply[ResourceKind::Gold],
            4
        );
        assert_eq!(
            world.access(
                |mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>
                ),
                 (mut foreign_trade, mut capacities): (
                    Query<&mut ForeignTradeState>,
                    Query<&mut NationCapacities>
                ),
                 (mut ledgers, mut deal_books, mut autos): (
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>
                ),
                 mut continuation: ResMut<TurnContinuation>,
                 mut rng: ResMut<RngState>| reply_to_trade_offer(
                    offer.amount,
                    false,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation
                )
            ),
            TradeProgress::Complete
        );
        let payments = &world
            .nation::<AidAllocation>(investor)
            .aid_allocation_by_minor_nation[minor];
        assert_eq!(payments[ResourceKind::Gold], 400);
        assert_eq!(payments[ResourceKind::Coal], 4 * i32::from(offer.price));
        assert_eq!(
            world.nation::<MinorTradeState>(minor).grant_deltas[ResourceKind::Coal],
            -8
        );
    }

    #[test]
    fn rejecting_a_human_offer_resumes_and_can_complete() {
        let state = &mut human_clothing_offer_state().start();
        let TradeProgress::Offer(_) = begin_trade_phase(state) else {
            panic!("expected a pending human offer");
        };
        assert_eq!(
            state.access(
                |mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>
                ),
                 (mut foreign_trade, mut capacities): (
                    Query<&mut ForeignTradeState>,
                    Query<&mut NationCapacities>
                ),
                 (mut ledgers, mut deal_books, mut autos): (
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>
                ),
                 mut continuation: ResMut<TurnContinuation>,
                 mut rng: ResMut<RngState>| reply_to_trade_offer(
                    0,
                    false,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation
                )
            ),
            TradeProgress::Complete
        );
        assert_eq!(pending_trade_offer(state.resource()), None);
        assert!(!matches!(
            *state.resource::<TurnContinuation>(),
            crate::turn_flow::TurnContinuation::Trade(_)
        ));
        assert_eq!(
            state
                .nation::<TradeLedger>(MajorNationId::new(0))
                .purchased_items_by_resource[ResourceKind::Clothing],
            0
        );
    }

    #[test]
    fn accepting_the_posed_amount_settles_then_completes() {
        let state = &mut human_clothing_offer_state().start();
        let TradeProgress::Offer(offer) = begin_trade_phase(state) else {
            panic!("expected a pending human offer");
        };
        assert_eq!(
            state.access(
                |mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>
                ),
                 (mut foreign_trade, mut capacities): (
                    Query<&mut ForeignTradeState>,
                    Query<&mut NationCapacities>
                ),
                 (mut ledgers, mut deal_books, mut autos): (
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>
                ),
                 mut continuation: ResMut<TurnContinuation>,
                 mut rng: ResMut<RngState>| reply_to_trade_offer(
                    offer.amount,
                    false,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation
                )
            ),
            TradeProgress::Complete
        );
        assert_eq!(pending_trade_offer(state.resource()), None);
        assert_eq!(
            state
                .nation::<TradeLedger>(MajorNationId::new(0))
                .purchased_items_by_resource[ResourceKind::Clothing],
            offer.amount
        );
    }
}
