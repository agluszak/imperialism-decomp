use crate::market::all_trade_commodities;
use crate::resources::all_resources;
use crate::trade_phase::active_trade_ranking;
use crate::*;
use bevy_ecs::prelude::Query;

const PAGE_BOTTOM: i32 = 339;
const LINE_HEIGHT: i32 = 30;
const AID_HEADING_MARGIN: i32 = 60;
const MAX_BIDDER_FLAGS: usize = 7;
const NAVY_STATUS_PRICES: [i32; 4] = [-123_456, -123_457, -123_458, -123_459];

const TABS_WITHOUT_OIL: [TradeCommodity; 15] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
    TradeCommodity::Arms,
    TradeCommodity::Food,
    TradeCommodity::Fabric,
    TradeCommodity::Lumber,
    TradeCommodity::Paper,
    TradeCommodity::Steel,
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
];
const TABS_WITH_OIL: [TradeCommodity; 17] = [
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DealBookDealLine {
    pub commodity: TradeCommodity,
    pub kind: DealBookEntryKind,
    pub counterparty: NationId,
    pub amount: i16,
    pub unit_price: i32,
    pub market_price: i32,
}

impl DealBookDealLine {
    pub fn uses_navy_status_text(self) -> bool {
        self.amount == 0 && NAVY_STATUS_PRICES.contains(&self.unit_price)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DealBookAidLine {
    pub nation: NationId,
    pub amount: i32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DealBookHistoryGroup {
    Commodity {
        commodity: TradeCommodity,
        market_price: i32,
        deals: Vec<DealBookDealLine>,
    },
    AidHeading,
    Aid {
        resource: ResourceKind,
        market_price: i32,
        lines: Vec<DealBookAidLine>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DealBookTotals {
    pub budget_pool_base: i32,
    pub budget_pool_delta: i32,
    pub military_expenses: i32,
    pub aid_total: i32,
    pub pressure_counter: i16,
    pub escalation_counter: i16,
    pub pending_commitment_cost: i32,
    pub remaining: i32,
    pub diplomacy_budget_base: i32,
}

impl DealBookTotals {
    pub fn height(self) -> i32 {
        if self.pressure_counter > 0 {
            5 * LINE_HEIGHT
        } else {
            4 * LINE_HEIGHT
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DealBookHistory {
    pub sold: Vec<DealBookHistoryGroup>,
    pub bought: Vec<DealBookHistoryGroup>,
    pub totals: DealBookTotals,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DealBookHistoryRow {
    CommodityHeader {
        commodity: TradeCommodity,
        market_price: i32,
    },
    Deal(DealBookDealLine),
    AidHeading,
    AidHeader {
        resource: ResourceKind,
        market_price: i32,
    },
    AidLine(DealBookAidLine),
    Totals(DealBookTotals),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DealBookOfferRow {
    pub nation: NationId,
    pub amount: i16,
    pub bidder_nations: Vec<NationId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DealBookBidRow {
    pub nation: NationId,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DealBookCategory {
    pub player_participated: bool,
    pub offers: Vec<DealBookOfferRow>,
    pub bids: Vec<DealBookBidRow>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DealBookCategoryRow {
    Header,
    FallbackHeader,
    Offer(DealBookOfferRow),
    Bid(DealBookBidRow),
}

pub fn deal_book_tab_count(advanced_production_unlocked: bool) -> u8 {
    if advanced_production_unlocked {
        TABS_WITH_OIL.len() as u8
    } else {
        TABS_WITHOUT_OIL.len() as u8
    }
}

pub fn deal_book_tab_commodity(
    advanced_production_unlocked: bool,
    tab: u8,
) -> Option<TradeCommodity> {
    if advanced_production_unlocked {
        TABS_WITH_OIL.get(usize::from(tab)).copied()
    } else {
        TABS_WITHOUT_OIL.get(usize::from(tab)).copied()
    }
}

pub fn deal_book_tab_index(
    advanced_production_unlocked: bool,
    commodity: TradeCommodity,
) -> Option<u8> {
    let tabs = if advanced_production_unlocked {
        &TABS_WITH_OIL[..]
    } else {
        &TABS_WITHOUT_OIL[..]
    };
    tabs.iter()
        .position(|&tab_commodity| tab_commodity == commodity)
        .and_then(|index| u8::try_from(index).ok())
}

/// The two sides turn together, even when one side runs out of rows first.
pub struct DealBookPages<Row> {
    pub sold: Vec<Vec<Row>>,
    pub bought: Vec<Vec<Row>>,
}

impl<Row> DealBookPages<Row> {
    pub fn last_page_index(&self) -> usize {
        self.sold.len().max(self.bought.len()).saturating_sub(1)
    }
}

impl DealBookHistory {
    pub fn into_pages(self) -> DealBookPages<DealBookHistoryRow> {
        DealBookPages {
            sold: paginate_history(&self.sold, Some(self.totals)),
            bought: paginate_history(&self.bought, None),
        }
    }
}

impl DealBookCategory {
    pub fn into_pages(self) -> DealBookPages<DealBookCategoryRow> {
        use DealBookCategoryRow::*;
        if !self.player_participated {
            return DealBookPages {
                sold: vec![vec![FallbackHeader]],
                bought: vec![Vec::new()],
            };
        }
        DealBookPages {
            sold: paginate_category(self.offers.into_iter().map(Offer)),
            bought: paginate_category(self.bids.into_iter().map(Bid)),
        }
    }
}

pub fn deal_book_history(
    nation: MajorNationId,
    market: &TradeMarketState,
    nations: &NationEntities,
    deal_books: &Query<&DealBook>,
    aid: &Query<&AidAllocation>,
    credits: &Query<&Credit>,
    budgets: &Query<&BudgetPool>,
    military_budgets: &Query<&MilitaryBudget>,
) -> DealBookHistory {
    let mut sold = Vec::new();
    let mut bought = Vec::new();
    for commodity in all_trade_commodities() {
        let entries = &nations.read(nation, deal_books).0[commodity];
        if entries.is_empty() {
            continue;
        }
        let market_price = market.rows[commodity].price;
        let deals = entries
            .iter()
            .map(|entry| DealBookDealLine {
                commodity,
                kind: entry.kind,
                counterparty: entry.nation,
                amount: entry.amount,
                unit_price: entry.unit_price,
                market_price,
            })
            .collect();
        let group = DealBookHistoryGroup::Commodity {
            commodity,
            market_price,
            deals,
        };
        if entries[0].kind == DealBookEntryKind::Offer {
            bought.push(group);
        } else {
            sold.push(group);
        }
    }

    let aid = nations.read(nation, aid);
    let aid_total = all_resources()
        .map(|resource| aid_column_total(aid, resource))
        .sum();
    if aid_total != 0 {
        sold.push(DealBookHistoryGroup::AidHeading);
        for resource in all_resources() {
            if aid_column_total(aid, resource) == 0 {
                continue;
            }
            let mut lines = Vec::new();
            for minor in MinorNationId::all() {
                if !nations.contains(minor) {
                    continue;
                }
                let amount = aid.aid_allocation_by_minor_nation[minor][resource];
                if amount == 0 {
                    continue;
                }
                lines.push(DealBookAidLine {
                    nation: minor.nation(),
                    amount,
                });
            }
            sold.push(DealBookHistoryGroup::Aid {
                resource,
                market_price: header_price(resource, market),
                lines,
            });
        }
    }

    DealBookHistory {
        sold,
        bought,
        totals: DealBookTotals {
            budget_pool_base: nations.read(nation, budgets).budget_pool_base,
            budget_pool_delta: nations.read(nation, budgets).budget_pool_delta,
            military_expenses: nations.read(nation, military_budgets).military_expenses,
            aid_total,
            pressure_counter: nations.read(nation, credits).pressure_counter,
            escalation_counter: nations.read(nation, credits).escalation_counter,
            pending_commitment_cost: nations.read(nation, credits).pending_commitment_cost,
            remaining: aid_total
                + nations.read(nation, budgets).budget_pool_base
                + nations.read(nation, budgets).budget_pool_delta
                - nations.read(nation, military_budgets).military_expenses
                - nations.read(nation, credits).pending_commitment_cost,
            diplomacy_budget_base: nations.read(nation, credits).diplomacy_budget_base,
        },
    }
}

pub fn deal_book_category(
    nation: MajorNationId,
    commodity: TradeCommodity,
    market: &TradeMarketState,
    nations: &NationEntities,
    deal_books: &Query<&DealBook>,
    continuation: &TurnContinuation,
) -> DealBookCategory {
    let current = &market.rows[commodity].current_offer_by_nation;
    let player = current[nation.nation()];
    let player_participated = player != 0;
    let mut bidders = NationTable::<Vec<NationId>>::default();
    if let Some(ranking) = active_trade_ranking(commodity, continuation) {
        // TTradeMgr::GetBidderList walks categoryRankLists in deal order.
        for deal in ranking {
            bidders[deal.seller].push(deal.buyer);
        }
    } else {
        // Once trading is finished, a sale may appear in both ledgers.
        for owner in nations.majors() {
            for entry in &nations.read(owner, deal_books).0[commodity] {
                let (seller, buyer) = match entry.kind {
                    DealBookEntryKind::Accept => (owner.nation(), entry.nation),
                    DealBookEntryKind::Offer => (entry.nation, owner.nation()),
                };
                if seller != buyer {
                    bidders[seller].push(buyer);
                }
            }
        }
        for seller in NationId::all() {
            let row = &mut bidders[seller];
            row.sort_unstable_by_key(|buyer| buyer.get());
            row.dedup();
        }
    }
    let offers = NationId::all()
        .rev()
        .filter(|&seller| current[seller] > 0)
        .map(|seller| {
            let mut bidder_nations = std::mem::take(&mut bidders[seller]);
            bidder_nations.truncate(MAX_BIDDER_FLAGS);
            DealBookOfferRow {
                nation: seller,
                amount: current[seller],
                bidder_nations,
            }
        })
        .collect();
    let bids = NationId::all()
        .filter(|&buyer| current[buyer] < 0)
        .map(|nation| DealBookBidRow { nation })
        .collect();
    DealBookCategory {
        player_participated,
        offers,
        bids,
    }
}

fn header_price(resource: ResourceKind, market: &TradeMarketState) -> i32 {
    if let Some(commodity) = TradeCommodity::from_resource(resource) {
        market.rows[commodity].price
    } else if resource == ResourceKind::Gems {
        500
    } else if resource == ResourceKind::Gold {
        200
    } else {
        0
    }
}

fn aid_column_total(aid: &AidAllocation, resource: ResourceKind) -> i32 {
    aid.aid_allocation_by_minor_nation
        .iter()
        .map(|row| row[resource])
        .sum()
}

fn paginate_history(
    groups: &[DealBookHistoryGroup],
    totals: Option<DealBookTotals>,
) -> Vec<Vec<DealBookHistoryRow>> {
    let mut pages = vec![Vec::new()];
    let mut y = 0;
    for group in groups {
        match group {
            DealBookHistoryGroup::Commodity {
                commodity,
                market_price,
                deals,
            } => {
                let mut header_pending = true;
                for &deal in deals {
                    let extra = if header_pending { LINE_HEIGHT } else { 0 };
                    if start_new_page_if_needed(&mut pages, &mut y, extra + LINE_HEIGHT) {
                        header_pending = true;
                    }
                    if header_pending {
                        pages.last_mut().expect("history has a page").push(
                            DealBookHistoryRow::CommodityHeader {
                                commodity: *commodity,
                                market_price: *market_price,
                            },
                        );
                        y += LINE_HEIGHT;
                        header_pending = false;
                    }
                    pages
                        .last_mut()
                        .expect("history has a page")
                        .push(DealBookHistoryRow::Deal(deal));
                    y += LINE_HEIGHT;
                }
            }
            DealBookHistoryGroup::AidHeading => {
                start_new_page_if_needed(&mut pages, &mut y, AID_HEADING_MARGIN + LINE_HEIGHT);
                pages
                    .last_mut()
                    .expect("history has a page")
                    .push(DealBookHistoryRow::AidHeading);
                y += LINE_HEIGHT;
            }
            DealBookHistoryGroup::Aid {
                resource,
                market_price,
                lines,
            } => {
                let mut header_pending = true;
                for &line in lines {
                    let extra = if header_pending { LINE_HEIGHT } else { 0 };
                    if start_new_page_if_needed(&mut pages, &mut y, extra + LINE_HEIGHT) {
                        header_pending = true;
                    }
                    if header_pending {
                        pages.last_mut().expect("history has a page").push(
                            DealBookHistoryRow::AidHeader {
                                resource: *resource,
                                market_price: *market_price,
                            },
                        );
                        y += LINE_HEIGHT;
                        header_pending = false;
                    }
                    pages
                        .last_mut()
                        .expect("history has a page")
                        .push(DealBookHistoryRow::AidLine(line));
                    y += LINE_HEIGHT;
                }
                if header_pending {
                    start_new_page_if_needed(&mut pages, &mut y, LINE_HEIGHT);
                    pages.last_mut().expect("history has a page").push(
                        DealBookHistoryRow::AidHeader {
                            resource: *resource,
                            market_price: *market_price,
                        },
                    );
                    y += LINE_HEIGHT;
                }
            }
        }
    }
    if let Some(totals) = totals {
        start_new_page_if_needed(&mut pages, &mut y, totals.height());
        pages
            .last_mut()
            .expect("history has a page")
            .push(DealBookHistoryRow::Totals(totals));
    }
    pages
}

fn paginate_category(
    rows: impl Iterator<Item = DealBookCategoryRow>,
) -> Vec<Vec<DealBookCategoryRow>> {
    let mut pages = vec![vec![DealBookCategoryRow::Header]];
    let mut y = LINE_HEIGHT;
    for row in rows {
        start_new_page_if_needed(&mut pages, &mut y, LINE_HEIGHT);
        pages.last_mut().expect("category has a page").push(row);
        y += LINE_HEIGHT;
    }
    pages
}

fn start_new_page_if_needed<T>(pages: &mut Vec<Vec<T>>, y: &mut i32, needed: i32) -> bool {
    if *y + needed > PAGE_BOTTOM && pages.last().is_some_and(|page| !page.is_empty()) {
        pages.push(Vec::new());
        *y = 0;
        true
    } else {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::{Res, World};

    fn deal_book_category(
        nation: MajorNationId,
        commodity: TradeCommodity,
        world: &mut World,
    ) -> DealBookCategory {
        world.access(
            |market: Res<TradeMarketState>,
             nations: Res<NationEntities>,
             deal_books: Query<&DealBook>,
             continuation: Res<TurnContinuation>| {
                super::deal_book_category(
                    nation,
                    commodity,
                    &market,
                    &nations,
                    &deal_books,
                    &continuation,
                )
            },
        )
    }

    fn deal_book_history(nation: MajorNationId, world: &mut World) -> DealBookHistory {
        world.access(
            |market: Res<TradeMarketState>,
             nations: Res<NationEntities>,
             deal_books: Query<&DealBook>,
             aid: Query<&AidAllocation>,
             credits: Query<&Credit>,
             budgets: Query<&BudgetPool>,
             military_budgets: Query<&MilitaryBudget>| {
                super::deal_book_history(
                    nation,
                    &market,
                    &nations,
                    &deal_books,
                    &aid,
                    &credits,
                    &budgets,
                    &military_budgets,
                )
            },
        )
    }

    fn nation(slot: u8) -> NationId {
        NationId::new(slot)
    }

    fn major(slot: u8) -> MajorNationId {
        MajorNationId::new(slot)
    }

    fn entry(
        kind: DealBookEntryKind,
        counterparty: u8,
        amount: i16,
        unit_price: i32,
    ) -> TradeDealBookEntry {
        TradeDealBookEntry {
            kind,
            nation: nation(counterparty),
            amount,
            unit_price,
        }
    }

    #[test]
    fn first_entry_kind_splits_bought_from_sold_and_keeps_the_commodity_together() {
        let mut state = game_state();
        let economy = &mut state.nations.major_mut(major(0)).economy;
        economy.deal_book.0[TradeCommodity::Cotton] = vec![
            entry(DealBookEntryKind::Accept, 3, 2, 100),
            entry(DealBookEntryKind::Offer, 4, 1, 100),
        ];
        economy.deal_book.0[TradeCommodity::Wool] = vec![entry(DealBookEntryKind::Offer, 2, 5, 90)];
        economy.deal_book.0[TradeCommodity::Arms] =
            vec![entry(DealBookEntryKind::Accept, 1, 0, -123_456)];

        let world = &mut state.start();
        let history = deal_book_history(major(0), world);
        assert!(matches!(
            &history.sold[..],
            [
                DealBookHistoryGroup::Commodity {
                    commodity: TradeCommodity::Cotton,
                    deals,
                    ..
                },
                DealBookHistoryGroup::Commodity {
                    commodity: TradeCommodity::Arms,
                    deals: arms,
                    ..
                }
            ] if deals.len() == 2 && arms[0].uses_navy_status_text()
        ));
        assert!(matches!(
            &history.bought[..],
            [DealBookHistoryGroup::Commodity {
                commodity: TradeCommodity::Wool,
                deals,
                ..
            }] if deals.len() == 1 && deals[0].amount == 5
        ));
    }

    #[test]
    fn empty_bought_page_still_exists_and_sold_always_has_totals() {
        let state = game_state();
        let world = &mut state.start();
        let history = deal_book_history(major(0), world);
        assert!(history.bought.is_empty());
        let pages = history.into_pages();
        assert_eq!(pages.bought.len(), 1);
        assert!(pages.bought[0].is_empty());
        assert_eq!(pages.sold.len(), 1);
        assert!(matches!(
            pages.sold[0].last(),
            Some(DealBookHistoryRow::Totals(_))
        ));
        assert_eq!(pages.last_page_index(), 0);
    }

    #[test]
    fn totals_include_the_pressure_line_and_remaining_budget() {
        let mut state = game_state();
        let economy = &mut state.nations.major_mut(major(0)).economy;
        economy.budget.budget_pool_base = 200;
        economy.budget.budget_pool_delta = 50;
        economy.military_budget.military_expenses = 20;
        economy.credit.pending_commitment_cost = 10;
        economy.credit.pressure_counter = 1;
        economy.credit.escalation_counter = 8;
        economy.credit.diplomacy_budget_base = 50_000;
        let world = &mut state.start();
        let totals = deal_book_history(major(0), world).totals;
        assert_eq!(totals.remaining, 220);
        assert_eq!(totals.height(), 150);
        assert_eq!(totals.diplomacy_budget_base, 50_000);
    }

    #[test]
    fn aid_groups_by_resource_and_skips_absent_minors() {
        let mut state = game_state();
        state.nations.minors.insert(
            MinorNationId::new(7),
            MinorNation {
                common: NationCommonState::from_parts(
                    "Konia".to_owned(),
                    CountryStatus::Independent,
                    Vec::new(),
                    0,
                    None,
                    NationTable::default(),
                ),
                consortium_members: Consortium([MinorNationId::new(7); 4]),
                trade: MinorTradeState::default(),
            },
        );
        let economy = &mut state.nations.major_mut(major(0)).economy;
        economy.aid.aid_allocation_by_minor_nation[MinorNationId::new(7)][ResourceKind::Grain] = 40;
        economy.aid.aid_allocation_by_minor_nation[MinorNationId::new(8)][ResourceKind::Grain] = 15;

        let world = &mut state.start();
        let history = deal_book_history(major(0), world);
        assert!(matches!(
            &history.sold[..],
            [
                DealBookHistoryGroup::AidHeading,
                DealBookHistoryGroup::Aid {
                    resource: ResourceKind::Grain,
                    lines,
                    ..
                }
            ] if lines == &[DealBookAidLine {
                nation: nation(7),
                amount: 40
            }]
        ));
        assert_eq!(history.totals.aid_total, 55);
    }

    #[test]
    fn commodity_headers_repeat_when_a_group_continues_on_the_next_page() {
        let mut state = game_state();
        let economy = &mut state.nations.major_mut(major(0)).economy;
        economy.deal_book.0[TradeCommodity::Cotton] = (0..12)
            .map(|index| entry(DealBookEntryKind::Accept, 1, index + 1, 100))
            .collect();
        let world = &mut state.start();
        let history = deal_book_history(major(0), world).into_pages();
        assert_eq!(history.last_page_index(), 1);
        assert_eq!(history.bought.len(), 1);
        let pages = history.sold;
        assert!(matches!(
            pages[0][0],
            DealBookHistoryRow::CommodityHeader {
                commodity: TradeCommodity::Cotton,
                ..
            }
        ));
        assert!(matches!(
            pages[1][0],
            DealBookHistoryRow::CommodityHeader {
                commodity: TradeCommodity::Cotton,
                ..
            }
        ));
        let deals: Vec<_> = pages
            .iter()
            .flatten()
            .filter_map(|row| match row {
                DealBookHistoryRow::Deal(deal) => Some(deal.amount),
                _ => None,
            })
            .collect();
        assert_eq!(deals, (1..=12).collect::<Vec<_>>());
    }

    #[test]
    fn tabs_map_clothing_through_steel_until_oil_unlocks_fuel() {
        assert_eq!(deal_book_tab_count(false), 15);
        assert_eq!(
            deal_book_tab_commodity(false, 0),
            Some(TradeCommodity::Clothing)
        );
        assert_eq!(
            deal_book_tab_commodity(false, 8),
            Some(TradeCommodity::Steel)
        );
        assert_eq!(
            deal_book_tab_commodity(false, 9),
            Some(TradeCommodity::Cotton)
        );
        assert_eq!(deal_book_tab_commodity(false, 15), None);
        assert_eq!(deal_book_tab_count(true), 17);
        assert_eq!(deal_book_tab_commodity(true, 9), Some(TradeCommodity::Fuel));
        assert_eq!(deal_book_tab_commodity(true, 16), Some(TradeCommodity::Oil));
    }

    #[test]
    fn category_rows_use_signed_current_offers_and_descending_offer_nations() {
        let mut state = game_state();
        let row = &mut state.market.rows[TradeCommodity::Cotton];
        row.current_offer_by_nation[nation(0)] = -2;
        row.current_offer_by_nation[nation(3)] = 4;
        row.current_offer_by_nation[nation(22)] = 1;
        row.current_offer_by_nation[nation(5)] = -1;
        let world = &mut state.start();
        let category = deal_book_category(major(0), TradeCommodity::Cotton, world);
        assert!(category.player_participated);
        assert_eq!(
            category
                .offers
                .iter()
                .map(|row| (row.nation.get(), row.amount))
                .collect::<Vec<_>>(),
            vec![(22, 1), (3, 4)]
        );
        assert_eq!(
            category
                .bids
                .iter()
                .map(|row| row.nation.get())
                .collect::<Vec<_>>(),
            vec![0, 5]
        );
        assert!(matches!(
            category.into_pages().sold[0][0],
            DealBookCategoryRow::Header
        ));
    }

    #[test]
    fn bidder_flags_merge_both_ledgers_in_nation_order_after_an_elimination() {
        use DealBookEntryKind::{Accept, Offer};
        let mut game = game_state();
        let commodity = TradeCommodity::Cotton;
        game.nations.majors.shift_remove(&major(2));
        game.market.rows[commodity].current_offer_by_nation[nation(3)] = 9;
        game.market.rows[commodity].current_offer_by_nation[nation(12)] = 2;
        game.nations.major_mut(major(3)).economy.deal_book.0[commodity] =
            [11, 10, 9, 8, 7, 5, 4, 3]
                .map(|id| entry(Accept, id, 1, 100))
                .into();
        game.nations.major_mut(major(4)).economy.deal_book.0[commodity] =
            vec![entry(Offer, 3, 1, 100), entry(Offer, 12, 0, 100)];
        game.nations.major_mut(major(1)).economy.deal_book.0[commodity] =
            vec![entry(Offer, 3, 0, 100)];

        let world = &mut game.start();
        let category = deal_book_category(major(0), commodity, world);
        assert_eq!(category.offers[0].nation, nation(12));
        assert_eq!(category.offers[0].bidder_nations, [nation(4)]);
        assert_eq!(category.offers[1].nation, nation(3));
        assert_eq!(
            category.offers[1].bidder_nations,
            [1, 4, 5, 7, 8, 9, 10].map(nation)
        );
    }

    #[test]
    fn longer_buy_side_sets_the_last_category_page_without_repeating_the_header() {
        let mut state = game_state();
        let offers = &mut state.market.rows[TradeCommodity::Wool].current_offer_by_nation;
        for bidder in NationId::all().take(11) {
            offers[bidder] = -1;
        }
        let world = &mut state.start();
        let pages = deal_book_category(major(0), TradeCommodity::Wool, world).into_pages();
        assert_eq!(pages.last_page_index(), 1);
        assert_eq!(pages.sold, [vec![DealBookCategoryRow::Header]]);
        assert_eq!(pages.bought[0].len(), 11);
        assert_eq!(
            pages.bought[1],
            [DealBookCategoryRow::Bid(DealBookBidRow {
                nation: nation(10)
            })]
        );
    }

    #[test]
    fn category_sell_uses_the_fallback_header_when_the_player_did_not_participate() {
        let mut state = game_state();
        state.market.rows[TradeCommodity::Wool].current_offer_by_nation[nation(3)] = 2;
        let world = &mut state.start();
        let category = deal_book_category(major(0), TradeCommodity::Wool, world);
        assert!(!category.player_participated);
        let pages = category.into_pages();
        assert!(matches!(
            pages.sold[0][..],
            [DealBookCategoryRow::FallbackHeader]
        ));
        assert!(pages.bought[0].is_empty());
        assert_eq!(pages.last_page_index(), 0);
    }
}
