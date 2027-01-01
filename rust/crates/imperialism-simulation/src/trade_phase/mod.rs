//! Retail `TSimMgr::DoTrade` as a resumable trade-phase continuation.

pub(crate) mod advice;
pub(crate) mod ai_bids;
pub(crate) mod ai_replies;
pub(crate) mod bids;
pub(crate) mod deals;
pub(crate) mod prepare;
use crate::diplomacy_phase::select_priority_nations_for_minor_relations;
use crate::*;
pub use advice::TradeAdvice;
use ai_replies::TradeDecision;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::{ScheduleConfigs, ScheduleLabel, SingleThreadedExecutor};
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

pub(super) const RELATION_SCALE: f64 = 1.0 / 255.0;

pub(super) const RELATION_RAND_SCALE: f64 = 32767.0;

pub(super) const PROCESSED_NEED: [ResourceKind; 5] = [
    ResourceKind::Food,
    ResourceKind::Fabric,
    ResourceKind::Lumber,
    ResourceKind::Paper,
    ResourceKind::Steel,
];

/// Resolve the two saved slots once, at evaluation or after loading a game.
/// Entity IDs never enter the ranked book or the player continuation.
#[derive(Clone, Copy)]
pub(crate) struct LiveOffer {
    buyer: Entity,
    seller: Entity,
    terms: PendingTradeOffer,
}

impl LiveOffer {
    fn new(terms: PendingTradeOffer, nations: &NationEntities) -> Self {
        Self {
            buyer: nations.nation(terms.buyer).expect("a ranked buyer exists"),
            seller: nations
                .nation(terms.seller)
                .expect("a ranked seller exists"),
            terms,
        }
    }
}

/// Only the live offer crosses the barrier between these systems. A player
/// interruption moves all persistent data into the saved continuation.
#[derive(Resource, Clone, Copy, Default)]
pub(crate) enum TradeStep {
    #[default]
    Next,
    Offered(LiveOffer),
    Decided(LiveOffer, TradeDecision),
    Waiting(PendingTradeOffer),
    Exhausted,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq, ScheduleLabel)]
struct ResolveTrade;

pub(crate) fn trade_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        select_priority_nations_for_minor_relations,
        reset_market,
        prepare::reset_major_ledgers,
        prepare::prepare_minor_supply,
        prepare::prepare_major_bids,
        bids::set_minors_trade_bids,
        bids::fill_trade_partners,
        bids::tally_major_trade_bids,
        |mut market: ResMut<TradeMarket>| market.recalculate_prices(),
        deals::rank_market,
        start_deals,
    )
        .chain()
}

pub(crate) fn resolve_trade_schedule() -> Schedule {
    let mut schedule = Schedule::new(ResolveTrade);
    schedule.set_executor(SingleThreadedExecutor::new());
    schedule.add_systems(
        (
            deals::evaluate_offer,
            deals::decide_offer,
            deals::settle_purchase,
            deals::distribute_proceeds,
            deals::record_deal,
            (
                deals::clear_trade_offers,
                deals::close_minister_bids,
                deals::return_temporary_stock,
                deals::update_offer_history,
            )
                .run_if(|step: Res<TradeStep>| matches!(*step, TradeStep::Exhausted)),
        )
            .chain(),
    );
    schedule
}

fn start_deals(world: &mut World) {
    world.insert_resource(TradeStep::Next);
    resolve_deals(world, None);
}

/// Settle the displayed offer first. The cursor already points at the next
/// pair, even when the last offer in the whole market is on screen.
pub fn reply_to_trade_offer(world: &mut World, amount: i16, stop_buying: bool) {
    let mut continuation = world.resource_mut::<TurnContinuation>();
    let TurnContinuation::Trade(TradeSession { mut phase, pending }) =
        std::mem::take(&mut *continuation)
    else {
        panic!("Offer Sheet reply requires an active trade session");
    };
    std::mem::swap(&mut *world.resource_mut::<TradePhase>(), &mut phase);
    world.insert_resource(TradeStep::Decided(
        LiveOffer::new(pending, world.resource()),
        TradeDecision {
            amount,
            shortfall: stop_buying,
        },
    ));
    resolve_deals(world, Some(phase));
}

// TTradeMgr::NextTradeDeal reads stock and freight after the preceding
// settlement. Run the same systems until a human blocks or the book ends.
// Reuse the session allocation across consecutive Offer Sheets.
fn resolve_deals(world: &mut World, storage: Option<Box<TradePhase>>) {
    world.schedule_scope(ResolveTrade, |world, schedule| {
        loop {
            schedule.run(world);
            match std::mem::take(&mut *world.resource_mut::<TradeStep>()) {
                TradeStep::Next => continue,
                TradeStep::Waiting(pending) => {
                    let mut phase = storage.unwrap_or_default();
                    std::mem::swap(&mut *world.resource_mut::<TradePhase>(), &mut phase);
                    world.insert_resource(TurnContinuation::Trade(TradeSession { phase, pending }));
                }
                TradeStep::Exhausted => {}
                _ => unreachable!("a decision must be recorded before advancing"),
            }
            break;
        }
    });
}

/// Run only the trade systems for a substep comparison with the native oracle.
#[cfg(any(test, feature = "oracle"))]
pub fn begin_trade_phase(world: &mut World) -> Option<PendingTradeOffer> {
    Schedule::default()
        .set_executor(SingleThreadedExecutor::new())
        .add_systems(trade_phase())
        .run(world);
    pending_trade_offer(world.resource())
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

fn reset_market(
    mut phase: ResMut<TradePhase>,
    mut market: ResMut<TradeMarket>,
    mut books: Query<&mut DealBook>,
) {
    phase.company_yield = MinorNationTable::default();
    phase.arms_basic_split = 0;
    phase.arms_advanced_split = 0;
    for mut book in &mut books {
        for entries in book.0.values_mut() {
            entries.clear();
        }
    }
    for commodity in all_trade_commodities() {
        phase.deals[commodity].clear();
        let row = &mut market.rows[commodity];
        row.request_count = 0;
        row.offer_count = 0;
        row.amount_offered = 0;
        row.adjusted_offer_count = 0.0;
        row.current_offer_by_nation = NationTable::from_array([0; NATION_COUNT]);
        row.accumulated_offer_by_nation = NationTable::from_array([0; NATION_COUNT]);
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

pub(super) fn compare_relationship(a_key: i16, b_key: i16, rng: &mut SimulationRng) -> i16 {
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
    fn ranking_filters_bilateral_restrictions_but_keeps_all_supply_in_history() {
        use bevy_ecs::system::RunSystemOnce;
        let world = &mut game_state().start();
        let [buyer, enemy, embargoed, boycotting, seller] = [0, 1, 2, 3, 4].map(NationId::new);
        let commodity = TradeCommodity::Coal;
        {
            let mut market = world.resource_mut::<TradeMarket>();
            let row = &mut market.rows[commodity];
            row.price = 120;
            row.current_offer_by_nation[buyer] = -1;
            for id in [enemy, embargoed, boycotting, seller] {
                row.current_offer_by_nation[id] = 3;
            }
        }
        world.resource_mut::<DiplomacyState>().relationships[buyer][enemy] =
            DiplomaticRelationship::War;
        world.nation_mut::<TradePolicies>(buyer).0[embargoed] = TradePolicyScore::BOYCOTT;
        world.nation_mut::<TradePolicies>(boycotting).0[buyer] = TradePolicyScore::BOYCOTT;
        world.nation_mut::<TradePolicies>(seller).0[buyer] = TradePolicyScore::new(75);
        world.run_system_once(deals::rank_market).unwrap();
        let ranked = &world.resource::<TradePhase>().deals[commodity];
        assert_eq!(ranked.len(), 1);
        assert_eq!((ranked[0].seller, ranked[0].price), (seller, 90));
        let supply = &world.resource::<TradeMarket>().rows[commodity].accumulated_offer_by_nation;
        for id in [enemy, embargoed, boycotting, seller] {
            assert_eq!(supply[id], 3);
        }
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
        assert_eq!(begin_trade_phase(state), None);
        let colony = &mut colony.start();
        let Some(offer) = begin_trade_phase(colony) else {
            panic!("colony should offer clothing");
        };
        assert_eq!(offer.seller, seller.nation());
    }

    #[test]
    fn begin_trade_phase_interrupts_for_a_human_buyer() {
        let state = &mut human_clothing_offer_state().start();
        let progress = begin_trade_phase(state);
        let Some(offer) = progress else {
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
        let Some(offer) = begin_trade_phase(state) else {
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
            |market: Res<TradeMarket>,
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
        assert!(begin_trade_phase(state).is_some());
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
        let Some(offer) = begin_trade_phase(state) else {
            panic!("expected clothing offer");
        };
        reply_to_trade_offer(state, offer.amount, false);
        assert_eq!(
            *state.resource::<TurnContinuation>(),
            TurnContinuation::None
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
        let Some(offer) = begin_trade_phase(world) else {
            panic!("expected the minor's coal offer");
        };
        assert_eq!(offer.commodity, TradeCommodity::Coal);
        assert_eq!(offer.amount, 8);
        assert_eq!(
            world.nation::<MinorTradeState>(minor).current_supply[ResourceKind::Gold],
            4
        );
        reply_to_trade_offer(world, offer.amount, false);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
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
    fn declining_is_priced_but_withdrawn_bids_are_recorded_at_zero() {
        let mut game = human_clothing_offer_state();
        let other = MajorNationId::new(2);
        game.nations
            .major_mut(other)
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 3;
        let world = &mut game.start();
        let offer = begin_trade_phase(world).expect("two clothing suppliers");
        assert_eq!(pending_trade_offer_cursor(world.resource()), Some((0, 2)));
        let initial = GameSnapshot::capture(world);
        let continued = &mut initial.start();

        reply_to_trade_offer(world, 0, true);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        let entries = &world.nation::<DealBook>(offer.buyer).0[offer.commodity];
        assert_eq!(entries.len(), 2);
        for entry in entries {
            assert_eq!(entry.amount, 0);
            let expected = if entry.nation == offer.seller {
                i32::from(offer.price)
            } else {
                0
            };
            assert_eq!(entry.unit_price, expected);
        }

        reply_to_trade_offer(continued, 0, false);
        let next = pending_trade_offer(continued.resource()).expect("still buying");
        assert_ne!(next.seller, offer.seller);
        assert_eq!(pending_trade_offer_cursor(continued.resource()), None);
        let row = &continued.resource::<TradeMarket>().rows[offer.commodity];
        assert_eq!(row.maximum_offer_by_nation[offer.seller], 0);
        reply_to_trade_offer(continued, 1, false);
        assert_eq!(
            *continued.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        assert_eq!(
            continued
                .nation::<TradeLedger>(offer.buyer)
                .purchased_items_by_resource[ResourceKind::Clothing],
            1
        );
        let row = &continued.resource::<TradeMarket>().rows[offer.commodity];
        assert_eq!(row.maximum_offer_by_nation[offer.seller], offer.amount);
        assert_eq!(row.maximum_offer_by_nation[next.seller], next.amount);
    }

    #[test]
    fn a_partial_sale_reduces_the_next_offer_without_reranking() {
        let mut game = human_clothing_offer_state();
        game.nations
            .major_mut(MajorNationId::new(2))
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        let world = &mut game.start();
        let first = begin_trade_phase(world).expect("two clothing bidders");
        let before = world.nation::<Treasury>(first.seller).0;
        reply_to_trade_offer(world, 1, false);
        let second = pending_trade_offer(world.resource()).expect("remaining stock");
        assert_ne!(first.buyer, second.buyer);
        assert_eq!(first.seller, second.seller);
        assert_eq!(second.amount, first.amount - 1);
        let ranking = active_trade_ranking(first.commodity, world.resource()).unwrap();
        assert_eq!(ranking[1].offer_amount, first.amount);
        assert_eq!(
            world.nation::<Treasury>(first.seller).0,
            before + i32::from(first.price)
        );

        // Resume from the last offer with no transient schedule state.
        let restored = &mut GameSnapshot::capture(world).start();
        reply_to_trade_offer(restored, second.amount, false);
        assert_eq!(
            *restored.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        let sales = &restored.nation::<DealBook>(first.seller).0[first.commodity];
        assert_eq!(sales.len(), 2);
        assert_eq!(
            sales.iter().map(|sale| sale.amount).sum::<i16>(),
            first.amount
        );
        assert_eq!(
            restored.nation::<Treasury>(first.seller).0,
            before + i32::from(first.price) + i32::from(second.price) * i32::from(second.amount)
        );
    }

    #[test]
    fn an_exhausted_seller_skips_later_bidders() {
        let mut game = human_clothing_offer_state();
        game.nations
            .major_mut(MajorNationId::new(2))
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        let world = &mut game.start();
        let first = begin_trade_phase(world).unwrap();
        let second = active_trade_ranking(first.commodity, world.resource()).unwrap()[1].buyer;
        reply_to_trade_offer(world, first.amount, false);
        assert_eq!(
            *world.resource::<TurnContinuation>(),
            TurnContinuation::None
        );
        assert!(world.nation::<DealBook>(second).0[first.commodity].is_empty());
        assert_eq!(
            world
                .nation::<TradeLedger>(first.buyer)
                .purchased_items_by_resource[ResourceKind::Clothing],
            first.amount
        );
    }
}
