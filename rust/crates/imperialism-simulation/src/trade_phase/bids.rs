//! Minor bids, partner requests, and the tallies used to set market prices.
use super::precedes;
use crate::military_phase::eligible_great_power;
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use imperialism_model::*;

const RELATION_SCALE: f64 = 1.0 / 255.0;

const RELATION_RAND_SCALE: f64 = 32767.0;

const PROCESSED_NEED: [ResourceKind; 5] = [
    ResourceKind::Food,
    ResourceKind::Fabric,
    ResourceKind::Lumber,
    ResourceKind::Paper,
    ResourceKind::Steel,
];

const MAJOR_RATES: [f64; 6] = [1.10, 1.08, 1.06, 1.04, 1.03, 1.02];
const MINOR_RATES: [f64; 9] = [1.10, 1.09, 1.08, 1.07, 1.06, 1.05, 1.04, 1.03, 1.02];

// TTradeMgr changes rates at years 11, 21, ... of the economic calendar.
fn offer_base(turn: i32, rates: &[f64]) -> f64 {
    let decade = ((turn / 4 - 1).max(0) / 10) as usize;
    rates.get(decade).copied().unwrap_or(1.01)
}

// Preserve the rounding of retail's successive multiplications.
fn offer_factor(base: f64, amount: i16) -> f64 {
    (1..amount.min(24)).fold(1.0, |value, _| value * base)
}

pub(super) fn set_minors_trade_bids(
    phase: Res<TradePhase>,
    turn: Res<TurnState>,
    mut rng: ResMut<SimulationRng>,
    mut market: ResMut<TradeMarket>,
    roster: Res<NationEntities>,
    mut minors: Query<(&NationId, &CountryStatus, &mut MinorTradeState)>,
) {
    // The save's insertion order need not match the order of the draws.
    let base = offer_base(turn.economic_turn, &MINOR_RATES);
    let mut ordered = minors.iter_many_mut(roster.in_slot_order()).matched();
    while let Some((&id, status, mut trade)) = ordered.fetch_next() {
        let minor = MinorNationId::new(id.get());
        if !matches!(status, CountryStatus::ColonyOf(_)) {
            let random_offer = match rng.next_crt_rand() % 100 {
                0..=24 => TradeCommodity::Cotton,
                25..=49 => TradeCommodity::Wool,
                50..=74 => TradeCommodity::Timber,
                _ => TradeCommodity::Food,
            };
            trade.offer_resources(&market, random_offer, &phase.company_yield[minor]);
        }
        request_manufactured_goods(&mut trade, &market, &mut rng);

        // Minors read only prices, so each completed bid can be tallied here.
        // Each row still sums its floating-point contributions in slot order.
        for commodity in RAW_COMMODITIES.into_iter().chain([TradeCommodity::Food]) {
            let row = &mut market.rows[commodity];
            let offer = trade.offers[commodity.resource()];
            row.current_offer_by_nation[id] = offer;
            if offer > 0 {
                let food = commodity == TradeCommodity::Food;
                let amount = if food {
                    offer
                } else {
                    offer.min(trade.current_supply[commodity.resource()])
                };
                row.offer_count += 1;
                row.amount_offered += i32::from(amount);
                if food || row.price >= i32::from(trade.thresholds.random_offer_price) {
                    row.adjusted_offer_count += offer_factor(base, amount);
                }
            }
        }
        for commodity in MANUFACTURED_COMMODITIES {
            let row = &mut market.rows[commodity];
            let request = trade.offers[commodity.resource()];
            row.current_offer_by_nation[id] = request;
            if request < 0 {
                row.request_count += 1;
            }
        }
    }
}

fn request_manufactured_goods(
    trade: &mut MinorTradeState,
    market: &TradeMarket,
    rng: &mut SimulationRng,
) {
    // Reject the previous primary even if prices will rule out the new one.
    let primary = loop {
        let rolled = match rng.next_crt_rand() % 100 {
            0..=29 => TradeCommodity::Clothing,
            30..=59 => TradeCommodity::Furniture,
            60..=89 => TradeCommodity::Hardware,
            _ => TradeCommodity::Arms,
        };
        if Some(rolled) != trade.primary_manufactured_request {
            break rolled;
        }
    };
    trade.primary_manufactured_request = (market.rows[primary].price
        <= i32::from(trade.thresholds.primary_manufactured_price))
    .then_some(primary);
    trade.secondary_manufactured_request =
        MANUFACTURED_COMMODITIES.into_iter().find(|&commodity| {
            market.rows[commodity].price < i32::from(trade.thresholds.secondary_manufactured_price)
                && Some(commodity) != trade.primary_manufactured_request
        });
    for commodity in [
        trade.primary_manufactured_request,
        trade.secondary_manufactured_request,
    ]
    .into_iter()
    .flatten()
    {
        trade.offers[commodity.resource()] = -1;
    }
}

#[derive(QueryData)]
#[query_data(mutable)]
pub(super) struct TradePartner {
    status: &'static CountryStatus,
    player: &'static DiplomacyEligible,
    trade: &'static ForeignTradeState,
    capacities: &'static NationCapacities,
    ledger: &'static mut TradeLedger,
    stock: &'static mut Stockpile,
    auto: Option<&'static mut AutoGreatPowerState>,
}

pub(super) fn fill_trade_partners(
    mut rng: ResMut<SimulationRng>,
    diplomacy: Res<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut powers: Query<(&NationId, TradePartner)>,
) {
    let mut partners = MajorNationTable::default();
    for (&id, partner) in &mut powers {
        if eligible_great_power(partner.status) {
            let major =
                MajorNationId::from_nation(id).expect("only great powers fill partner requests");
            partners[major] = Some(partner);
        }
    }
    for buyer in MajorNationId::all() {
        let Some(requester) = &partners[buyer] else {
            continue;
        };
        let human = requester.player.0;
        let (goods, horses) = if human {
            let needs = &requester.ledger.item_potentials;
            (
                PROCESSED_NEED.map(|resource| (needs[resource] < 0).then_some(resource)),
                needs[ResourceKind::Horses] == -1,
            )
        } else {
            let mut goods = [None; PROCESSED_NEED.len()];
            goods[0] = requester
                .trade
                .interior_bid
                .map(|bid| bid.commodity.resource());
            (
                goods,
                requester.trade.purchase_priority[TradeCommodity::Horses] > 0,
            )
        };

        // All the buyer's materials share one ranking. Apply each response
        // immediately: a later buyer can change an earlier seller's ledger.
        if goods.iter().any(Option::is_some)
            && let Some(seller) = materials_supplier(buyer, human, &partners, &diplomacy, &mut rng)
        {
            let supplier = partners[seller].as_mut().unwrap();
            for resource in goods.into_iter().flatten() {
                if supplier.player.0 {
                    add_shortage_event(seller, buyer, resource, &mut pending);
                } else if resource == ResourceKind::Horses {
                    supplier.offer_horses();
                } else if human {
                    let standing = diplomacy.standings[seller.nation()][buyer.nation()];
                    let threshold = f64::from(standing) * RELATION_SCALE * RELATION_RAND_SCALE;
                    if f64::from(rng.next_crt_rand()) > threshold {
                        supplier.raise_temporary_stock(resource);
                    }
                } else if supplier.ledger.item_potentials[resource] != -1 {
                    supplier.ledger.set_item_potential(
                        resource,
                        supplier.stock[resource].min(10),
                        supplier.capacities,
                    );
                }
            }
        }

        if horses
            && let Some(seller) = horse_supplier(buyer, human, &partners, &diplomacy, &mut rng)
        {
            let supplier = partners[seller].as_mut().unwrap();
            if supplier.player.0 {
                add_shortage_event(seller, buyer, ResourceKind::Horses, &mut pending);
            } else {
                supplier.offer_horses();
            }
        }
    }
}

impl TradePartnerItem<'_, '_> {
    fn offer_horses(&mut self) {
        let horses = self.stock[ResourceKind::Horses];
        if horses != 0 && self.ledger.item_potentials[ResourceKind::Horses] != -1 {
            self.ledger.set_item_potential(
                ResourceKind::Horses,
                i16::from(horses != 1) + 1,
                self.capacities,
            );
        }
    }

    fn raise_temporary_stock(&mut self, resource: ResourceKind) {
        if let Some(processed) = ProcessedTradeCommodity::from_resource(resource)
            && let Some(auto) = &mut self.auto
        {
            auto.trade.temporary_processed_stock[processed] += 4;
        }
        self.stock.wrapping_add(resource, 4);
        let potential = self.ledger.item_potentials[resource];
        self.ledger
            .set_item_potential(resource, potential + 4, self.capacities);
    }
}

fn materials_supplier(
    buyer: MajorNationId,
    human: bool,
    partners: &MajorNationTable<Option<TradePartnerItem<'_, '_>>>,
    diplomacy: &DiplomacyState,
    rng: &mut SimulationRng,
) -> Option<MajorNationId> {
    // Every equal comparison consumes a draw, including human candidates
    // later skipped by a player. Keep retail's insertion and tie order.
    let standings = &diplomacy.standings[buyer.nation()];
    let mut ranked = [buyer; MAJOR_NATION_COUNT];
    let mut len = 0;
    for seller in MajorNationId::all() {
        let Some(supplier) = &partners[seller] else {
            continue;
        };
        if seller == buyer || *supplier.status != CountryStatus::Independent {
            continue;
        }
        let index = ranked[..len]
            .iter()
            .position(|other| precedes(standings[seller.nation()], standings[other.nation()], rng))
            .unwrap_or(len);
        ranked.copy_within(index..len, index + 1);
        ranked[index] = seller;
        len += 1;
    }
    ranked[..len]
        .iter()
        .rev()
        .copied()
        .find(|&seller| !human || !partners[seller].as_ref().unwrap().player.0)
}

fn horse_supplier(
    buyer: MajorNationId,
    human: bool,
    partners: &MajorNationTable<Option<TradePartnerItem<'_, '_>>>,
    diplomacy: &DiplomacyState,
    rng: &mut SimulationRng,
) -> Option<MajorNationId> {
    let suppliers = MajorNationTable::from_fn(|seller| {
        seller != buyer
            && partners[seller].is_some()
            && !at_war(seller.nation(), buyer.nation(), diplomacy)
    });
    // The human fallback retries until it finds a supplier. A war or
    // elimination can leave no valid draw. Ministers always try up to 20.
    if human && !suppliers.iter().any(|&available| available) {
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

/// Price adjustments must observe all partner edits, including those
/// made by later requesters to earlier sellers.
pub(super) fn tally_major_trade_bids(
    turn: Res<TurnState>,
    mut market: ResMut<TradeMarket>,
    roster: Res<NationEntities>,
    powers: Query<(&NationId, &CountryStatus, &TradeLedger)>,
) {
    let base = offer_base(turn.economic_turn, &MAJOR_RATES);
    for (&id, status, ledger) in powers.iter_many(roster.in_slot_order()).matched() {
        if !eligible_great_power(status) {
            continue;
        }
        for commodity in all_trade_commodities() {
            let metric = ledger.item_potentials[commodity.resource()];
            let row = &mut market.rows[commodity];
            row.current_offer_by_nation[id] = metric;
            if metric < 0 {
                row.request_count += 1;
            } else if metric > 0 {
                row.offer_count += 1;
                row.amount_offered += i32::from(metric);
                row.adjusted_offer_count += offer_factor(base, metric).min(2.0);
            }
        }
    }
}

fn add_shortage_event(
    subject: MajorNationId,
    affected: MajorNationId,
    resource: ResourceKind,
    pending: &mut PendingWorkState,
) {
    for event in &mut pending.newspaper_events {
        if let PendingNewspaperEvent::Shortage {
            subject: existing_subject,
            affected_nations,
            resource: existing_resource,
        } = event
            && *existing_subject == subject
            && *existing_resource == resource
        {
            affected_nations[affected.nation()] = true;
            return;
        }
    }
    let mut affected_nations = NationTable::default();
    affected_nations[affected.nation()] = true;
    pending
        .newspaper_events
        .push(PendingNewspaperEvent::Shortage {
            subject,
            affected_nations,
            resource,
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use crate::{NationAccess, StartGame};
    use bevy_ecs::system::RunSystemOnce;

    #[test]
    fn offer_rates_change_at_the_first_quarter_of_each_new_decade() {
        for rates in [&MAJOR_RATES[..], &MINOR_RATES[..]] {
            assert_eq!(offer_base(0, rates), 1.10);
            for (index, &rate) in rates.iter().enumerate() {
                let boundary = 4 * (11 + 10 * index as i32);
                assert_eq!(offer_base(boundary - 1, rates), rate);
                assert_eq!(
                    offer_base(boundary, rates),
                    rates.get(index + 1).copied().unwrap_or(1.01)
                );
            }
        }
        assert_eq!(offer_factor(1.10, 1), 1.0);
        assert!(offer_factor(1.10, 23) < offer_factor(1.10, 24));
        assert_eq!(offer_factor(1.10, 24), offer_factor(1.10, 25));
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
        world.run_system_once(fill_trade_partners).unwrap();
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        assert!(
            world
                .resource::<PendingWorkState>()
                .newspaper_events
                .is_empty()
        );

        world.nation_mut::<DiplomacyEligible>(buyer).0 = false;
        world
            .nation_mut::<ForeignTradeState>(buyer)
            .purchase_priority[TradeCommodity::Horses] = 1;
        world.run_system_once(fill_trade_partners).unwrap();
        for _ in 0..20 {
            expected.next_crt_rand();
        }
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        assert!(
            world
                .resource::<PendingWorkState>()
                .newspaper_events
                .is_empty()
        );

        world.resource_mut::<DiplomacyState>().relationships[rival.nation()][buyer.nation()] =
            DiplomaticRelationship::Peace;
        world.nation_mut::<DiplomacyEligible>(buyer).0 = true;
        while expected.next_crt_rand() % 7 != i32::from(rival.get()) {}
        world.run_system_once(fill_trade_partners).unwrap();
        assert_eq!(*world.resource::<SimulationRng>(), expected);
        assert!(matches!(
            world.resource::<PendingWorkState>().newspaper_events.as_slice(),
            [PendingNewspaperEvent::Shortage { subject, resource: ResourceKind::Horses, .. }]
                if *subject == rival
        ));
    }

    #[test]
    fn late_partner_requests_are_applied_to_the_live_seller_before_tally() {
        let mut state = game_state();
        let seller = MajorNationId::new(0);
        let minister = MajorNationId::new(1);
        let player = MajorNationId::new(2);
        for id in MajorNationId::all().skip(3) {
            state.nations.majors.shift_remove(&id);
        }
        let major = state.nations.major_mut(seller);
        major.auto = Some(Default::default());
        major.economy.diplomacy_eligible.0 = false;
        major.economy.capacities.trade_offer = 20;
        major.city.stockpile[ResourceKind::Steel] = 10;
        let buyer = &mut state.nations.major_mut(minister).economy;
        buyer.diplomacy_eligible.0 = false;
        buyer.foreign_trade.interior_bid = Some(ForeignTradeBid {
            commodity: TradeCommodity::Steel,
            amount: 1,
        });
        state
            .nations
            .major_mut(player)
            .economy
            .ledger
            .item_potentials[ResourceKind::Steel] = -1;
        state.diplomacy.standings[minister.nation()][seller.nation()] = 255;
        state.diplomacy.standings[minister.nation()][player.nation()] = 0;
        state.diplomacy.standings[player.nation()][seller.nation()] = 255;
        state.diplomacy.standings[player.nation()][minister.nation()] = 0;
        state.diplomacy.standings[seller.nation()][player.nation()] = 0;
        let mut expected = state.rng;
        expected.next_crt_rand();
        let world = &mut state.start();
        Schedule::default()
            .add_systems((fill_trade_partners, tally_major_trade_bids).chain())
            .run(world);
        // The minister sets the offer to ten, then the player's request
        // raises it by four. Reversing the requests would cap it at ten.
        let row = &world.resource::<TradeMarket>().rows[TradeCommodity::Steel];
        assert_eq!(row.current_offer_by_nation[seller.nation()], 14);
        assert_eq!(row.amount_offered, 14);
        assert_eq!(world.nation::<Stockpile>(seller)[ResourceKind::Steel], 14);
        assert_eq!(*world.resource::<SimulationRng>(), expected);
    }
}
