//! Merchant convoys are checked after fleet combat, while escorts still exist.

use super::combat::Fleet;
use super::*;
use crate::military_phase::eligible_great_power;
use bevy_ecs::query::QueryData;
use imperialism_model::{
    BATTLE_REPORT_ITEM_IDENTITY, BATTLE_REPORT_MERC_IDENTITY, BATTLE_REPORT_RUPT_IDENTITY,
    BudgetPool, CountryStatus, DealBook, DealBookEntryKind, NationCapacities, NationTable,
    OutputCounts, ResourceKind, ShipTypeTable, TradeCommodity, TradeDealBookEntry, TradeLedger,
    Treasury, ZoneKind, all_trade_commodities,
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum TradePort {
    Home,
    Counterparty,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Interception {
    TurnBack,
    Sink,
    Capture,
}

#[derive(QueryData)]
#[query_data(mutable)]
struct Shipping {
    capacities: &'static NationCapacities,
    output: &'static mut OutputCounts,
    ledger: &'static mut TradeLedger,
    budget: &'static mut BudgetPool,
    deals: &'static mut DealBook,
}

#[derive(QueryData)]
#[query_data(mutable)]
pub(super) struct Trader {
    nation: &'static NationId,
    status: &'static CountryStatus,
    treasury: &'static mut Treasury,
    shipping: Option<Shipping>,
}

impl ShippingItem<'_, '_> {
    fn adjust_cargo(&mut self, resource: ResourceKind, amount: i16) {
        let cargo = &mut self.ledger.purchased_items_by_resource[resource];
        *cargo = cargo.wrapping_add(amount);
    }
}

struct Convoy {
    nation: NationId,
    commodity: TradeCommodity,
    deal: TradeDealBookEntry,
    port: TradePort,
}

struct PortDefense {
    owner: Option<NationId>,
    raiders: Vec<(usize, i32)>,
}

/// TNavyMgr::ResolveNavalInteractions. Only port positions and orders are
/// fixed. Check live deals and surviving ships on both passes.
pub(super) fn resolve_naval_interactions(
    roster: Res<FleetRoster>,
    mut fleets: BattleFleets,
    mut traders: Query<Trader>,
    ocean: Res<Ocean>,
    map: Res<MapMgr>,
    turn: Res<TurnState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    mut rng: ResMut<SimulationRng>,
    mut reports: ResMut<BattleReports>,
    mut commands: Commands,
) {
    let mut line = fleets.ordered(roster.task_forces().rev().enumerate());
    if line.is_empty() {
        return;
    }
    let mut escorts = NationTable::<Option<usize>>::default();
    for (i, fleet) in line.iter().enumerate() {
        if fleet.order == TaskForceOrder::Escort {
            escorts[fleet.nation].get_or_insert(i);
        }
    }
    let zones = ocean.first_ports_by_nation(&map);
    let ports = NationTable::from_fn(|nation| {
        let zone = zones[nation]?;
        let ZoneKind::PortZone(port) = &ocean.zones[usize::from(zone.get())] else {
            return None;
        };
        let sea = port.zone.primary_neighbors.first().copied();
        let raiders = line
            .iter()
            .enumerate()
            .filter_map(|(i, fleet)| match fleet.order {
                TaskForceOrder::Blockade if fleet.target == TaskForceTarget::Zone(zone) => {
                    Some((i, 50))
                }
                TaskForceOrder::Patrol if Some(fleet.zone) == sea => Some((i, 20)),
                _ => None,
            })
            .collect();
        Some(PortDefense {
            owner: map[port.port_tile]
                .owner_nation
                .and_then(TileOwnerTag::nation),
            raiders,
        })
    });
    let mut accounts = NationTable::from_fn(|_| None);
    for trader in &mut traders {
        let nation = *trader.nation;
        accounts[nation] = Some(trader);
    }
    // A settlement can zero an entry, but never inserts or reorders one.
    // Keep only the indices in retail order so both passes see live amounts.
    let mut routes = Vec::new();
    for nation in MajorNationId::all().map(MajorNationId::nation) {
        let Some(TraderItem {
            status,
            shipping: Some(shipping),
            ..
        }) = &accounts[nation]
        else {
            continue;
        };
        if !eligible_great_power(status) {
            continue;
        }
        for commodity in all_trade_commodities() {
            for (index, deal) in shipping.deals.0[commodity].iter().enumerate() {
                if deal.amount != 0 {
                    routes.push((nation, commodity, index));
                }
            }
        }
    }

    let at_war = |a, b| nation_pair_war_stamp_out_of_date(a, Some(b), &turn, &diplomacy, &nations);
    for port in [TradePort::Home, TradePort::Counterparty] {
        for &(nation, commodity, index) in &routes {
            let trader = accounts[nation].as_mut().expect("a convoy has a trader");
            let shipping = trader.shipping.as_mut().expect("a great power ships goods");
            let deal = shipping.deals.0[commodity][index];
            if deal.amount == 0 {
                continue;
            }
            let destination = match port {
                TradePort::Home => nation,
                TradePort::Counterparty => deal.nation,
            };
            let Some(defense) = &ports[destination] else {
                continue;
            };
            let convoy = Convoy {
                nation,
                commodity,
                deal,
                port,
            };
            if let Some((force, outcome)) = convoy.intercept(
                shipping,
                defense,
                escorts[nation],
                &mut line,
                at_war,
                &mut rng,
                &mut reports,
                &mut commands,
            ) {
                reports.push(convoy.settle(&mut accounts, &mut line[force], outcome, &mut rng));
            }
        }
    }
}

impl Convoy {
    fn intercept(
        &self,
        shipping: &ShippingItem,
        defense: &PortDefense,
        escort: Option<usize>,
        line: &mut [Fleet],
        at_war: impl Fn(NationId, NationId) -> bool,
        rng: &mut SimulationRng,
        reports: &mut BattleReports,
        commands: &mut Commands,
    ) -> Option<(usize, Interception)> {
        let amount = self.deal.amount;
        // Retail rerolls each healthy escort even when no raider qualifies.
        if let Some(escort) = escort {
            let capacity = shipping.capacities;
            let used = capacity
                .trade_offer
                .wrapping_sub(capacity.available_merchant);
            let chance = (i32::from(amount) * 100)
                .checked_div(i32::from(used))
                .unwrap_or(0) as i16;
            line[escort].assign_escorts(chance, rng);
        }
        let counts = &shipping.output;
        let hold = counts.average_allocation_weight_times_ten() as i16;
        let cargo = if hold > 0 { amount / hold } else { hold };
        for &(i, base) in &defense.raiders {
            let raider = &line[i];
            let attacker = raider.nation;
            if raider.defeated.0 || raider.count() == 0 {
                continue;
            }
            let blockaded_minor = raider.order == TaskForceOrder::Blockade
                && defense.owner.is_some_and(|id| {
                    MajorNationId::from_nation(id).is_none() && at_war(attacker, id)
                });
            if !blockaded_minor && (attacker == self.nation || !at_war(attacker, self.nation)) {
                continue;
            }
            let count = raider.count();
            let active = escort.map_or(0, |j| line[j].active());
            let threshold = (base + count + active + raider.deci_speed()
                - counts.average_descriptor_weight_times_ten()
                + i32::from(cargo)
                - 10) as i16;
            if rng.next_crt_rand() % 100 >= i32::from(threshold) {
                continue;
            }
            let hostile = at_war(self.nation, attacker);
            if let Some(j) = escort.filter(|_| active > 0) {
                let [raider, guard] = line.get_disjoint_mut([i, j]).expect("distinct orders");
                if hostile {
                    reports.push(if raider.avoids(guard) {
                        BattleReport {
                            participant: Some(BattleReportSideSlot::Right),
                            displayed_side: BattleReportSideSlot::Left,
                            kind: BattleReportKind::SeaBattle(raider.zone),
                            sides: BattleReportSideTable::from_array([
                                raider.report(),
                                guard.report(),
                            ]),
                        }
                    } else {
                        fight([raider, guard], rng, commands)
                    });
                    // Fighting the escort consumes this raider's chance even on victory.
                    continue;
                }
                if guard.strength() * 3 >= raider.strength() {
                    continue;
                }
            }
            let outcome = if hostile {
                let roll = rng.next_crt_rand() % 100;
                let bias = count + 10;
                if roll < bias {
                    Interception::Capture
                } else if roll < 2 * bias {
                    Interception::Sink
                } else {
                    Interception::TurnBack
                }
            } else {
                Interception::TurnBack
            };
            if self.port == TradePort::Counterparty
                && self.deal.kind == DealBookEntryKind::Accept
                && outcome == Interception::TurnBack
            {
                return None;
            }
            return Some((i, outcome));
        }
        None
    }

    fn settle(
        self,
        accounts: &mut NationTable<Option<TraderItem>>,
        force: &mut Fleet,
        outcome: Interception,
        rng: &mut SimulationRng,
    ) -> BattleReport {
        let Self {
            nation,
            commodity,
            deal,
            port,
        } = self;
        let (buyer, seller) = match deal.kind {
            DealBookEntryKind::Offer => (nation, deal.nation),
            DealBookEntryKind::Accept => (deal.nation, nation),
        };
        let outbound = match port {
            TradePort::Home => deal.kind == DealBookEntryKind::Offer,
            TradePort::Counterparty => deal.kind == DealBookEntryKind::Accept,
        };
        let attacker = force.nation;
        let mut victims = ShipTypeTable::default();
        let lost = if outcome == Interception::TurnBack {
            0
        } else {
            let trader = accounts[nation].as_mut().expect("a convoy has a trader");
            let shipping = trader.shipping.as_mut().expect("a great power ships goods");
            shipping
                .output
                .allocate_random_resource_counts(deal.amount, &mut victims, rng) as i16
        };

        let cargo_lost = !outbound && lost != 0;
        let resource = commodity.resource();
        let mut details = vec![BattleReportUnit {
            kind: BattleReportUnitKind::Resource(resource),
            stock_or_required: deal.amount,
            strength_bucket: i16::from(deal.nation.get()),
            name: String::new(),
            detail_identity: BATTLE_REPORT_RUPT_IDENTITY,
        }];
        let captured = outcome == Interception::Capture;

        for (ship, count) in victims {
            if count == 0 {
                continue;
            }
            for _ in 0..count {
                details.push(BattleReportUnit {
                    kind: BattleReportUnitKind::Ship(ship),
                    stock_or_required: i16::from(captured),
                    strength_bucket: 0,
                    name: String::new(),
                    detail_identity: BATTLE_REPORT_MERC_IDENTITY,
                });
            }
            if captured
                && let Some(shipping) = accounts[attacker]
                    .as_mut()
                    .and_then(|a| a.shipping.as_mut())
            {
                let held = &mut shipping.output.ship_order_count_by_type[ship];
                *held = held.wrapping_add(count);
            }
        }
        if cargo_lost {
            if let Some(shipping) = accounts[buyer].as_mut().and_then(|a| a.shipping.as_mut()) {
                shipping.adjust_cargo(resource, -lost);
            }
            if captured {
                if let Some(shipping) = accounts[attacker]
                    .as_mut()
                    .and_then(|a| a.shipping.as_mut())
                {
                    shipping.adjust_cargo(resource, lost);
                }
                details.push(BattleReportUnit {
                    kind: BattleReportUnitKind::Resource(resource),
                    stock_or_required: lost,
                    strength_bucket: 0,
                    name: String::new(),
                    detail_identity: BATTLE_REPORT_ITEM_IDENTITY,
                });
            }
        }

        // A turn-back can cancel both orders. A loss at home still refunds
        // the purchase even when the cargo cannot be returned to the seller.
        let cancelled = !cargo_lost && (!outbound || port == TradePort::Home);
        let refund = i32::from(deal.amount).wrapping_mul(deal.unit_price);
        for (id, partner, status) in [(seller, buyer, -123_457), (buyer, seller, -123_459)] {
            let Some(account) = &mut accounts[id] else {
                continue;
            };
            if port == TradePort::Home || cancelled {
                let delta = if id == buyer {
                    refund
                } else {
                    refund.wrapping_neg()
                };
                account.treasury.0 = account.treasury.0.wrapping_add(delta);
                if let Some(shipping) = &mut account.shipping {
                    let pool = if id == buyer {
                        &mut shipping.budget.budget_pool_delta
                    } else {
                        &mut shipping.budget.budget_pool_base
                    };
                    *pool = pool.wrapping_sub(refund);
                }
            }
            let Some(shipping) = &mut account.shipping else {
                continue;
            };
            if cancelled && id == seller {
                shipping.adjust_cargo(resource, deal.amount);
            }
            if (cargo_lost || cancelled)
                && let Some(entry) = shipping.deals.0[commodity]
                    .iter_mut()
                    .find(|e| e.nation == partner)
            {
                entry.amount = 0;
                entry.unit_price = if cargo_lost { -123_456 } else { status };
            }
        }
        force.award(i32::from(deal.amount) + 3 * i32::from(lost));
        BattleReport {
            participant: Some(BattleReportSideSlot::Left),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::MerchantInterception(force.zone),
            sides: BattleReportSideTable::from_array([
                force.report(),
                BattleReportSide {
                    nation,
                    children: details,
                    caption: None,
                    task_force_order: None,
                },
            ]),
        }
    }
}
