//! Merchant convoys are checked after fleet combat, while escorts still exist.

use super::*;
use crate::market::all_trade_commodities;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use bevy_ecs::prelude::{Res, ResMut, World};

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

/// TNavyMgr::ResolveNavalInteractions. The second pass reads the mutated
/// deal books: an interruption can have cancelled both sides' entries.
pub(super) fn resolve_naval_interactions(world: &mut World) {
    let mut queue = world.access(|navy: Navy| navy.task_force_ids());
    queue.reverse();
    if queue.is_empty() {
        return;
    }
    for port in [TradePort::Home, TradePort::Counterparty] {
        for major in MajorNationId::all() {
            if world.access(|nations: Res<Nations>| {
                !nation_is_eligible_for_optional_phase(major.nation(), &nations)
            }) {
                continue;
            }
            for commodity in all_trade_commodities() {
                let count =
                    world.resource::<Nations>().major(major).economy.deal_book[commodity].len();
                for i in 0..count {
                    let deal =
                        world.resource::<Nations>().major(major).economy.deal_book[commodity][i];
                    if deal.amount == 0 {
                        continue;
                    }
                    let owner = match port {
                        TradePort::Home => major.nation(),
                        TradePort::Counterparty => deal.nation,
                    };
                    let Some(zone) = world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
                        first_port_zone_for_nation(owner, &map, &ocean)
                    }) else {
                        continue;
                    };
                    if let Some((force, outcome)) =
                        try_merchant_interception(&queue, major, zone, deal.amount, world)
                    {
                        world.access(|mut rng: ResMut<RngState>, mut nations: ResMut<Nations>, mut navy: NavyMut, mut battle_reports: ResMut<BattleReports>| intercept_deal(major, commodity, deal, port, force, outcome, &mut rng, &mut nations, &mut navy, &mut battle_reports));
                    }
                }
            }
        }
    }
}

/// TNavyMgr::TryMerchantInterception rerolls each healthy escort even when
/// no hostile force ultimately qualifies to intercept this convoy.
fn try_merchant_interception(
    queue: &[TaskForceId],
    major: MajorNationId,
    zone: OceanZoneId,
    amount: i16,
    world: &mut World,
) -> Option<(TaskForceId, Interception)> {
    let nation = major.nation();
    let ZoneKind::PortZone(port) = &world.resource::<Ocean>().zones[usize::from(zone.get())] else {
        return None;
    };
    let owner = world.resource::<MapMgr>()[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation);
    let sea = port.zone.primary_neighbors.first().copied();
    let escort = world.access(|navy: Navy| {
        queue.iter().copied().find(|&id| {
            let force = navy.task_force(id);
            force.nation == nation && force.order == TaskForceOrder::Escort
        })
    });
    world.access(
        |mut rng: ResMut<RngState>, nations: Res<Nations>, mut navy: NavyMut| {
            if let Some(escort) = escort {
                let capacity = &nations.major(major).economy.capacities;
                let used = capacity
                    .trade_offer
                    .wrapping_sub(capacity.available_merchant);
                let chance = (i32::from(amount) * 100)
                    .checked_div(i32::from(used))
                    .unwrap_or(0) as i16;
                navy.select_ships(escort, |ship| {
                    ship.strength >= ship_stock_cap(ship.ship_type)
                        && rng.next_crt_rand() % 100 < i32::from(chance)
                });
            }
        },
    );

    for &id in queue {
        let Some((base, attacker, order, aggression, count)) = world.access(|navy: Navy| {
            let force = navy.task_force(id);
            if force.defeated || force.is_empty() {
                return None;
            }
            let base = match force.order {
                TaskForceOrder::Blockade if force.target == TaskForceTarget::Zone(zone) => 50,
                TaskForceOrder::Patrol if Some(force.location) == sea => 20,
                _ => return None,
            };
            Some((
                base,
                force.nation,
                force.order,
                force.aggression,
                force.ships().len() as i32,
            ))
        }) else {
            continue;
        };
        let at_war = world.access(
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<Nations>| {
                attacker != nation
                    && nation_pair_war_stamp_out_of_date(
                        attacker,
                        Some(nation),
                        &turn,
                        &diplomacy,
                        &nations,
                    )
            },
        );
        let blockaded_minor = world.access(
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<Nations>| {
                order == TaskForceOrder::Blockade
                    && owner.is_some_and(|id| MajorNationId::from_nation(id).is_none())
                    && nation_pair_war_stamp_out_of_date(
                        attacker, owner, &turn, &diplomacy, &nations,
                    )
            },
        );
        if !at_war && !blockaded_minor {
            continue;
        }
        // Earlier raiders can have sunk part or all of this escort.
        let active = world.access(|navy: Navy| {
            escort.map_or(0, |id| navy.task_force(id).selected_ships().count() as i32)
        });
        let threshold = world.access(|nations: Res<Nations>, navy: Navy| {
            let city = &nations.major(major).city;
            let hold = city.average_allocation_weight_times_ten() as i16;
            let cargo = if hold > 0 { amount / hold } else { hold };
            (base + count + active + task_force_deci_speed(id, &navy)
                - city.average_descriptor_weight_times_ten()
                + i32::from(cargo)
                - 10) as i16
        });
        if world.resource_mut::<RngState>().next_crt_rand() % 100 >= i32::from(threshold) {
            continue;
        }
        let hostile = world.access(
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<Nations>| {
                nation_pair_war_stamp_out_of_date(
                    nation,
                    Some(attacker),
                    &turn,
                    &diplomacy,
                    &nations,
                )
            },
        );
        if let Some(escort) = escort.filter(|_| active > 0) {
            let guard = world.access(|navy: Navy| task_force_battle_strength(escort, &navy));
            let raider = world.access(|navy: Navy| task_force_battle_strength(id, &navy));
            if hostile {
                let priority = NavalAggressionTable::from_array([200, 100, 50])[aggression];
                if i32::from(raider as i16) * 100 < priority * i32::from(guard as i16) {
                    world.access(|navy: Navy, mut battle_reports: ResMut<BattleReports>| {
                        report_escort_deterrence(id, escort, &navy, &mut battle_reports)
                    });
                } else {
                    resolve_strategic_naval_battle(id, escort, world);
                }
                // In the single-player strategic path, fighting the escorts
                // consumes this force's chance at the convoy, even on victory.
                continue;
            }
            if guard * 3 >= raider {
                continue;
            }
        }
        let outcome = if hostile {
            let roll = world.resource_mut::<RngState>().next_crt_rand() % 100;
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
        return Some((id, outcome));
    }
    None
}

fn report_escort_deterrence(
    attacker: TaskForceId,
    escort: TaskForceId,
    navy: &Navy,
    battle_reports: &mut BattleReports,
) {
    battle_reports.push(BattleReport {
        participant: Some(BattleReportSideSlot::Right),
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::SeaBattle(navy.task_force(attacker).location),
        sides: BattleReportSideTable::from_array([attacker, escort].map(|id| {
            let force = navy.task_force(id);
            naval_report_side(
                force.nation,
                &force.ship_ids().collect::<Vec<_>>(),
                force.order,
                navy,
            )
        })),
    });
}

fn intercept_deal(
    major: MajorNationId,
    commodity: TradeCommodity,
    deal: TradeDealBookEntry,
    port: TradePort,
    force: TaskForceId,
    outcome: Interception,
    rng: &mut RngState,
    nations: &mut Nations,
    navy: &mut NavyMut,
    battle_reports: &mut BattleReports,
) {
    let (buyer, seller) = match deal.kind {
        DealBookEntryKind::Offer => (major.nation(), deal.nation),
        DealBookEntryKind::Accept => (deal.nation, major.nation()),
    };
    let outbound = match port {
        TradePort::Home => deal.kind == DealBookEntryKind::Offer,
        TradePort::Counterparty => deal.kind == DealBookEntryKind::Accept,
    };
    if port == TradePort::Counterparty && outbound && outcome == Interception::TurnBack {
        return;
    }

    let attacker = navy.as_readonly().task_force(force).nation;
    let mut victims = ShipTypeTable::default();
    let lost = if outcome == Interception::TurnBack {
        0
    } else {
        nations
            .major_mut(major)
            .city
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
        if captured && let Some(nation) = MajorNationId::from_nation(attacker) {
            let held = &mut nations.major_mut(nation).city.ship_order_count_by_type[ship];
            *held = held.wrapping_add(count);
        }
    }

    if cargo_lost {
        adjust_convoy_cargo(buyer, resource, -lost, nations);
        if captured {
            adjust_convoy_cargo(attacker, resource, lost, nations);
            details.push(BattleReportUnit {
                kind: BattleReportUnitKind::Resource(resource),
                stock_or_required: lost,
                strength_bucket: 0,
                name: String::new(),
                detail_identity: BATTLE_REPORT_ITEM_IDENTITY,
            });
        }
    }

    navy.award_experience(force, i32::from(deal.amount) + 3 * i32::from(lost));
    let navy = navy.as_readonly();
    let fleet = navy.task_force(force);
    battle_reports.push(BattleReport {
        participant: Some(BattleReportSideSlot::Left),
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::MerchantInterception(fleet.location),
        sides: BattleReportSideTable::from_array([
            naval_report_side(
                attacker,
                &fleet.ship_ids().collect::<Vec<_>>(),
                fleet.order,
                &navy,
            ),
            BattleReportSide {
                nation: major.nation(),
                children: details,
                caption: None,
                task_force_order: None,
            },
        ]),
    });

    // An outbound ship stopped at the buyer's port never completed the
    // purchase. A loaded ship turned back intact unwinds it the same way.
    let cancelled = !cargo_lost && (!outbound || port == TradePort::Home);
    if port == TradePort::Home || cancelled {
        let refund = i32::from(deal.amount).wrapping_mul(deal.unit_price);
        for (nation, delta) in [(seller, refund.wrapping_neg()), (buyer, refund)] {
            if let Some(common) = nations.common_mut(nation) {
                common.treasury = common.treasury.wrapping_add(delta);
            }
            if let Some(power) = MajorNationId::from_nation(nation)
                && let Some(major) = nations.majors.get_mut(&power)
            {
                let budget = if nation == buyer {
                    &mut major.economy.budget_pool_delta
                } else {
                    &mut major.economy.budget_pool_base
                };
                *budget = budget.wrapping_sub(refund);
            }
        }
    }
    if cancelled {
        adjust_convoy_cargo(seller, resource, deal.amount, nations);
    }
    if cargo_lost || cancelled {
        for (nation, partner, status) in [(seller, buyer, -123_457), (buyer, seller, -123_459)] {
            if let Some(power) = MajorNationId::from_nation(nation)
                && let Some(major) = nations.majors.get_mut(&power)
                && let Some(entry) = major.economy.deal_book[commodity]
                    .iter_mut()
                    .find(|e| e.nation == partner)
            {
                entry.amount = 0;
                entry.unit_price = if cargo_lost { -123_456 } else { status };
            }
        }
    }
}

fn adjust_convoy_cargo(
    nation: NationId,
    resource: ResourceKind,
    amount: i16,
    nations: &mut Nations,
) {
    if let Some(power) = MajorNationId::from_nation(nation)
        && let Some(major) = nations.majors.get_mut(&power)
    {
        let cargo = &mut major.economy.purchased_items_by_resource[resource];
        *cargo = cargo.wrapping_add(amount);
    }
}
