//! Merchant convoys are checked after fleet combat, while escorts still exist.

use super::*;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use imperialism_model::{
    BATTLE_REPORT_ITEM_IDENTITY, BATTLE_REPORT_MERC_IDENTITY, BATTLE_REPORT_RUPT_IDENTITY,
    BattleReport, BattleReportKind, BattleReportSide, BattleReportSideSlot, BattleReportSideTable,
    BattleReportUnit, BattleReportUnitKind, BattleReports, BudgetPool, CountryStatus, DealBook,
    DealBookEntryKind, Defeated, DiplomacyState, Experience, FleetMembers, FleetRoster, JoinsOrder,
    MajorNationId, MapMgr, NationCapacities, NationEntities, NationId, NavalAggression, Ocean,
    OceanZoneId, OutputCounts, Owner, ResourceKind, SeaZone, ShipType, ShipTypeTable,
    SimulationRng, Strength, TaskForceOrder, TaskForceTarget, TileOwnerTag, TradeCommodity,
    TradeDealBookEntry, TradeLedger, Treasury, TurnState, ZoneKind, all_trade_commodities,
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

/// TNavyMgr::ResolveNavalInteractions. The second pass reads the mutated
/// deal books: an interruption can have cancelled both sides' entries.
pub(super) fn resolve_naval_interactions(world: &mut World) {
    let queue: Vec<_> = world
        .resource::<FleetRoster>()
        .task_forces()
        .rev()
        .collect();
    if queue.is_empty() {
        return;
    }
    for port in [TradePort::Home, TradePort::Counterparty] {
        for major in MajorNationId::all() {
            if world.access(
                |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                    !nation_is_eligible_for_optional_phase(major.nation(), &nations, &statuses)
                },
            ) {
                continue;
            }
            for commodity in all_trade_commodities() {
                let count = world.nation::<DealBook>(major).0[commodity].len();
                for i in 0..count {
                    let deal = world.nation::<DealBook>(major).0[commodity][i];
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
                        intercept_deal(major, commodity, deal, port, force, outcome, world);
                    }
                }
            }
        }
    }
}

/// TNavyMgr::TryMerchantInterception rerolls each healthy escort even when
/// no hostile force ultimately qualifies to intercept this convoy.
fn try_merchant_interception(
    queue: &[Entity],
    major: MajorNationId,
    zone: OceanZoneId,
    amount: i16,
    world: &mut World,
) -> Option<(Entity, Interception)> {
    let nation = major.nation();
    let ZoneKind::PortZone(port) = &world.resource::<Ocean>().zones[usize::from(zone.get())] else {
        return None;
    };
    let owner = world.resource::<MapMgr>()[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation);
    let sea = port.zone.primary_neighbors.first().copied();
    let escort = queue.iter().copied().find(|&force| {
        world.get::<Owner>(force) == Some(&Owner(nation))
            && world.get::<TaskForceOrder>(force) == Some(&TaskForceOrder::Escort)
    });
    world.access(
        |mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         capacities: Query<&NationCapacities>,
         forces: Query<&FleetMembers>,
         mut ships: Query<(&ShipType, &Strength, &mut JoinsOrder)>| {
            if let Some(escort) = escort {
                let capacity = nations.read(major, &capacities);
                let used = capacity
                    .trade_offer
                    .wrapping_sub(capacity.available_merchant);
                let chance = (i32::from(amount) * 100)
                    .checked_div(i32::from(used))
                    .unwrap_or(0) as i16;
                for ship in forces.get(escort).into_iter().flat_map(FleetMembers::iter) {
                    let (&ship_type, strength, mut joins) =
                        ships.get_mut(ship).expect("a member is a ship");
                    let sails = strength.0 >= ship_stock_cap(ship_type)
                        && rng.next_crt_rand() % 100 < i32::from(chance);
                    joins.set_if_neq(JoinsOrder(sails));
                }
            }
        },
    );

    for &id in queue {
        let Some((base, attacker, order, aggression, count)) = world.access(
            |forces: Query<(
                &Owner,
                &SeaZone,
                &TaskForceOrder,
                &TaskForceTarget,
                &NavalAggression,
                &Defeated,
                &FleetMembers,
            )>| {
                let (owner, location, &order, &target, &aggression, defeated, members) =
                    forces.get(id).ok()?;
                if defeated.0 {
                    return None;
                }
                let base = match order {
                    TaskForceOrder::Blockade if target == TaskForceTarget::Zone(zone) => 50,
                    TaskForceOrder::Patrol if Some(location.0) == sea => 20,
                    _ => return None,
                };
                Some((base, owner.0, order, aggression, members.len() as i32))
            },
        ) else {
            continue;
        };
        let at_war = world.access(
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<NationEntities>| {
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
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<NationEntities>| {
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
        let active = world.access(|forces: Query<&FleetMembers>, ships: Query<&JoinsOrder>| {
            let members = escort.and_then(|escort| forces.get(escort).ok());
            ships
                .iter_many(members.into_iter().flat_map(FleetMembers::iter))
                .flatten()
                .filter(|joins| joins.0)
                .count() as i32
        });
        let threshold = world.access(
            |nations: Res<NationEntities>,
             output_counts: Query<&OutputCounts>,
             forces: Query<&FleetMembers>,
             ships: Query<(&ShipType, &JoinsOrder)>| {
                let hold = nations
                    .city(major, &output_counts)
                    .average_allocation_weight_times_ten() as i16;
                let cargo = if hold > 0 { amount / hold } else { hold };
                let speed = deci_speed(forces.get(id).expect("the raider has ships"), &ships);
                (base + count + active + speed
                    - nations
                        .city(major, &output_counts)
                        .average_descriptor_weight_times_ten()
                    + i32::from(cargo)
                    - 10) as i16
            },
        );
        if world.resource_mut::<SimulationRng>().next_crt_rand() % 100 >= i32::from(threshold) {
            continue;
        }
        let hostile = world.access(
            |turn: Res<TurnState>, diplomacy: Res<DiplomacyState>, nations: Res<NationEntities>| {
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
            let [guard, raider] = world.access(
                |forces: Query<&FleetMembers>,
                 ships: Query<(&ShipType, &Strength, &Experience)>| {
                    [escort, id].map(|force| {
                        battle_strength(forces.get(force).expect("the force has ships"), &ships)
                    })
                },
            );
            if hostile {
                let priority = NavalAggressionTable::from_array([200, 100, 50])[aggression];
                if i32::from(raider as i16) * 100 < priority * i32::from(guard as i16) {
                    let sides = [id, escort].map(|force| report_side(force, world));
                    let location = world.get::<SeaZone>(id).expect("the raider exists").0;
                    world.resource_mut::<BattleReports>().push(BattleReport {
                        participant: Some(BattleReportSideSlot::Right),
                        displayed_side: BattleReportSideSlot::Left,
                        kind: BattleReportKind::SeaBattle(location),
                        sides: BattleReportSideTable::from_array(sides),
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
            let roll = world.resource_mut::<SimulationRng>().next_crt_rand() % 100;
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

fn report_side(force: Entity, world: &mut World) -> BattleReportSide {
    world.access(
        |forces: Query<(&Owner, &TaskForceOrder, &FleetMembers)>, ships: Query<ReportedShip>| {
            let (owner, &order, members) = forces.get(force).expect("the force has ships");
            naval_report_side(owner.0, &members.iter().collect::<Vec<_>>(), order, &ships)
        },
    )
}

fn intercept_deal(
    major: MajorNationId,
    commodity: TradeCommodity,
    deal: TradeDealBookEntry,
    port: TradePort,
    force: Entity,
    outcome: Interception,
    world: &mut World,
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

    let attacker = world.get::<Owner>(force).expect("the raider exists").0;
    let mut victims = ShipTypeTable::default();
    let lost = if outcome == Interception::TurnBack {
        0
    } else {
        world.access(
            |mut rng: ResMut<SimulationRng>,
             nations: Res<NationEntities>,
             mut output_counts: Query<&mut OutputCounts>| {
                nations
                    .city_mut(major, &mut output_counts)
                    .allocate_random_resource_counts(deal.amount, &mut victims, &mut rng)
            },
        ) as i16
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
            let held = &mut world
                .city_mut::<OutputCounts>(nation)
                .into_inner()
                .ship_order_count_by_type[ship];
            *held = held.wrapping_add(count);
        }
    }

    if cargo_lost {
        world.access(
            |nations: Res<NationEntities>, mut ledgers: Query<&mut TradeLedger>| {
                adjust_convoy_cargo(buyer, resource, -lost, &nations, &mut ledgers)
            },
        );
        if captured {
            world.access(
                |nations: Res<NationEntities>, mut ledgers: Query<&mut TradeLedger>| {
                    adjust_convoy_cargo(attacker, resource, lost, &nations, &mut ledgers)
                },
            );
            details.push(BattleReportUnit {
                kind: BattleReportUnitKind::Resource(resource),
                stock_or_required: lost,
                strength_bucket: 0,
                name: String::new(),
                detail_identity: BATTLE_REPORT_ITEM_IDENTITY,
            });
        }
    }

    world
        .run_system_cached_with(
            crate::navy::award_experience,
            (force, i32::from(deal.amount) + 3 * i32::from(lost)),
        )
        .expect("the world runs a game");
    let raider = report_side(force, world);
    let location = world.get::<SeaZone>(force).expect("the raider exists").0;
    world.resource_mut::<BattleReports>().push(BattleReport {
        participant: Some(BattleReportSideSlot::Left),
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::MerchantInterception(location),
        sides: BattleReportSideTable::from_array([
            raider,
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
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut budgets: Query<&mut BudgetPool>| {
                for (nation, delta) in [(seller, refund.wrapping_neg()), (buyer, refund)] {
                    if let Some(mut treasury) = nations.get_mut(nation, &mut treasuries) {
                        treasury.0 = treasury.0.wrapping_add(delta);
                    }
                    if let Some(mut budget) = nations.get_mut(nation, &mut budgets) {
                        let pool = if nation == buyer {
                            &mut budget.budget_pool_delta
                        } else {
                            &mut budget.budget_pool_base
                        };
                        *pool = pool.wrapping_sub(refund);
                    }
                }
            },
        );
    }
    if cancelled {
        world.access(
            |nations: Res<NationEntities>, mut ledgers: Query<&mut TradeLedger>| {
                adjust_convoy_cargo(seller, resource, deal.amount, &nations, &mut ledgers)
            },
        );
    }
    if cargo_lost || cancelled {
        world.access(
            |nations: Res<NationEntities>, mut deal_books: Query<&mut DealBook>| {
                for (nation, partner, status) in
                    [(seller, buyer, -123_457), (buyer, seller, -123_459)]
                {
                    if let Some(mut deals) = nations.get_mut(nation, &mut deal_books)
                        && let Some(entry) =
                            deals.0[commodity].iter_mut().find(|e| e.nation == partner)
                    {
                        entry.amount = 0;
                        entry.unit_price = if cargo_lost { -123_456 } else { status };
                    }
                }
            },
        );
    }
}

fn adjust_convoy_cargo(
    nation: NationId,
    resource: ResourceKind,
    amount: i16,
    nations: &NationEntities,
    ledgers: &mut Query<&mut TradeLedger>,
) {
    if let Some(power) = MajorNationId::from_nation(nation)
        && nations.contains(power)
    {
        let cargo = &mut nations
            .write(power, ledgers)
            .into_inner()
            .purchased_items_by_resource[resource];
        *cargo = cargo.wrapping_add(amount);
    }
}
