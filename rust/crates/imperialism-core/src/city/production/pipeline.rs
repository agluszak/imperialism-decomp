//! End-of-phase city production resolution.

use super::order_items::{produce_item, restock_item};
use super::*;
use crate::military::insert_named_ship;
use crate::news::announce_later;
use crate::recruitment::{produce_civilian_recruits, produce_military_recruits};
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};
use enum_map::Enum;

/// Resolves the city's retained production orders and starts its next
/// production cycle. This is retail `TCity::EndCityPhase`; unit objects are
/// committed after the city borrow is released.
pub fn end_city_phase(nation: MajorNationId, world: &mut World) {
    let produced_civilians = world.access(
        |nations: Res<NationEntities>,
         holdings: Query<&Holdings>,
         eligible: Query<&DiplomacyEligible>,
         mut capacities: Query<&mut NationCapacities>,
         mut pending_actions: Query<&mut PendingActions>,
         mut city_orders: Query<&mut CityOrders>,
         mut production: Query<&mut Production>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>,
         mut conditions: Query<&mut CityCondition>,
         mut phases: Query<&mut CityPhase>| {
            finish_production(
                nations.read(nation, &holdings).0.len(),
                nations.read(nation, &eligible),
                &mut nations.write(nation, &mut capacities),
                &mut nations.write(nation, &mut pending_actions),
                &mut nations.city_mut(nation, &mut city_orders),
                &mut nations.city_mut(nation, &mut production),
                &mut nations.city_mut(nation, &mut stockpiles),
                &mut nations.city_mut(nation, &mut workforces),
                &mut nations.city_mut(nation, &mut conditions),
                &mut nations.city_mut(nation, &mut phases),
            )
        },
    );

    for (kind, quantity) in produced_civilians {
        produce_civilian_recruits(nation, kind, quantity, world);
    }
}

/// Delivers what the city made, starts its next production cycle and returns
/// the civilians that finished training.
fn finish_production(
    owned_region_count: usize,
    eligible: &DiplomacyEligible,
    capacities: &mut NationCapacities,
    pending_actions: &mut PendingActions,
    orders: &mut CityOrders,
    production: &mut Production,
    stockpile: &mut Stockpile,
    workforce: &mut Workforce,
    condition: &mut CityCondition,
    phase: &mut CityPhase,
) -> CivilianUnitTable<i16> {
    phase.phase_counter += 1;
    stockpile.verify_stocks();
    if !eligible.0 {
        for resource in all_resources() {
            stockpile.wrapping_add(resource, phase.reserved_by_type[resource]);
        }
    }
    stockpile.verify_stocks();
    for resource in all_resources() {
        let input = &mut production.consumed_production_input_by_type[resource];
        stockpile.wrapping_add(resource, std::mem::take(input));
    }

    let previous_production_score = production.rolling_item_production_score;
    production.rolling_item_production_score = 0;
    produce_food_processing(&mut orders.food_processing, stockpile);
    for item in ManufacturedItem::ALL {
        produce_item(item, orders, production, stockpile);
    }
    for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
        let progress = &mut orders.training[level];
        produce_training(level, progress, workforce, pending_actions);
    }
    production.rolling_item_production_score =
        previous_production_score * 9 / 10 + production.rolling_item_production_score * 10;

    let mut produced_civilians = CivilianUnitTable::default();
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        let progress = &mut orders.civilian_recruitment[kind];
        produced_civilians[kind] = progress.quantity;
        progress.quantity = 0;
    }

    capacities.transport += orders.transport_capacity.finish_construction();
    for facility in ExpandableFacility::ALL {
        let quantity = orders.expansions[facility].finish_construction();
        production.production_accum[facility.slot()] += quantity;
        production.production_orders[facility.slot()] += quantity;
    }
    produce_population_growth(
        &mut orders.population_growth,
        pending_actions,
        production,
        workforce,
        owned_region_count,
    );

    if production.power_plant_upgrade_queued {
        production.power_plant_upgrade_queued = false;
        production.production_accum[CityFacilitySlot::PowerPlant] +=
            999 - production.production_orders[CityFacilitySlot::PowerPlant];
        production.production_orders[CityFacilitySlot::PowerPlant] = 999;
    }
    for resource in all_resources() {
        if stockpile[resource] > 9_999 {
            stockpile[resource] = 9_999;
        }
    }

    production.power_available = 0;
    condition.start_production_phase(workforce, stockpile);
    restock_power_plant(&mut orders.power_plant, production, stockpile, workforce);
    for item in ManufacturedItem::ALL {
        restock_item(item, orders, production, stockpile, workforce);
    }
    production.production_accum[CityFacilitySlot::RegionalPopulation] =
        region_capacity(pending_actions, owned_region_count);
    production.production_accum[CityFacilitySlot::Transport] =
        production.production_orders[CityFacilitySlot::Transport];
    produced_civilians
}

/// Resolves the Armory and Shipyard orders after potential calculation.
pub fn produce_city_units(nation: MajorNationId, world: &mut World) {
    // TCity::ProduceUnits announces the ships before the build slots,
    // but only launches them once those slots have finished.
    let ship_slots = (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize);
    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         autos: Query<&AutoGreatPowerState>,
         city_orders: Query<&CityOrders>,
         mut pending: ResMut<PendingWorkState>| {
            for slot in ship_slots.clone() {
                let order = &nations.city(nation, &city_orders).ships[slot];
                if order.progress.quantity == 0 || order.ship_type == ShipType::NoShip {
                    continue;
                }
                let unit = if order.ship_type.firepower() == 0 {
                    ProducedUnit::Merchant(order.ship_type)
                } else {
                    ProducedUnit::Warship(order.ship_type)
                };
                announce_later(
                    nation,
                    unit,
                    order.progress.quantity,
                    &turn,
                    &nations,
                    &autos,
                    &mut pending,
                );
            }
        },
    );

    let mut orders = world.city_mut::<CityOrders>(nation);
    let military = MilitaryRecruitOrderTable::from_fn(|category| {
        let order = &mut orders.military_recruitment[category];
        let produced = (order.unit_kind, order.progress.quantity);
        order.progress.quantity = 0;
        produced
    });
    let mut civilian_qty = CivilianUnitTable::default();
    for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
        civilian_qty[kind] = std::mem::take(&mut orders.civilian_recruitment[kind].quantity);
    }

    for (_, (unit_kind, quantity)) in military {
        produce_military_recruits(nation, unit_kind, quantity, world);
    }
    for (unit_kind, quantity) in civilian_qty {
        produce_civilian_recruits(nation, unit_kind, quantity, world);
    }
    for slot in ship_slots {
        produce_ship_order(nation, slot, world);
    }
}

/// Retail `TShipOrder::LaunchShip`: bump the type counter, create navy
/// objects for warships, clear the order, then queue navy-growth pending.
fn produce_ship_order(nation: MajorNationId, slot: ShipOrderSlot, world: &mut World) {
    let (ship_type, quantity) = {
        let order = &world.city::<CityOrders>(nation).ships[slot];
        (order.ship_type, order.progress.quantity)
    };
    if ship_type == ShipType::NoShip || quantity == 0 {
        return;
    }

    let mut counts = world.city_mut::<OutputCounts>(nation);
    let count = &mut counts.ship_order_count_by_type[ship_type];
    *count = count.wrapping_add(quantity);

    if ship_creates_navy_object(ship_type) {
        let location = world.access(
            |ocean: Res<Ocean>, nations: Res<NationEntities>, homes: Query<&HomeTile>| {
                port_zone_for_city_home(nation, &ocean, &nations, &homes)
            },
        );
        let nation_id = nation.nation();
        let strength = ship_stock_cap(ship_type);
        for _ in 0..quantity {
            insert_named_ship(
                ShipRecord {
                    ship_type,
                    location,
                    aggression: NavalAggression::Balanced,
                    nation: nation_id,
                    name: String::new(),
                    strength,
                    experience: 0,
                    selection: ShipSelection::Available,
                },
                world,
            );
        }
    }

    let order = &mut world.city_mut::<CityOrders>(nation).ships[slot];
    order.progress.quantity = 0;
    order.materials = ShipMaterials::default();

    world.access(
        |nations: Res<NationEntities>,
         mut pending_actions: Query<&mut PendingActions>,
         navy: FightingShips| {
            let mut pending = nations.write(nation, &mut pending_actions);
            queue_navy_growth_pending(nation, &mut pending, &navy);
        },
    );
}

fn port_zone_for_city_home(
    nation: MajorNationId,
    ocean: &Ocean,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
) -> OceanZoneId {
    let home = nations
        .read(nation, homes)
        .0
        .expect("a city that launches a warship has a home tile");
    // A newly built ship takes the first port in ordinal order.
    ocean
        .port_zones()
        .find_map(|(id, port)| port.contains_tile(home).then_some(id))
        .expect("a city that launches a warship has a port zone for its home tile")
}

fn queue_navy_growth_pending(
    nation: MajorNationId,
    pending_actions: &mut PendingActions,
    navy: &FightingShips,
) {
    let pending = &mut pending_actions.0[PendingActionKind::NavyGrowthReward];
    let Some(desired) = pending.growth_reward_level() else {
        return;
    };
    let nation_id = nation.nation();
    let arms: i32 = navy
        .iter()
        .filter(|(owner, ..)| owner.0 == nation_id)
        .map(|(_, _, &ship_type, ..)| i32::from(ship_order_costs(ship_type).arms))
        .sum();
    if arms < 25 {
        return;
    }
    let payload = if arms < 50 {
        (desired == 0).then_some(1)
    } else if arms < 100 {
        (desired < 2).then_some(2)
    } else if arms < 200 {
        (desired < 3).then_some(3)
    } else if arms < 300 {
        (desired < 4).then_some(4)
    } else if arms < 400 {
        (desired < 5).then_some(5)
    } else if arms < 500 {
        (desired < 6).then_some(6)
    } else {
        None
    };
    if let Some(payload) = payload {
        pending.queue_with_payload(payload);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::military::insert_ship;
    use crate::pending::mark_all_pending_status_flags_handled;
    use crate::test_support::navy_record;

    #[test]
    fn launched_warship_uses_the_first_port_matching_home() {
        let mut state = crate::test_support::game_state();
        let home = TileId::new(1);
        state.ocean.zones = vec![
            ZoneKind::Zone(Zone::default()),
            ZoneKind::PortZone(PortZone {
                zone: Zone::default(),
                port_tile: home,
            }),
            ZoneKind::PortZone(PortZone {
                zone: Zone {
                    active_tile: Some(home),
                    ..Zone::default()
                },
                port_tile: TileId::new(2),
            }),
        ];
        assert_eq!(
            state.ocean.port_zone_for_tile(home),
            Some(OceanZoneId::new(2))
        );
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).city.orders.ships[ShipOrderSlot::WarshipEarlyPrimary]
            .progress
            .quantity = 1;

        let world = &mut state.start();
        produce_city_units(nation, world);

        assert_eq!(navy_record(world).ships().len(), 1);
        let navy = navy_record(world);
        let (_, ship) = navy.ships().next().expect("frigate was launched");
        assert_eq!(ship.ship_type, ShipType::Frigate);
        assert_eq!(ship.location, OceanZoneId::new(1));
        assert_eq!(
            world.resource::<PendingWorkState>().nations[nation].turn_summary,
            [TurnSummary {
                turn_tick: 1,
                count: 1,
                unit: ProducedUnit::Warship(ShipType::Frigate)
            },]
        );
    }

    #[test]
    fn merchant_announcements_precede_recruitment_and_are_issued_once() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let orders = &mut state.nations.major_mut(nation).city.orders;
        let merchant = &mut orders.ships[ShipOrderSlot::MerchantEarlyPrimary];
        merchant.ship_type = ShipType::Trader;
        merchant.progress.quantity = 3;
        orders.civilian_recruitment[CivilianUnitKind::Miner].quantity = 1;

        let world = &mut state.start();
        produce_city_units(nation, world);
        produce_city_units(nation, world);

        assert_eq!(
            world.resource::<PendingWorkState>().nations[nation].turn_summary,
            [
                TurnSummary {
                    turn_tick: 1,
                    count: 1,
                    unit: ProducedUnit::CivilianRecruit(CivilianUnitKind::Miner)
                },
                TurnSummary {
                    turn_tick: 1,
                    count: 3,
                    unit: ProducedUnit::Merchant(ShipType::Trader)
                },
            ]
        );
    }

    fn test_frigate(nation: MajorNationId) -> ShipRecord {
        ShipRecord {
            ship_type: ShipType::Frigate,
            location: OceanZoneId::new(0),
            aggression: NavalAggression::Cautious,
            nation: nation.nation(),
            name: String::new(),
            strength: 100,
            experience: 0,
            selection: ShipSelection::Available,
        }
    }

    #[test]
    fn navy_growth_reward_advances_through_newspaper_levels() {
        let state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let world = &mut state.start();
        for _ in 0..13 {
            insert_ship(test_frigate(nation), world);
        }
        assert_eq!(
            world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward]
                .growth_reward_level(),
            Some(0)
        );
        world.access(
            |nations: Res<NationEntities>,
             mut pending_actions: Query<&mut PendingActions>,
             navy: FightingShips| {
                let mut pending = nations.write(nation, &mut pending_actions);
                queue_navy_growth_pending(nation, &mut pending, &navy)
            },
        );
        let pending = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::QUEUED);
        assert_eq!(pending.payload(), Some(1));

        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut pending_actions: Query<&mut PendingActions>| {
                mark_all_pending_status_flags_handled(
                    &technology,
                    &nations,
                    &statuses,
                    &mut pending_actions,
                )
            },
        );
        let pending = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x34));
        assert_eq!(pending.growth_reward_level(), Some(1));

        for _ in 0..12 {
            insert_ship(test_frigate(nation), world);
        }
        world.access(
            |nations: Res<NationEntities>,
             mut pending_actions: Query<&mut PendingActions>,
             navy: FightingShips| {
                let mut pending = nations.write(nation, &mut pending_actions);
                queue_navy_growth_pending(nation, &mut pending, &navy)
            },
        );
        let pending = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::QUEUED);
        assert_eq!(pending.payload(), Some(2));

        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut pending_actions: Query<&mut PendingActions>| {
                mark_all_pending_status_flags_handled(
                    &technology,
                    &nations,
                    &statuses,
                    &mut pending_actions,
                )
            },
        );
        let pending = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x35));
        assert_eq!(pending.growth_reward_level(), Some(2));

        for _ in 0..25 {
            insert_ship(test_frigate(nation), world);
        }
        world.access(
            |nations: Res<NationEntities>,
             mut pending_actions: Query<&mut PendingActions>,
             navy: FightingShips| {
                let mut pending = nations.write(nation, &mut pending_actions);
                queue_navy_growth_pending(nation, &mut pending, &navy)
            },
        );
        world.access(
            |technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut pending_actions: Query<&mut PendingActions>| {
                mark_all_pending_status_flags_handled(
                    &technology,
                    &nations,
                    &statuses,
                    &mut pending_actions,
                )
            },
        );
        let pending = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x36));
        assert_eq!(pending.growth_reward_level(), Some(3));
    }
}
