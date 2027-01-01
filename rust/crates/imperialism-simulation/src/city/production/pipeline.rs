//! End-of-phase city production resolution.

use super::order_items::{produce_item, restock_item};
use super::*;
use crate::city_transport_phase::CitySlot;
use crate::military::insert_named_ship;
use crate::news::announce_later;
use crate::recruitment::{Recruits, muster_regiments, produce_civilian_recruits};
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use enum_map::Enum;
use imperialism_model::*;

/// TCity::EndCityPhase runs before AI orders but after human settlement.
pub(crate) fn end_city_cycle() -> ScheduleConfigs<ScheduleSystem> {
    close_production.pipe(place_civilians).into_configs()
}

type ProductionCycle<'a> = (
    &'a Holdings,
    &'a DiplomacyEligible,
    &'a mut NationCapacities,
    &'a mut PendingActions,
    &'a mut CityOrders,
    &'a mut Production,
    &'a mut Stockpile,
    &'a mut Workforce,
    &'a mut CityCondition,
    &'a mut CityPhase,
);

fn close_production(
    slot: Res<CitySlot>,
    mut cities: Query<ProductionCycle>,
) -> CivilianUnitTable<i16> {
    let (
        holdings,
        eligible,
        capacities,
        actions,
        orders,
        production,
        stockpile,
        workforce,
        condition,
        phase,
    ) = cities.get_mut(slot.entity).unwrap();
    let owned_region_count = holdings.0.len();
    let capacities = capacities.into_inner();
    let pending_actions = actions.into_inner();
    let orders = orders.into_inner();
    let production = production.into_inner();
    let stockpile = stockpile.into_inner();
    let workforce = workforce.into_inner();
    let condition = condition.into_inner();
    let phase = phase.into_inner();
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

fn place_civilians(In(trained): In<CivilianUnitTable<i16>>, world: &mut World) {
    // Placement depends on every earlier recruit's tile.
    let nation = world.resource::<CitySlot>().nation;
    for (kind, quantity) in trained {
        if quantity != 0 {
            produce_civilian_recruits(nation, kind, quantity, world);
        }
    }
}

/// Announce ship orders before the build slots, launch only afterwards.
pub(crate) fn unit_production() -> ScheduleConfigs<ScheduleSystem> {
    (
        announce_ships,
        armory_orders.pipe(muster_regiments),
        civilian_orders.pipe(place_civilians),
        launch_ships,
    )
        .chain()
}

fn announce_ships(
    slot: Res<CitySlot>,
    turn: Res<TurnState>,
    cities: Query<&CityOrders, Without<AutoGreatPowerState>>,
    mut pending: ResMut<PendingWorkState>,
) {
    let Ok(orders) = cities.get(slot.entity) else {
        return;
    };
    for (_, order) in &orders.ships {
        if order.progress.quantity == 0 || order.ship_type == ShipType::NoShip {
            continue;
        }
        let unit = if order.ship_type.firepower() == 0 {
            ProducedUnit::Merchant(order.ship_type)
        } else {
            ProducedUnit::Warship(order.ship_type)
        };
        announce_later(
            slot.nation,
            unit,
            order.progress.quantity,
            &turn,
            slot.auto,
            &mut pending,
        );
    }
}

fn armory_orders(slot: Res<CitySlot>, mut cities: Query<&mut CityOrders>) -> Recruits {
    let mut orders = cities.get_mut(slot.entity).unwrap();
    Recruits::from_fn(|category| {
        let row = &mut orders.military_recruitment[category];
        (row.unit_kind, std::mem::take(&mut row.progress.quantity))
    })
}

fn civilian_orders(
    slot: Res<CitySlot>,
    mut cities: Query<&mut CityOrders>,
) -> CivilianUnitTable<i16> {
    let mut orders = cities.get_mut(slot.entity).unwrap();
    CivilianUnitTable::from_fn(|kind| {
        std::mem::take(&mut orders.civilian_recruitment[kind].quantity)
    })
}

/// TShipOrder::LaunchShip tests growth once per finished order, including
/// merchant orders. Deferred spawns run in insertion order before rewards.
fn launch_ships(
    slot: Res<CitySlot>,
    ocean: Res<Ocean>,
    mut cities: Query<(
        &HomeTile,
        &mut CityOrders,
        &mut OutputCounts,
        &mut PendingActions,
    )>,
    mut commands: Commands,
) {
    let (home, mut orders, mut counts, mut actions) = cities.get_mut(slot.entity).unwrap();
    let mut arms = slot.naval_arms;
    for (_, order) in &mut orders.ships {
        let ship_type = order.ship_type;
        let quantity = order.progress.quantity;
        if ship_type == ShipType::NoShip || quantity == 0 {
            continue;
        }
        let count = &mut counts.ship_order_count_by_type[ship_type];
        *count = count.wrapping_add(quantity);
        if ship_creates_navy_object(ship_type) {
            let location = port_zone_for_city_home(home, &ocean);
            let nation = slot.nation.nation();
            for _ in 0..quantity {
                arms += i32::from(ship_order_costs(ship_type).arms);
                commands.queue(move |world: &mut World| {
                    insert_named_ship(
                        ShipRecord {
                            ship_type,
                            location,
                            nation,
                            aggression: NavalAggression::Balanced,
                            name: String::new(),
                            strength: ship_stock_cap(ship_type),
                            experience: 0,
                            selection: ShipSelection::Available,
                        },
                        world,
                    );
                });
            }
        }
        order.progress.quantity = 0;
        order.materials = ShipMaterials::default();
        queue_navy_growth_pending(&mut actions, arms);
    }
}

fn port_zone_for_city_home(home: &HomeTile, ocean: &Ocean) -> OceanZoneId {
    let home = home
        .0
        .expect("a city that launches a warship has a home tile");
    // A newly built ship takes the first port in ordinal order.
    ocean
        .port_zones()
        .find_map(|(id, port)| port.contains_tile(home).then_some(id))
        .expect("a city that launches a warship has a port zone for its home tile")
}

fn queue_navy_growth_pending(pending_actions: &mut PendingActions, arms: i32) {
    let pending = &mut pending_actions.0[PendingActionKind::NavyGrowthReward];
    let Some(desired) = pending.growth_reward_level() else {
        return;
    };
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
    use crate::city_transport_phase::run_city_step;
    use crate::pending::mark_all_pending_status_flags_handled;
    use crate::test_support::navy_record;
    use crate::*;

    fn check_fleet(slot: Res<CitySlot>, mut actions: Query<&mut PendingActions>) {
        queue_navy_growth_pending(&mut actions.get_mut(slot.entity).unwrap(), slot.naval_arms);
    }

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
        run_city_step(nation, world, unit_production());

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
        run_city_step(nation, world, unit_production());
        run_city_step(nation, world, unit_production());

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
        run_city_step(nation, world, check_fleet);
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
        run_city_step(nation, world, check_fleet);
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
        run_city_step(nation, world, check_fleet);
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
