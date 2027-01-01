//! End-of-phase city production resolution.

use super::*;
use crate::military::insert_named_ship;
use crate::news::announce_later;
use crate::recruitment::{produce_civilian_recruits, produce_military_recruits};
use crate::*;
use bevy_ecs::prelude::{Res, ResMut, World};
use enum_map::Enum;

/// Resolves the city's retained production orders and starts its next
/// production cycle. This is retail `TCity::EndCityPhase`; unit objects are
/// committed after the city borrow is released.
pub fn end_city_phase(nation: MajorNationId, world: &mut World) {
    let owned_region_count = world
        .resource::<Nations>()
        .owned_region_count(nation.nation())
        .expect("city production requires a present major nation");
    let mut produced_civilians = CivilianUnitTable::default();
    {
        let MajorNation { economy, city, .. } =
            &mut world.resource_mut::<Nations>().majors[&nation];

        city.phase_counter += 1;
        city.stockpile.verify_stocks();
        if !economy.diplomacy_eligible {
            for resource in all_resources() {
                city.stockpile
                    .wrapping_add(resource, city.reserved_by_type[resource]);
            }
        }
        city.stockpile.verify_stocks();
        for resource in all_resources() {
            city.stockpile
                .wrapping_add(resource, city.consumed_production_input_by_type[resource]);
            city.consumed_production_input_by_type[resource] = 0;
        }

        let previous_production_score = city.rolling_item_production_score;
        city.rolling_item_production_score = 0;
        produce_food_processing(&mut city.orders.food_processing, &mut city.stockpile);
        for item in ManufacturedItem::ALL {
            city.produce_item(item);
        }
        {
            let CityState {
                orders,
                population,
                production_accum,
                production_orders,
                rolling_item_production_score,
                ..
            } = city;
            for level in (0..enum_map::enum_len::<TrainingLevel>()).map(TrainingLevel::from_usize) {
                produce_training(level, &mut orders.training[level], population, economy);
            }
            *rolling_item_production_score =
                previous_production_score * 9 / 10 + *rolling_item_production_score * 10;

            for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
                let progress = &mut orders.civilian_recruitment[kind];
                produced_civilians[kind] = progress.quantity;
                progress.quantity = 0;
            }

            economy.capacities.transport += orders.transport_capacity.finish_construction();
            for facility in ExpandableFacility::ALL {
                let quantity = orders.expansions[facility].finish_construction();
                production_accum[facility.slot()] += quantity;
                production_orders[facility.slot()] += quantity;
            }
            produce_population_growth(
                &mut orders.population_growth,
                population,
                production_accum,
                economy,
                owned_region_count,
            );
        }

        if city.power_plant_upgrade_queued {
            city.power_plant_upgrade_queued = false;
            city.production_accum[CityFacilitySlot::PowerPlant] +=
                999 - city.production_orders[CityFacilitySlot::PowerPlant];
            city.production_orders[CityFacilitySlot::PowerPlant] = 999;
        }
        for resource in all_resources() {
            if city.stockpile[resource] > 9_999 {
                city.stockpile[resource] = 9_999;
            }
        }

        city.power_available = 0;
        city.start_production_phase();
        restock_power_plant(
            &mut city.orders.power_plant,
            &mut city.stockpile,
            &mut city.population,
            &mut city.power_available,
        );
        for item in ManufacturedItem::ALL {
            city.restock_item(item);
        }
        city.production_accum[CityFacilitySlot::RegionalPopulation] =
            region_capacity(economy, owned_region_count);
        city.production_accum[CityFacilitySlot::Transport] =
            city.production_orders[CityFacilitySlot::Transport];
    }

    for (kind, quantity) in produced_civilians {
        produce_civilian_recruits(nation, kind, quantity, world);
    }
}

/// Resolves the Armory and Shipyard orders after potential calculation.
pub fn produce_city_units(nation: MajorNationId, world: &mut World) {
    // TCity::ProduceUnits announces the ships before the build slots,
    // but only launches them once those slots have finished.
    let ship_slots = (0..enum_map::enum_len::<ShipOrderSlot>()).map(ShipOrderSlot::from_usize);
    world.access(
        |turn: Res<TurnState>, nations: Res<Nations>, mut pending: ResMut<PendingWorkState>| {
            for slot in ship_slots.clone() {
                let order = &nations.city(nation).orders.ships[slot];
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
                    &mut pending,
                );
            }
        },
    );

    let mut civilian_qty = CivilianUnitTable::default();
    let military = {
        let mut nations = world.resource_mut::<Nations>();
        let city = nations.city_mut(nation);
        let military = MilitaryRecruitOrderTable::from_fn(|category| {
            let order = &mut city.orders.military_recruitment[category];
            let produced = (order.unit_kind, order.progress.quantity);
            order.progress.quantity = 0;
            produced
        });
        for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
            let order = &mut city.orders.civilian_recruitment[kind];
            civilian_qty[kind] = order.quantity;
            order.quantity = 0;
        }
        military
    };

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
        let order = &world.resource::<Nations>().city(nation).orders.ships[slot];
        (order.ship_type, order.progress.quantity)
    };
    if ship_type == ShipType::NoShip || quantity == 0 {
        return;
    }

    {
        let mut nations = world.resource_mut::<Nations>();
        let count = &mut nations.city_mut(nation).ship_order_count_by_type[ship_type];
        *count = count.wrapping_add(quantity);
    }

    if ship_creates_navy_object(ship_type) {
        let location = world.access(|ocean: Res<Ocean>, nations: Res<Nations>| {
            port_zone_for_city_home(nation, &ocean, &nations)
        });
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

    world.access(|mut nations: ResMut<Nations>, navy: FightingShips| {
        {
            let order = &mut nations.city_mut(nation).orders.ships[slot];
            order.progress.quantity = 0;
            order.materials = ShipMaterials::default();
        }

        queue_navy_growth_pending(nation, &mut nations, &navy);
    });
}

fn port_zone_for_city_home(nation: MajorNationId, ocean: &Ocean, nations: &Nations) -> OceanZoneId {
    let home = nations
        .major(nation)
        .common
        .home_tile
        .expect("a city that launches a warship has a home tile");
    // A newly built ship takes the first port in ordinal order.
    ocean
        .port_zones()
        .find_map(|(id, port)| port.contains_tile(home).then_some(id))
        .expect("a city that launches a warship has a port zone for its home tile")
}

fn queue_navy_growth_pending(nation: MajorNationId, nations: &mut Nations, navy: &FightingShips) {
    let pending =
        nations.major(nation).economy.pending_actions[PendingActionKind::NavyGrowthReward];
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
        set_pending_action(
            &mut nations.majors[&nation].economy,
            PendingActionKind::NavyGrowthReward,
            payload,
        );
    }
}

pub(crate) fn set_pending_action(
    owner: &mut GreatPowerState,
    action: PendingActionKind,
    payload: i16,
) {
    owner.pending_actions[action].queue_with_payload(payload);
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
        state.nations.city_mut(nation).orders.ships[ShipOrderSlot::WarshipEarlyPrimary]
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
        let orders = &mut state.nations.city_mut(nation).orders;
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
            world.resource::<Nations>().majors[&nation]
                .economy
                .pending_actions[PendingActionKind::NavyGrowthReward]
                .growth_reward_level(),
            Some(0)
        );
        world.access(|mut nations: ResMut<Nations>, navy: FightingShips| {
            queue_navy_growth_pending(nation, &mut nations, &navy)
        });
        let pending = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::QUEUED);
        assert_eq!(pending.payload(), Some(1));

        world.access(
            |technology: Res<TechnologyState>, mut nations: ResMut<Nations>| {
                mark_all_pending_status_flags_handled(&technology, &mut nations)
            },
        );
        let pending = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x34));
        assert_eq!(pending.growth_reward_level(), Some(1));

        for _ in 0..12 {
            insert_ship(test_frigate(nation), world);
        }
        world.access(|mut nations: ResMut<Nations>, navy: FightingShips| {
            queue_navy_growth_pending(nation, &mut nations, &navy)
        });
        let pending = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::QUEUED);
        assert_eq!(pending.payload(), Some(2));

        world.access(
            |technology: Res<TechnologyState>, mut nations: ResMut<Nations>| {
                mark_all_pending_status_flags_handled(&technology, &mut nations)
            },
        );
        let pending = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x35));
        assert_eq!(pending.growth_reward_level(), Some(2));

        for _ in 0..25 {
            insert_ship(test_frigate(nation), world);
        }
        world.access(|mut nations: ResMut<Nations>, navy: FightingShips| {
            queue_navy_growth_pending(nation, &mut nations, &navy)
        });
        world.access(
            |technology: Res<TechnologyState>, mut nations: ResMut<Nations>| {
                mark_all_pending_status_flags_handled(&technology, &mut nations)
            },
        );
        let pending = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::NavyGrowthReward];
        assert_eq!(pending.status(), PendingActionStatus::from_retail(0x36));
        assert_eq!(pending.growth_reward_level(), Some(3));
    }
}
