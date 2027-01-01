//! City and transport resolution (`TSimMgr::DoCityAndTransport`).

use crate::ai::interior::{
    choose_ai_expansion, clear_ai_city_orders, compute_ai_item_demands, determine_ai_trade_bid,
    fill_ai_transport_capacity, issue_ai_item_orders, process_ai_city_orders, rebalance_ai_labor,
    rebalance_ai_transport, rebuild_ai_allocation_average,
};
use crate::city::production::pipeline::{end_city_phase, produce_city_units};
use crate::city_tasks::{process_city_tasks, process_city_transport_requests};
use crate::civilian_phase::rebuild_nation_resource_yields;
use crate::diplomacy_phase::is_auto;
use crate::military::{insert_named_admiral, insert_named_ship};
use crate::military_phase::{insert_land_unit, nation_is_eligible_for_optional_phase};
use crate::news::announce_later;
use crate::ocean::first_port_zone_for_nation;
use crate::recruitment::{
    UnnamedUnits, find_reachable_recruit_spawn_tile, insert_idle_civilian, name_land_units,
};
use crate::technology::UpgradableUnits;
use crate::trade::refresh_merchant_capacity;
use crate::transport::add_created_items;
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};
use imperialism_model::*;
use std::collections::VecDeque;

const LIQUIDATION_ORDER: [TradeCommodity; TradeCommodity::LENGTH] = [
    TradeCommodity::Hardware,
    TradeCommodity::Furniture,
    TradeCommodity::Clothing,
    TradeCommodity::Arms,
    TradeCommodity::Fuel,
    TradeCommodity::Fabric,
    TradeCommodity::Paper,
    TradeCommodity::Lumber,
    TradeCommodity::Steel,
    TradeCommodity::Oil,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Food,
];

/// Retail `TSimMgr::DoCityAndTransport`.
pub fn do_city_and_transport(world: &mut World) -> VecDeque<DebtNotice> {
    let mut notices = VecDeque::new();
    for nation in MajorNationId::all().rev() {
        if world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                !nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses)
            },
        ) {
            continue;
        }
        fill_interior_minister_orders(nation, world);
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut foreign_trade: Query<&mut ForeignTradeState>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut city_tasks: Query<&mut CityTasks>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut conditions: Query<&mut CityCondition>| {
                process_city_tasks(
                    nation,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut city_orders,
                    &mut city_tasks,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                );
                process_city_transport_requests(
                    nation,
                    &nations,
                    &mut capacities,
                    &mut needs,
                    &mut city_tasks,
                    &mut stockpiles,
                );
                nations
                    .city_mut(nation, &mut conditions)
                    .refresh_summary_flags(
                        nations.city(nation, &production),
                        nations.city(nation, &workforces),
                    );
            },
        );
        produce_units_and_apply_rewards(nation, world);
        notices.extend(resolve_province_yields_and_city_output(nation, world));
        world.access(
            |nations: Res<NationEntities>,
             mut capacities: Query<&mut NationCapacities>,
             output_counts: Query<&OutputCounts>| {
                refresh_merchant_capacity(nation, &nations, &mut capacities, &output_counts)
            },
        );
    }
    notices
}

/// `TGreatPower::FillInteriorMinisterOrders` / `TAutoGreatPower` override.
fn fill_interior_minister_orders(nation: MajorNationId, world: &mut World) {
    if !world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            is_auto(nation, &nations, &autos)
        },
    ) {
        return;
    }
    let previous_allocation = world
        .nation::<InteriorCivilianState>(nation)
        .previous_item_allocation_by_facility;
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         mut interior: Query<&mut InteriorCivilianState>,
         city_orders: Query<&CityOrders>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>,
         city_phases: Query<&CityPhase>| {
            for resource in all_resources() {
                nations.write(nation, &mut needs).update_need_target(
                    resource,
                    0,
                    &mut nations.write(nation, &mut capacities),
                );
            }
            rebalance_ai_transport(
                nation,
                &nations,
                &mut treasuries,
                &mut capacities,
                &mut needs,
                &mut interior,
                &city_orders,
                &mut stockpiles,
                &mut workforces,
                &city_phases,
            );
        },
    );
    end_city_phase(nation, world);
    world.access(
        |turn: Res<TurnState>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         credits: Query<&Credit>,
         mut interior: Query<&mut InteriorCivilianState>,
         mut pending_ships: Query<&mut PendingShip>,
         mut city_orders: Query<&mut CityOrders>,
         mut production: Query<&mut Production>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>,
         mut units: UpgradableUnits| {
            clear_ai_city_orders(
                nation,
                &nations,
                &mut treasuries,
                &eligible,
                &credits,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            );
            process_ai_city_orders(
                nation,
                &turn,
                &technology,
                &nations,
                &mut treasuries,
                &eligible,
                &mut capacities,
                &mut needs,
                &credits,
                &mut interior,
                &mut pending_ships,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
                &mut units,
            );
        },
    );
    let (temporary_lumber, low_skill_shortfall) = world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         credits: Query<&Credit>,
         mut interior: Query<&mut InteriorCivilianState>,
         mut city_orders: Query<&mut CityOrders>,
         mut production: Query<&mut Production>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>| {
            rebalance_ai_labor(
                nation,
                &nations,
                &mut treasuries,
                &eligible,
                &mut capacities,
                &mut needs,
                &credits,
                &mut interior,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            )
        },
    );
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         mut foreign_trade: Query<&mut ForeignTradeState>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         credits: Query<&Credit>,
         mut interior: Query<&mut InteriorCivilianState>,
         mut city_orders: Query<&mut CityOrders>,
         mut production: Query<&mut Production>,
         mut stockpiles: Query<&mut Stockpile>,
         mut workforces: Query<&mut Workforce>| {
            choose_ai_expansion(
                nation,
                previous_allocation.as_ref(),
                &turn,
                &mut rng,
                &technology,
                &nations,
                &mut treasuries,
                &eligible,
                &mut capacities,
                &mut needs,
                &credits,
                &mut interior,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            );
            compute_ai_item_demands(
                nation,
                &turn,
                &mut rng,
                &nations,
                &treasuries.as_readonly(),
                &mut interior,
                &production.as_readonly(),
                &stockpiles.as_readonly(),
            );
            if temporary_lumber != 0 {
                nations
                    .city_mut(nation, &mut stockpiles)
                    .wrapping_add(ResourceKind::Lumber, temporary_lumber);
            }
            issue_ai_item_orders(
                nation,
                low_skill_shortfall,
                &turn,
                &technology,
                &nations,
                &mut treasuries,
                &eligible,
                &mut capacities,
                &mut needs,
                &credits,
                &mut interior,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            );
            fill_ai_transport_capacity(
                nation,
                &nations,
                &mut treasuries,
                &eligible,
                &mut capacities,
                &mut needs,
                &credits,
                &mut interior,
                &mut city_orders,
                &mut production,
                &mut stockpiles,
                &mut workforces,
            );
            rebuild_ai_allocation_average(
                nation,
                &nations,
                &mut interior,
                &city_orders.as_readonly(),
            );
            determine_ai_trade_bid(
                nation,
                &mut rng,
                &nations,
                &mut foreign_trade,
                &needs.as_readonly(),
                &interior.as_readonly(),
                &stockpiles.as_readonly(),
                &workforces.as_readonly(),
            );
        },
    );
}

/// `TGreatPower::ExecuteNationPendingActionStateMachine`.
fn produce_units_and_apply_rewards(nation: MajorNationId, world: &mut World) {
    produce_city_units(nation, world);

    let army_queued = world.nation::<PendingActions>(nation).0[PendingActionKind::ArmyGrowthReward]
        .status()
        == PendingActionStatus::QUEUED;
    if army_queued {
        spawn_pending_army_growth_unit(nation, world);
    }

    let navy_queued = world.nation::<PendingActions>(nation).0[PendingActionKind::NavyGrowthReward]
        .status()
        == PendingActionStatus::QUEUED;
    if navy_queued {
        spawn_pending_navy_growth_unit(nation, world);
    }

    let overseas = world.nation::<PendingActions>(nation).0
        [PendingActionKind::OverseasDeveloperReward]
        .status();
    if world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            overseas < PendingActionStatus::HANDLED
                && needs_overseas_developer(nation, &diplomacy, &nations, &statuses)
        },
    ) {
        spawn_pending_overseas_developer(nation, world);
        world.nation_mut::<PendingActions>(nation).0[PendingActionKind::OverseasDeveloperReward]
            .queue();
    }

    let monument_queued = world.nation::<PendingActions>(nation).0
        [PendingActionKind::ColonyMonumentMerchantCapacity]
        .status()
        == PendingActionStatus::QUEUED;
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         mut unit_names: Query<&mut UnitNaming>,
         autos: Query<&AutoGreatPowerState>,
         mut output_counts: Query<&mut OutputCounts>,
         mut units: UnnamedUnits,
         mut pending: ResMut<PendingWorkState>| {
            if monument_queued {
                let count = &mut nations
                    .city_mut(nation, &mut output_counts)
                    .into_inner()
                    .ship_order_count_by_type[ShipType::Clipper];
                *count = count.wrapping_add(2);
                announce_later(
                    nation,
                    ProducedUnit::Merchant(ShipType::Clipper),
                    2,
                    &turn,
                    &nations,
                    &autos,
                    &mut pending,
                );
            }

            name_land_units(
                nation.nation(),
                &mut rng,
                &nations,
                &mut unit_names,
                &mut units,
            );
        },
    );
}

fn spawn_pending_army_growth_unit(nation: MajorNationId, world: &mut World) {
    let nation_id = nation.nation();
    let home = world
        .nation::<HomeTile>(nation)
        .0
        .expect("army-growth pending requires a home tile");
    let province = world.resource::<MapMgr>()[home]
        .province
        .expect("army-growth pending requires the home tile's province");
    let unit_kind = world
        .resource::<TechnologyState>()
        .selected_capability_slots[nation][ArmyUnitCategory::Generals];
    insert_land_unit(
        nation_id,
        unit_kind,
        Some(province),
        MilitaryOrderCode::Idle,
        world,
    );
    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         autos: Query<&AutoGreatPowerState>,
         mut pending: ResMut<PendingWorkState>| {
            announce_later(
                nation,
                ProducedUnit::MilitaryRecruit(unit_kind),
                1,
                &turn,
                &nations,
                &autos,
                &mut pending,
            )
        },
    );
}

fn needs_overseas_developer(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    let nation_id = nation.nation();
    for minor in MinorNationId::all() {
        let minor_id = minor.nation();
        if diplomacy.standings[nation_id][minor_id] <= 0xa9 {
            continue;
        }
        if nations.contains(minor_id)
            && matches!(
                *nations.read(minor_id, statuses),
                CountryStatus::ProtectorateOf(master) if master == nation_id
            )
        {
            continue;
        }
        return true;
    }
    false
}

fn spawn_pending_overseas_developer(nation: MajorNationId, world: &mut World) {
    let nation_id = nation.nation();
    let home = world
        .nation::<HomeTile>(nation)
        .0
        .expect("overseas-developer pending requires a home tile");
    let Some(tile) = world.access(|map: Res<MapMgr>, civilians: StandingCivilians| {
        find_reachable_recruit_spawn_tile(home, false, &map, &civilians)
    }) else {
        return;
    };
    insert_idle_civilian(
        nation_id,
        CivilianUnitKind::Developer,
        CivilianLocation::OnMap(tile),
        world,
    );
}

/// `TGreatPower::RefreshGreatPowerRelationPanelsAndDispatchDeltaSummary`
/// and the `TAutoGreatPower` override.
fn resolve_province_yields_and_city_output(
    nation: MajorNationId,
    world: &mut World,
) -> Option<DebtNotice> {
    world.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Res<ProvinceEntities>,
         mut development: Query<&mut Development>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         (holdings, homes, mut capacities): (
            Query<&Holdings>,
            Query<&HomeTile>,
            Query<&mut NationCapacities>,
        ),
         (mut needs, mut pending_actions): (
            Query<&mut TransportNeeds>,
            Query<&mut PendingActions>,
        ),
         (autos, towns, town_tiles): (
            Query<&AutoGreatPowerState>,
            Query<&Towns>,
            Query<&TownTile>,
        ),
         (mut town_states, production): (Query<&mut TownState>, Query<&Production>),
         patrols: SeaPatrols| {
            rebuild_nation_resource_yields(
                nation,
                &turn,
                &map,
                &provinces,
                &development.as_readonly(),
                &diplomacy,
                &nations,
                &homes,
                &mut capacities,
                &mut needs,
                &autos,
                &towns,
                &town_tiles,
                &mut town_states,
                &patrols,
            );
            advance_owned_region_development_counters_and_handle_events(
                nation,
                &turn,
                &mut map,
                &provinces,
                &mut development,
                &technology,
                &nations,
                &holdings,
                &homes,
                &mut pending_actions,
                &production,
            );
        },
    );
    if !world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            is_auto(nation, &nations, &autos)
        },
    ) {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             needs: Query<&TransportNeeds>,
             mut stockpiles: Query<&mut Stockpile>| {
                add_created_items(nation, &nations, &mut treasuries, &needs, &mut stockpiles)
            },
        );
        let sale = world.access(
            |market: Res<TradeMarket>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>,
             mut stockpiles: Query<&mut Stockpile>| {
                liquidate_stock_to_cover_deficit(
                    nation,
                    &market,
                    &nations,
                    &mut treasuries,
                    &credits,
                    &mut stockpiles,
                )
            },
        );
        end_city_phase(nation, world);
        return sale;
    }
    None
}

/// Retail `TGreatPower::AdvanceOwnedRegionDevelopmentCountersAndHandleEvents`.
pub fn advance_owned_region_development_counters_and_handle_events(
    nation: MajorNationId,
    turn: &TurnState,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    development: &mut Query<&mut Development>,
    technology: &TechnologyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    pending_actions: &mut Query<&mut PendingActions>,
    production: &Query<&Production>,
) {
    let home_tile = nations.read(nation, homes).0;
    let economic_turn = turn.economic_turn;
    let advanced_production_unlocked = technology.advanced_production_unlocked();
    let orders = &nations.city(nation, production).production_orders;
    let clothing_limit = building_type_limit(orders[CityFacilitySlot::ClothingFactory]);
    let furniture_limit = building_type_limit(orders[CityFacilitySlot::FurnitureFactory]);
    let steel_limit = building_type_limit(orders[CityFacilitySlot::Metalworks]);

    for &province_id in &nations.read(nation, holdings).0 {
        let city_tile = map.provinces[province_id].city_tile;
        if city_tile == home_tile {
            continue;
        }

        let mut development = provinces.write(province_id, development);
        let turn_delta = economic_turn.wrapping_sub(i32::from(development.last_turn_tick)) as u32;
        if turn_delta <= 4 {
            continue;
        }

        let mut pending_stage = ProvinceDevelopmentStage::None;
        if turn_delta & 1 == 0 {
            let mut resource_sums = ResourceTable::<i32>::default();
            for &tile in &map.provinces[province_id].linked_tiles {
                let tile = &map[tile];
                for resource in tile.edge_resources.into_iter().flatten() {
                    resource_sums[resource] +=
                        i32::from(tile.development.developed_yield(resource));
                }
            }

            use ResourceKind::*;
            for (product, supply, limit) in [
                (
                    Fabric,
                    resource_sums[Cotton] + resource_sums[Wool],
                    clothing_limit,
                ),
                (Lumber, resource_sums[Timber], furniture_limit),
                (Steel, resource_sums[Coal], steel_limit),
            ] {
                if supply != 0
                    && i32::from(development.by_resource[product]) < limit.min(supply / 2)
                {
                    pending_stage = ProvinceDevelopmentStage::Village;
                    development.by_resource[product] += 1;
                }
            }
            if advanced_production_unlocked
                && resource_sums[Oil] != 0
                && i32::from(development.by_resource[Fuel]) < resource_sums[Oil] / 2
            {
                pending_stage = ProvinceDevelopmentStage::Village;
                development.by_resource[Fuel] += 1;
            }
        } else if turn_delta > 9 {
            use ResourceKind::*;
            for (input, product) in [(Fabric, Clothing), (Lumber, Furniture), (Steel, Hardware)] {
                let made = &mut development.by_resource;
                if made[input] != 0 && made[product] < made[input] / 2 {
                    pending_stage = ProvinceDevelopmentStage::Town;
                    made[product] += 1;
                }
            }
        }

        if development.stage >= pending_stage {
            continue;
        }
        development.stage = pending_stage;

        if pending_stage == ProvinceDevelopmentStage::Town {
            nations.write(nation, pending_actions).0[PendingActionKind::TownDevelopment]
                .queue_with_payload(province_id.get() as i16);
        } else if pending_stage == ProvinceDevelopmentStage::Village {
            nations.write(nation, pending_actions).0[PendingActionKind::VillageDevelopment]
                .queue_with_payload(province_id.get() as i16);
            if nations.read(nation, pending_actions).0[PendingActionKind::RailyardExpansion]
                .status()
                < PendingActionStatus::HANDLED
            {
                nations.write(nation, pending_actions).0[PendingActionKind::RailyardExpansion]
                    .queue();
            }
        }
    }
}

/// `TGreatPower::SellStockToCoverDebt`.
pub(crate) fn liquidate_stock_to_cover_deficit(
    nation: MajorNationId,
    market: &TradeMarket,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> Option<DebtNotice> {
    if nations.read(nation, credits).pressure_counter < turn_tail::LIQUIDATION_PRESSURE {
        return None;
    }

    let mut proceeds = 0;
    let mut sold = Vec::new();
    let stockpile = nations.city_mut(nation, stockpiles).into_inner();
    for commodity in LIQUIDATION_ORDER {
        if proceeds + nations.read(nation, treasuries).0 >= 0 {
            break;
        }
        let resource = commodity.resource();
        let stock = stockpile[resource];
        if stock <= 0 {
            continue;
        }
        stockpile[resource] = 0;
        sold.push((resource, stock));
        stockpile.verify_stocks();
        // The whole stock is sold at a quarter of market value. Truncate
        // after each sale before checking whether the deficit is covered.
        let price = market.rows[commodity].price;
        proceeds = (proceeds as f32 + (price * i32::from(stock)) as f32 * 0.25) as i32;
    }
    nations.write(nation, treasuries).0 += proceeds;
    (proceeds > 0).then_some(DebtNotice::Sale { proceeds, sold })
}

/// `CreateNavyPrimaryOrderNodeAndAssignDisplayName` plus `TAdmiral` assign.
fn spawn_pending_navy_growth_unit(nation: MajorNationId, world: &mut World) {
    let nation_id = nation.nation();
    let ship_type = world.resource::<TechnologyState>().navy_growth_ship_type;
    let ship = if crate::city::ship_creates_navy_object(ship_type) {
        let location = world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
            first_port_zone_for_nation(nation_id, &map, &ocean)
                .expect("navy-growth pending requires a port zone for the nation")
        });
        let ship = insert_named_ship(
            ShipRecord {
                ship_type,
                location,
                aggression: NavalAggression::Balanced,
                nation: nation_id,
                name: String::new(),
                strength: crate::city::ship_stock_cap(ship_type),
                experience: 0,
                selection: ShipSelection::Available,
            },
            world,
        );
        Some(ship)
    } else {
        None
    };

    let count = &mut world
        .city_mut::<OutputCounts>(nation)
        .into_inner()
        .ship_order_count_by_type[ship_type];
    *count = count.wrapping_add(1);

    insert_named_admiral(nation_id, ship, world);

    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         autos: Query<&AutoGreatPowerState>,
         mut pending: ResMut<PendingWorkState>| {
            announce_later(
                nation,
                ProducedUnit::Admiral,
                1,
                &turn,
                &nations,
                &autos,
                &mut pending,
            );
            announce_later(
                nation,
                ProducedUnit::Warship(ship_type),
                1,
                &turn,
                &nations,
                &autos,
                &mut pending,
            );
        },
    );
}

fn building_type_limit(production: i16) -> i32 {
    i32::from(production) / 4
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::army::raise_unit;
    use crate::city::production::api::set_city_order_quantity;
    use crate::test_support::navy_record;
    use crate::test_support::{game_state, province_records, unit_records};

    fn city_order_quantity(nation: MajorNationId, order: CityOrderId, world: &mut World) -> i16 {
        world.access(
            |nations: Res<NationEntities>, city_orders: Query<&CityOrders>| {
                crate::city::production::api::city_order_quantity(
                    nation,
                    order,
                    &nations,
                    &city_orders,
                )
            },
        )
    }

    fn issue_ai_item_orders(nation: MajorNationId, low_skill_shortfall: i16, world: &mut World) {
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| {
                super::issue_ai_item_orders(
                    nation,
                    low_skill_shortfall,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                )
            },
        )
    }

    fn seed_owned_province(
        state: &mut GameSnapshot,
        nation: MajorNationId,
        province: ProvinceId,
        city_tile: TileId,
        linked: TileId,
        last_turn_tick: i16,
    ) {
        state
            .nations
            .common_mut(nation.nation())
            .unwrap()
            .owned_regions
            .0
            .push(province);
        let mut development = ResourceTable::default();
        development[ResourceKind::Fabric] = 0;
        state.map.provinces[province] = ProvinceLand {
            former_owner: Some(nation.nation()),
            region_class: Some(0),
            city_tile: Some(city_tile),
            linked_tiles: vec![linked],
            ..ProvinceLand::default()
        };
        state.provinces[province] = ProvinceRecord {
            owner: Some(nation.nation()),
            last_turn_tick,
            resource_development_by_type: development,
            ..ProvinceRecord::default()
        };
        state.map[linked].province = Some(province);
        state.map[linked].edge_resources = [Some(ResourceKind::Cotton), None];
        state.map[linked].development.surface = imperialism_model::DevelopmentLevel::new(3);
    }

    #[test]
    fn ai_textile_roll_chooses_the_commodity_and_uses_the_cotton_amount() {
        let nation = MajorNationId::new(0);
        // The first CRT draws for 11 and 42 end in 74 and 75 respectively.
        for (seed, cotton, wool, expected) in
            [(11, 4, 0, (4, 0)), (42, 4, 1, (0, 4)), (42, 0, 3, (0, 0))]
        {
            let mut state = game_state();
            let major = state.nations.major_mut(nation);
            let metrics = &mut major.economy.interior_civilian.resource_order_metrics;
            metrics[ResourceKind::Cotton] = cotton;
            metrics[ResourceKind::Wool] = wool;
            state.rng.seed_crt(seed);
            let mut expected_rng = state.rng;
            expected_rng.next_crt_rand();
            let world = &mut state.start();
            world.access(
                |mut rng: ResMut<SimulationRng>,
                 nations: Res<NationEntities>,
                 mut foreign_trade: Query<&mut ForeignTradeState>,
                 needs: Query<&TransportNeeds>,
                 interior: Query<&InteriorCivilianState>,
                 stockpiles: Query<&Stockpile>,
                 workforces: Query<&Workforce>| {
                    determine_ai_trade_bid(
                        nation,
                        &mut rng,
                        &nations,
                        &mut foreign_trade,
                        &needs,
                        &interior,
                        &stockpiles,
                        &workforces,
                    )
                },
            );

            let priority = &world.nation::<ForeignTradeState>(nation).purchase_priority;
            assert_eq!(
                (
                    priority[TradeCommodity::Cotton],
                    priority[TradeCommodity::Wool]
                ),
                expected
            );
            assert_eq!(*world.resource::<SimulationRng>(), expected_rng);
        }
    }

    #[test]
    fn ai_expansion_breaks_ties_after_each_swap() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        let deficits = &mut major.economy.interior_civilian.production_deficit_by_slot;
        deficits[CityFacilitySlot::SteelMill] = 1;
        deficits[CityFacilitySlot::LumberMill] = 1;
        deficits[CityFacilitySlot::FurnitureFactory] = 2;
        state.rng.seed_crt(1_053_939_610);
        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| {
                choose_ai_expansion(
                    nation,
                    None,
                    &turn,
                    &mut rng,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                )
            },
        );
        let minister = &world.nation::<InteriorCivilianState>(nation);
        assert_eq!(
            minister.city_order_demand.expansions[ExpandableFacility::LumberMill],
            1
        );
        assert_eq!(
            world.resource_mut::<SimulationRng>().next_crt_rand(),
            22_565
        );
    }

    #[test]
    fn ai_consumes_queued_army_and_ship_requests_at_the_first_eligible_turn() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Arms] = 1;
        major.city.stockpile[ResourceKind::Horses] = 1;
        major.city.stockpile[ResourceKind::Lumber] = 4;
        major.city.stockpile[ResourceKind::Fabric] = 2;
        major.economy.interior_civilian.pending_development_actions = vec![
            PendingDevelopmentAction::LandUnit {
                unit_type: MilitaryUnitKind::Hussars,
            },
            PendingDevelopmentAction::Industry {
                slot: CityFacilitySlot::from_index(ShipType::Trader.retail()).unwrap(),
            },
        ];
        let cavalry = CityOrderId::MilitaryRecruit(MilitaryRecruitmentCategory::LightCavalry);
        let trader = CityOrderId::Ship(ShipOrderSlot::MerchantEarlyPrimary);
        state.turn.economic_turn = 15;
        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        assert_eq!(city_order_quantity(nation, cavalry, world), 0);
        assert_eq!(city_order_quantity(nation, trader, world), 0);

        world.resource_mut::<TurnState>().economic_turn = 16;
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        assert_eq!(city_order_quantity(nation, cavalry, world), 1);
        assert_eq!(city_order_quantity(nation, trader, world), 1);

        assert!(
            world
                .nation::<InteriorCivilianState>(nation)
                .pending_development_actions
                .is_empty()
        );
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Arms], 0);
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Horses], 0);
        assert_eq!(world.nation::<Treasury>(nation).0, 900);
    }

    #[test]
    fn ai_prefers_an_exact_upgrade_even_when_too_small_to_recruit() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.turn.economic_turn = 16;
        let world = &mut state.start();
        for kind in [MilitaryUnitKind::Regulars, MilitaryUnitKind::Skirmishers] {
            insert_land_unit(nation.nation(), kind, None, MilitaryOrderCode::Idle, world);
        }
        let mut technology = world.resource_mut::<TechnologyState>();
        let enabled = &mut technology.military_unit_ability_active_by_nation[nation];
        enabled[MilitaryUnitKind::RifleInfantry] = true;
        enabled[MilitaryUnitKind::Sharpshooters] = true;

        world.city_mut::<Workforce>(nation).count = 6;
        world.nation_mut::<Treasury>(nation).0 = 5_000;
        world.city_mut::<Stockpile>(nation)[ResourceKind::Arms] = 2;
        world
            .nation_mut::<InteriorCivilianState>(nation)
            .pending_development_actions = vec![PendingDevelopmentAction::LandUnit {
            unit_type: MilitaryUnitKind::Sharpshooters,
        }];
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        assert!(
            unit_records(world)
                .values()
                .map(|unit| unit.unit_type)
                .eq([MilitaryUnitKind::Regulars, MilitaryUnitKind::Sharpshooters])
        );
        assert_eq!(world.nation::<Treasury>(nation).0, 2_000);
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Arms], 0);
    }

    #[test]
    fn ai_preserves_orders_during_debt_and_retries_only_the_recruitment_shortfall() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let category = MilitaryRecruitmentCategory::RegularInfantry;
        let major = state.nations.major_mut(nation);
        major.common.treasury.0 = -110_000;
        major.economy.pending_ship.0 = Some(ShipType::Trader);
        major
            .economy
            .interior_civilian
            .city_order_demand
            .military_recruitment[category] = 2;
        major.city.stockpile[ResourceKind::Arms] = 1;
        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );

        assert_eq!(
            world.nation::<PendingShip>(nation).0,
            Some(ShipType::Trader)
        );
        world.nation_mut::<Treasury>(nation).0 = 2_000;
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        assert_eq!(
            city_order_quantity(nation, CityOrderId::MilitaryRecruit(category), world),
            1
        );

        assert_eq!(
            world
                .nation::<InteriorCivilianState>(nation)
                .city_order_demand
                .military_recruitment[category],
            1
        );
        assert_eq!(world.nation::<PendingShip>(nation).0, None);
    }

    #[test]
    fn ai_releases_reserved_arms_when_retrying_a_partial_ship_request() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let slot = ShipOrderSlot::WarshipEarlyPrimary;
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Lumber] = 5;
        major.city.stockpile[ResourceKind::Fabric] = 2;
        major.city.stockpile[ResourceKind::Arms] = 2;
        major.economy.interior_civilian.city_order_demand.ships[slot] = 2;
        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        let minister = world.nation::<InteriorCivilianState>(nation);
        assert_eq!(minister.temporarily_reserved_ship_arms, 2);
        assert_eq!(minister.city_order_demand.ships[slot], 1);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world),
            0
        );

        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut pending_ships: Query<&mut PendingShip>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(
                    nation,
                    &turn,
                    &technology,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut pending_ships,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                    &mut units,
                )
            },
        );
        let minister = world.nation::<InteriorCivilianState>(nation);
        assert_eq!(minister.temporarily_reserved_ship_arms, 0);
        assert_eq!(minister.city_order_demand.ships[slot], 0);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world),
            1
        );
    }

    #[test]
    fn ai_hardware_demand_below_zero_is_cleared_without_placing_an_order() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.turn.economic_turn = 3;
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Steel] = 20;
        let mut previous = ProductionTable::default();
        previous[CityFacilitySlot::LumberMill] = 40;
        major
            .economy
            .interior_civilian
            .previous_item_allocation_by_facility = Some(previous);

        let world = &mut state.start();
        world.access(
            |turn: Res<TurnState>,
             mut rng: ResMut<SimulationRng>,
             nations: Res<NationEntities>,
             treasuries: Query<&Treasury>,
             mut interior: Query<&mut InteriorCivilianState>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>| {
                compute_ai_item_demands(
                    nation,
                    &turn,
                    &mut rng,
                    &nations,
                    &treasuries,
                    &mut interior,
                    &production,
                    &stockpiles,
                )
            },
        );
        let metrics = &world
            .nation::<InteriorCivilianState>(nation)
            .resource_order_metrics;
        assert_eq!(metrics[ResourceKind::Arms], 2);
        assert_eq!(metrics[ResourceKind::Hardware], -1);
        issue_ai_item_orders(nation, 0, world);

        assert_eq!(
            world
                .nation::<InteriorCivilianState>(nation)
                .resource_order_metrics[ResourceKind::Hardware],
            0
        );
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Hardware), world),
            0
        );
    }

    #[test]
    fn ai_orders_refined_fuel_only_after_oil_drilling() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let order = CityOrderId::Item(ManufacturedItem::Fuel);
        let major = state.nations.major_mut(nation);
        major.city.stockpile[ResourceKind::Oil] = 4;
        major.city.production.production_accum[CityFacilitySlot::OilRefinery] = 2;
        major.economy.interior_civilian.resource_order_metrics[ResourceKind::Fuel] = 2;

        let world = &mut state.start();
        issue_ai_item_orders(nation, 0, world);
        assert_eq!(city_order_quantity(nation, order, world), 0);
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Oil], 4);

        world
            .resource_mut::<TechnologyState>()
            .research_status_by_nation[nation][Technology::OilDrilling] =
            TechnologyResearchStatus::Researched;
        issue_ai_item_orders(nation, 0, world);
        assert_eq!(city_order_quantity(nation, order, world), 2);
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Oil], 0);
        assert_eq!(world.city::<Workforce>(nation).strength, 8);
    }

    #[test]
    fn ai_returns_only_whole_units_of_unused_power_plant_fuel() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).city.stockpile[ResourceKind::Fuel] = 2;
        let world = &mut state.start();
        assert_eq!(
            world.access(
                |nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut production: Query<&mut Production>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut workforces: Query<&mut Workforce>| set_city_order_quantity(
                    nation,
                    CityOrderId::PowerPlant,
                    12,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &credits,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces
                )
            ),
            Ok(())
        );
        world.city_mut::<Workforce>(nation).strength = 8;
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             credits: Query<&Credit>,
             mut interior: Query<&mut InteriorCivilianState>,
             mut city_orders: Query<&mut CityOrders>,
             mut production: Query<&mut Production>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>| {
                fill_ai_transport_capacity(
                    nation,
                    &nations,
                    &mut treasuries,
                    &eligible,
                    &mut capacities,
                    &mut needs,
                    &credits,
                    &mut interior,
                    &mut city_orders,
                    &mut production,
                    &mut stockpiles,
                    &mut workforces,
                )
            },
        );
        assert_eq!(
            city_order_quantity(nation, CityOrderId::PowerPlant, world),
            6
        );
        assert_eq!(world.city::<Stockpile>(nation)[ResourceKind::Fuel], 1);
        assert_eq!(world.city::<Workforce>(nation).strength, 2);
    }

    #[test]
    fn ai_transport_refreshes_and_publishes_needs_once_before_allocating() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        major.city.orders.population_growth.quantity = 1;
        major.city.phase.reserved_by_type[ResourceKind::Grain] = 1;
        major.city.phase.reserved_by_type[ResourceKind::Fish] = 1;
        major.city.population.predicted_need_by_resource[ResourceKind::Arms] = 6;
        major.city.phase.reserved_by_type[ResourceKind::Arms] = 2;
        major.economy.capacities.transport = 16;
        for kind in [
            ResourceKind::Grain,
            ResourceKind::Fruit,
            ResourceKind::Fish,
            ResourceKind::Livestock,
        ] {
            major.economy.needs.need_current_by_type[kind] = 5;
        }

        let world = &mut state.start();
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             mut interior: Query<&mut InteriorCivilianState>,
             city_orders: Query<&CityOrders>,
             mut stockpiles: Query<&mut Stockpile>,
             mut workforces: Query<&mut Workforce>,
             city_phases: Query<&CityPhase>| {
                rebalance_ai_transport(
                    nation,
                    &nations,
                    &mut treasuries,
                    &mut capacities,
                    &mut needs,
                    &mut interior,
                    &city_orders,
                    &mut stockpiles,
                    &mut workforces,
                    &city_phases,
                )
            },
        );

        let cached = world.city::<Workforce>(nation).predicted_need_by_resource();
        assert_eq!(cached[ResourceKind::Grain], 3);
        assert_eq!(cached[ResourceKind::Fruit], 2);
        assert_eq!(cached[ResourceKind::Livestock], 1);
        assert_eq!(cached[ResourceKind::Arms], 4);
        let targets = &world.nation::<TransportNeeds>(nation).need_target_by_type;
        assert_eq!(targets[ResourceKind::Grain], 3);
        assert_eq!(targets[ResourceKind::Fruit], 2);
        assert_eq!(targets[ResourceKind::Fish], 1);
        assert_eq!(targets[ResourceKind::Livestock], 0);
        assert_eq!(
            world.nation::<NationCapacities>(nation).reserved_transport,
            6
        );
    }

    #[test]
    fn province_surface_development_includes_the_extractive_byte_contribution() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(1);
        let tile = TileId::new(21);
        game.turn.economic_turn = 10;
        game.nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::ClothingFactory] = 4;
        seed_owned_province(&mut game, nation, province, TileId::new(50), tile, 4);
        game.map[tile].development.extractive = DevelopmentLevel::new(1);
        // A surface lookup at 0x10 reads the first iron column (zero).
        // At 0x11 that same row supplies exactly enough for one fabric.
        let world = &mut game.start();
        for (surface, cotton, fabric) in [(0, 0, 0), (1, 2, 1)] {
            world.resource_mut::<MapMgr>()[tile].development.surface =
                DevelopmentLevel::new(surface);
            assert_eq!(
                world.resource::<MapMgr>()[tile]
                    .development
                    .developed_yield(ResourceKind::Cotton),
                cotton
            );
            world.access(
                |provinces: Res<ProvinceEntities>,
                 mut development: Query<&mut Development>,
                 turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 holdings: Query<&Holdings>,
                 homes: Query<&HomeTile>,
                 mut pending_actions: Query<&mut PendingActions>,
                 production: Query<&Production>| {
                    advance_owned_region_development_counters_and_handle_events(
                        nation,
                        &turn,
                        &mut map,
                        &provinces,
                        &mut development,
                        &technology,
                        &nations,
                        &holdings,
                        &homes,
                        &mut pending_actions,
                        &production,
                    )
                },
            );
            assert_eq!(
                province_records(world)[province].resource_development_by_type
                    [ResourceKind::Fabric],
                fabric
            );
        }
    }

    #[test]
    fn village_growth_respects_both_factory_and_local_supply_limits() {
        use ResourceKind::*;
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(1);
        let tile = TileId::new(21);
        game.turn.economic_turn = 10;
        let orders = &mut game
            .nations
            .major_mut(nation)
            .city
            .production
            .production_orders;
        orders[CityFacilitySlot::FurnitureFactory] = 4;
        orders[CityFacilitySlot::Metalworks] = 12;
        seed_owned_province(&mut game, nation, province, TileId::new(50), tile, 4);
        game.map[tile].edge_resources = [Some(Timber), Some(Coal)];
        game.map[tile].development.extractive = DevelopmentLevel::new(1);

        // Timber provides enough for two lumber, but the factory limit is one.
        // Metalworks could take three steel, but coal provides only one.
        let world = &mut game.start();
        for _ in 0..2 {
            world.access(
                |provinces: Res<ProvinceEntities>,
                 mut development: Query<&mut Development>,
                 turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 holdings: Query<&Holdings>,
                 homes: Query<&HomeTile>,
                 mut pending_actions: Query<&mut PendingActions>,
                 production: Query<&Production>| {
                    advance_owned_region_development_counters_and_handle_events(
                        nation,
                        &turn,
                        &mut map,
                        &provinces,
                        &mut development,
                        &technology,
                        &nations,
                        &holdings,
                        &homes,
                        &mut pending_actions,
                        &production,
                    )
                },
            );
        }
        let output = province_records(world)[province].resource_development_by_type;
        assert_eq!(output[Lumber], 1);
        assert_eq!(output[Steel], 1);
    }

    #[test]
    fn owned_region_development_skips_the_capital_and_leaves_last_turn_tick() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.turn.economic_turn = 10;
        state
            .nations
            .major_mut(nation)
            .city
            .production
            .production_orders[CityFacilitySlot::ClothingFactory] = 4;

        let capital = ProvinceId::new(0);
        let other = ProvinceId::new(1);
        seed_owned_province(&mut state, nation, capital, home, TileId::new(20), 0);
        seed_owned_province(
            &mut state,
            nation,
            other,
            TileId::new(50),
            TileId::new(21),
            4,
        );

        let world = &mut state.start();
        world.access(
            |provinces: Res<ProvinceEntities>,
             mut development: Query<&mut Development>,
             turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             homes: Query<&HomeTile>,
             mut pending_actions: Query<&mut PendingActions>,
             production: Query<&Production>| {
                advance_owned_region_development_counters_and_handle_events(
                    nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                    &technology,
                    &nations,
                    &holdings,
                    &homes,
                    &mut pending_actions,
                    &production,
                )
            },
        );

        assert_eq!(province_records(world)[capital].last_turn_tick, 0);
        assert_eq!(
            province_records(world)[capital].resource_development_by_type[ResourceKind::Fabric],
            0
        );
        assert_eq!(province_records(world)[other].last_turn_tick, 4);
        assert_eq!(
            province_records(world)[other].resource_development_by_type[ResourceKind::Fabric],
            1
        );
        assert_eq!(
            province_records(world)[other].development_stage,
            ProvinceDevelopmentStage::Village
        );
        let village =
            world.nation::<PendingActions>(nation).0[PendingActionKind::VillageDevelopment];
        assert_eq!(village.status(), PendingActionStatus::QUEUED);
        assert_eq!(village.payload(), Some(1));
        let railyard =
            world.nation::<PendingActions>(nation).0[PendingActionKind::RailyardExpansion];
        assert_eq!(railyard.status(), PendingActionStatus::QUEUED);
        assert_eq!(railyard.payload(), None);
    }

    #[test]
    fn owned_region_development_odd_delta_advances_stage_two() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.turn.economic_turn = 20;

        let other = ProvinceId::new(1);
        seed_owned_province(
            &mut state,
            nation,
            other,
            TileId::new(50),
            TileId::new(21),
            9,
        );
        let input = &mut state.provinces[other].resource_development_by_type;
        input[ResourceKind::Fabric] = 2;
        input[ResourceKind::Lumber] = 1;
        input[ResourceKind::Steel] = 3;

        let world = &mut state.start();
        world.access(
            |provinces: Res<ProvinceEntities>,
             mut development: Query<&mut Development>,
             turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             homes: Query<&HomeTile>,
             mut pending_actions: Query<&mut PendingActions>,
             production: Query<&Production>| {
                advance_owned_region_development_counters_and_handle_events(
                    nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                    &technology,
                    &nations,
                    &holdings,
                    &homes,
                    &mut pending_actions,
                    &production,
                )
            },
        );
        let output = province_records(world)[other].resource_development_by_type;
        assert_eq!(output[ResourceKind::Furniture], 0);
        assert_eq!(output[ResourceKind::Hardware], 1);

        assert_eq!(province_records(world)[other].last_turn_tick, 9);
        assert_eq!(
            province_records(world)[other].resource_development_by_type[ResourceKind::Clothing],
            1
        );
        assert_eq!(
            province_records(world)[other].development_stage,
            ProvinceDevelopmentStage::Town
        );
        let town = world.nation::<PendingActions>(nation).0[PendingActionKind::TownDevelopment];
        assert_eq!(town.status(), PendingActionStatus::QUEUED);
        assert_eq!(town.payload(), Some(1));
    }

    fn empty_zone() -> Zone {
        Zone {
            display_name: String::new(),
            status_code: None,
            target_tile: None,
            seed_owner: None,
            active_tile: None,
            primary_neighbors: Vec::new(),
            secondary_neighbors: Vec::new(),
        }
    }

    #[test]
    fn navy_growth_pending_creates_a_ship_of_the_line_and_an_admiral() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![
            ZoneKind::Zone(empty_zone()),
            ZoneKind::PortZone(PortZone {
                zone: empty_zone(),
                port_tile: home,
            }),
        ];
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::NavyGrowthReward]
            .queue();

        let world = &mut state.start();
        produce_units_and_apply_rewards(nation, world);

        assert_eq!(navy_record(world).ships().len(), 1);
        let navy = navy_record(world);
        let (ship_id, ship) = navy.ships().next().expect("ship was created");
        assert_eq!(ship.ship_type, ShipType::ShipOfTheLine);
        assert_eq!(ship.location, OceanZoneId::new(1));
        assert_eq!(ship.nation, nation.nation());
        assert_eq!(ship.strength, 1700);
        assert_eq!(
            world.city::<OutputCounts>(nation).ship_order_count_by_type[ShipType::ShipOfTheLine],
            1
        );
        assert_eq!(navy_record(world).admirals().len(), 1);
        let (_, admiral) = navy.admirals().next().expect("admiral was created");
        assert_eq!(admiral.nation, nation.nation());
        assert_eq!(admiral.ship, Some(ship_id));
        assert_eq!(
            world.resource::<PendingWorkState>().nations[nation].turn_summary,
            [
                TurnSummary {
                    turn_tick: 1,
                    unit: ProducedUnit::Warship(ShipType::ShipOfTheLine),
                    count: 1,
                },
                TurnSummary {
                    turn_tick: 1,
                    unit: ProducedUnit::Admiral,
                    count: 1,
                },
            ]
        );
    }

    #[test]
    fn navy_growth_pending_uses_the_unlocked_ironclad_hull() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![ZoneKind::PortZone(PortZone {
            zone: empty_zone(),
            port_tile: home,
        })];
        state.technology.navy_growth_ship_type = ShipType::Ironclad;
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::NavyGrowthReward]
            .queue();

        let world = &mut state.start();
        produce_units_and_apply_rewards(nation, world);

        assert_eq!(
            navy_record(world)
                .ships()
                .next()
                .expect("ship was created")
                .1
                .ship_type,
            ShipType::Ironclad
        );
        assert_eq!(
            world.city::<OutputCounts>(nation).ship_order_count_by_type[ShipType::Ironclad],
            1
        );
    }

    #[test]
    fn army_growth_pending_spawns_the_selected_general_capability() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        let province = ProvinceId::new(0);
        state.nations.majors[&nation].common.home_tile.0 = Some(home);
        state.map[home].province = Some(province);
        state.technology.selected_capability_slots[nation][ArmyUnitCategory::Generals] =
            MilitaryUnitKind::GeneralEra2;
        state.nations.majors[&nation].economy.pending_actions.0
            [PendingActionKind::ArmyGrowthReward]
            .queue();

        let world = &mut state.start();
        produce_units_and_apply_rewards(nation, world);

        assert_eq!(unit_records(world).len(), 1);
        assert_eq!(
            unit_records(world)
                .first()
                .expect("unit was created")
                .1
                .unit_type,
            MilitaryUnitKind::GeneralEra2
        );
        assert_eq!(
            unit_records(world)
                .first()
                .expect("unit was created")
                .1
                .stationed_province,
            Some(province)
        );
    }

    #[test]
    fn naming_uses_persistent_country_counters_across_passes() {
        let state = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(0);
        let unnamed = |world: &mut World| {
            let id = world.resource_mut::<UnitIdAllocator>().next_military();
            raise_unit(
                id,
                MilitaryUnitRecord::spawn(
                    nation.nation(),
                    MilitaryUnitKind::Regulars,
                    Some(province),
                    MilitaryOrderCode::Idle,
                ),
                world,
            );
        };

        let world = &mut state.start();
        unnamed(world);
        produce_units_and_apply_rewards(nation, world);
        let first = *unit_records(world).first().expect("first unit").0;
        assert_eq!(unit_records(world)[&first].name, "1st Regulars");
        assert_eq!(unit_records(world)[&first].roster_id, 1);
        assert_eq!(
            world.nation::<UnitNaming>(nation).unit_name_ordinal_by_type
                [MilitaryUnitKind::Regulars],
            2
        );
        assert_eq!(world.nation::<UnitNaming>(nation).unit_name_counter, 2);

        unnamed(world);
        produce_units_and_apply_rewards(nation, world);
        let second = *unit_records(world).last().expect("second unit").0;
        assert_eq!(unit_records(world)[&second].name, "2nd Regulars");
        assert_eq!(unit_records(world)[&second].roster_id, 2);
        assert_eq!(world.nation::<UnitNaming>(nation).unit_name_counter, 3);
        assert_eq!(unit_records(world)[&first].roster_id, 1);
    }
}
