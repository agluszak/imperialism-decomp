//! City and transport resolution (`TSimMgr::DoCityAndTransport`).

use crate::ai::interior::{
    choose_ai_expansion, clear_ai_city_orders, compute_ai_item_demands, determine_ai_trade_bid,
    fill_ai_transport_capacity, issue_ai_item_orders, process_ai_city_orders, rebalance_ai_labor,
    rebalance_ai_transport, rebuild_ai_allocation_average,
};
use crate::city::production::pipeline::{end_city_phase, produce_city_units};
use crate::city_tasks::{process_city_tasks, process_city_transport_requests};
use crate::civilian_phase::rebuild_nation_resource_yields;
use crate::military::{insert_named_admiral, insert_named_ship};
use crate::military_phase::{insert_land_unit, nation_is_eligible_for_optional_phase};
use crate::news::announce_later;
use crate::ocean::first_port_zone_for_nation;
use crate::recruitment::UnnamedUnits;
use crate::recruitment::{
    find_reachable_recruit_spawn_tile, insert_idle_civilian, name_land_units,
};
use crate::technology::UpgradableUnits;
use crate::trade::refresh_merchant_capacity;
use crate::transport::add_created_items;
use crate::*;
use bevy_ecs::prelude::{Query, Res, ResMut, World};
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
        if world.access(|nations: Res<Nations>| {
            !nation_is_eligible_for_optional_phase(nation.nation(), &nations)
        }) {
            continue;
        }
        fill_interior_minister_orders(nation, world);
        world.access(|mut nations: ResMut<Nations>| {
            process_city_tasks(nation, &mut nations);
            process_city_transport_requests(nation, &mut nations);
            nations.city_mut(nation).refresh_local_summary_flags();
        });
        produce_units_and_apply_rewards(nation, world);
        notices.extend(resolve_province_yields_and_city_output(nation, world));
        world
            .access(|mut nations: ResMut<Nations>| refresh_merchant_capacity(nation, &mut nations));
    }
    notices
}

/// `TGreatPower::FillInteriorMinisterOrders` / `TAutoGreatPower` override.
fn fill_interior_minister_orders(nation: MajorNationId, world: &mut World) {
    if world.resource::<Nations>().major(nation).auto.is_none() {
        return;
    }
    let previous_allocation = world.resource::<Nations>().majors[&nation]
        .economy
        .interior_civilian
        .previous_item_allocation_by_facility;
    world.access(|mut nations: ResMut<Nations>| {
        for resource in all_resources() {
            nations.majors[&nation]
                .economy
                .update_need_target(resource, 0);
        }
        rebalance_ai_transport(nation, &mut nations);
    });
    end_city_phase(nation, world);
    world.access(
        |turn: Res<TurnState>,
         technology: Res<TechnologyState>,
         mut nations: ResMut<Nations>,
         mut units: UpgradableUnits| {
            clear_ai_city_orders(nation, &mut nations);
            process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units);
        },
    );
    let (temporary_lumber, low_skill_shortfall) =
        world.access(|mut nations: ResMut<Nations>| rebalance_ai_labor(nation, &mut nations));
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut nations: ResMut<Nations>| {
            choose_ai_expansion(
                nation,
                previous_allocation.as_ref(),
                &turn,
                &mut rng,
                &technology,
                &mut nations,
            );
            compute_ai_item_demands(nation, &turn, &mut rng, &mut nations);
            if temporary_lumber != 0 {
                nations
                    .city_mut(nation)
                    .adjust_stock(ResourceKind::Lumber, temporary_lumber);
            }
            issue_ai_item_orders(
                nation,
                low_skill_shortfall,
                &turn,
                &technology,
                &mut nations,
            );
            fill_ai_transport_capacity(nation, &mut nations);
            rebuild_ai_allocation_average(nation, &mut nations);
            determine_ai_trade_bid(nation, &mut rng, &mut nations);
        },
    );
}

/// `TGreatPower::ExecuteNationPendingActionStateMachine`.
fn produce_units_and_apply_rewards(nation: MajorNationId, world: &mut World) {
    produce_city_units(nation, world);

    let army_queued = world
        .resource::<Nations>()
        .major(nation)
        .economy
        .pending_actions[PendingActionKind::ArmyGrowthReward]
        .status()
        == PendingActionStatus::QUEUED;
    if army_queued {
        spawn_pending_army_growth_unit(nation, world);
    }

    let navy_queued = world
        .resource::<Nations>()
        .major(nation)
        .economy
        .pending_actions[PendingActionKind::NavyGrowthReward]
        .status()
        == PendingActionStatus::QUEUED;
    if navy_queued {
        spawn_pending_navy_growth_unit(nation, world);
    }

    let overseas = world
        .resource::<Nations>()
        .major(nation)
        .economy
        .pending_actions[PendingActionKind::OverseasDeveloperReward]
        .status();
    if world.access(|diplomacy: Res<DiplomacyState>, nations: Res<Nations>| {
        overseas < PendingActionStatus::HANDLED
            && needs_overseas_developer(nation, &diplomacy, &nations)
    }) {
        spawn_pending_overseas_developer(nation, world);
        world.resource_mut::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::OverseasDeveloperReward]
            .queue();
    }

    let monument_queued = world
        .resource::<Nations>()
        .major(nation)
        .economy
        .pending_actions[PendingActionKind::ColonyMonumentMerchantCapacity]
        .status()
        == PendingActionStatus::QUEUED;
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         mut nations: ResMut<Nations>,
         mut units: UnnamedUnits,
         mut pending: ResMut<PendingWorkState>| {
            if monument_queued {
                let count =
                    &mut nations.city_mut(nation).ship_order_count_by_type[ShipType::Clipper];
                *count = count.wrapping_add(2);
                announce_later(
                    nation,
                    ProducedUnit::Merchant(ShipType::Clipper),
                    2,
                    &turn,
                    &nations,
                    &mut pending,
                );
            }

            name_land_units(nation.nation(), &mut rng, &mut nations, &mut units);
        },
    );
}

fn spawn_pending_army_growth_unit(nation: MajorNationId, world: &mut World) {
    let nation_id = nation.nation();
    let home = world
        .resource::<Nations>()
        .major(nation)
        .common
        .home_tile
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
        |turn: Res<TurnState>, nations: Res<Nations>, mut pending: ResMut<PendingWorkState>| {
            announce_later(
                nation,
                ProducedUnit::MilitaryRecruit(unit_kind),
                1,
                &turn,
                &nations,
                &mut pending,
            )
        },
    );
}

fn needs_overseas_developer(
    nation: MajorNationId,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    let nation_id = nation.nation();
    for minor in MinorNationId::all() {
        let minor_id = minor.nation();
        if diplomacy.standings[nation_id][minor_id] <= 0xa9 {
            continue;
        }
        if let Some(common) = nations.common(minor_id)
            && matches!(
                common.status(),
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
        .resource::<Nations>()
        .major(nation)
        .common
        .home_tile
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
         mut nations: ResMut<Nations>,
         patrols: SeaPatrols| {
            rebuild_nation_resource_yields(
                nation,
                &turn,
                &map,
                &provinces,
                &development.as_readonly(),
                &diplomacy,
                &mut nations,
                &patrols,
            );
            advance_owned_region_development_counters_and_handle_events(
                nation,
                &turn,
                &mut map,
                &provinces,
                &mut development,
                &technology,
                &mut nations,
            );
        },
    );
    if world.resource::<Nations>().major(nation).auto.is_none() {
        world.access(|mut nations: ResMut<Nations>| add_created_items(nation, &mut nations));
        let sale = world.access(
            |market: Res<TradeMarketState>, mut nations: ResMut<Nations>| {
                liquidate_stock_to_cover_deficit(nation, &market, &mut nations)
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
    nations: &mut Nations,
) {
    let major = nations.major_mut(nation);
    let home_tile = major.common.home_tile;
    let economic_turn = turn.economic_turn;
    let advanced_production_unlocked = technology.advanced_production_unlocked();
    let orders = &major.city.production_orders;
    let clothing_limit = building_type_limit(orders[CityFacilitySlot::ClothingFactory]);
    let furniture_limit = building_type_limit(orders[CityFacilitySlot::FurnitureFactory]);
    let steel_limit = building_type_limit(orders[CityFacilitySlot::Metalworks]);

    for &province_id in major.common.owned_regions() {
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
            major.economy.pending_actions[PendingActionKind::TownDevelopment]
                .queue_with_payload(province_id.get() as i16);
        } else if pending_stage == ProvinceDevelopmentStage::Village {
            major.economy.pending_actions[PendingActionKind::VillageDevelopment]
                .queue_with_payload(province_id.get() as i16);
            if major.economy.pending_actions[PendingActionKind::RailyardExpansion].status()
                < PendingActionStatus::HANDLED
            {
                major.economy.pending_actions[PendingActionKind::RailyardExpansion].queue();
            }
        }
    }
}

/// `TGreatPower::SellStockToCoverDebt`.
pub(crate) fn liquidate_stock_to_cover_deficit(
    nation: MajorNationId,
    market: &TradeMarketState,
    nations: &mut Nations,
) -> Option<DebtNotice> {
    let major = nations.major_mut(nation);
    if major.economy.pressure_counter < turn_tail::LIQUIDATION_PRESSURE {
        return None;
    }

    let mut proceeds = 0;
    let mut sold = Vec::new();
    let stockpile = &mut major.city.stockpile;
    for commodity in LIQUIDATION_ORDER {
        if proceeds + major.common.treasury >= 0 {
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
    major.common.treasury += proceeds;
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

    let mut nations = world.resource_mut::<Nations>();
    let count = &mut nations.city_mut(nation).ship_order_count_by_type[ship_type];
    *count = count.wrapping_add(1);

    insert_named_admiral(nation_id, ship, world);

    world.access(
        |turn: Res<TurnState>, nations: Res<Nations>, mut pending: ResMut<PendingWorkState>| {
            announce_later(
                nation,
                ProducedUnit::Admiral,
                1,
                &turn,
                &nations,
                &mut pending,
            );
            announce_later(
                nation,
                ProducedUnit::Warship(ship_type),
                1,
                &turn,
                &nations,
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
    use crate::city::production::api::{city_order_quantity, set_city_order_quantity};
    use crate::test_support::game_state;
    use crate::test_support::{navy_record, province_records, unit_records};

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
            .append_owned_region_during_construction(nation.nation(), province);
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
        state.map[linked].development.surface = crate::DevelopmentLevel::new(3);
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
            determine_ai_trade_bid(nation, &mut state.rng, &mut state.nations);
            let major = state.nations.major(nation);
            let priority = &major.economy.foreign_trade.purchase_priority;
            assert_eq!(
                (
                    priority[TradeCommodity::Cotton],
                    priority[TradeCommodity::Wool]
                ),
                expected
            );
            assert_eq!(state.rng, expected_rng);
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
        choose_ai_expansion(
            nation,
            None,
            &state.turn,
            &mut state.rng,
            &state.technology,
            &mut state.nations,
        );
        let minister = &state.nations.major(nation).economy.interior_civilian;
        assert_eq!(
            minister.city_order_demand.expansions[ExpandableFacility::LumberMill],
            1
        );
        assert_eq!(state.rng.next_crt_rand(), 22_565);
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
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        assert_eq!(city_order_quantity(nation, cavalry, world.resource()), 0);
        assert_eq!(city_order_quantity(nation, trader, world.resource()), 0);

        world.resource_mut::<TurnState>().economic_turn = 16;
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        assert_eq!(city_order_quantity(nation, cavalry, world.resource()), 1);
        assert_eq!(city_order_quantity(nation, trader, world.resource()), 1);
        let major = world.resource::<Nations>().major(nation);
        assert!(
            major
                .economy
                .interior_civilian
                .pending_development_actions
                .is_empty()
        );
        assert_eq!(major.city.stockpile[ResourceKind::Arms], 0);
        assert_eq!(major.city.stockpile[ResourceKind::Horses], 0);
        assert_eq!(major.common.treasury, 900);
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
        let mut nations = world.resource_mut::<Nations>();
        let major = nations.major_mut(nation);
        major.city.population.count = 6;
        major.common.treasury = 5_000;
        major.city.stockpile[ResourceKind::Arms] = 2;
        major.economy.interior_civilian.pending_development_actions =
            vec![PendingDevelopmentAction::LandUnit {
                unit_type: MilitaryUnitKind::Sharpshooters,
            }];
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        assert!(
            unit_records(world)
                .values()
                .map(|unit| unit.unit_type)
                .eq([MilitaryUnitKind::Regulars, MilitaryUnitKind::Sharpshooters])
        );
        assert_eq!(
            world.resource::<Nations>().major(nation).common.treasury,
            2_000
        );
        assert_eq!(
            world.resource::<Nations>().city(nation).stockpile[ResourceKind::Arms],
            0
        );
    }

    #[test]
    fn ai_preserves_orders_during_debt_and_retries_only_the_recruitment_shortfall() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let category = MilitaryRecruitmentCategory::RegularInfantry;
        let major = state.nations.major_mut(nation);
        major.common.treasury = -110_000;
        major.economy.pending_ship = Some(ShipType::Trader);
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
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        let mut nations = world.resource_mut::<Nations>();
        let major = nations.major_mut(nation);
        assert_eq!(major.economy.pending_ship, Some(ShipType::Trader));
        major.common.treasury = 2_000;
        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        assert_eq!(
            city_order_quantity(
                nation,
                CityOrderId::MilitaryRecruit(category),
                world.resource()
            ),
            1
        );
        let major = world.resource::<Nations>().major(nation);
        assert_eq!(
            major
                .economy
                .interior_civilian
                .city_order_demand
                .military_recruitment[category],
            1
        );
        assert_eq!(major.economy.pending_ship, None);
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
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        let minister = &world
            .resource::<Nations>()
            .major(nation)
            .economy
            .interior_civilian;
        assert_eq!(minister.temporarily_reserved_ship_arms, 2);
        assert_eq!(minister.city_order_demand.ships[slot], 1);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world.resource()),
            0
        );

        world.access(
            |turn: Res<TurnState>,
             technology: Res<TechnologyState>,
             mut nations: ResMut<Nations>,
             mut units: UpgradableUnits| {
                process_ai_city_orders(nation, &turn, &technology, &mut nations, &mut units)
            },
        );
        let minister = &world
            .resource::<Nations>()
            .major(nation)
            .economy
            .interior_civilian;
        assert_eq!(minister.temporarily_reserved_ship_arms, 0);
        assert_eq!(minister.city_order_demand.ships[slot], 0);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::Ship(slot), world.resource()),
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

        compute_ai_item_demands(nation, &state.turn, &mut state.rng, &mut state.nations);
        let metrics = &state
            .nations
            .major(nation)
            .economy
            .interior_civilian
            .resource_order_metrics;
        assert_eq!(metrics[ResourceKind::Arms], 2);
        assert_eq!(metrics[ResourceKind::Hardware], -1);
        issue_ai_item_orders(
            nation,
            0,
            &state.turn,
            &state.technology,
            &mut state.nations,
        );
        let major = state.nations.major(nation);
        assert_eq!(
            major.economy.interior_civilian.resource_order_metrics[ResourceKind::Hardware],
            0
        );
        assert_eq!(
            city_order_quantity(
                nation,
                CityOrderId::Item(ManufacturedItem::Hardware),
                &state.nations
            ),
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
        major.city.production_accum[CityFacilitySlot::OilRefinery] = 2;
        major.economy.interior_civilian.resource_order_metrics[ResourceKind::Fuel] = 2;

        issue_ai_item_orders(
            nation,
            0,
            &state.turn,
            &state.technology,
            &mut state.nations,
        );
        assert_eq!(city_order_quantity(nation, order, &state.nations), 0);
        assert_eq!(state.nations.city(nation).stockpile[ResourceKind::Oil], 4);

        state.technology.research_status_by_nation[nation][Technology::OilDrilling] =
            TechnologyResearchStatus::Researched;
        issue_ai_item_orders(
            nation,
            0,
            &state.turn,
            &state.technology,
            &mut state.nations,
        );
        assert_eq!(city_order_quantity(nation, order, &state.nations), 2);
        assert_eq!(state.nations.city(nation).stockpile[ResourceKind::Oil], 0);
        assert_eq!(state.nations.city(nation).population.strength, 8);
    }

    #[test]
    fn ai_returns_only_whole_units_of_unused_power_plant_fuel() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = 2;
        assert_eq!(
            set_city_order_quantity(nation, CityOrderId::PowerPlant, 12, &mut state.nations),
            Ok(())
        );
        state.nations.city_mut(nation).population.strength = 8;
        fill_ai_transport_capacity(nation, &mut state.nations);
        assert_eq!(
            city_order_quantity(nation, CityOrderId::PowerPlant, &state.nations),
            6
        );
        assert_eq!(state.nations.city(nation).stockpile[ResourceKind::Fuel], 1);
        assert_eq!(state.nations.city(nation).population.strength, 2);
    }

    #[test]
    fn ai_transport_refreshes_and_publishes_needs_once_before_allocating() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let major = state.nations.major_mut(nation);
        major.city.orders.population_growth.quantity = 1;
        major.city.reserved_by_type[ResourceKind::Grain] = 1;
        major.city.reserved_by_type[ResourceKind::Fish] = 1;
        major.city.population.predicted_need_by_resource[ResourceKind::Arms] = 6;
        major.city.reserved_by_type[ResourceKind::Arms] = 2;
        major.economy.capacities.transport = 16;
        for kind in [
            ResourceKind::Grain,
            ResourceKind::Fruit,
            ResourceKind::Fish,
            ResourceKind::Livestock,
        ] {
            major.economy.need_current_by_type[kind] = 5;
        }

        rebalance_ai_transport(nation, &mut state.nations);

        let major = state.nations.major(nation);
        let cached = major.city.population.predicted_need_by_resource();
        assert_eq!(cached[ResourceKind::Grain], 3);
        assert_eq!(cached[ResourceKind::Fruit], 2);
        assert_eq!(cached[ResourceKind::Livestock], 1);
        assert_eq!(cached[ResourceKind::Arms], 4);
        let targets = &major.economy.need_target_by_type;
        assert_eq!(targets[ResourceKind::Grain], 3);
        assert_eq!(targets[ResourceKind::Fruit], 2);
        assert_eq!(targets[ResourceKind::Fish], 1);
        assert_eq!(targets[ResourceKind::Livestock], 0);
        assert_eq!(major.economy.capacities.reserved_transport, 6);
    }

    #[test]
    fn province_surface_development_includes_the_extractive_byte_contribution() {
        let mut game = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(1);
        let tile = TileId::new(21);
        game.turn.economic_turn = 10;
        game.nations.city_mut(nation).production_orders[CityFacilitySlot::ClothingFactory] = 4;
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
                 mut nations: ResMut<Nations>| {
                    advance_owned_region_development_counters_and_handle_events(
                        nation,
                        &turn,
                        &mut map,
                        &provinces,
                        &mut development,
                        &technology,
                        &mut nations,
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
        let orders = &mut game.nations.city_mut(nation).production_orders;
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
                 mut nations: ResMut<Nations>| {
                    advance_owned_region_development_counters_and_handle_events(
                        nation,
                        &turn,
                        &mut map,
                        &provinces,
                        &mut development,
                        &technology,
                        &mut nations,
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
        state.nations.majors[&nation].common.home_tile = Some(home);
        state.turn.economic_turn = 10;
        state.nations.city_mut(nation).production_orders[CityFacilitySlot::ClothingFactory] = 4;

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
             mut nations: ResMut<Nations>| {
                advance_owned_region_development_counters_and_handle_events(
                    nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                    &technology,
                    &mut nations,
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
        let village = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::VillageDevelopment];
        assert_eq!(village.status(), PendingActionStatus::QUEUED);
        assert_eq!(village.payload(), Some(1));
        let railyard = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::RailyardExpansion];
        assert_eq!(railyard.status(), PendingActionStatus::QUEUED);
        assert_eq!(railyard.payload(), None);
    }

    #[test]
    fn owned_region_development_odd_delta_advances_stage_two() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        state.nations.majors[&nation].common.home_tile = Some(home);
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
             mut nations: ResMut<Nations>| {
                advance_owned_region_development_counters_and_handle_events(
                    nation,
                    &turn,
                    &mut map,
                    &provinces,
                    &mut development,
                    &technology,
                    &mut nations,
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
        let town = world.resource::<Nations>().majors[&nation]
            .economy
            .pending_actions[PendingActionKind::TownDevelopment];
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
        state.nations.majors[&nation].common.home_tile = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![
            ZoneKind::Zone(empty_zone()),
            ZoneKind::PortZone(PortZone {
                zone: empty_zone(),
                port_tile: home,
            }),
        ];
        state.nations.majors[&nation].economy.pending_actions[PendingActionKind::NavyGrowthReward]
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
            world
                .resource::<Nations>()
                .city(nation)
                .ship_order_count_by_type[ShipType::ShipOfTheLine],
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
        state.nations.majors[&nation].common.home_tile = Some(home);
        state.map[home].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![ZoneKind::PortZone(PortZone {
            zone: empty_zone(),
            port_tile: home,
        })];
        state.technology.navy_growth_ship_type = ShipType::Ironclad;
        state.nations.majors[&nation].economy.pending_actions[PendingActionKind::NavyGrowthReward]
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
            world
                .resource::<Nations>()
                .city(nation)
                .ship_order_count_by_type[ShipType::Ironclad],
            1
        );
    }

    #[test]
    fn army_growth_pending_spawns_the_selected_general_capability() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let home = TileId::new(1);
        let province = ProvinceId::new(0);
        state.nations.majors[&nation].common.home_tile = Some(home);
        state.map[home].province = Some(province);
        state.technology.selected_capability_slots[nation][ArmyUnitCategory::Generals] =
            MilitaryUnitKind::GeneralEra2;
        state.nations.majors[&nation].economy.pending_actions[PendingActionKind::ArmyGrowthReward]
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
            world.resource::<Nations>().majors[&nation]
                .common
                .unit_name_ordinal_by_type[MilitaryUnitKind::Regulars],
            2
        );
        assert_eq!(
            world.resource::<Nations>().majors[&nation]
                .common
                .unit_name_counter,
            2
        );

        unnamed(world);
        produce_units_and_apply_rewards(nation, world);
        let second = *unit_records(world).last().expect("second unit").0;
        assert_eq!(unit_records(world)[&second].name, "2nd Regulars");
        assert_eq!(unit_records(world)[&second].roster_id, 2);
        assert_eq!(
            world.resource::<Nations>().majors[&nation]
                .common
                .unit_name_counter,
            3
        );
        assert_eq!(unit_records(world)[&first].roster_id, 1);
    }
}
