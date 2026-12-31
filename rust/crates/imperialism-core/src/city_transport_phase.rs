//! City and transport resolution (`TSimMgr::DoCityAndTransport`).

use crate::*;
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

impl GameState {
    /// Retail `TSimMgr::DoCityAndTransport`.
    pub fn do_city_and_transport(&mut self) -> VecDeque<DebtNotice> {
        let mut notices = VecDeque::new();
        for nation in MajorNationId::all().rev() {
            if !self.nation_is_eligible_for_optional_phase(nation.nation()) {
                continue;
            }
            self.fill_interior_minister_orders(nation);
            self.process_city_tasks(nation);
            self.process_city_transport_requests(nation);
            self.nations.city_mut(nation).refresh_local_summary_flags();
            self.produce_units_and_apply_rewards(nation);
            notices.extend(self.resolve_province_yields_and_city_output(nation));
            self.refresh_merchant_capacity(nation);
        }
        notices
    }

    /// `TGreatPower::FillInteriorMinisterOrders` / `TAutoGreatPower` override.
    fn fill_interior_minister_orders(&mut self, nation: MajorNationId) {
        if self.nations.major(nation).auto.is_none() {
            return;
        }
        let previous_allocation = self.nations.majors[&nation]
            .economy
            .interior_civilian
            .previous_item_allocation_by_facility;
        for resource in all_resources() {
            self.nations.majors[&nation]
                .economy
                .update_need_target(resource, 0);
        }
        self.rebalance_ai_transport(nation);
        self.end_city_phase(nation);
        self.clear_ai_city_orders(nation);
        self.process_ai_city_orders(nation);
        let (temporary_lumber, low_skill_shortfall) = self.rebalance_ai_labor(nation);
        self.choose_ai_expansion(nation, previous_allocation.as_ref());
        self.compute_ai_item_demands(nation);
        if temporary_lumber != 0 {
            self.nations
                .city_mut(nation)
                .adjust_stock(ResourceKind::Lumber, temporary_lumber);
        }
        self.issue_ai_item_orders(nation, low_skill_shortfall);
        self.fill_ai_transport_capacity(nation);
        self.rebuild_ai_allocation_average(nation);
        self.determine_ai_trade_bid(nation);
    }

    /// `TGreatPower::ExecuteNationPendingActionStateMachine`.
    fn produce_units_and_apply_rewards(&mut self, nation: MajorNationId) {
        self.produce_city_units(nation);

        let army_queued = self.nations.major(nation).economy.pending_actions
            [PendingActionKind::ArmyGrowthReward]
            .status()
            == PendingActionStatus::QUEUED;
        if army_queued {
            self.spawn_pending_army_growth_unit(nation);
        }

        let navy_queued = self.nations.major(nation).economy.pending_actions
            [PendingActionKind::NavyGrowthReward]
            .status()
            == PendingActionStatus::QUEUED;
        if navy_queued {
            self.spawn_pending_navy_growth_unit(nation);
        }

        let overseas = self.nations.major(nation).economy.pending_actions
            [PendingActionKind::OverseasDeveloperReward]
            .status();
        if overseas < PendingActionStatus::HANDLED && self.needs_overseas_developer(nation) {
            self.spawn_pending_overseas_developer(nation);
            self.nations.majors[&nation].economy.pending_actions
                [PendingActionKind::OverseasDeveloperReward]
                .queue();
        }

        let monument_queued = self.nations.major(nation).economy.pending_actions
            [PendingActionKind::ColonyMonumentMerchantCapacity]
            .status()
            == PendingActionStatus::QUEUED;
        if monument_queued {
            let count =
                &mut self.nations.city_mut(nation).ship_order_count_by_type[ShipType::Clipper];
            *count = count.wrapping_add(2);
            self.announce_later(nation, ProducedUnit::Merchant(ShipType::Clipper), 2);
        }

        self.name_land_units(nation.nation());
    }

    fn spawn_pending_army_growth_unit(&mut self, nation: MajorNationId) {
        let nation_id = nation.nation();
        let home = self
            .nations
            .major(nation)
            .common
            .home_tile
            .expect("army-growth pending requires a home tile");
        let province = self.map[home]
            .province
            .expect("army-growth pending requires the home tile's province");
        let unit_kind =
            self.technology.selected_capability_slots[nation][ArmyUnitCategory::Generals];
        self.insert_land_unit(
            nation_id,
            unit_kind,
            Some(province),
            MilitaryOrderCode::Idle,
        );
        self.announce_later(nation, ProducedUnit::MilitaryRecruit(unit_kind), 1);
    }

    fn needs_overseas_developer(&self, nation: MajorNationId) -> bool {
        let nation_id = nation.nation();
        for minor in MinorNationId::all() {
            let minor_id = minor.nation();
            if self.diplomacy.standings[nation_id][minor_id] <= 0xa9 {
                continue;
            }
            if let Some(common) = self.nations.common(minor_id)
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

    fn spawn_pending_overseas_developer(&mut self, nation: MajorNationId) {
        let nation_id = nation.nation();
        let home = self
            .nations
            .major(nation)
            .common
            .home_tile
            .expect("overseas-developer pending requires a home tile");
        let Some(tile) = self.find_reachable_recruit_spawn_tile(home, false) else {
            return;
        };
        self.insert_idle_civilian(
            nation_id,
            CivilianUnitKind::Developer,
            CivilianLocation::OnMap(tile),
        );
    }

    /// `TGreatPower::RefreshGreatPowerRelationPanelsAndDispatchDeltaSummary`
    /// and the `TAutoGreatPower` override.
    fn resolve_province_yields_and_city_output(
        &mut self,
        nation: MajorNationId,
    ) -> Option<DebtNotice> {
        self.rebuild_nation_resource_yields(nation);
        self.advance_owned_region_development_counters_and_handle_events(nation);
        if self.nations.major(nation).auto.is_none() {
            self.add_created_items(nation);
            let sale = self.liquidate_stock_to_cover_deficit(nation);
            self.end_city_phase(nation);
            return sale;
        }
        None
    }

    /// Retail `TGreatPower::AdvanceOwnedRegionDevelopmentCountersAndHandleEvents`.
    pub fn advance_owned_region_development_counters_and_handle_events(
        &mut self,
        nation: MajorNationId,
    ) {
        let major = self.nations.major_mut(nation);
        let home_tile = major.common.home_tile;
        let economic_turn = self.turn.economic_turn;
        let advanced_production_unlocked = self.technology.advanced_production_unlocked();
        let orders = &major.city.production_orders;
        let clothing_limit = building_type_limit(orders[CityFacilitySlot::ClothingFactory]);
        let furniture_limit = building_type_limit(orders[CityFacilitySlot::FurnitureFactory]);
        let steel_limit = building_type_limit(orders[CityFacilitySlot::Metalworks]);

        for &province_id in major.common.owned_regions() {
            let city_tile = self.map.provinces[province_id].city_tile();
            if city_tile == home_tile {
                continue;
            }

            let last_turn_tick = self.map.provinces[province_id].last_turn_tick;
            let turn_delta = economic_turn.wrapping_sub(i32::from(last_turn_tick)) as u32;
            if turn_delta <= 4 {
                continue;
            }

            let mut pending_stage = ProvinceDevelopmentStage::None;
            if turn_delta & 1 == 0 {
                let mut resource_sums = ResourceTable::<i32>::default();
                for &tile in &self.map.provinces[province_id].linked_tiles {
                    let tile = &self.map[tile];
                    for resource in tile.edge_resources.into_iter().flatten() {
                        resource_sums[resource] +=
                            i32::from(tile.development.developed_yield(resource));
                    }
                }

                use ResourceKind::*;
                let development =
                    self.map.provinces[province_id].resource_development_by_type_mut();
                for (product, supply, limit) in [
                    (
                        Fabric,
                        resource_sums[Cotton] + resource_sums[Wool],
                        clothing_limit,
                    ),
                    (Lumber, resource_sums[Timber], furniture_limit),
                    (Steel, resource_sums[Coal], steel_limit),
                ] {
                    if supply != 0 && i32::from(development[product]) < limit.min(supply / 2) {
                        pending_stage = ProvinceDevelopmentStage::Village;
                        development[product] += 1;
                    }
                }
                if advanced_production_unlocked
                    && resource_sums[Oil] != 0
                    && i32::from(development[Fuel]) < resource_sums[Oil] / 2
                {
                    pending_stage = ProvinceDevelopmentStage::Village;
                    development[Fuel] += 1;
                }
            } else if turn_delta > 9 {
                use ResourceKind::*;
                let development =
                    self.map.provinces[province_id].resource_development_by_type_mut();
                for (input, product) in [(Fabric, Clothing), (Lumber, Furniture), (Steel, Hardware)]
                {
                    if development[input] != 0 && development[product] < development[input] / 2 {
                        pending_stage = ProvinceDevelopmentStage::Town;
                        development[product] += 1;
                    }
                }
            }

            let province = &mut self.map.provinces[province_id];
            if province.development_stage() >= pending_stage {
                continue;
            }
            province.set_development_stage(pending_stage);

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
        &mut self,
        nation: MajorNationId,
    ) -> Option<DebtNotice> {
        let major = self.nations.major_mut(nation);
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
            let price = self.market.rows[commodity].price;
            proceeds = (proceeds as f32 + (price * i32::from(stock)) as f32 * 0.25) as i32;
        }
        major.common.treasury += proceeds;
        (proceeds > 0).then_some(DebtNotice::Sale { proceeds, sold })
    }

    /// `CreateNavyPrimaryOrderNodeAndAssignDisplayName` plus `TAdmiral` assign.
    fn spawn_pending_navy_growth_unit(&mut self, nation: MajorNationId) {
        let nation_id = nation.nation();
        let ship_type = self.technology.navy_growth_ship_type;
        let ship = if crate::city::ship_creates_navy_object(ship_type) {
            let location = self
                .first_port_zone_for_nation(nation_id)
                .expect("navy-growth pending requires a port zone for the nation");
            let ship = self.insert_named_ship(ShipState {
                ship_type,
                location,
                aggression: NavalAggression::Balanced,
                nation: nation_id,
                name: String::new(),
                strength: crate::city::ship_stock_cap(ship_type),
                experience: 0,
                selection: ShipSelection::Available,
            });
            Some(ship)
        } else {
            None
        };

        let count = &mut self.nations.city_mut(nation).ship_order_count_by_type[ship_type];
        *count = count.wrapping_add(1);

        self.insert_named_admiral(nation_id, ship);

        self.announce_later(nation, ProducedUnit::Admiral, 1);
        self.announce_later(nation, ProducedUnit::Warship(ship_type), 1);
    }
}

fn building_type_limit(production: i16) -> i32 {
    i32::from(production) / 4
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;

    fn seed_owned_province(
        state: &mut GameState,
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
        state.map.provinces[province] = ProvinceState::new(
            Some(nation.nation()),
            Some(nation.nation()),
            ProvinceDevelopmentStage::None,
            Vec::new(),
            Vec::new(),
            Some(0),
            FortLevel::None,
            Some(city_tile),
            last_turn_tick,
            None,
            None,
            vec![linked],
            development,
            MajorNationTable::default(),
            0,
            false,
            0,
            String::new(),
        );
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
            state.determine_ai_trade_bid(nation);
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
        state.choose_ai_expansion(nation, None);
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
        state.process_ai_city_orders(nation);
        assert_eq!(state.city_order_quantity(nation, cavalry), 0);
        assert_eq!(state.city_order_quantity(nation, trader), 0);

        state.turn.economic_turn = 16;
        state.process_ai_city_orders(nation);
        assert_eq!(state.city_order_quantity(nation, cavalry), 1);
        assert_eq!(state.city_order_quantity(nation, trader), 1);
        let major = state.nations.major(nation);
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
        for kind in [MilitaryUnitKind::Regulars, MilitaryUnitKind::Skirmishers] {
            state.insert_land_unit(nation.nation(), kind, None, MilitaryOrderCode::Idle);
        }
        let enabled = &mut state.technology.military_unit_ability_active_by_nation[nation];
        enabled[MilitaryUnitKind::RifleInfantry] = true;
        enabled[MilitaryUnitKind::Sharpshooters] = true;
        let major = state.nations.major_mut(nation);
        major.city.population.count = 6;
        major.common.treasury = 5_000;
        major.city.stockpile[ResourceKind::Arms] = 2;
        major.economy.interior_civilian.pending_development_actions =
            vec![PendingDevelopmentAction::LandUnit {
                unit_type: MilitaryUnitKind::Sharpshooters,
            }];
        state.process_ai_city_orders(nation);
        assert!(
            state
                .military_units
                .values()
                .map(MilitaryUnitState::unit_type)
                .eq([MilitaryUnitKind::Regulars, MilitaryUnitKind::Sharpshooters])
        );
        assert_eq!(state.nations.major(nation).common.treasury, 2_000);
        assert_eq!(state.city(nation).stockpile[ResourceKind::Arms], 0);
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
        state.process_ai_city_orders(nation);
        let major = state.nations.major_mut(nation);
        assert_eq!(major.economy.pending_ship, Some(ShipType::Trader));
        major.common.treasury = 2_000;
        state.process_ai_city_orders(nation);
        assert_eq!(
            state.city_order_quantity(nation, CityOrderId::MilitaryRecruit(category)),
            1
        );
        let major = state.nations.major(nation);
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
        state.process_ai_city_orders(nation);
        let minister = &state.nations.major(nation).economy.interior_civilian;
        assert_eq!(minister.temporarily_reserved_ship_arms, 2);
        assert_eq!(minister.city_order_demand.ships[slot], 1);
        assert_eq!(
            state.city_order_quantity(nation, CityOrderId::Ship(slot)),
            0
        );

        state.process_ai_city_orders(nation);
        let minister = &state.nations.major(nation).economy.interior_civilian;
        assert_eq!(minister.temporarily_reserved_ship_arms, 0);
        assert_eq!(minister.city_order_demand.ships[slot], 0);
        assert_eq!(
            state.city_order_quantity(nation, CityOrderId::Ship(slot)),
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

        state.compute_ai_item_demands(nation);
        let metrics = &state
            .nations
            .major(nation)
            .economy
            .interior_civilian
            .resource_order_metrics;
        assert_eq!(metrics[ResourceKind::Arms], 2);
        assert_eq!(metrics[ResourceKind::Hardware], -1);
        state.issue_ai_item_orders(nation, 0);
        let major = state.nations.major(nation);
        assert_eq!(
            major.economy.interior_civilian.resource_order_metrics[ResourceKind::Hardware],
            0
        );
        assert_eq!(
            state.city_order_quantity(nation, CityOrderId::Item(ManufacturedItem::Hardware)),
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

        state.issue_ai_item_orders(nation, 0);
        assert_eq!(state.city_order_quantity(nation, order), 0);
        assert_eq!(state.city(nation).stockpile[ResourceKind::Oil], 4);

        state.technology.research_status_by_nation[nation][Technology::OilDrilling] =
            TechnologyResearchStatus::Researched;
        state.issue_ai_item_orders(nation, 0);
        assert_eq!(state.city_order_quantity(nation, order), 2);
        assert_eq!(state.city(nation).stockpile[ResourceKind::Oil], 0);
        assert_eq!(state.city(nation).population.strength, 8);
    }

    #[test]
    fn ai_returns_only_whole_units_of_unused_power_plant_fuel() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.city_mut(nation).stockpile[ResourceKind::Fuel] = 2;
        assert_eq!(
            state
                .set_city_order_quantity(nation, CityOrderId::PowerPlant, 12)
                .into_inner(),
            Ok(())
        );
        state.nations.city_mut(nation).population.strength = 8;
        state.fill_ai_transport_capacity(nation);
        assert_eq!(
            state.city_order_quantity(nation, CityOrderId::PowerPlant),
            6
        );
        assert_eq!(state.city(nation).stockpile[ResourceKind::Fuel], 1);
        assert_eq!(state.city(nation).population.strength, 2);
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

        state.rebalance_ai_transport(nation);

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
        for (surface, cotton, fabric) in [(0, 0, 0), (1, 2, 1)] {
            game.map[tile].development.surface = DevelopmentLevel::new(surface);
            assert_eq!(
                game.map[tile]
                    .development
                    .developed_yield(ResourceKind::Cotton),
                cotton
            );
            game.advance_owned_region_development_counters_and_handle_events(nation);
            assert_eq!(
                game.map.provinces[province].resource_development_by_type()[ResourceKind::Fabric],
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
        for _ in 0..2 {
            game.advance_owned_region_development_counters_and_handle_events(nation);
        }
        let output = game.map.provinces[province].resource_development_by_type();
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

        state.advance_owned_region_development_counters_and_handle_events(nation);

        assert_eq!(state.map.provinces[capital].last_turn_tick, 0);
        assert_eq!(
            state.map.provinces[capital].resource_development_by_type()[ResourceKind::Fabric],
            0
        );
        assert_eq!(state.map.provinces[other].last_turn_tick, 4);
        assert_eq!(
            state.map.provinces[other].resource_development_by_type()[ResourceKind::Fabric],
            1
        );
        assert_eq!(
            state.map.provinces[other].development_stage(),
            ProvinceDevelopmentStage::Village
        );
        let village = state.nations.majors[&nation].economy.pending_actions
            [PendingActionKind::VillageDevelopment];
        assert_eq!(village.status(), PendingActionStatus::QUEUED);
        assert_eq!(village.payload(), Some(1));
        let railyard = state.nations.majors[&nation].economy.pending_actions
            [PendingActionKind::RailyardExpansion];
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
        let input = state.map.provinces[other].resource_development_by_type_mut();
        input[ResourceKind::Fabric] = 2;
        input[ResourceKind::Lumber] = 1;
        input[ResourceKind::Steel] = 3;

        state.advance_owned_region_development_counters_and_handle_events(nation);
        let output = state.map.provinces[other].resource_development_by_type();
        assert_eq!(output[ResourceKind::Furniture], 0);
        assert_eq!(output[ResourceKind::Hardware], 1);

        assert_eq!(state.map.provinces[other].last_turn_tick, 9);
        assert_eq!(
            state.map.provinces[other].resource_development_by_type()[ResourceKind::Clothing],
            1
        );
        assert_eq!(
            state.map.provinces[other].development_stage(),
            ProvinceDevelopmentStage::Town
        );
        let town = state.nations.majors[&nation].economy.pending_actions
            [PendingActionKind::TownDevelopment];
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

        state.produce_units_and_apply_rewards(nation);

        assert_eq!(state.navy.ships().len(), 1);
        let (ship_id, ship) = state.navy.ships().next().expect("ship was created");
        assert_eq!(ship.ship_type, ShipType::ShipOfTheLine);
        assert_eq!(ship.location, OceanZoneId::new(1));
        assert_eq!(ship.nation, nation.nation());
        assert_eq!(ship.strength, 1700);
        assert_eq!(
            state.nations.city(nation).ship_order_count_by_type[ShipType::ShipOfTheLine],
            1
        );
        assert_eq!(state.navy.admirals().len(), 1);
        let (_, admiral) = state.navy.admirals().next().expect("admiral was created");
        assert_eq!(admiral.nation, nation.nation());
        assert_eq!(admiral.ship, Some(ship_id));
        assert_eq!(
            state.pending.nations[nation].turn_summary,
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

        state.produce_units_and_apply_rewards(nation);

        assert_eq!(
            state
                .navy
                .ships()
                .next()
                .expect("ship was created")
                .1
                .ship_type,
            ShipType::Ironclad
        );
        assert_eq!(
            state.nations.city(nation).ship_order_count_by_type[ShipType::Ironclad],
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

        state.produce_units_and_apply_rewards(nation);

        assert_eq!(state.military_units.len(), 1);
        assert_eq!(
            state
                .military_units
                .first()
                .expect("unit was created")
                .1
                .unit_type(),
            MilitaryUnitKind::GeneralEra2
        );
        assert_eq!(
            state
                .military_units
                .first()
                .expect("unit was created")
                .1
                .stationed_province(),
            Some(province)
        );
    }

    #[test]
    fn naming_uses_persistent_country_counters_across_passes() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(0);
        let unnamed = |state: &mut GameState| {
            let id = state.unit_ids.next_military();
            state.military_units.insert(
                id,
                MilitaryUnitState::spawn(
                    nation.nation(),
                    MilitaryUnitKind::Regulars,
                    Some(province),
                    MilitaryOrderCode::Idle,
                ),
            );
        };

        unnamed(&mut state);
        state.produce_units_and_apply_rewards(nation);
        let first = *state.military_units.first().expect("first unit").0;
        assert_eq!(state.military_units[&first].name(), "1st Regulars");
        assert_eq!(state.military_units[&first].roster_id(), 1);
        assert_eq!(
            state.nations.majors[&nation]
                .common
                .unit_name_ordinal_by_type[MilitaryUnitKind::Regulars],
            2
        );
        assert_eq!(state.nations.majors[&nation].common.unit_name_counter, 2);

        unnamed(&mut state);
        state.produce_units_and_apply_rewards(nation);
        let second = *state.military_units.last().expect("second unit").0;
        assert_eq!(state.military_units[&second].name(), "2nd Regulars");
        assert_eq!(state.military_units[&second].roster_id(), 2);
        assert_eq!(state.nations.majors[&nation].common.unit_name_counter, 3);
        assert_eq!(state.military_units[&first].roster_id(), 1);
    }
}
