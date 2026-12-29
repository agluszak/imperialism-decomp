//! City and transport resolution (`TSimMgr::DoCityAndTransport`).

use crate::create_random_game::resource_capability_requirement_level;
use crate::*;

const COMPILE_DELTA_RESOURCE_ORDER: [ResourceKind; 17] = [
    ResourceKind::Hardware,
    ResourceKind::Furniture,
    ResourceKind::Clothing,
    ResourceKind::Arms,
    ResourceKind::Fuel,
    ResourceKind::Fabric,
    ResourceKind::Paper,
    ResourceKind::Lumber,
    ResourceKind::Steel,
    ResourceKind::Oil,
    ResourceKind::Coal,
    ResourceKind::Iron,
    ResourceKind::Horses,
    ResourceKind::Cotton,
    ResourceKind::Wool,
    ResourceKind::Timber,
    ResourceKind::Food,
];

const COMPILE_THRESHOLD_BY_DIFFICULTY: DifficultyTable<i32> =
    DifficultyTable::from_array([5, 5, 5, 5, 5]);

impl GameState {
    /// Retail `TSimMgr::DoCityAndTransport`.
    pub fn do_city_and_transport(&mut self) {
        for nation in MajorNationId::all().rev() {
            if !self.nation_eligible_for_optional_phase(nation) {
                continue;
            }
            self.fill_interior_minister_orders(nation);
            self.process_city_tasks(nation);
            self.process_city_transport_requests(nation);
            self.calculate_potentials(nation);
            self.execute_nation_pending_action_state_machine(nation);
            self.refresh_great_power_relation_panels_and_dispatch_delta_summary(nation);
            self.refresh_merchant_capacity(nation);
        }
    }

    pub(crate) fn nation_eligible_for_optional_phase(&self, nation: MajorNationId) -> bool {
        !matches!(
            self.nations.major(nation).common.status(),
            CountryStatus::ProtectorateOf(_)
        )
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
        self.process_ai_pending_civilian_recruitment(nation);
        self.process_ai_ship_orders(nation);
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

    fn calculate_potentials(&mut self, nation: MajorNationId) {
        self.nations.city_mut(nation).refresh_local_summary_flags();
    }

    /// `TGreatPower::ExecuteNationPendingActionStateMachine`.
    fn execute_nation_pending_action_state_machine(&mut self, nation: MajorNationId) {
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

        self.name_units(nation);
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
        let id = self.unit_ids.next_civilian();
        let unit = CivilianUnitState {
            nation: nation_id,
            unit_type: CivilianUnitKind::Developer,
            location: crate::CivilianLocation::OnMap(tile),
            order: CivilianWorkOrder::Idle,
            completion: None,
            owner_nation: nation_id,
            roster_id: 0,
            registered: false,
        };
        self.insert_civilian_unit(id, unit);
    }

    fn name_units(&mut self, nation: MajorNationId) {
        self.name_land_units(nation.nation());
    }

    /// `TGreatPower::RefreshGreatPowerRelationPanelsAndDispatchDeltaSummary`
    /// and the `TAutoGreatPower` override.
    fn refresh_great_power_relation_panels_and_dispatch_delta_summary(
        &mut self,
        nation: MajorNationId,
    ) {
        self.rebuild_nation_resource_yields(nation);
        self.advance_owned_region_development_counters_and_handle_events(nation);
        if self.nations.major(nation).auto.is_none() {
            self.add_created_items(nation);
            self.compile_great_power_relationship_delta_lines(nation);
            self.end_city_phase(nation);
        }
    }

    /// Retail `TGreatPower::AdvanceOwnedRegionDevelopmentCountersAndHandleEvents`.
    pub fn advance_owned_region_development_counters_and_handle_events(
        &mut self,
        nation: MajorNationId,
    ) {
        let home_tile = self.nations.major(nation).common.home_tile;
        let owned: Vec<ProvinceId> = self.nations.major(nation).common.owned_regions().to_vec();
        let economic_turn = self.turn.economic_turn;
        let advanced_production_unlocked = self.technology.advanced_production_unlocked();
        let clothing_limit = building_type_limit(
            self.nations.city(nation).production_orders[CityFacilitySlot::ClothingFactory],
        );
        let furniture_limit = building_type_limit(
            self.nations.city(nation).production_orders[CityFacilitySlot::FurnitureFactory],
        );
        let steel_limit = building_type_limit(
            self.nations.city(nation).production_orders[CityFacilitySlot::Metalworks],
        );

        for province_id in owned {
            let city_tile = self.map.provinces[province_id].city_tile();
            if city_tile == home_tile {
                continue;
            }

            let last_turn_tick = self.map.provinces[province_id].last_turn_tick;
            let turn_delta = economic_turn.wrapping_sub(i32::from(last_turn_tick)) as u32;
            if turn_delta <= 4 {
                continue;
            }

            let linked_tiles = self.map.provinces[province_id].linked_tiles.clone();
            let mut resource_sums = ResourceTable::<i32>::default();
            for tile in linked_tiles {
                let tile_state = &self.map[tile];
                for edge in 0..2 {
                    if let Some(resource) = tile_state.edge_resources[edge] {
                        resource_sums[resource] +=
                            resource_capability_requirement_level(tile_state, edge);
                    }
                }
            }

            let mut pending_stage = ProvinceDevelopmentStage::None;
            let current_stage = self.map.provinces[province_id].development_stage();
            {
                let development =
                    self.map.provinces[province_id].resource_development_by_type_mut();

                if turn_delta & 1 == 0 {
                    let cotton_wool =
                        resource_sums[ResourceKind::Cotton] + resource_sums[ResourceKind::Wool];
                    if cotton_wool != 0
                        && i32::from(development[ResourceKind::Fabric]) < clothing_limit
                        && i32::from(development[ResourceKind::Fabric]) < cotton_wool / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Village;
                        development[ResourceKind::Fabric] += 1;
                    }
                    if resource_sums[ResourceKind::Timber] != 0
                        && i32::from(development[ResourceKind::Lumber]) < furniture_limit
                        && i32::from(development[ResourceKind::Lumber])
                            < resource_sums[ResourceKind::Timber] / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Village;
                        development[ResourceKind::Lumber] += 1;
                    }
                    if resource_sums[ResourceKind::Coal] != 0
                        && i32::from(development[ResourceKind::Steel]) < steel_limit
                        && i32::from(development[ResourceKind::Steel])
                            < resource_sums[ResourceKind::Coal] / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Village;
                        development[ResourceKind::Steel] += 1;
                    }
                    if resource_sums[ResourceKind::Oil] != 0
                        && advanced_production_unlocked
                        && i32::from(development[ResourceKind::Fuel])
                            < resource_sums[ResourceKind::Oil] / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Village;
                        development[ResourceKind::Fuel] += 1;
                    }
                }

                if turn_delta > 9 && turn_delta & 1 != 0 {
                    if development[ResourceKind::Fabric] != 0
                        && i32::from(development[ResourceKind::Clothing])
                            < i32::from(development[ResourceKind::Fabric]) / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Town;
                        development[ResourceKind::Clothing] += 1;
                    }
                    if development[ResourceKind::Lumber] != 0
                        && i32::from(development[ResourceKind::Furniture])
                            < i32::from(development[ResourceKind::Lumber]) / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Town;
                        development[ResourceKind::Furniture] += 1;
                    }
                    if development[ResourceKind::Steel] != 0
                        && i32::from(development[ResourceKind::Hardware])
                            < i32::from(development[ResourceKind::Steel]) / 2
                    {
                        pending_stage = ProvinceDevelopmentStage::Town;
                        development[ResourceKind::Hardware] += 1;
                    }
                }
            }

            if current_stage < pending_stage {
                self.map.provinces[province_id].set_development_stage(pending_stage);
            } else {
                pending_stage = ProvinceDevelopmentStage::None;
            }

            if pending_stage == ProvinceDevelopmentStage::Town {
                self.nations.majors[&nation].economy.pending_actions
                    [PendingActionKind::TownDevelopment]
                    .queue_with_payload(province_id.get() as i16);
            } else if pending_stage == ProvinceDevelopmentStage::Village {
                self.nations.majors[&nation].economy.pending_actions
                    [PendingActionKind::VillageDevelopment]
                    .queue_with_payload(province_id.get() as i16);
                if self.nations.majors[&nation].economy.pending_actions
                    [PendingActionKind::RailyardExpansion]
                    .status()
                    < PendingActionStatus::HANDLED
                {
                    self.nations.majors[&nation].economy.pending_actions
                        [PendingActionKind::RailyardExpansion]
                        .queue();
                }
            }
        }
    }

    /// `TGreatPower::CompileGreatPowerRelationshipDeltaLinesAndDispatchMessage`.
    pub(crate) fn compile_great_power_relationship_delta_lines(&mut self, nation: MajorNationId) {
        let pressure = i32::from(self.nations.major(nation).economy.pressure_counter);
        let threshold = COMPILE_THRESHOLD_BY_DIFFICULTY[self.turn.difficulty];
        if threshold > pressure {
            return;
        }

        let mut interaction_score = 0_i32;
        let treasury = self.nations.major(nation).common.treasury;
        for resource in COMPILE_DELTA_RESOURCE_ORDER {
            if interaction_score + treasury >= 0 {
                break;
            }
            let stock = self.nations.city(nation).stockpile[resource];
            if stock <= 0 {
                continue;
            }
            self.nations.city_mut(nation).stockpile[resource] = 0;
            self.nations.city_mut(nation).stockpile.verify_stocks();
            let Some(commodity) = TradeCommodity::from_resource(resource) else {
                continue;
            };
            let price = self.market.rows[commodity].price;
            interaction_score =
                (interaction_score as f32 - (price * i32::from(stock)) as f32 * -0.25) as i32;
        }
        self.nations.majors[&nation].common.treasury += interaction_score;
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
            self.refresh_zone_focus(location, nation_id);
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
        state.map.provinces[other].resource_development_by_type_mut()[ResourceKind::Fabric] = 2;

        state.advance_owned_region_development_counters_and_handle_events(nation);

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

        state.execute_nation_pending_action_state_machine(nation);

        assert_eq!(state.ships.len(), 1);
        let (ship_id, ship) = state.ships.first().expect("ship was created");
        assert_eq!(ship.ship_type, ShipType::ShipOfTheLine);
        assert_eq!(ship.location, OceanZoneId::new(1));
        assert_eq!(ship.nation, nation.nation());
        assert_eq!(ship.strength, 1700);
        assert_eq!(
            state.nations.city(nation).ship_order_count_by_type[ShipType::ShipOfTheLine],
            1
        );
        assert_eq!(state.admirals.len(), 1);
        let (_, admiral) = state.admirals.first().expect("admiral was created");
        assert_eq!(admiral.nation, nation.nation());
        assert_eq!(admiral.ship, Some(*ship_id));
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

        state.execute_nation_pending_action_state_machine(nation);

        assert_eq!(
            state.ships.first().expect("ship was created").1.ship_type,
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

        state.execute_nation_pending_action_state_machine(nation);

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
                MilitaryUnitState::new(
                    nation.nation(),
                    MilitaryUnitKind::Regulars,
                    Some(province),
                    MilitaryOrder::idle([Some(province); 3], [Some(province); 3]),
                    nation.nation(),
                    0,
                    true,
                    String::new(),
                    500,
                    MilitaryUnitKind::Regulars.spawn_era(),
                    0,
                    0,
                ),
            );
        };

        unnamed(&mut state);
        state.execute_nation_pending_action_state_machine(nation);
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
        state.execute_nation_pending_action_state_machine(nation);
        let second = *state.military_units.last().expect("second unit").0;
        assert_eq!(state.military_units[&second].name(), "2nd Regulars");
        assert_eq!(state.military_units[&second].roster_id(), 2);
        assert_eq!(state.nations.majors[&nation].common.unit_name_counter, 3);
        assert_eq!(state.military_units[&first].roster_id(), 1);
    }
}
