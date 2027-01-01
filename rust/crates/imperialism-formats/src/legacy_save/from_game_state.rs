use super::conversions::*;
use super::model::*;
use super::*;
use enum_map::Enum;
use imperialism_core::*;

impl LegacySaveV62 {
    pub fn from_game_state(
        state: &GameSnapshot,
        map_view_origin: TileId,
        city_windows: &CityWindowLayout,
        help_index: &HelpIndex,
        settings: SavedSettings,
        label: &str,
    ) -> Self {
        let turn = &state.turn;
        let mut nation_availability = [0_u8; NATION_COUNT];
        let mut nation_control_modes = [0_i16; MAJOR_NATION_COUNT];
        let mut defense_minister_policy_ids = [0_i16; MAJOR_NATION_COUNT];
        let mut foreign_minister_policy_ids = [0_i16; MAJOR_NATION_COUNT];
        let mut nation_names = vec![String::new(); NATION_COUNT];
        let mut major_nations = IndexMap::new();
        let mut minor_nations = IndexMap::new();
        let ship_ordinals: std::collections::HashMap<ShipId, i16> = state
            .navy
            .ships()
            .rev()
            .enumerate()
            .map(|(ordinal, (id, _))| {
                (
                    id,
                    i16::try_from(ordinal).expect("ship ordinal fits a save short"),
                )
            })
            .collect();

        // A mission refers to units by ordinal within its country's saved list.
        // Partition in game iteration order so the records and ordinals always agree.
        let mut military = NationTable::<Vec<_>>::default();
        for (id, unit) in state.military_units.entries() {
            military[unit.nation].push((id, unit));
        }
        let mut civilians = NationTable::<Vec<_>>::default();
        for (id, unit) in state.civilian_units.entries() {
            civilians[unit.nation].push((id, unit));
        }
        let mut missions = NationTable::<Vec<_>>::default();
        for (_, mission) in state.missions.entries() {
            missions[mission.nation].push(mission);
        }

        for slot in 0..MAJOR_NATION_COUNT {
            let major_id = MajorNationId::new(slot as u8);
            let Some(nation) = state.nations.try_major(major_id) else {
                continue;
            };
            nation_availability[slot] = 1;
            nation_names[slot] = nation.common.display_name.0.clone();
            // TSimMgr::CreateGreatPower (0x57cdf2) creates a local player for
            // mode 1. Mode 0 leaves the slot empty even when it is available.
            nation_control_modes[slot] = if nation.auto.is_some() { 2 } else { 1 };
            if let Some(auto) = &nation.auto {
                defense_minister_policy_ids[slot] =
                    defense_minister_to_retail(auto.defense_minister);
            }
            foreign_minister_policy_ids[slot] = foreign_minister_personality_to_retail(
                nation.economy.ministers.foreign_minister_personality,
            );
            let pending = &state.pending.nations[major_id];
            major_nations.insert(
                major_id,
                major_nation_dto(
                    nation,
                    major_id,
                    &military[major_id.nation()],
                    &civilians[major_id.nation()],
                    &missions[major_id.nation()],
                    pending,
                    state.map.topology,
                    &city_windows[major_id],
                    &ship_ordinals,
                ),
            );
        }

        for index in 0..MINOR_NATION_COUNT {
            let minor_id = MinorNationId::new(MajorNationId::COUNT + index as u8);
            let Some(minor) = state.nations.minor(minor_id) else {
                continue;
            };
            let slot = usize::from(minor_id.get());
            nation_availability[slot] = 1;
            nation_names[slot] = minor.common.display_name.0.clone();
            minor_nations.insert(
                minor_id,
                minor_nation_dto(minor, minor_id, &military[minor_id.nation()]),
            );
        }

        let active_name = state
            .nations
            .common(turn.active_nation)
            .map_or_else(String::new, |common| common.display_name.0.clone());
        let header = LegacySaveHeader {
            // DoWrite stores the multiplayer synchronization word, independent
            // of which numbered or automatic file the player is writing.
            saved_session_slot: 0,
            save_label: super::slots::normalize_save_label(label),
            preview: SavePreview {
                owners: state
                    .map
                    .tiles
                    .iter()
                    .map(|tile| tile.owner_nation.map_or(u8::MAX, TileOwnerTag::get))
                    .collect(),
                economic_year_offset: (turn.economic_turn / 4) as i16,
                difficulty: turn.difficulty.retail(),
                active_nation: turn.active_nation.get(),
                active_nation_name: active_name,
            },
        };

        let phase_state_by_decade = turn.phase_state_by_decade;

        let simulation = LegacySimulationPrefix {
            language_code: settings.language_code,
            economic_turn: turn.economic_turn as i16,
            active_nation: i16::from(turn.active_nation.get()),
            turn_state_code: turn.phase().retail() as i16,
            mode: 0,
            previous_turn_state_code: 0,
            previous_mode: 0,
            nation_count: state
                .nations
                .majors()
                .filter(|major| major.common.status == CountryStatus::Independent)
                .count() as i32,
            minor_nation_count: MINOR_NATION_COUNT as i32,
            turn_flow_status_flags: turn.turn_flow_status_flags,
            difficulty: turn.difficulty.retail(),
            game_setup: LegacyGameSetup {
                multiplayer_game_active: 0,
                nation_control_modes,
                city_minister_policy_ids: [0; MAJOR_NATION_COUNT],
                foreign_minister_policy_ids,
                defense_minister_policy_ids,
                reload_political_map_state: 0,
                scenario_map_index_plus_one: turn
                    .scenario_map
                    .map(|id| id.index() as i16 + 1)
                    .unwrap_or(0),
            },
            // TSimMgr::WriteTo writes the live counter. Only loading advances it.
            persistent_unit_id_counter: state.unit_ids.current(),
            nation_availability,
            saved_multiplayer_role: 0,
            preference_slot_10: settings.automatic_help.map(i16::from),
            selected_asset_set: turn.selected_asset_set,
            diplomacy_year_term_raw: turn.diplomacy_year_term_raw,
            phase_state_by_decade,
            nation_names,
        };

        Self {
            header,
            simulation,
            animator_idle_frequency: i32::from(ANIMATOR_IDLE_FREQUENCY),
            market: saved_market(&state.market),
            // TSortedPtrList::ReadFrom restores the width even for empty
            // rankings. TTradeMgr then inserts 16-byte TradeDealEntry records.
            market_history: std::array::from_fn(|_| LegacyFixedRecordList {
                record_size: 16,
                records: Vec::new(),
            }),
            diplomacy: diplomacy_dto(&state.diplomacy),
            technology: technology_dto(&state.technology),
            map: map_dto(&state.map, &state.provinces, map_view_origin),
            ocean: ocean_dto(&state.ocean),
            navy: navy_dto(state, &ship_ordinals),
            army_reports: army_reports_from_state(state),
            major_nations,
            minor_nations,
            help: help_index.clone(),
        }
    }
}

fn major_nation_dto(
    nation: &MajorNation,
    major_id: MajorNationId,
    military: &[(MilitaryUnitId, &MilitaryUnitRecord)],
    civilians: &[(CivilianUnitId, &CivilianUnitRecord)],
    missions: &[&MissionRecord],
    pending: &NationPendingWork,
    topology: MapTopology,
    city_windows: &ProductionTable<Option<CityWindowPosition>>,
    ship_ordinals: &std::collections::HashMap<ShipId, i16>,
) -> LegacyMajorNationState {
    // BecomeProtectorateOf frees all four objects. The country, towns and
    // remaining great-power fields still occupy their original nation slot.
    let (ministers, city) = match nation.common.status {
        CountryStatus::ProtectorateOf(_) => (LegacyGreatPowerMinisters::default(), None),
        _ => (
            ministers_dto(&nation.economy),
            Some(city_dto(&nation.city, city_windows)),
        ),
    };
    let power = LegacyGreatPowerState {
        country: country_dto(
            &nation.common,
            military,
            nation.common.display_name.0.clone(),
            i16::from(major_id.get()),
        ),
        prefix: great_power_prefix_dto(&nation.economy, pending),
        ministers,
        city,
        post_city: post_city_dto(&nation.economy, &nation.towns, civilians, topology),
    };
    match &nation.auto {
        None => LegacyMajorNationState::Other(Box::new(power)),
        Some(auto) => LegacyMajorNationState::Auto(Box::new(LegacyAutoGreatPowerState {
            great_power: power,
            auto_prefix: auto_prefix_dto(auto),
            missions: missions
                .iter()
                .map(|mission| mission_dto(mission, military, ship_ordinals))
                .collect(),
        })),
    }
}

fn minor_nation_dto(
    nation: &MinorNation,
    minor_id: MinorNationId,
    military: &[(MilitaryUnitId, &MilitaryUnitRecord)],
) -> LegacyMinorState {
    LegacyMinorState {
        country: country_dto(
            &nation.common,
            military,
            nation.common.display_name.0.clone(),
            i16::from(minor_id.get()),
        ),
        need_current_by_type: nation.trade.current_supply,
        trade_offers_by_resource: nation.trade.offers,
        grant_amounts_by_resource: nation.trade.grant_deltas,
        diplomacy_thresholds: [
            nation.trade.thresholds.primary_manufactured_price,
            nation.trade.thresholds.secondary_manufactured_price,
            nation.trade.thresholds.general_offer_price,
            nation.trade.thresholds.random_offer_price,
            nation.trade.thresholds.coal_offer_price,
            nation.trade.thresholds.iron_offer_price,
            nation.trade.thresholds.oil_offer_price,
        ],
        diplomacy_policy_fields: [
            optional_commodity_i16(nation.trade.primary_manufactured_request),
            optional_commodity_i16(nation.trade.secondary_manufactured_request),
            nation.trade.primary_request_fulfilled,
            nation.trade.secondary_request_fulfilled,
        ],
        diplomacy_save_fields: nation.consortium_members.0.map(|id| i16::from(id.get())),
        diplomacy_save_extension: nation.trade.independent_resource_counts,
    }
}

fn country_dto(
    common: &NationCommonState,
    military: &[(MilitaryUnitId, &MilitaryUnitRecord)],
    identity: String,
    nation_slot: i16,
) -> LegacyCountryBase {
    LegacyCountryBase {
        identity: identity.clone(),
        alternate_identity: identity,
        nation_slot,
        encoded_country_status: country_status_to_retail(common.status),
        unit_name_ordinal_by_type: common.unit_naming.unit_name_ordinal_by_type,
        unit_name_counter: common.unit_naming.unit_name_counter,
        treasury: common.treasury.0,
        home_tile: option_i32(common.home_tile.0.map(TileId::get)),
        overlay_anchor_tile: option_i32(common.overlay_anchor_tile.0.map(TileId::get)),
        need_level_by_nation: nation_i16_table(&common.trade_policy_by_nation.0, |score| {
            score.get() as i16
        }),
        military_units: military
            .iter()
            .map(|(id, unit)| military_unit_dto(*id, unit))
            .collect(),
        owned_regions: common
            .owned_regions
            .0
            .iter()
            .map(|province| i32::from(province.get()))
            .collect(),
    }
}

fn military_unit_dto(id: MilitaryUnitId, unit: &MilitaryUnitRecord) -> LegacyMilitaryUnit {
    let province_id = |province: Option<ProvinceId>| option_i16(province.map(ProvinceId::get));
    LegacyMilitaryUnit {
        unit_type: i16::from(unit.unit_type.retail()),
        stationed_province: province_id(unit.stationed_province),
        order_target: province_id(unit.order.target),
        owner_nation: i16::from(unit.nation.get()),
        roster_id: unit.roster_id,
        registered: u8::from(unit.registered),
        order: i32::from(unit.order.code),
        persistent_id: id.get(),
        name: unit.name.to_owned(),
        order_target_tiles: unit.order.targets.map(province_id),
        order_target_mirrors: unit.order.target_mirrors.map(province_id),
        strength: unit.strength,
        era: unit.era.retail(),
        experience: unit.experience,
        battle_flags: unit.battle_flags,
    }
}

fn great_power_prefix_dto(
    economy: &GreatPowerState,
    pending: &NationPendingWork,
) -> LegacyGreatPowerPrefix {
    LegacyGreatPowerPrefix {
        diplomacy_eligible: u8::from(economy.diplomacy_eligible.0),
        capacities: [
            economy.capacities.available_merchant,
            economy.capacities.trade_offer,
            economy.capacities.transport,
            economy.capacities.reserved_transport,
        ],
        grant_total_cost: economy.foreign_policies.grant_total_cost,
        unfilled_trade_offer_count: economy.ledger.unfilled_trade_offer_count,
        diplomacy_policy_by_nation: nation_i16_table(
            &economy.foreign_policies.diplomacy_policy_by_nation,
            |policy| policy.map(DiplomacyPolicy::retail).unwrap_or(-1),
        ),
        diplomacy_grant_by_nation: nation_i16_table(
            &economy.foreign_policies.diplomacy_grants_by_nation,
            |grant| grant.map(grant_to_retail).unwrap_or(-1),
        ),
        need_current_by_type: economy.needs.need_current_by_type,
        need_target_by_type: economy.needs.need_target_by_type,
        relation_delta_current: economy.needs.relation_delta_current,
        purchased_items_by_resource: economy.ledger.purchased_items_by_resource,
        item_potentials: economy.ledger.item_potentials,
        unfilled_trade_turns_by_resource: economy.ledger.unfilled_trade_turns_by_resource,
        transported_items_by_resource: economy.ledger.transported_items_by_resource,
        remembered_trade_offers_by_resource: economy.ledger.remembered_trade_offers_by_resource,
        budget_pool_base: economy.budget.budget_pool_base,
        budget_pool_delta: economy.budget.budget_pool_delta,
        aid_allocation_by_minor_nation: *economy.aid.aid_allocation_by_minor_nation.as_array(),
        pending_action_status: std::array::from_fn(|index| {
            economy.pending_actions.0[PendingActionKind::from_usize(index)]
                .status()
                .retail()
        }),
        pending_action_payload_by_action: std::array::from_fn(|index| {
            economy.pending_actions.0[PendingActionKind::from_usize(index)]
                .payload()
                .unwrap_or(-1)
        }),
        turn_event_queue: relationship_records(
            pending.turn_events.iter().map(|n| (n.code, n.source)),
        ),
        proposal_queue: relationship_records(
            pending
                .proposals
                .iter()
                .map(|p| (p.policy.retail(), p.source)),
        ),
        diplomacy_tracked_slots: std::array::from_fn(|index| {
            deal_book_records(&economy.deal_book.0[TradeCommodity::from_usize(index)])
        }),
    }
}

fn ministers_dto(economy: &GreatPowerState) -> LegacyGreatPowerMinisters {
    let trade = &economy.foreign_trade;
    let interior = &economy.interior_civilian;
    let mut scalar_fields = [0_i16; 7];
    match trade.interior_bid {
        Some(bid) => {
            scalar_fields[0] = trade_commodity_i16(bid.commodity);
            scalar_fields[1] = bid.amount;
        }
        None => scalar_fields[0] = -10,
    }
    scalar_fields[2] = trade.capability_flag_14;
    scalar_fields[3] = trade.capability_flag_16;
    scalar_fields[4] = trade.phase_counter;
    scalar_fields[5] = trade.refresh_interval;
    scalar_fields[6] = match trade.requested_ship {
        ShipType::Trader => 1,
        _ => 2,
    };
    let demand = &interior.city_order_demand;
    let pending_development_actions = interior
        .pending_development_actions
        .iter()
        .map(|action| match *action {
            PendingDevelopmentAction::LandUnit { unit_type } => unit_type.into_usize() as i32,
            PendingDevelopmentAction::Industry { slot } => i32::from(slot as u8) + 30,
        })
        .collect();
    LegacyGreatPowerMinisters {
        foreign: Some(LegacyForeignMinisterState {
            skill_index: economy.ministers.foreign_minister_skill_index,
            scalar_fields,
            purchase_priority_by_resource: trade.purchase_priority.into_array(),
            preferred_resource_slots: trade.preferred_resources.map(optional_commodity_i16),
            status_flag: 0,
            trade_partner_enabled: trade.trade_partner_enabled.into_array().map(u8::from),
            development_grant_by_nation: *economy.development_grant_by_nation.0.as_array(),
            bill_order_flag: matches!(
                economy.ministers.foreign_minister_personality,
                ForeignMinisterPersonality::Bill
            )
            .then_some(0),
        }),
        interior: Some(LegacyInteriorMinisterState {
            pending_ship: match economy.pending_ship.0 {
                Some(ShipType::Trader) => 1,
                Some(ShipType::Indiaman) => 2,
                _ => 0,
            },
            pending_recruitment: interior
                .pending_recruitment
                .map_or(-1, |kind| i16::from(kind.retail())),
            railhead_target: option_i16(interior.railhead_target.map(TileId::get)),
            resource_order_metrics: interior.resource_order_metrics,
            training: demand.training,
            military_recruitment: demand.military_recruitment,
            civilian_recruitment: demand.civilian_recruitment,
            ships: demand.ships,
            transport_capacity: demand.transport_capacity,
            expansions: demand.expansions,
            population_growth: demand.population_growth,
            deferred_labor_shortfall: interior.deferred_labor_shortfall,
            production_deficit_by_slot: interior.production_deficit_by_slot,
            railhead_priority_by_resource: interior.railhead_priority_by_resource,
            exterior_need_by_resource: interior.exterior_need_by_resource,
            historical_need_by_resource: interior.historical_need_by_resource,
            temporarily_reserved_ship_arms: interior.temporarily_reserved_ship_arms,
            pending_development_actions,
            civilian_order_demand_by_resource: interior.civilian_order_demand_by_resource,
            ..Default::default()
        }),
        defense: Some(LegacyDefenseMinisterState {
            skill_index: economy.ministers.defense_minister_skill_index,
            scalar_fields: [0; 2],
            recruit_order_count_by_type: [0; 30],
            order_weight_by_type: [0; 30],
            thresholds: [0; 4],
        }),
    }
}

fn city_dto(
    city: &CityState,
    city_windows: &ProductionTable<Option<CityWindowPosition>>,
) -> LegacyCityState {
    let (production_flags, production_current, production_progress) =
        city_windows_to_retail(city_windows);
    LegacyCityState {
        production: LegacyCityProduction {
            power_plant_upgrade_queued: u8::from(city.production.power_plant_upgrade_queued),
            low_production: u8::from(city.condition.low_production),
            low_stock: u8::from(city.condition.low_stock),
            production_flags,
            food_substitution_count: city.condition.food_substitution_count,
            starvation_population_loss: city.condition.starvation_population_loss,
            serialized_state: city.phase.serialized_state,
            phase_counter: city.phase.phase_counter,
            power_available: city.production.power_available,
            military_recruit_count_by_kind: city.output_counts.military_recruit_count_by_kind,
            civilian_recruit_count_by_kind: city.output_counts.civilian_recruit_count_by_kind,
            order_count_by_type: city.output_counts.ship_order_count_by_type,
            stockpile: ResourceTable::from_fn(|resource| city.stockpile[resource]),
            production_orders: city.production.production_orders,
            production_accum: city.production.production_accum,
            unmet_resource_retries: city.phase.unmet_resource_retries,
            reserved_by_type: city.phase.reserved_by_type,
            production_current,
            production_progress,
            consumed_production_input_by_type: city.production.consumed_production_input_by_type,
            rolling_item_production_score: city.production.rolling_item_production_score,
            population: LegacyPopulationState {
                count: city.population.count(),
                strength: city.population.strength(),
                extra: city.population.extra(),
                phase_value: city.population.strike_phase().retail(),
                predicted_need_by_resource: *city.population.predicted_need_by_resource(),
                count_float_bits: city.population.accumulator().to_bits(),
                baseline_labor: city.population.baseline_labor().into(),
                production_labor: city.population.production_labor().into(),
                pending_labor_delta: city.population.pending_labor_delta().into(),
            },
            orders: city_orders_dto(&city.orders),
        },
        tasks: city.tasks.tasks.iter().map(city_task_dto).collect(),
        transport_requests: city
            .tasks
            .transport_requests
            .iter()
            .map(|request| LegacyCityTransportRequest {
                resource_type: i16::from(request.resource.retail()),
                requested_amount: request.requested_amount,
            })
            .collect(),
    }
}

fn city_task_dto(task: &CityTaskState) -> LegacyCityTask {
    LegacyCityTask {
        order_slot: task.order_slot,
        remaining_attempts: task.remaining_attempts,
        requested_amount: task.requested_amount,
        already_queued: i16::from(task.already_queued),
        ship: match task.operation {
            CityTaskOperation::ProductionOrder => None,
            CityTaskOperation::ShipConstruction {
                ship_type,
                waiting_for_order_advance,
            } => Some(LegacyShipConstruction {
                requested_ship_type: i16::from(ship_type.retail()),
                waiting_for_order_advance: i16::from(waiting_for_order_advance),
            }),
        },
    }
}

fn city_orders_dto(orders: &CityOrders) -> LegacyCityOrders {
    // TCity::ICity stores the target facility in the order's product field.
    // Capacity and expansion orders both use the transport production slot.
    let construction = |order, target: CityFacilitySlot| {
        item_from_requested(
            order,
            target.retail(),
            ItemInputs::CONSTRUCTION,
            CityFacilitySlot::Transport,
        )
    };
    LegacyCityOrders {
        food_processing: production_from_progress(
            &orders.food_processing,
            i16::from(ResourceKind::Food.retail()),
        ),
        items: ItemOrderTable::from_fn(|item| {
            item_from_requested(
                &orders.items[item],
                item.resource().retail(),
                item.inputs(),
                item.facility(),
            )
        }),
        training: TrainingOrderTable::from_fn(|level| {
            let tier = match level {
                TrainingLevel::Medium => 1,
                TrainingLevel::High => 2,
            };
            production_from_progress(&orders.training[level], tier)
        }),
        military_recruitment: MilitaryRecruitOrderTable::from_fn(|category| {
            let order = &orders.military_recruitment[category];
            unit_from_progress(
                &order.progress,
                i16::from(order.unit_kind.retail()),
                military_recruitment_spec(order.unit_kind).expect("recruitable military unit"),
                true,
            )
        }),
        civilian_recruitment: CivilianUnitTable::from_fn(|kind| {
            unit_from_progress(
                &orders.civilian_recruitment[kind],
                i16::from(kind.retail()),
                civilian_recruitment_spec(kind),
                false,
            )
        }),
        ships: ShipOrderTable::from_fn(|slot| production_from_ship(&orders.ships[slot])),
        transport_capacity: construction(&orders.transport_capacity, CityFacilitySlot::Transport),
        power_plant: LegacyPowerPlantOrder {
            order: production_from_progress(&orders.power_plant.progress, 0),
            desired_quantity: orders.power_plant.desired_quantity,
        },
        expansions: ExpansionOrderTable::from_fn(|slot| {
            construction(&orders.expansions[slot], slot.slot())
        }),
        population_growth: production_from_progress(&orders.population_growth, 1),
    }
}

fn post_city_dto(
    economy: &GreatPowerState,
    towns: &indexmap::IndexMap<TileId, TownState>,
    civilians: &[(CivilianUnitId, &CivilianUnitRecord)],
    topology: MapTopology,
) -> LegacyGreatPowerPostCity {
    LegacyGreatPowerPostCity {
        towns: towns
            .iter()
            .map(|(tile, town)| town_dto(*tile, town))
            .collect(),
        civilian_units: civilians
            .iter()
            .map(|(id, unit)| civilian_unit_dto(*id, unit, topology))
            .collect(),
        candidate_nation_flags: *economy.candidate_nation_flags.0.as_array(),
        diplomacy_budget_base: economy.credit.diplomacy_budget_base,
        escalation_counter: economy.credit.escalation_counter as i8,
        pending_commitment_cost: economy.credit.pending_commitment_cost,
        pressure_counter: economy.credit.pressure_counter as i8,
        army_movement_budget: economy.military_budget.army_movement_budget,
        turn_finished_flag: u8::from(economy.progress.turn_finished),
        special_resource_trade_balance: economy.ledger.special_resource_trade_balance,
        aid_allocation_total: economy.aid.aid_allocation_total,
        colony_boycott_flags: *economy.colony_boycott_flags.0.as_array(),
        military_expenses: economy.military_budget.military_expenses,
    }
}

fn town_dto(tile: TileId, town: &TownState) -> LegacyTown {
    LegacyTown {
        name: town.name.clone(),
        tile_index: tile.get() as i16,
        opaque_fields: [0; 2],
        created_turn: town.created_turn,
        owner_nation: i16::from(town.owner_nation.get()),
        resource_yield_by_type: town.resource_yield_by_type,
        transport_linked: u8::from(town.transport_linked),
        enabled: town.enabled,
        has_adjacent_city: town.has_adjacent_city,
        active: u8::from(town.active),
    }
}

fn civilian_unit_dto(
    id: CivilianUnitId,
    unit: &CivilianUnitRecord,
    topology: MapTopology,
) -> LegacyCivilianUnit {
    let tile = option_i16(unit.location.tile().map(TileId::get));
    let (order, target, remaining) = match &unit.order {
        CivilianWorkOrder::Idle => (0, -1, 0),
        CivilianWorkOrder::Redeploy { source, turns } => (1, source.get() as i16, *turns),
        CivilianWorkOrder::Sleep => (2, 0, 0),
        CivilianWorkOrder::Later => (3, 0, 0),
        CivilianWorkOrder::Done => (4, 0, 0),
        CivilianWorkOrder::LayRail { segment, turns } => {
            let _ = topology;
            (5, segment.origin().get() as i16, *turns)
        }
        CivilianWorkOrder::BuildDepot { source, turns } => (6, source.get() as i16, *turns),
        CivilianWorkOrder::BuildPort { source, turns } => (7, source.get() as i16, *turns),
        CivilianWorkOrder::Prospect { source, turns } => (8, source.get() as i16, *turns),
        CivilianWorkOrder::DevelopResource { source, turns } => (10, source.get() as i16, *turns),
        CivilianWorkOrder::BuildFort { source, turns } => (12, source.get() as i16, *turns),
        CivilianWorkOrder::PurchaseLand { source, turns } => (13, source.get() as i16, *turns),
    };
    LegacyCivilianUnit {
        unit_type: i16::from(unit.unit_type.retail()),
        tile_index: tile,
        order_target: target,
        owner_nation: i16::from(unit.nation.get()),
        roster_id: unit.roster_id,
        registered: u8::from(unit.registered),
        order,
        persistent_id: id.get(),
        remaining_turns: remaining,
    }
}

fn auto_prefix_dto(auto: &AutoGreatPowerState) -> LegacyAutoGreatPowerPrefix {
    let mut map_node_state_flags = [0_u8; super::PROVINCE_COUNT];
    for (index, flag) in map_node_state_flags.iter_mut().enumerate() {
        *flag = ai_target_to_retail(auto.province_targets[ProvinceId::new(index as u16)]);
    }
    let mut port_zone_state_flags = [0_u8; AI_ZONE_TARGET_CAPACITY];
    for (index, target) in auto.zone_targets.iter().enumerate() {
        if index < AI_ZONE_TARGET_CAPACITY {
            port_zone_state_flags[index] = ai_target_to_retail(*target);
        }
    }
    LegacyAutoGreatPowerPrefix {
        action_metric_by_quarter: auto.trade.temporary_processed_stock,
        map_node_state_flags,
        port_zone_state_flags,
    }
}

fn mission_dto(
    mission: &MissionRecord,
    military: &[(MilitaryUnitId, &MilitaryUnitRecord)],
    ship_ordinals: &std::collections::HashMap<ShipId, i16>,
) -> LegacyMission {
    use LegacyMissionPayload as Payload;

    let encode_attack = |attack: &AttackMissionState| LegacyAttackMission {
        army: army_dto(&attack.army, attack.present_province, military),
        target_province: attack.target_province.get() as i16,
        amassing_province: option_i16(attack.amassing_province.map(ProvinceId::get)),
    };
    let encode_navy = |navy: &NavyMissionState| navy_mission_dto(navy, ship_ordinals);
    let payload = match &mission.data {
        MissionData::DefendProvince { province, army } => {
            Payload::DefendProvince(army_dto(army, Some(*province), military))
        }
        MissionData::AttackProvince(attack) => Payload::AttackProvince(encode_attack(attack)),
        MissionData::Invade { attack, beachhead } => Payload::Invade {
            attack: encode_attack(attack),
            // The archive always includes the naval record, even before assignment.
            beachhead: beachhead.as_ref().map(encode_navy).unwrap_or_default(),
        },
        MissionData::ControlSeaZone(navy) => Payload::ControlSeaZone(encode_navy(navy)),
        MissionData::Escort(navy) => Payload::Escort(encode_navy(navy)),
        MissionData::ScatteredShips(navy) => Payload::ScatteredShips(encode_navy(navy)),
        MissionData::Beachhead(navy) => Payload::Beachhead(encode_navy(navy)),
        MissionData::BlockadePort { navy, port_zone } => Payload::BlockadePort {
            navy: encode_navy(navy),
            port_zone: port_zone.get() as i16,
        },
    };
    LegacyMission {
        source_nation: i16::from(mission.nation.get()),
        state: mission.state,
        importance_bits: mission.importance_bits,
        flag: u8::from(mission.held),
        path_marker: option_i16(mission.path_nation.map(|id| u16::from(id.get()))),
        marker: mission.marker,
        payload,
    }
}

fn army_dto(
    army: &ArmyMissionState,
    present: Option<ProvinceId>,
    military: &[(MilitaryUnitId, &MilitaryUnitRecord)],
) -> LegacyArmyMission {
    let unit_ordinals = army
        .units
        .iter()
        .rev()
        .map(|id| {
            let index = military
                .iter()
                .position(|(unit_id, _)| *unit_id == *id)
                .expect("mission unit belongs to the owning nation");
            (index + 1) as i16
        })
        .collect();
    LegacyArmyMission {
        present_location: option_i16(present.map(ProvinceId::get)),
        required_equipage_bits: army.required_equipage_bits,
        unit_ordinals,
    }
}

fn navy_dto(
    state: &GameSnapshot,
    ship_ordinals: &std::collections::HashMap<ShipId, i16>,
) -> LegacyNavyState {
    let ships: Vec<LegacyShip> = state
        .navy
        .ships()
        .rev()
        .map(|(_, ship)| LegacyShip {
            ship_type: i16::from(ship.ship_type.retail()),
            aggression: ship.aggression.retail(),
            nation: i16::from(ship.nation.get()),
            name: ship.name.clone(),
            strength: ship.strength,
            selection: ship.selection.retail(),
            experience: ship.experience,
            zone_ordinal: i16::try_from(ship.location.get())
                .expect("ship zone ordinal fits a save short"),
        })
        .collect();
    let ship_count = i16::try_from(ships.len()).expect("ship count fits a save short");
    let admirals = state
        .navy
        .admirals()
        .rev()
        .map(|(_, admiral)| LegacyAdmiral {
            nation: i16::from(admiral.nation.get()),
            name: admiral.name.clone(),
            experience: admiral.experience,
            ship_index: admiral
                .ship
                .map(|id| {
                    *ship_ordinals
                        .get(&id)
                        .expect("admiral ship is present in the retail ship list")
                })
                .unwrap_or(ship_count),
        })
        .collect();
    let task_forces = state
        .navy
        .task_forces()
        .rev()
        .map(|(_, force)| {
            let target_ordinal = match force.target {
                TaskForceTarget::None => -1,
                TaskForceTarget::Zone(zone) => {
                    i16::try_from(zone.get()).expect("task-force zone ordinal fits a save short")
                }
                TaskForceTarget::Province(province) => i16::try_from(province.get())
                    .expect("task-force province ordinal fits a save short"),
            };
            LegacyTaskForce {
                aggression: force.aggression.retail(),
                order: i32::from(force.order),
                target_ordinal,
                location_ordinal: i16::try_from(force.location.get())
                    .expect("task-force location ordinal fits a save short"),
                nation: i16::from(force.nation.get()),
                defeated: u8::from(force.defeated),
                ingot_tile: option_i16(force.order_marker.map(TileId::get)),
                ships: force
                    .ships()
                    .map(|(ship, selected)| {
                        [
                            *ship_ordinals
                                .get(&ship)
                                .expect("task-force ship is present in the retail ship list"),
                            i16::from(selected),
                        ]
                    })
                    .collect(),
            }
        })
        .collect();
    LegacyNavyState {
        ships,
        admirals,
        task_forces,
    }
}

fn navy_mission_dto(
    navy: &NavyMissionState,
    ship_ordinals: &std::collections::HashMap<ShipId, i16>,
) -> LegacyNavyMission {
    LegacyNavyMission {
        target_zone: option_i16(navy.target_zone.map(OceanZoneId::get)),
        resolved_port_zone: option_i16(navy.resolved_port_zone.map(OceanZoneId::get)),
        required_equipage_bits: navy.required_equipage_bits,
        ship_ordinals: navy
            .ships
            .keys()
            .map(|ship| {
                *ship_ordinals
                    .get(ship)
                    .expect("navy-mission ship is present in the retail ship list")
            })
            .collect(),
        state: navy.state.retail(),
    }
}

// A save can be projected back into a game without first calling to_bytes.
// Narrow the six signed shorts here so both paths see the same market.
fn saved_market(source: &TradeMarketState) -> TradeMarketState {
    let mut market = source.clone();
    for row in market.rows.values_mut() {
        for value in [
            &mut row.previous_price,
            &mut row.price,
            &mut row.request_count,
            &mut row.offer_count,
            &mut row.amount_offered,
            &mut row.base_price,
        ] {
            *value = i32::from(*value as i16);
        }
    }
    market
}

fn diplomacy_dto(diplomacy: &DiplomacyState) -> LegacyDiplomacyState {
    LegacyDiplomacyState {
        relation_standing_scores: flatten_nation_pairs(&diplomacy.standings, |value| value),
        relation_propagation_matrix: flatten_nation_pairs(&diplomacy.relationships, |value| {
            value.retail()
        }),
        relation_turn_stamp_matrix: flatten_nation_pairs(&diplomacy.relationship_turns, |value| {
            value.unwrap_or(-1)
        }),
        relation_code_matrix: *diplomacy.influence_thresholds.as_array(),
        pending_policy_code_matrix: diplomacy
            .influence_sides
            .as_array()
            .map(|side| option_i8(side.map(MajorNationId::get))),
        last_diplomatic_effort_turn: diplomacy.last_diplomatic_effort_turn,
        relation_side_effect_matrix: flatten_nation_pairs(&diplomacy.mission_levels, |value| {
            value.retail()
        }),
        congress_leadership: [
            option_i16(diplomacy.congress.chairman.map(|id| u16::from(id.get()))),
            option_i16(diplomacy.congress.counterpart.map(|id| u16::from(id.get()))),
        ],
        congress_support: [
            diplomacy.congress.chairman_support,
            diplomacy.congress.counterpart_support,
            diplomacy.congress.neutral_support,
        ],
        special_relation_source_slots: diplomacy
            .special_relation_sources
            .as_array()
            .map(|id| option_i16(id.map(|major| u16::from(major.get())))),
        special_relation_target_slots: diplomacy
            .special_relation_targets
            .as_array()
            .map(|id| option_i16(id.map(|major| u16::from(major.get())))),
    }
}

fn technology_dto(technology: &TechnologyState) -> LegacyTechnologyState {
    let mut research_status_by_nation = [[0_u8; Technology::LENGTH]; MAJOR_NATION_COUNT];
    let mut ability_active_by_nation = [[0_u8; 30]; MAJOR_NATION_COUNT];
    let mut university_recruitment_availability = [[0_u8; 9]; MAJOR_NATION_COUNT];
    let mut capability_value_by_nation_and_resource =
        [[0_i16; RESOURCE_KIND_COUNT]; MAJOR_NATION_COUNT];
    for slot in 0..MAJOR_NATION_COUNT {
        let nation = MajorNationId::new(slot as u8);
        research_status_by_nation[slot] = (*technology.research_status_by_nation[nation]
            .as_array())
        .map(technology_research_status_to_retail);
        ability_active_by_nation[slot] =
            enum_u8(&technology.military_unit_ability_active_by_nation[nation]);
        let university = &technology.university_by_nation[nation];
        university_recruitment_availability[slot] = enum_u8(&university.available);
        capability_value_by_nation_and_resource[slot] = std::array::from_fn(|index| {
            i16::from(
                university.requirement_levels
                    [ResourceKind::from_index(index as u8).expect("resource index")]
                .retail(),
            )
        });
    }
    LegacyTechnologyState {
        priority_slots: *technology.scheduled_unlock_turn_by_technology.as_array(),
        initial_capability_value_by_nation_and_resource: [[0; RESOURCE_KIND_COUNT];
            MAJOR_NATION_COUNT],
        tech_selector: 0,
        active_zone_index: i16::from(technology.navy_growth_ship_type.retail()),
        per_technology_unlock_flags: (*technology.global_unlocks_by_technology.as_array())
            .map(u8::from),
        resource_type_enabled: std::array::from_fn(|index| {
            let slot = IndustryCapabilitySlot::ALL[index];
            u8::from(technology.industry_enabled_by_slot[slot])
        }),
        init_flags_1ab: [0; 30],
        init_flags_1c9: [0; 9],
        active_prerequisite_pair: [0; 2],
        nation_capability_slots: std::array::from_fn(|slot| {
            technology.selected_capability_slots[MajorNationId::new(slot as u8)]
                .as_array()
                .map(|kind| i16::from(kind.retail()))
        }),
        research_status_by_nation,
        selected_resource_type_by_nation: std::array::from_fn(|slot| {
            enum_u8(&technology.selected_ship_types_by_nation[MajorNationId::new(slot as u8)])
        }),
        ability_active_by_nation,
        university_recruitment_availability,
        completion_year_offsets: std::array::from_fn(|slot| {
            *technology.completion_year_by_nation[MajorNationId::new(slot as u8)].as_array()
        }),
        capability_value_by_nation_and_resource,
        marker: technology.latest_global_unlock as i16,
    }
}

fn map_dto(map: &MapMgr, provinces: &ProvinceRecords, view_origin: TileId) -> LegacyMapState {
    LegacyMapState {
        view_origin_tile: view_origin.get() as i16,
        map_data_ready: u8::from(map.map_data_ready),
        recruit_search_active: 0,
        city_score_total: map.city_score_total,
        scenario_tag: map.scenario_tag.clone(),
        no_horizontal_wrap: u8::from(!map.topology.wraps_horizontally()),
        tiles: map.tiles.iter().map(tile_dto).collect(),
        provinces: ProvinceId::all()
            .map(|id| province_dto(&map.provinces[id], &provinces[id]))
            .collect(),
        pending_river_mouth_tile: option_i16(map.pending_river_mouth_tile.map(TileId::get)),
    }
}

fn tile_dto(tile: &TileState) -> LegacyTerrainTile {
    let mut visibility = 0_u8;
    for slot in 0..MAJOR_NATION_COUNT {
        if tile.development.resource_visible_to_majors[MajorNationId::new(slot as u8)] {
            visibility |= 1 << slot;
        }
    }
    LegacyTerrainTile {
        terrain_kind: tile.terrain.retail(),
        sprite_variant: tile.rendering.sprite_variant,
        river_sprite: tile
            .rendering
            .river_sprite
            .map(RiverSprite::retail)
            .unwrap_or(0),
        owner_nation: option_i8(tile.owner_nation.map(TileOwnerTag::get)),
        former_owner_nation: option_i8(tile.former_owner_nation.map(TileOwnerTag::get)),
        secondary_owner_nation: option_i8(tile.secondary_owner_nation.map(MajorNationId::get)),
        owner_border_mask: tile.owner_border_mask,
        city_border_mask: tile.city_border_mask,
        water_adjacency_mask: tile.water_adjacency_mask,
        region: option_i8(tile.region.map(RegionId::get)),
        adjacency_bits: tile.transport_links.bits(),
        adjacency_mask_a: tile.rendering.transition_mask,
        adjacency_mask_b: tile.rendering.coast_or_secondary_mask,
        city_record_index: option_i16(tile.province.map(ProvinceId::get)),
        development_classes: (tile.development.surface.get()
            | (tile.development.extractive.get() << 4)) as i8,
        pending_development_visibility: visibility,
        recruit_search_visited: 0,
        per_tile_visited: tile.per_tile_visited,
        // The map dialog owns this transient sprite-atlas slot and resets every tile to
        // the retail sentinel when it builds the loaded map.
        marker_slot_index: -1,
        edge_resources: tile
            .edge_resources
            .map(|resource| option_i8(resource.map(|kind| kind.retail()))),
        gate: tile.gate,
        rail_flags: tile.pending_rail_links.bits(),
        action_state: tile
            .action
            .map(|action| action.retail() as i8)
            .unwrap_or(-1),
        tile_action_ordinal: option_i16(tile.invasion_force_index),
        active_flags: tile.flags.bits(),
    }
}

fn province_dto(land: &ProvinceLand, province: &ProvinceRecord) -> LegacyProvince {
    let mut adjacent_region_ids = [-1_i16; 12];
    let mut adjacent_region_anchor_tiles = [-1_i16; 12];
    for (index, (id, tile)) in land
        .adjacency
        .iter()
        .zip(land.adjacency_anchor_tiles.iter())
        .enumerate()
    {
        adjacent_region_ids[index] = id.get() as i16;
        adjacent_region_anchor_tiles[index] = tile.get() as i16;
    }
    let mut linked_tile_indices = [-1_i16; 32];
    for (index, tile) in land.linked_tiles.iter().enumerate() {
        linked_tile_indices[index] = tile.get() as i16;
    }
    let resource_development_by_type = std::array::from_fn(|offset| {
        let resource = ResourceKind::from_index(
            ResourceKind::Food.retail()
                + u8::try_from(offset).expect("province resource-development index fits u8"),
        )
        .expect("province resource-development table spans food through arms");
        province.resource_development_by_type[resource]
    });
    let mut explored_by_nation_mask = 0_u8;
    for slot in 0..MAJOR_NATION_COUNT {
        if province.explored_by_majors[MajorNationId::new(slot as u8)] {
            explored_by_nation_mask |= 1 << slot;
        }
    }
    LegacyProvince {
        owner_nation: option_i8(province.owner.map(NationId::get)),
        former_owner_nation: option_i8(land.former_owner.map(NationId::get)),
        development_stage: province.development_stage.retail(),
        fort_level: province.fort_level.retail(),
        city_tile: option_i16(land.city_tile.map(TileId::get)),
        last_turn_tick: province.last_turn_tick,
        adjacent_region_count: land.adjacency.len() as i8,
        adjacent_region_ids,
        adjacent_region_anchor_tiles,
        linked_region_count: land.linked_tiles.len() as i8,
        secondary_neighbor_tile: option_i16(land.secondary_neighbor_tile.map(TileId::get)),
        primary_neighbor_tile: option_i16(land.primary_neighbor_tile.map(TileId::get)),
        linked_tile_indices,
        resource_development_by_type,
        city_score: province.city_score,
        navy_order_reachable: u8::from(land.navy_order_reachable),
        explored_by_nation_mask,
        resource_presence_mask: land.resource_presence_mask,
        region_class: option_i8(land.region_class),
        name: province.name.clone(),
    }
}

fn ocean_dto(ocean: &Ocean) -> LegacyOceanState {
    let mut zones = Vec::new();
    let mut port_zones = Vec::new();
    for (ordinal, zone) in ocean.zones.iter().enumerate() {
        match zone {
            ZoneKind::Zone(zone) => zones.push(zone_dto(zone, ordinal as i16)),
            ZoneKind::PortZone(port) => port_zones.push(LegacyPortZone {
                zone: zone_dto(&port.zone, ordinal as i16),
                port_tile_index: port.port_tile.get() as i16,
            }),
        }
    }
    LegacyOceanState {
        zones,
        port_zones,
        route_segments: ocean
            .routes
            .iter()
            .map(|route| {
                [
                    route.start_row,
                    route.start_column,
                    route.end_row,
                    route.end_column,
                ]
            })
            .collect(),
    }
}

fn zone_dto(zone: &Zone, ordinal: i16) -> LegacyZone {
    LegacyZone {
        display_name: zone.display_name.clone(),
        status_code: zone.status_code.unwrap_or(-1),
        tile_or_terrain_id: option_i32(zone.target_tile.map(TileId::get)),
        seed_nation_id: option_i16(zone.seed_owner.map(|tag| u16::from(tag.get()))),
        active_tile_index: option_i16(zone.active_tile.map(TileId::get)),
        context_ordinal: ordinal,
    }
}

fn production_from_progress(
    progress: &ProductionProgress,
    resource_type_index: i16,
) -> LegacyProductionOrder {
    production_order(progress, resource_type_index, ResourceTable::default(), 0)
}

fn production_from_ship(order: &ShipOrderState) -> LegacyProductionOrder {
    let mut tracking_slots = ResourceTable::default();
    for (kind, amount) in order.materials.iter() {
        tracking_slots[kind] = amount;
    }
    production_order(
        &order.progress,
        i16::from(order.ship_type.retail()),
        tracking_slots,
        0,
    )
}

fn production_order(
    progress: &ProductionProgress,
    resource_type_index: i16,
    tracking_slots: ResourceTable<i16>,
    accumulated_value: i32,
) -> LegacyProductionOrder {
    LegacyProductionOrder {
        initial_resource_type_index: resource_type_index,
        resource_type_index,
        quantity: progress.quantity,
        limiting_constraint: production_constraint_to_retail(progress.limiting_constraint),
        tracking_slots,
        accumulated_value,
    }
}

fn item_from_requested(
    order: &RequestedCityOrderState,
    product: u8,
    inputs: ItemInputs,
    facility: CityFacilitySlot,
) -> LegacyItemOrder {
    let (primary, secondary) = match inputs {
        ItemInputs::Double(resource) => (resource, -1),
        ItemInputs::Both(first, second) | ItemInputs::Either(first, second) => {
            (first, i16::from(second.retail()))
        }
    };
    LegacyItemOrder {
        order: production_order(
            &order.progress,
            i16::from(product),
            order.tracking_by_resource,
            order.accumulated_value,
        ),
        requested_quantity: order.requested_quantity,
        primary_input_resource_id: i16::from(primary.retail()),
        secondary_input_resource_id: secondary,
        production_slot: i16::from(facility.retail()),
    }
}

// TUnitOrder::ReadFrom replaces the constructor's recipe. MaxOrder
// divides stock by these quantities even for orders with zero recruits.
fn unit_from_progress(
    progress: &ProductionProgress,
    resource_type_index: i16,
    spec: RecruitmentOrderSpec,
    military: bool,
) -> LegacyUnitOrder {
    LegacyUnitOrder {
        order: production_from_progress(progress, resource_type_index),
        primary_input_resource_id: i16::from(spec.primary.resource.retail()),
        secondary_input_resource_id: spec
            .secondary
            .map_or(-1, |cost| i16::from(cost.resource.retail())),
        primary_input_per_unit: spec.primary.per_unit(),
        secondary_input_per_unit: spec.secondary.map_or(0, ResourceCost::per_unit),
        cash_cost_per_unit: spec.cash_per_unit,
        workforce_mode: spec.workforce as i16,
        specialist_mode: u8::from(military),
    }
}

fn relationship_records(entries: impl Iterator<Item = (i16, NationId)>) -> LegacyFixedRecordList {
    let mut records = entries
        .map(|(code, source)| [code.to_le_bytes(), i16::from(source.get()).to_le_bytes()].concat())
        .collect::<Vec<_>>();
    records.sort_by_key(|record| i16::from_le_bytes([record[2], record[3]]));
    LegacyFixedRecordList {
        record_size: 4,
        records,
    }
}

fn deal_book_records(entries: &[TradeDealBookEntry]) -> LegacyFixedRecordList {
    let mut records = entries
        .iter()
        .map(|entry| {
            let mut record = vec![0_u8; 12];
            let kind = deal_book_entry_kind_to_retail(entry.kind);
            record[..2].copy_from_slice(&kind.to_le_bytes());
            record[2..4].copy_from_slice(&i16::from(entry.nation.get()).to_le_bytes());
            record[4..6].copy_from_slice(&entry.amount.to_le_bytes());
            record[8..12].copy_from_slice(&entry.unit_price.to_le_bytes());
            record
        })
        .collect::<Vec<_>>();
    records.sort_by_key(|record| i16::from_le_bytes([record[2], record[3]]));
    LegacyFixedRecordList {
        record_size: 12,
        records,
    }
}

fn grant_to_retail(grant: DiplomacyGrant) -> i16 {
    let amount = (grant.amount as i16) & 0x3fff;
    if grant.recurring {
        amount | 0x4000
    } else {
        amount
    }
}

fn enum_u8<K: Enum + Copy, const N: usize>(table: &enum_map::EnumMap<K, bool>) -> [u8; N] {
    std::array::from_fn(|index| u8::from(table[K::from_usize(index)]))
}

fn nation_i16_table<T: Copy>(
    table: &NationTable<T>,
    map: impl Fn(T) -> i16,
) -> [i16; NATION_COUNT] {
    std::array::from_fn(|index| map(table.as_array()[index]))
}

fn flatten_nation_pairs<T: Copy, U: Copy>(
    table: &NationTable<NationTable<T>>,
    map: impl Fn(T) -> U,
) -> [U; NATION_COUNT * NATION_COUNT] {
    std::array::from_fn(|index| {
        let source = NationId::new((index / NATION_COUNT) as u8);
        let target = NationId::new((index % NATION_COUNT) as u8);
        map(table[source][target])
    })
}

fn trade_commodity_i16(commodity: TradeCommodity) -> i16 {
    i16::from(commodity.resource().retail())
}

fn optional_commodity_i16(commodity: Option<TradeCommodity>) -> i16 {
    commodity.map(trade_commodity_i16).unwrap_or(-10)
}

fn army_reports_from_state(state: &GameSnapshot) -> Vec<LegacyBattleReport> {
    state
        .battle_reports
        .iter()
        .map(|report| {
            let (kind, node_id) = battle_report_kind_to_retail(report.kind);
            let sides = [BattleReportSideSlot::Left, BattleReportSideSlot::Right].map(|slot| {
                let side = &report.sides[slot];
                let caption = side.caption.clone().unwrap_or_default();
                LegacyBattleReportSide {
                    nation: side.nation.get(),
                    name: caption.name,
                    overlay: caption.overlay,
                    children: side
                        .children
                        .iter()
                        .map(|child| LegacyBattleReportChild {
                            resource_type: i16::from(child.kind.retail()),
                            stock_or_required: child.stock_or_required,
                            name: child.name.clone(),
                            strength_bucket: child.strength_bucket,
                            detail_identity: child.detail_identity,
                        })
                        .collect(),
                }
            });
            LegacyBattleReport {
                participant_index: report
                    .participant
                    .map(BattleReportSideSlot::retail)
                    .unwrap_or(u8::MAX),
                displayed_participant: report.displayed_side.retail(),
                kind,
                node_id,
                sides,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn idle_cycle_orders_serialize_retail_zero_target() {
        for (order, retail_order) in [
            (CivilianWorkOrder::Sleep, 2),
            (CivilianWorkOrder::Later, 3),
            (CivilianWorkOrder::Done, 4),
        ] {
            let unit = CivilianUnitRecord {
                order,
                ..CivilianUnitRecord::idle(
                    NationId::new(0),
                    CivilianUnitKind::Engineer,
                    CivilianLocation::OffMap,
                )
            };
            let projected = civilian_unit_dto(
                CivilianUnitId::from_serialized(1),
                &unit,
                MapTopology::Bounded,
            );
            assert_eq!(projected.order, retail_order);
            assert_eq!(projected.order_target, 0);
        }
    }
}
