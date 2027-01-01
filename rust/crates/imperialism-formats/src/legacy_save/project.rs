use super::LoadGameError::InvalidRecord;
use super::PROVINCE_COUNT;
use super::conversions::*;
use super::model::*;
use super::*;
use imperialism_model::*;
use indexmap::IndexMap;

/// Like array::map, with the first malformed entry returned to the caller.
fn try_map<T, U, const N: usize>(
    values: [T; N],
    mut project: impl FnMut(T) -> LoadResult<U>,
) -> LoadResult<[U; N]> {
    let mut result = [const { None }; N];
    for (slot, value) in result.iter_mut().zip(values) {
        *slot = Some(project(value)?);
    }
    Ok(result.map(|entry| entry.expect("all N entries initialized")))
}

fn optional_region_id(value: i8) -> Option<RegionId> {
    optional_u8(value).map(RegionId::new)
}

fn optional_resource_kind(value: i8) -> LoadResult<Option<ResourceKind>> {
    optional_u8(value)
        .map(|id| ResourceKind::from_index(id).ok_or(InvalidRecord("resource kind")))
        .transpose()
}

fn optional_tile_owner_tag(value: i8) -> Option<TileOwnerTag> {
    optional_u8(value).map(TileOwnerTag::new)
}

fn optional_province_id(value: i16) -> LoadResult<Option<ProvinceId>> {
    optional_u16(value)
        .map(|id| ProvinceId::try_new(id).ok_or(InvalidRecord("province ID")))
        .transpose()
}

fn ocean_zone_id(value: i16, zones: usize) -> Option<OceanZoneId> {
    let index = u16::try_from(value).ok()?;
    (usize::from(index) < zones).then(|| OceanZoneId::new(index))
}

fn optional_ocean_zone_id(value: i16, zones: usize) -> LoadResult<Option<OceanZoneId>> {
    (value != -1)
        .then(|| ocean_zone_id(value, zones).ok_or(InvalidRecord("ocean zone reference")))
        .transpose()
}

fn optional_nation_id(value: i16) -> LoadResult<Option<NationId>> {
    (value != -1)
        .then(|| nation_id_from_retail_i16(value))
        .transpose()
}

fn optional_tile_id(value: i32) -> LoadResult<Option<TileId>> {
    (value != -1)
        .then(|| {
            u16::try_from(value)
                .ok()
                .and_then(TileId::try_new)
                .ok_or(InvalidRecord("tile ID"))
        })
        .transpose()
}

fn civilian_work_order(
    value: i32,
    tile: Option<TileId>,
    target: Option<TileId>,
    turns: i16,
    topology: MapTopology,
) -> LoadResult<CivilianWorkOrder> {
    let source = || target.ok_or(InvalidRecord("civilian work source"));
    Ok(match value {
        0 => CivilianWorkOrder::Idle,
        1 => CivilianWorkOrder::Redeploy {
            source: source()?,
            turns,
        },
        2 => CivilianWorkOrder::Sleep,
        3 => CivilianWorkOrder::Later,
        4 => CivilianWorkOrder::Done,
        5 => CivilianWorkOrder::LayRail {
            segment: RailSegment::between(
                topology,
                source()?,
                tile.ok_or(InvalidRecord("rail destination"))?,
            )
            .ok_or(InvalidRecord("rail segment"))?,
            turns,
        },
        6 => CivilianWorkOrder::BuildDepot {
            source: source()?,
            turns,
        },
        7 => CivilianWorkOrder::BuildPort {
            source: source()?,
            turns,
        },
        8 => CivilianWorkOrder::Prospect {
            source: source()?,
            turns,
        },
        10 => CivilianWorkOrder::DevelopResource {
            source: source()?,
            turns,
        },
        12 => CivilianWorkOrder::BuildFort {
            source: source()?,
            turns,
        },
        13 => CivilianWorkOrder::PurchaseLand {
            source: source()?,
            turns,
        },
        _ => return Err(InvalidRecord("civilian work order")),
    })
}

fn nation_id_from_retail_i16(value: i16) -> LoadResult<NationId> {
    u8::try_from(value)
        .ok()
        .and_then(NationId::try_new)
        .ok_or(InvalidRecord("nation ID"))
}

fn minor_nation_id_from_retail_i16(value: i16) -> LoadResult<MinorNationId> {
    let nation = nation_id_from_retail_i16(value)?;
    if MajorNationId::from_nation(nation).is_some() {
        return Err(InvalidRecord("minor nation ID"));
    }
    Ok(MinorNationId::new(nation.get()))
}

/// Keep grammatical form codes for localized templates. Only the neutral
/// delimiter can be discarded without consulting the installed language table.
fn normalize_nation_display_name(raw: &str) -> String {
    raw.strip_prefix(' ').unwrap_or(raw).to_owned()
}

impl LegacyCountryBase {
    fn military_unit_states(
        &self,
        nation: NationId,
    ) -> LoadResult<Vec<(MilitaryUnitId, MilitaryUnitRecord)>> {
        self.military_units
            .iter()
            .map(|unit| {
                let id = MilitaryUnitId::from_serialized(unit.persistent_id);
                let unit_type = MilitaryUnitKind::from_index(
                    u8::try_from(unit.unit_type).map_err(|_| InvalidRecord("unit type"))?,
                )
                .ok_or(InvalidRecord("military unit type"))?;
                let order = MilitaryOrderRecord {
                    targets: try_map(unit.order_target_tiles, optional_province_id)?,
                    target_mirrors: try_map(unit.order_target_mirrors, optional_province_id)?,
                    target: optional_province_id(unit.order_target)?,
                    code: MilitaryOrderCode::try_from(unit.order).map_err(InvalidRecord)?,
                };
                let state = MilitaryUnitRecord {
                    nation,
                    unit_type,
                    stationed_province: optional_province_id(unit.stationed_province)?,
                    order,
                    roster_id: unit.roster_id,
                    registered: unit.registered != 0,
                    name: unit.name.clone(),
                    strength: unit.strength,
                    era: MilitaryEra::from_retail(unit.era).ok_or(InvalidRecord("military era"))?,
                    experience: unit.experience,
                    battle_flags: unit.battle_flags,
                };
                Ok((id, state))
            })
            .collect()
    }
}

impl LegacyGreatPowerPostCity {
    fn civilian_unit_states(
        &self,
        nation: NationId,
        topology: MapTopology,
    ) -> LoadResult<Vec<(CivilianUnitId, CivilianUnitRecord)>> {
        self.civilian_units
            .iter()
            .map(|unit| {
                let id = CivilianUnitId::from_serialized(unit.persistent_id);
                let unit_type = CivilianUnitKind::from_index(
                    u8::try_from(unit.unit_type).map_err(|_| InvalidRecord("unit type"))?,
                )
                .ok_or(InvalidRecord("civilian unit type"))?;
                let tile = optional_tile_id(i32::from(unit.tile_index))?;
                let target = optional_tile_id(i32::from(unit.order_target))?;
                let state = CivilianUnitRecord {
                    order: civilian_work_order(
                        unit.order,
                        tile,
                        target,
                        unit.remaining_turns,
                        topology,
                    )?,
                    roster_id: unit.roster_id,
                    registered: unit.registered != 0,
                    ..CivilianUnitRecord::idle(
                        nation,
                        unit_type,
                        tile.map_or(CivilianLocation::OffMap, CivilianLocation::OnMap),
                    )
                };
                if !state.is_at_work() {
                    return Err(InvalidRecord("civilian order location"));
                }
                Ok((id, state))
            })
            .collect()
    }
}

impl LegacyMission {
    fn mission_state(
        &self,
        nation: NationId,
        military_units: &[LegacyMilitaryUnit],
        ship_ids: &[ShipId],
        zones: usize,
    ) -> LoadResult<MissionRecord> {
        use LegacyMissionPayload as Payload;

        let navy_state = |navy| navy_mission_state(navy, ship_ids, zones);
        let data = match &self.payload {
            Payload::DefendProvince(army) => {
                let (province, army) = army_mission_state(army, military_units)?;
                MissionData::DefendProvince {
                    province: province.ok_or(InvalidRecord("defend mission province"))?,
                    army,
                }
            }
            Payload::AttackProvince(attack) => {
                MissionData::AttackProvince(attack_mission_state(attack, military_units)?)
            }
            Payload::Invade { attack, beachhead } => MissionData::Invade {
                attack: attack_mission_state(attack, military_units)?,
                beachhead: Some(navy_state(beachhead)?),
            },
            Payload::ControlSeaZone(navy) => MissionData::ControlSeaZone(navy_state(navy)?),
            Payload::Escort(navy) => MissionData::Escort(navy_state(navy)?),
            Payload::ScatteredShips(navy) => MissionData::ScatteredShips(navy_state(navy)?),
            Payload::Beachhead(navy) => MissionData::Beachhead(navy_state(navy)?),
            Payload::BlockadePort { navy, port_zone } => MissionData::BlockadePort {
                navy: navy_state(navy)?,
                port_zone: optional_ocean_zone_id(*port_zone, zones)?
                    .ok_or(InvalidRecord("blockade mission port zone"))?,
            },
        };
        Ok(MissionRecord {
            nation,
            data,
            path_nation: optional_nation_id(self.path_marker)?,
            state: self.state,
            importance_bits: self.importance_bits,
            held: self.flag != 0,
            marker: self.marker,
        })
    }
}

fn army_mission_state(
    mission: &LegacyArmyMission,
    military_units: &[LegacyMilitaryUnit],
) -> LoadResult<(Option<ProvinceId>, ArmyMissionState)> {
    let units = mission
        .unit_ordinals
        .iter()
        .rev()
        .map(|ordinal| {
            let unit = usize::try_from(*ordinal)
                .ok()
                .and_then(|n| n.checked_sub(1))
                .and_then(|index| military_units.get(index))
                .ok_or(InvalidRecord("army mission unit ordinal"))?;
            Ok(MilitaryUnitId::from_serialized(unit.persistent_id))
        })
        .collect::<LoadResult<_>>()?;
    Ok((
        optional_province_id(mission.present_location)?,
        ArmyMissionState {
            required_equipage_bits: mission.required_equipage_bits,
            units,
        },
    ))
}

fn attack_mission_state(
    mission: &LegacyAttackMission,
    military_units: &[LegacyMilitaryUnit],
) -> LoadResult<AttackMissionState> {
    let (present_province, army) = army_mission_state(&mission.army, military_units)?;
    Ok(AttackMissionState {
        army,
        present_province,
        target_province: optional_province_id(mission.target_province)?
            .ok_or(InvalidRecord("attack mission target province"))?,
        amassing_province: optional_province_id(mission.amassing_province)?,
    })
}

fn navy_mission_state(
    mission: &LegacyNavyMission,
    ship_ids: &[ShipId],
    zones: usize,
) -> LoadResult<NavyMissionState> {
    Ok(NavyMissionState {
        target_zone: optional_ocean_zone_id(mission.target_zone, zones)?,
        resolved_port_zone: optional_ocean_zone_id(mission.resolved_port_zone, zones)?,
        // TNavyMission::ReadFrom rebuilds these runtime-only links as null.
        selected_ship: None,
        task_force: None,
        state: NavyMissionSelection::from_retail(mission.state)
            .ok_or(InvalidRecord("navy mission selection"))?,
        required_equipage_bits: mission.required_equipage_bits,
        ships: mission
            .ship_ordinals
            .iter()
            .rev()
            .map(|ordinal| {
                let ship = usize::try_from(*ordinal)
                    .ok()
                    .and_then(|index| ship_ids.get(index))
                    .ok_or(InvalidRecord("navy mission ship ordinal"))?;
                Ok((*ship, true))
            })
            .collect::<LoadResult<_>>()?,
    })
}

fn ship_states(
    navy: &LegacyNavyState,
    object_ids: &mut ObjectIdAllocator,
    zones: usize,
) -> LoadResult<IndexMap<ShipId, ShipRecord>> {
    navy.ships
        .iter()
        .rev()
        .map(|ship| {
            let id = object_ids.ship();
            Ok((
                id,
                ShipRecord {
                    ship_type: u8::try_from(ship.ship_type)
                        .ok()
                        .and_then(ShipType::from_index)
                        .ok_or(InvalidRecord("ship type"))?,
                    location: ocean_zone_id(ship.zone_ordinal, zones)
                        .ok_or(InvalidRecord("ship zone ordinal"))?,
                    aggression: NavalAggression::from_retail(ship.aggression)
                        .ok_or(InvalidRecord("ship aggression"))?,
                    nation: nation_id_from_retail_i16(ship.nation)?,
                    name: ship.name.clone(),
                    strength: ship.strength,
                    experience: ship.experience,
                    selection: ShipSelection::from_retail(ship.selection)
                        .ok_or(InvalidRecord("ship selection"))?,
                },
            ))
        })
        .collect()
}

fn admiral_states(
    navy: &LegacyNavyState,
    ship_ids: &[ShipId],
    object_ids: &mut ObjectIdAllocator,
) -> LoadResult<IndexMap<AdmiralId, AdmiralRecord>> {
    navy.admirals
        .iter()
        .rev()
        .map(|admiral| {
            Ok((
                object_ids.admiral(),
                AdmiralRecord {
                    nation: nation_id_from_retail_i16(admiral.nation)?,
                    name: admiral.name.clone(),
                    experience: admiral.experience,
                    // `TAdmiral::WriteTo` writes the ship count when there is no ship.
                    ship: match usize::try_from(admiral.ship_index) {
                        Ok(count) if count == ship_ids.len() => None,
                        index => Some(
                            index
                                .ok()
                                .and_then(|index| ship_ids.get(index).copied())
                                .ok_or(InvalidRecord("admiral ship ordinal"))?,
                        ),
                    },
                },
            ))
        })
        .collect()
}

impl LegacyTaskForce {
    /// Translate the queue's ordinals before handing the force to the simulation.
    fn project(&self, ship_ids: &[ShipId], zones: usize) -> Option<TaskForceRecord> {
        let zone = |raw| ocean_zone_id(raw, zones);
        let order = TaskForceOrder::try_from(self.order).ok()?;
        let target = match (order, self.target_ordinal) {
            (TaskForceOrder::Marines, raw) => {
                TaskForceTarget::Province(ProvinceId::try_new(u16::try_from(raw).ok()?)?)
            }
            (_, -1) => TaskForceTarget::None,
            (_, raw) => TaskForceTarget::Zone(zone(raw)?),
        };
        let marker = match self.ingot_tile {
            -1 => None,
            raw => Some(TileId::try_new(u16::try_from(raw).ok()?)?),
        };
        let mut ships = IndexMap::with_capacity(self.ships.len());
        for &[ordinal, selected] in &self.ships {
            let &ship = ship_ids.get(usize::try_from(ordinal).ok()?)?;
            if ships.insert(ship, selected != 0).is_some() {
                return None;
            }
        }
        Some(TaskForceRecord::from_parts(
            NavalAggression::from_retail(self.aggression)?,
            order,
            target,
            zone(self.location_ordinal)?,
            NationId::try_new(u8::try_from(self.nation).ok()?)?,
            self.defeated != 0,
            marker,
            ships,
        ))
    }
}

fn production_progress(order: &LegacyProductionOrder) -> LoadResult<ProductionProgress> {
    Ok(ProductionProgress {
        quantity: order.quantity,
        limiting_constraint: production_constraint_from_retail(order.limiting_constraint)?,
    })
}

fn requested_city_order(order: &LegacyItemOrder) -> LoadResult<RequestedCityOrderState> {
    Ok(RequestedCityOrderState {
        progress: production_progress(&order.order)?,
        requested_quantity: order.requested_quantity,
        tracking_by_resource: order.order.tracking_slots,
        accumulated_value: order.order.accumulated_value,
    })
}

impl LegacyCityOrders {
    fn city_orders(&self) -> LoadResult<CityOrders> {
        Ok(CityOrders {
            items: ItemOrderTable::try_from_fn(|item| requested_city_order(&self.items[item]))?,
            civilian_recruitment: CivilianUnitTable::try_from_fn(|kind| {
                production_progress(&self.civilian_recruitment[kind].order)
            })?,
            military_recruitment: MilitaryRecruitOrderTable::try_from_fn(
                |category| -> LoadResult<_> {
                    let order = &self.military_recruitment[category].order;
                    Ok(MilitaryRecruitOrderState {
                        unit_kind: u8::try_from(order.resource_type_index)
                            .ok()
                            .and_then(MilitaryUnitKind::from_index)
                            .filter(|&kind| military_recruitment_spec(kind).is_some())
                            .ok_or(InvalidRecord("military recruitment unit kind"))?,
                        progress: production_progress(order)?,
                    })
                },
            )?,
            ships: ShipOrderTable::try_from_fn(|slot| -> LoadResult<_> {
                let order = &self.ships[slot];
                let tracking = &order.tracking_slots;
                Ok(ShipOrderState {
                    ship_type: u8::try_from(order.resource_type_index)
                        .ok()
                        .and_then(ShipType::from_index)
                        .ok_or(InvalidRecord("ship order type"))?,
                    progress: production_progress(order)?,
                    materials: ShipMaterials {
                        lumber: tracking[ResourceKind::Lumber],
                        fabric: tracking[ResourceKind::Fabric],
                        arms: tracking[ResourceKind::Arms],
                        steel: tracking[ResourceKind::Steel],
                        coal: tracking[ResourceKind::Coal],
                        fuel: tracking[ResourceKind::Fuel],
                    },
                })
            })?,
            training: TrainingOrderTable::try_from_fn(|level| {
                production_progress(&self.training[level])
            })?,
            expansions: ExpansionOrderTable::try_from_fn(|slot| {
                requested_city_order(&self.expansions[slot])
            })?,
            food_processing: production_progress(&self.food_processing)?,
            power_plant: PowerPlantOrderState {
                progress: production_progress(&self.power_plant.order)?,
                desired_quantity: self.power_plant.desired_quantity,
            },
            transport_capacity: requested_city_order(&self.transport_capacity)?,
            population_growth: production_progress(&self.population_growth)?,
        })
    }
}

impl LegacyCityState {
    fn city_state(&self) -> LoadResult<CityState> {
        let production = &self.production;
        let strike_phase = StrikePhase::from_retail(production.population.phase_value)
            .ok_or(InvalidRecord("population strike phase"))?;
        let accumulator =
            PopulationAccumulator::new(f32::from_bits(production.population.count_float_bits))
                .ok_or(InvalidRecord("population accumulator"))?;

        Ok(CityState {
            orders: production.orders.city_orders()?,
            tasks: CityTasks {
                tasks: self
                    .tasks
                    .iter()
                    .map(LegacyCityTask::task_state)
                    .collect::<LoadResult<_>>()?,
                transport_requests: self
                    .transport_requests
                    .iter()
                    .map(|request| {
                        Ok(CityTransportRequest {
                            resource: ResourceKind::from_index(
                                u8::try_from(request.resource_type)
                                    .map_err(|_| InvalidRecord("city transport resource type"))?,
                            )
                            .ok_or(InvalidRecord("city transport resource type"))?,
                            requested_amount: request.requested_amount,
                        })
                    })
                    .collect::<LoadResult<_>>()?,
            },
            production: Production {
                production_orders: production.production_orders,
                production_accum: production.production_accum,
                consumed_production_input_by_type: production.consumed_production_input_by_type,
                power_available: production.power_available,
                power_plant_upgrade_queued: production.power_plant_upgrade_queued != 0,
                rolling_item_production_score: production.rolling_item_production_score,
            },
            condition: CityCondition {
                low_production: production.low_production != 0,
                low_stock: production.low_stock != 0,
                food_substitution_count: production.food_substitution_count,
                starvation_population_loss: production.starvation_population_loss,
            },
            phase: CityPhase {
                serialized_state: production.serialized_state,
                phase_counter: production.phase_counter,
                reserved_by_type: production.reserved_by_type, // This constructed cache is not persisted by TCity::ReadFrom.
                population_growth_penalty_ticks: 0,
                unmet_resource_retries: production.unmet_resource_retries,
            },
            output_counts: OutputCounts {
                military_recruit_count_by_kind: production.military_recruit_count_by_kind,
                civilian_recruit_count_by_kind: production.civilian_recruit_count_by_kind,
                ship_order_count_by_type: production.order_count_by_type,
            },
            stockpile: Stockpile::from_table(production.stockpile),
            population: Workforce::new(
                production.population.count,
                accumulator,
                production.population.strength,
                production.population.extra,
                strike_phase,
                LaborPool::from(production.population.baseline_labor),
                LaborPool::from(production.population.production_labor),
                LaborPool::from(production.population.pending_labor_delta),
                production.population.predicted_need_by_resource,
            ),
        })
    }
}

impl LegacyCityTask {
    fn task_state(&self) -> LoadResult<CityTaskState> {
        Ok(CityTaskState {
            order_slot: self.order_slot,
            remaining_attempts: self.remaining_attempts,
            requested_amount: self.requested_amount,
            already_queued: self.already_queued != 0,
            operation: match &self.ship {
                None => CityTaskOperation::ProductionOrder,
                Some(ship) => CityTaskOperation::ShipConstruction {
                    ship_type: u8::try_from(ship.requested_ship_type)
                        .ok()
                        .and_then(ShipType::from_index)
                        .ok_or(InvalidRecord("ship task type"))?,
                    waiting_for_order_advance: ship.waiting_for_order_advance != 0,
                },
            },
        })
    }
}

impl LegacyTerrainTile {
    pub(super) fn tile_state(&self) -> LoadResult<TileState> {
        let rendering = TileRendering::from_retail(
            self.sprite_variant,
            self.river_sprite,
            self.adjacency_mask_a,
            self.adjacency_mask_b,
        )
        .ok_or(InvalidRecord("tile rendering state"))?;
        Ok(TileState {
            terrain: TerrainKind::from_retail(self.terrain_kind)
                .ok_or(InvalidRecord("terrain kind"))?,
            rendering,
            owner_nation: optional_tile_owner_tag(self.owner_nation),
            former_owner_nation: optional_tile_owner_tag(self.former_owner_nation),
            secondary_owner_nation: optional_major_nation_id(self.secondary_owner_nation)?,
            owner_border_mask: self.owner_border_mask,
            city_border_mask: self.city_border_mask,
            water_adjacency_mask: self.water_adjacency_mask,
            province: optional_province_id(self.city_record_index)?,
            gate: self.gate,
            per_tile_visited: self.per_tile_visited,
            invasion_force_index: optional_u16(self.tile_action_ordinal),
            development: TileDevelopment {
                surface: DevelopmentLevel::new((self.development_classes as u8) & 0x0f),
                extractive: DevelopmentLevel::new((self.development_classes as u8) >> 4),
                resource_visible_to_majors: MajorNationTable::from_fn(|nation| {
                    self.pending_development_visibility & (1 << nation.get()) != 0
                }),
            },
            edge_resources: [
                optional_resource_kind(self.edge_resources[0])?,
                optional_resource_kind(self.edge_resources[1])?,
            ],
            transport_links: TileTransportLinks::from_bits_retain(self.adjacency_bits),
            pending_rail_links: TileTransportLinks::from_bits_retain(self.rail_flags),
            action: TileAction::try_from_retail(i16::from(self.action_state)),
            flags: TileFlags::from_bits_retain(self.active_flags),
            region: optional_region_id(self.region),
        })
    }
}

impl LegacyMapState {
    const fn topology(&self) -> MapTopology {
        if self.no_horizontal_wrap == 0 {
            MapTopology::Wrapping
        } else {
            MapTopology::Bounded
        }
    }

    fn map_mgr(&self) -> LoadResult<MapMgr> {
        let mut map = MapMgr::from_parts(
            self.topology(),
            self.tiles
                .iter()
                .map(LegacyTerrainTile::tile_state)
                .collect::<LoadResult<Vec<_>>>()?,
            province_table(&self.provinces, province_land)?,
        );
        map.map_data_ready = self.map_data_ready != 0;
        map.city_score_total = self.city_score_total;
        map.scenario_tag.clone_from(&self.scenario_tag);
        map.pending_river_mouth_tile = optional_tile_id(i32::from(self.pending_river_mouth_tile))?;
        Ok(map)
    }
}

pub(super) fn province_table<T: std::fmt::Debug>(
    provinces: &[LegacyProvince],
    read: impl Fn(&LegacyProvince) -> LoadResult<T>,
) -> LoadResult<ProvinceTable<T>> {
    let provinces = provinces.iter().map(read).collect::<LoadResult<Vec<_>>>()?;
    let entries = provinces
        .try_into()
        .map_err(|_| InvalidRecord("province count"))?;
    Ok(ProvinceTable::from_array(entries))
}

fn nation_pair_table<T: Copy>(
    values: [T; NATION_COUNT * NATION_COUNT],
) -> NationTable<NationTable<T>> {
    NationTable::from_array(std::array::from_fn(|source| {
        NationTable::from_array(std::array::from_fn(|target| {
            values[source * NATION_COUNT + target]
        }))
    }))
}

fn optional_major_nation_id(value: impl Into<i16>) -> LoadResult<Option<MajorNationId>> {
    optional_nation_id(value.into())?
        .map(|id| MajorNationId::from_nation(id).ok_or(InvalidRecord("major nation ID")))
        .transpose()
}

fn diplomacy_state(diplomacy: &LegacyDiplomacyState) -> LoadResult<DiplomacyState> {
    Ok(DiplomacyState {
        standings: nation_pair_table(diplomacy.relation_standing_scores),
        relationships: nation_pair_table(try_map(
            diplomacy.relation_propagation_matrix,
            |value| {
                DiplomaticRelationship::try_from_retail(value)
                    .ok_or(InvalidRecord("diplomatic relationship"))
            },
        )?),
        relationship_turns: nation_pair_table(
            diplomacy
                .relation_turn_stamp_matrix
                .map(|value| (value != -1).then_some(value)),
        ),
        influence_thresholds: ProvinceTable::from_array(diplomacy.relation_code_matrix),
        influence_sides: ProvinceTable::from_array(try_map(
            diplomacy.pending_policy_code_matrix,
            optional_major_nation_id,
        )?),
        council_vote_tiers: ProvinceTable::default(),
        last_diplomatic_effort_turn: diplomacy.last_diplomatic_effort_turn,
        mission_levels: nation_pair_table(try_map(
            diplomacy.relation_side_effect_matrix,
            |value| {
                DiplomaticMissionLevel::try_from_retail(value)
                    .ok_or(InvalidRecord("diplomatic mission level"))
            },
        )?),
        congress: DiplomaticCongressState {
            chairman: optional_major_nation_id(diplomacy.congress_leadership[0])?,
            counterpart: optional_major_nation_id(diplomacy.congress_leadership[1])?,
            chairman_support: diplomacy.congress_support[0],
            counterpart_support: diplomacy.congress_support[1],
            neutral_support: diplomacy.congress_support[2],
        },
        special_relation_sources: MinorNationTable::from_array(try_map(
            diplomacy.special_relation_source_slots,
            optional_major_nation_id,
        )?),
        special_relation_targets: MinorNationTable::from_array(try_map(
            diplomacy.special_relation_target_slots,
            optional_major_nation_id,
        )?),
        // The retail constructor restores both values before ReadFrom consumes the payload.
        last_processed_nation: None,
    })
}

fn technology_state(legacy: &LegacyTechnologyState) -> LoadResult<TechnologyState> {
    let university_by_nation = try_map(std::array::from_fn(|nation| nation), |nation| {
        Ok(UniversityTechnologyState {
            available: CivilianUnitTable::from_array(
                legacy.university_recruitment_availability[nation].map(|value| value != 0),
            ),
            requirement_levels: ResourceTable::from_array(try_map(
                legacy.capability_value_by_nation_and_resource[nation],
                |value| {
                    u8::try_from(value)
                        .ok()
                        .and_then(UniversityRequirementLevel::from_retail)
                        .ok_or(InvalidRecord("university requirement level"))
                },
            )?),
        })
    })?;

    Ok(TechnologyState {
        scheduled_unlock_turn_by_technology: TechnologyTable::from_array(legacy.priority_slots),
        global_unlocks_by_technology: TechnologyTable::from_array(
            legacy.per_technology_unlock_flags.map(|value| value != 0),
        ),
        latest_global_unlock: u8::try_from(legacy.marker)
            .ok()
            .and_then(Technology::from_index)
            .ok_or(InvalidRecord("latest technology"))?,
        research_status_by_nation: MajorNationTable::from_array(try_map(
            legacy.research_status_by_nation,
            |row| {
                Ok(TechnologyTable::from_array(try_map(
                    row,
                    technology_research_status_from_retail,
                )?))
            },
        )?),
        completion_year_by_nation: MajorNationTable::from_array(
            legacy
                .completion_year_offsets
                .map(TechnologyTable::from_array),
        ),
        industry_enabled_by_slot: IndustryCapabilityTable::from_array(
            legacy.resource_type_enabled.map(|value| value != 0),
        ),
        military_unit_ability_active_by_nation: MajorNationTable::from_array(
            legacy
                .ability_active_by_nation
                .map(|row| MilitaryUnitTable::from_array(row.map(|value| value != 0))),
        ),
        selected_ship_types_by_nation: MajorNationTable::from_array(
            legacy
                .selected_resource_type_by_nation
                .map(|row| ShipTypeTable::from_array(row.map(|value| value != 0))),
        ),
        selected_capability_slots: MajorNationTable::from_array(try_map(
            legacy.nation_capability_slots,
            |row| {
                Ok(ArmyCategoryTable::from_array(try_map(row, |value| {
                    u8::try_from(value)
                        .ok()
                        .and_then(MilitaryUnitKind::from_index)
                        .ok_or(InvalidRecord("military capability slot"))
                })?))
            },
        )?),
        university_by_nation: MajorNationTable::from_array(university_by_nation),
        navy_growth_ship_type: u8::try_from(legacy.active_zone_index)
            .ok()
            .and_then(ShipType::from_index)
            .ok_or(InvalidRecord("navy growth ship type"))?,
    })
}

impl LegacySaveV62 {
    pub fn map_view_origin(&self) -> TileId {
        TileId::new(self.map.view_origin_tile as u16)
    }

    pub fn city_window_layout(&self) -> CityWindowLayout {
        MajorNationTable::from_fn(|nation| {
            let Some(city) = self
                .major_nations
                .get(&nation)
                .and_then(|state| state.great_power().city.as_ref())
            else {
                return ProductionTable::default();
            };
            city_windows_from_retail(
                city.production.production_flags,
                city.production.production_current,
                city.production.production_progress,
            )
        })
    }

    /// Retail saves omit the RNG streams, so loading preserves the supplied runtime state.
    pub fn game_state_parts(&self, rng: SimulationRng) -> Result<GameSnapshot, LoadGameError> {
        let difficulty = Difficulty::try_from(self.simulation.difficulty)
            .map_err(|_| LoadGameError::InvalidDifficulty(self.simulation.difficulty))?;
        let mut object_ids = ObjectIdAllocator::default();
        let map = self.map.map_mgr()?;
        let ocean = ocean_state(&self.ocean, &map)?;
        let live_ocean_context_count = ocean.zones.len();
        let ships = ship_states(&self.navy, &mut object_ids, live_ocean_context_count)?;
        let ship_ids = ships.keys().rev().copied().collect::<Vec<_>>();
        let admirals = admiral_states(&self.navy, &ship_ids, &mut object_ids)?;

        let mut minors = IndexMap::new();
        let mut military_units = MilitaryUnitRecords::default();
        let mut civilian_units = CivilianUnitRecords::default();
        let mut missions = MissionRecords::default();
        let mut pending = PendingWorkState::default();
        let mut task_forces = IndexMap::new();
        for (index, force) in self.navy.task_forces.iter().enumerate().rev() {
            if force.ships.is_empty() {
                continue;
            }
            let force = force
                .project(&ship_ids, live_ocean_context_count)
                .ok_or(LoadGameError::InvalidTaskForce { index })?;
            task_forces.insert(object_ids.task_force(), force);
        }
        let mut majors = IndexMap::new();
        for (&major_id, nation) in &self.major_nations {
            let slot = usize::from(major_id.get());
            let nation_id = major_id.nation();
            let great_power = nation.great_power();
            let common = country_common(&great_power.country)?;
            let towns = great_power
                .post_city
                .towns
                .iter()
                .map(|town| {
                    let tile = optional_tile_id(i32::from(town.tile_index))?
                        .ok_or(InvalidRecord("town tile"))?;
                    Ok((
                        tile,
                        TownState {
                            name: town.name.clone(),
                            needs_naming: false,
                            created_turn: town.created_turn,
                            owner_nation: nation_id_from_retail_i16(town.owner_nation)?,
                            resource_yield_by_type: town.resource_yield_by_type,
                            transport_linked: town.transport_linked != 0,
                            enabled: town.enabled,
                            has_adjacent_city: town.has_adjacent_city,
                            active: town.active != 0,
                        },
                    ))
                })
                .collect::<LoadResult<_>>()?;
            let foreign_minister_personality = foreign_minister_personality(
                nation,
                self.simulation.game_setup.foreign_minister_policy_ids[slot],
            )?;
            let (city, economy) =
                great_power_state(great_power, common.status, foreign_minister_personality)?;
            let auto = match nation {
                LegacyMajorNationState::Auto(auto) => Some(AutoGreatPowerState {
                    defense_minister: defense_minister_from_retail(
                        self.simulation.game_setup.defense_minister_policy_ids[slot],
                    )?,
                    zone_targets: ai_zone_targets(
                        &auto.auto_prefix.port_zone_state_flags,
                        live_ocean_context_count,
                    )?,
                    province_targets: ai_province_targets(&auto.auto_prefix.map_node_state_flags)?,
                    trade: AiTradeState {
                        temporary_processed_stock: auto.auto_prefix.action_metric_by_quarter,
                    },
                }),
                LegacyMajorNationState::Other(_) => None,
            };
            let major = MajorNation {
                auto,
                common,
                economy,
                city,
                towns,
            };
            military_units.extend(great_power.country.military_unit_states(nation_id)?);
            civilian_units.extend(
                great_power
                    .post_city
                    .civilian_unit_states(nation_id, self.map.topology())?,
            );
            if let LegacyMajorNationState::Auto(auto) = nation {
                for mission in &auto.missions {
                    missions.insert(
                        object_ids.mission(),
                        mission.mission_state(
                            nation_id,
                            &great_power.country.military_units,
                            &ship_ids,
                            live_ocean_context_count,
                        )?,
                    );
                }
            }
            pending.nations[major_id].turn_events = relationship_records(
                &great_power.prefix.turn_event_queue,
                |code, source| Ok(DiplomacyNotice { source, code }),
                |notice| notice.source,
            )?;
            pending.nations[major_id].proposals = relationship_records(
                &great_power.prefix.proposal_queue,
                |code, source| {
                    Ok(DiplomacyProposal {
                        source,
                        policy: diplomacy_policy_from_retail(code)?,
                    })
                },
                |proposal| proposal.source,
            )?;
            majors.insert(major_id, major);
        }
        for (&minor_id, nation) in &self.minor_nations {
            let nation_id = minor_id.nation();
            minors.insert(
                minor_id,
                MinorNation {
                    common: country_common(&nation.country)?,
                    consortium_members: Consortium(try_map(
                        nation.diplomacy_save_fields,
                        minor_nation_id_from_retail_i16,
                    )?),
                    trade: minor_trade_state(nation)?,
                },
            );
            military_units.extend(nation.country.military_unit_states(nation_id)?);
        }

        // TSimMgr::ReadFrom restores the counter before units are loaded.
        // Each military and civilian unit calls TUnit::IUnit once. ReadFrom
        // restores the unit's saved ID but leaves that increment in place.
        let loaded_unit_count = (military_units.len() + civilian_units.len()) as i32;
        let persistent_unit_id_counter = self
            .simulation
            .persistent_unit_id_counter
            .checked_add(loaded_unit_count)
            .ok_or(InvalidRecord("unit counter"))?;

        Ok(GameSnapshot {
            turn: TurnState::new(
                (self.simulation.game_setup.scenario_map_index_plus_one > 0).then(|| {
                    ScenarioMapId::new(
                        (self.simulation.game_setup.scenario_map_index_plus_one - 1) as u16,
                    )
                }),
                i32::from(self.simulation.economic_turn),
                self.simulation.diplomacy_year_term_raw,
                self.simulation.selected_asset_set,
                PhaseCode::from_retail(i32::from(self.simulation.turn_state_code)),
                self.simulation.turn_flow_status_flags,
                self.simulation.phase_state_by_decade,
                difficulty,
                nation_id_from_retail_i16(self.simulation.active_nation)?,
            ),
            unit_ids: UnitIdAllocator::from_retail(persistent_unit_id_counter),
            map,
            provinces: province_table(&self.map.provinces, province_record)?,
            ocean,
            rng,
            market: self.market.clone(),
            technology: technology_state(&self.technology)?,
            diplomacy: diplomacy_state(&self.diplomacy)?,
            nations: NationRecords::new(majors, minors),
            military_units,
            civilian_units,
            object_ids,
            navy: NavyRecord::from_parts(ships, admirals, task_forces)?,
            missions,
            news: NewsState::default(),
            pending,
            battle_reports: self.army_reports.iter().filter_map(battle_report).collect(),
            continuation: TurnContinuation::default(),
            data: GameData::default(),
        })
    }

    pub fn game_state(&self, rng: SimulationRng) -> Result<GameSnapshot, LoadGameError> {
        self.game_state_parts(rng)
            .map(GameSnapshot::with_loaded_stacks)
    }
}

fn relationship_records<T>(
    list: &LegacyFixedRecordList,
    decode: impl Fn(i16, NationId) -> LoadResult<T>,
    source_key: impl Fn(&T) -> NationId,
) -> LoadResult<Vec<T>> {
    let mut records = list
        .records
        .iter()
        .map(|record| {
            if record.len() < 4 {
                return Err(InvalidRecord("relationship record length"));
            }
            let value = i16::from_le_bytes([record[0], record[1]]);
            let source = nation_id_from_retail_i16(i16::from_le_bytes([record[2], record[3]]))?;
            decode(value, source)
        })
        .collect::<LoadResult<Vec<_>>>()?;
    records.sort_by_key(source_key);
    Ok(records)
}

fn deal_book_state(
    lists: &[LegacyFixedRecordList; TRADE_CATEGORY_COUNT],
) -> LoadResult<TradeCommodityTable<Vec<TradeDealBookEntry>>> {
    Ok(TradeCommodityTable::from_array(try_map(
        lists.each_ref(),
        deal_book_entries,
    )?))
}

fn deal_book_entries(list: &LegacyFixedRecordList) -> LoadResult<Vec<TradeDealBookEntry>> {
    let mut entries = list
        .records
        .iter()
        .map(|record| {
            if record.len() < 12 {
                return Err(InvalidRecord("trade deal record length"));
            }
            let nation_raw = i16::from_le_bytes([record[2], record[3]]);
            let nation = nation_id_from_retail_i16(nation_raw)?;
            let amount = i16::from_le_bytes([record[4], record[5]]);
            Ok(TradeDealBookEntry {
                kind: deal_book_entry_kind_from_retail(i16::from_le_bytes([record[0], record[1]]))?,
                nation,
                amount,
                unit_price: i32::from_le_bytes([record[8], record[9], record[10], record[11]]),
            })
        })
        .collect::<LoadResult<Vec<_>>>()?;
    entries.sort_by_key(|entry| entry.nation);
    Ok(entries)
}

fn ai_zone_targets(
    flags: &[u8; AI_ZONE_TARGET_CAPACITY],
    live_count: usize,
) -> LoadResult<Vec<AiTargetState>> {
    flags
        .get(..live_count)
        .ok_or(InvalidRecord("AI ocean zone count"))?
        .iter()
        .copied()
        .map(ai_target_from_retail)
        .collect()
}

fn ai_province_targets(flags: &[u8; PROVINCE_COUNT]) -> LoadResult<ProvinceTable<AiTargetState>> {
    Ok(ProvinceTable::from_array(try_map(
        *flags,
        ai_target_from_retail,
    )?))
}

fn ocean_state(ocean: &LegacyOceanState, map: &MapMgr) -> LoadResult<Ocean> {
    let live_count = ocean.zones.len() + ocean.port_zones.len();
    let mut zones = vec![None; live_count];

    let mut put = |ordinal: i16, zone| -> LoadResult<()> {
        let slot = usize::try_from(ordinal)
            .ok()
            .and_then(|index| zones.get_mut(index))
            .ok_or(InvalidRecord("ocean zone ordinal"))?;
        *slot = Some(zone);
        Ok(())
    };
    for context in &ocean.zones {
        put(
            context.context_ordinal,
            ZoneKind::Zone(zone_state(context)?),
        )?;
    }
    for context in &ocean.port_zones {
        let port_tile = optional_tile_id(i32::from(context.port_tile_index))?
            .ok_or(InvalidRecord("port zone tile"))?;
        let zone = zone_state(&context.zone)?;
        // A missing anchor can also prevent the port from being found at link time.
        if zone.target_tile.is_none() {
            return Err(InvalidRecord("port zone target"));
        }
        put(
            context.zone.context_ordinal,
            ZoneKind::PortZone(PortZone { zone, port_tile }),
        )?;
    }

    let zones = zones
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(InvalidRecord("duplicate ocean zone ordinal"))?;
    let routes = ocean
        .route_segments
        .iter()
        .map(
            |&[start_row, start_column, end_row, end_column]| OceanRoute {
                start_column,
                start_row,
                end_column,
                end_row,
            },
        )
        .collect();
    Ocean::from_unlinked_zones(zones, routes, map).ok_or(InvalidRecord("port zone target"))
}

fn zone_state(context: &LegacyZone) -> LoadResult<Zone> {
    let seed_owner = match context.seed_nation_id {
        -1 => None,
        value => Some(TileOwnerTag::new(value as u8)),
    };
    Ok(Zone {
        display_name: context.display_name.clone(),
        status_code: (context.status_code != -1).then_some(context.status_code),
        target_tile: optional_tile_id(context.tile_or_terrain_id)?,
        seed_owner,
        active_tile: optional_tile_id(i32::from(context.active_tile_index))?,
        primary_neighbors: Vec::new(),
        secondary_neighbors: Vec::new(),
    })
}

fn foreign_minister_personality(
    nation: &LegacyMajorNationState,
    setup_policy_id: i16,
) -> LoadResult<ForeignMinisterPersonality> {
    foreign_minister_personality_from_retail(
        matches!(nation, LegacyMajorNationState::Auto(_)),
        setup_policy_id,
    )
}

fn optional_trade_commodity_from_retail(value: i16) -> LoadResult<Option<TradeCommodity>> {
    if value == -10 {
        return Ok(None);
    }
    TradeCommodity::from_retail(value)
        .map(Some)
        .ok_or(InvalidRecord("trade commodity"))
}

fn foreign_trade_state(minister: &LegacyForeignMinisterState) -> LoadResult<ForeignTradeState> {
    let interior_bid =
        optional_trade_commodity_from_retail(minister.scalar_fields[0])?.map(|commodity| {
            ForeignTradeBid {
                commodity,
                amount: minister.scalar_fields[1],
            }
        });
    let requested_ship = match minister.scalar_fields[6] {
        1 => ShipType::Trader,
        2 => ShipType::Indiaman,
        _ => return Err(InvalidRecord("foreign-minister ship order kind")),
    };
    let preferred_resources = try_map(
        minister.preferred_resource_slots,
        optional_trade_commodity_from_retail,
    )?;
    Ok(ForeignTradeState {
        interior_bid,
        phase_counter: minister.scalar_fields[4],
        refresh_interval: minister.scalar_fields[5],
        requested_ship,
        purchase_priority: TradeCommodityTable::from_array(minister.purchase_priority_by_resource),
        preferred_resources,
        capability_flag_14: minister.scalar_fields[2],
        capability_flag_16: minister.scalar_fields[3],
        trade_partner_enabled: TradePartnerCommodityTable::from_array(
            minister.trade_partner_enabled.map(|flag| flag != 0),
        ),
    })
}

fn pending_ship(minister: &LegacyInteriorMinisterState) -> LoadResult<Option<ShipType>> {
    Ok(match minister.pending_ship {
        0 => None,
        1 => Some(ShipType::Trader),
        2 => Some(ShipType::Indiaman),
        _ => return Err(InvalidRecord("pending ship type")),
    })
}

fn minor_trade_state(nation: &LegacyMinorState) -> LoadResult<MinorTradeState> {
    Ok(MinorTradeState {
        current_supply: nation.need_current_by_type,
        offers: nation.trade_offers_by_resource,
        grant_deltas: nation.grant_amounts_by_resource,
        thresholds: MinorTradeThresholds {
            primary_manufactured_price: nation.diplomacy_thresholds[0],
            secondary_manufactured_price: nation.diplomacy_thresholds[1],
            general_offer_price: nation.diplomacy_thresholds[2],
            random_offer_price: nation.diplomacy_thresholds[3],
            coal_offer_price: nation.diplomacy_thresholds[4],
            iron_offer_price: nation.diplomacy_thresholds[5],
            oil_offer_price: nation.diplomacy_thresholds[6],
        },
        primary_manufactured_request: optional_trade_commodity_from_retail(
            nation.diplomacy_policy_fields[0],
        )?,
        secondary_manufactured_request: optional_trade_commodity_from_retail(
            nation.diplomacy_policy_fields[1],
        )?,
        primary_request_fulfilled: nation.diplomacy_policy_fields[2],
        secondary_request_fulfilled: nation.diplomacy_policy_fields[3],
        independent_resource_counts: nation.diplomacy_save_extension,
    })
}

fn great_power_state(
    nation: &LegacyGreatPowerState,
    status: CountryStatus,
    foreign_minister_personality: ForeignMinisterPersonality,
) -> LoadResult<(CityState, GreatPowerState)> {
    let prefix = &nation.prefix;
    let post = &nation.post_city;
    let foreign = nation.ministers.foreign.as_ref();
    let interior = nation.ministers.interior.as_ref();
    let defense = nation.ministers.defense.as_ref();
    // TGreatPower::ReadFrom reads the four presence bits together. Only
    // BecomeProtectorateOf removes the entire group in a standalone game.
    let city = match (&nation.city, foreign, interior, defense) {
        (Some(city), Some(_), Some(_), Some(_)) => city.city_state()?,
        (None, None, None, None) if matches!(status, CountryStatus::ProtectorateOf(_)) => {
            CityState::inactive()
        }
        _ => return Err(InvalidRecord("city and minister records")),
    };
    let economy = GreatPowerState {
        diplomacy_eligible: DiplomacyEligible(prefix.diplomacy_eligible != 0),
        ministers: Ministers {
            foreign_minister_personality,
            foreign_minister_skill_index: foreign.map_or(0, |minister| minister.skill_index),
            defense_minister_skill_index: defense.map_or(0, |minister| minister.skill_index),
        },
        foreign_trade: foreign
            .map(foreign_trade_state)
            .transpose()?
            .unwrap_or_else(ForeignTradeState::inactive),
        development_grant_by_nation: DevelopmentGrants(
            foreign
                .map(|minister| NationTable::from_array(minister.development_grant_by_nation))
                .unwrap_or_default(),
        ),
        capacities: NationCapacities::from_array(prefix.capacities),
        foreign_policies: ForeignPolicies {
            diplomacy_policy_by_nation: diplomacy_policies_from_retail_entries(
                prefix.diplomacy_policy_by_nation,
            )?,
            diplomacy_grants_by_nation: diplomacy_grants_from_retail_entries(
                prefix.diplomacy_grant_by_nation,
            ),
            grant_total_cost: prefix.grant_total_cost,
        },
        ledger: TradeLedger {
            item_potentials: prefix.item_potentials,
            purchased_items_by_resource: prefix.purchased_items_by_resource,
            transported_items_by_resource: prefix.transported_items_by_resource,
            remembered_trade_offers_by_resource: prefix.remembered_trade_offers_by_resource,
            unfilled_trade_turns_by_resource: prefix.unfilled_trade_turns_by_resource,
            unfilled_trade_offer_count: prefix.unfilled_trade_offer_count,
            special_resource_trade_balance: post.special_resource_trade_balance,
        },
        needs: TransportNeeds {
            need_current_by_type: prefix.need_current_by_type,
            need_target_by_type: prefix.need_target_by_type,
            relation_delta_current: prefix.relation_delta_current,
        },
        deal_book: DealBook(deal_book_state(&prefix.diplomacy_tracked_slots)?),
        pending_ship: PendingShip(interior.map(pending_ship).transpose()?.flatten()),
        interior_civilian: interior
            .map(interior_civilian_state)
            .transpose()?
            .unwrap_or_default(),
        aid: AidAllocation {
            aid_allocation_by_minor_nation: MinorNationTable::from_array(
                prefix.aid_allocation_by_minor_nation,
            ),
            aid_allocation_total: post.aid_allocation_total,
        },
        budget: BudgetPool {
            budget_pool_base: prefix.budget_pool_base,
            budget_pool_delta: prefix.budget_pool_delta,
        },
        progress: CampaignProgress {
            // scenarioInitFlag is constructed as zero and is not part of the save stream.
            scenario_initialized: false,
            turn_finished: post.turn_finished_flag != 0,
        },
        pending_actions: PendingActions(PendingActionTable::from_array(std::array::from_fn(
            |action| {
                pending_action_from_retail(
                    prefix.pending_action_status[action],
                    prefix.pending_action_payload_by_action[action],
                )
            },
        ))),
        candidate_nation_flags: Rivals(NationTable::from_array(post.candidate_nation_flags)),
        colony_boycott_flags: ColonyBoycotts(NationTable::from_array(post.colony_boycott_flags)),
        credit: Credit {
            diplomacy_budget_base: post.diplomacy_budget_base,
            escalation_counter: i16::from(post.escalation_counter),
            pressure_counter: i16::from(post.pressure_counter),
            pending_commitment_cost: post.pending_commitment_cost,
        },
        military_budget: MilitaryBudget {
            army_movement_budget: post.army_movement_budget,
            military_expenses: post.military_expenses,
        },
    };
    Ok((city, economy))
}

fn interior_civilian_state(
    minister: &LegacyInteriorMinisterState,
) -> LoadResult<InteriorCivilianState> {
    // The retail save omits the allocation and temporary stocks. Start with their defaults.
    Ok(InteriorCivilianState {
        pending_recruitment: match minister.pending_recruitment {
            -1 => None,
            value => Some(
                u8::try_from(value)
                    .ok()
                    .and_then(CivilianUnitKind::from_index)
                    .ok_or(InvalidRecord("pending civilian recruitment kind"))?,
            ),
        },
        pending_development_actions: minister
            .pending_development_actions
            .iter()
            .map(|&value| {
                Ok(match value {
                    0..=29 => PendingDevelopmentAction::LandUnit {
                        unit_type: MilitaryUnitKind::from_index(value as u8)
                            .ok_or(InvalidRecord("pending military development action"))?,
                    },
                    30..=43 => PendingDevelopmentAction::Industry {
                        slot: CityFacilitySlot::from_index((value - 30) as u8)
                            .ok_or(InvalidRecord("pending industry development action"))?,
                    },
                    _ => return Err(InvalidRecord("pending development action")),
                })
            })
            .collect::<LoadResult<_>>()?,
        railhead_target: optional_tile_id(i32::from(minister.railhead_target))?,
        resource_order_metrics: minister.resource_order_metrics,
        city_order_demand: AiCityOrderDemand {
            training: minister.training,
            military_recruitment: minister.military_recruitment,
            civilian_recruitment: minister.civilian_recruitment,
            ships: minister.ships,
            transport_capacity: minister.transport_capacity,
            expansions: minister.expansions,
            population_growth: minister.population_growth,
        },
        deferred_labor_shortfall: minister.deferred_labor_shortfall,
        production_deficit_by_slot: minister.production_deficit_by_slot,
        temporarily_reserved_ship_arms: minister.temporarily_reserved_ship_arms,
        railhead_priority_by_resource: minister.railhead_priority_by_resource,
        exterior_need_by_resource: minister.exterior_need_by_resource,
        historical_need_by_resource: minister.historical_need_by_resource,
        civilian_order_demand_by_resource: minister.civilian_order_demand_by_resource,
        ..InteriorCivilianState::default()
    })
}

fn pending_action_from_retail(status: i8, payload: i16) -> PendingActionState {
    PendingActionState::new(
        PendingActionStatus::from_retail(status),
        (payload != -1).then_some(payload),
    )
}

fn diplomacy_grants_from_retail_entries(
    entries: [i16; NATION_COUNT],
) -> NationTable<Option<DiplomacyGrant>> {
    NationTable::from_array(entries.map(|entry| {
        if entry == -1 {
            None
        } else {
            Some(DiplomacyGrant {
                amount: i32::from(entry & 0x3fff),
                recurring: entry & 0x4000 != 0,
            })
        }
    }))
}

fn diplomacy_policies_from_retail_entries(
    entries: [i16; NATION_COUNT],
) -> LoadResult<NationTable<Option<DiplomacyPolicy>>> {
    Ok(NationTable::from_array(try_map(
        entries,
        |entry| match entry {
            -1 => Ok(None),
            _ => diplomacy_policy_from_retail(entry).map(Some),
        },
    )?))
}

fn diplomacy_policy_from_retail(entry: i16) -> LoadResult<DiplomacyPolicy> {
    DiplomacyPolicy::try_from_retail(entry).ok_or(InvalidRecord("diplomacy policy"))
}

fn owned_region_id_from_retail(value: i32) -> LoadResult<ProvinceId> {
    u16::try_from(value)
        .ok()
        .and_then(ProvinceId::try_new)
        .ok_or(InvalidRecord("province ID"))
}

/// The fixed geography of a province.
pub(super) fn province_land(province: &LegacyProvince) -> LoadResult<ProvinceLand> {
    let count = province.adjacent_region_count as usize;
    let adjacency = province
        .adjacent_region_ids
        .get(..count)
        .ok_or(InvalidRecord("province adjacency count"))?
        .iter()
        .map(|&value| owned_region_id_from_retail(i32::from(value)))
        .collect::<LoadResult<_>>()?;
    let adjacency_anchor_tiles = province
        .adjacent_region_anchor_tiles
        .get(..count)
        .ok_or(InvalidRecord("province adjacency count"))?
        .iter()
        .map(|&value| {
            optional_tile_id(i32::from(value))?.ok_or(InvalidRecord("adjacency anchor tile"))
        })
        .collect::<LoadResult<_>>()?;
    let linked_count = province.linked_region_count as usize;
    let linked_tiles = province
        .linked_tile_indices
        .get(..linked_count)
        .ok_or(InvalidRecord("province linked tile count"))?
        .iter()
        .map(|&value| optional_tile_id(i32::from(value))?.ok_or(InvalidRecord("linked tile")))
        .collect::<LoadResult<_>>()?;
    Ok(ProvinceLand {
        former_owner: optional_nation_id(i16::from(province.former_owner_nation))?,
        adjacency,
        adjacency_anchor_tiles,
        region_class: (province.region_class != -1).then_some(province.region_class as u8),
        city_tile: optional_tile_id(i32::from(province.city_tile))?,
        secondary_neighbor_tile: optional_tile_id(i32::from(province.secondary_neighbor_tile))?,
        primary_neighbor_tile: optional_tile_id(i32::from(province.primary_neighbor_tile))?,
        linked_tiles,
        navy_order_reachable: province.navy_order_reachable != 0,
        resource_presence_mask: province.resource_presence_mask,
    })
}

/// What changes about a province as the game goes on.
pub(super) fn province_record(province: &LegacyProvince) -> LoadResult<ProvinceRecord> {
    let mut resource_development_by_type = ResourceTable::default();
    for (offset, amount) in province
        .resource_development_by_type
        .iter()
        .copied()
        .enumerate()
    {
        let resource = ResourceKind::from_index(
            ResourceKind::Food.retail()
                + u8::try_from(offset).expect("province resource-development index fits u8"),
        )
        .expect("province resource-development table spans food through arms");
        resource_development_by_type[resource] = amount;
    }
    Ok(ProvinceRecord {
        owner: optional_nation_id(i16::from(province.owner_nation))?,
        name: province.name.clone(),
        fort_level: FortLevel::from_retail(province.fort_level)
            .ok_or(InvalidRecord("province fort level"))?,
        development_stage: ProvinceDevelopmentStage::from_retail(province.development_stage)
            .ok_or(InvalidRecord("province development stage"))?,
        resource_development_by_type,
        last_turn_tick: province.last_turn_tick,
        city_score: province.city_score,
        explored_by_majors: MajorNationTable::from_fn(|nation| {
            province.explored_by_nation_mask & (1 << nation.get()) != 0
        }),
    })
}

fn country_common(country: &LegacyCountryBase) -> LoadResult<NationCommonState> {
    let mut common = NationCommonState::from_parts(
        normalize_nation_display_name(&country.alternate_identity),
        country_status_from_retail(country.encoded_country_status)?,
        country
            .owned_regions
            .iter()
            .copied()
            .map(owned_region_id_from_retail)
            .collect::<LoadResult<_>>()?,
        country.treasury,
        optional_tile_id(country.home_tile)?,
        NationTable::from_array(
            country
                .need_level_by_nation
                .map(|score| TradePolicyScore::new(i32::from(score))),
        ),
    );
    common.overlay_anchor_tile = OverlayAnchor(optional_tile_id(country.overlay_anchor_tile)?);
    common.unit_naming = UnitNaming {
        unit_name_ordinal_by_type: country.unit_name_ordinal_by_type,
        unit_name_counter: country.unit_name_counter,
    };
    Ok(common)
}

fn battle_report(report: &LegacyBattleReport) -> Option<BattleReport> {
    let kind = battle_report_kind_from_retail(report.kind, report.node_id)?;
    Some(BattleReport {
        participant: BattleReportSideSlot::from_retail(report.participant_index),
        displayed_side: BattleReportSideSlot::from_retail(report.displayed_participant)?,
        kind,
        sides: BattleReportSideTable::from_array([
            battle_report_side(&report.sides[0], kind)?,
            battle_report_side(&report.sides[1], kind)?,
        ]),
    })
}

fn battle_report_side(
    side: &LegacyBattleReportSide,
    kind: BattleReportKind,
) -> Option<BattleReportSide> {
    let children = side
        .children
        .iter()
        .map(|child| {
            let value = u8::try_from(child.resource_type).ok()?;
            Some(BattleReportUnit {
                kind: match kind {
                    BattleReportKind::Land(..) => {
                        BattleReportUnitKind::Military(MilitaryUnitKind::from_index(value)?)
                    }
                    BattleReportKind::SeaBattle(_) => {
                        BattleReportUnitKind::Ship(ShipType::from_index(value)?)
                    }
                    BattleReportKind::MerchantInterception(_) => match child.detail_identity {
                        BATTLE_REPORT_NAVY_IDENTITY | BATTLE_REPORT_MERC_IDENTITY => {
                            BattleReportUnitKind::Ship(ShipType::from_index(value)?)
                        }
                        _ => BattleReportUnitKind::Resource(ResourceKind::from_index(value)?),
                    },
                },
                stock_or_required: child.stock_or_required,
                name: child.name.clone(),
                strength_bucket: child.strength_bucket,
                detail_identity: child.detail_identity,
            })
        })
        .collect::<Option<_>>()?;
    Some(BattleReportSide {
        nation: NationId::try_new(side.nation)?,
        children,
        // Saves carry the historical summary, but omit the originating order.
        task_force_order: None,
        caption: Some(BattleReportCaption {
            name: side.name.clone(),
            overlay: side.overlay.clone(),
        }),
    })
}
