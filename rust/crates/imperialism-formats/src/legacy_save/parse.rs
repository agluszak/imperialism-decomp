use super::LoadGameError::{InvalidRecord, Truncated};
use super::layout::{Field, ShortList};
use super::model::*;
use super::*;
use crate::legacy_stream::LegacyStream;
use crate::windows_1252::decode_fixed as fixed_text;
use imperialism_core::*;

impl LegacySaveV62 {
    /// Decode a retail save (v35–62) or native capture into the v62 layout.
    pub fn parse(bytes: &[u8]) -> Result<Self, LoadGameError> {
        let mut stream = LegacyStream::new(bytes);
        let magic = stream.read_le_u32();
        let version = stream.read_le_u32();
        if stream.is_truncated() {
            return Err(Truncated);
        }
        if magic != SAVE_MAGIC {
            return Err(LoadGameError::InvalidMagic);
        }
        if !slots::READABLE_VERSIONS.contains(&version) {
            return Err(LoadGameError::UnsupportedVersion(version));
        }
        stream.save_version = version;
        let header = LegacySaveHeader {
            saved_session_slot: stream.read_le_i32(),
            save_label: fixed_text(stream.read_bytes(SAVE_LABEL_LENGTH).ok_or(Truncated)?),
            preview: read_save_preview(&mut stream).ok_or(Truncated)?,
        };

        let simulation = read_simulation(&mut stream)?;
        let animator_idle_frequency = stream.read_le_i32();
        let market = TradeMarketState {
            rows: TradeCommodityTable::from_fn(|_| read_trade_market_row(&mut stream)),
        };
        let market_history = Field::read(&mut stream);
        let diplomacy = LegacyDiplomacyState::read(&mut stream);
        let technology = read_technology_state(&mut stream);
        let map = read_map(&mut stream).ok_or(Truncated)?;
        if TileId::try_new(map.view_origin_tile as u16).is_none() {
            return Err(InvalidRecord("map view origin"));
        }
        let ocean = LegacyOceanState::read(&mut stream);
        let navy = LegacyNavyState::read(&mut stream);
        let army_reports = read_army_reports(&mut stream);
        if stream.is_truncated() {
            return Err(Truncated);
        }

        // MFC shares one class/object index space across all mission queues;
        // index zero is the null pointer.
        let mut archive = vec![None];
        let mut major_nations = IndexMap::new();
        for nation in MajorNationId::all() {
            let slot = usize::from(nation.get());
            if simulation.nation_availability[slot] == 0 {
                continue;
            }
            let foreign_policy_id = simulation.game_setup.foreign_minister_policy_ids[slot];
            let major = if simulation.game_setup.nation_control_modes[slot] == 2 {
                LegacyMajorNationState::Auto(Box::new(read_auto_great_power_record(
                    &mut stream,
                    foreign_policy_id,
                    &mut archive,
                )?))
            } else {
                LegacyMajorNationState::Other(Box::new(read_great_power_record(
                    &mut stream,
                    foreign_policy_id,
                )?))
            };
            major_nations.insert(nation, major);
        }

        let mut minor_nations = IndexMap::new();
        for nation in MAJOR_NATION_COUNT..NATION_COUNT {
            if simulation.nation_availability[nation] != 0 {
                let id = MinorNationId::new(nation as u8);
                minor_nations.insert(id, LegacyMinorState::read(&mut stream));
            }
        }

        if version < 0x2e {
            // TUnit::IUnit allocates in stream order. Older saves never overwrite
            // those IDs. Projection advances the allocator once per loaded unit.
            let mut ids = simulation.persistent_unit_id_counter + 1..;
            for major in major_nations.values_mut() {
                let power = match major {
                    LegacyMajorNationState::Other(power) => power.as_mut(),
                    LegacyMajorNationState::Auto(power) => &mut power.great_power,
                };
                for unit in &mut power.country.military_units {
                    unit.persistent_id = ids.next().ok_or(InvalidRecord("unit ID"))?;
                }
                for unit in &mut power.post_city.civilian_units {
                    unit.persistent_id = ids.next().ok_or(InvalidRecord("unit ID"))?;
                }
            }
            for minor in minor_nations.values_mut() {
                for unit in &mut minor.country.military_units {
                    unit.persistent_id = ids.next().ok_or(InvalidRecord("unit ID"))?;
                }
            }
        }

        // TViewMgr, TMacViewMgr, and TNewsMgr persist no fields beyond TObject.
        let help = read_help_manager(&mut stream)?;
        if stream.is_truncated() {
            return Err(Truncated);
        }
        Ok(Self {
            header,
            simulation,
            animator_idle_frequency,
            market,
            market_history,
            diplomacy,
            technology,
            map,
            ocean,
            navy,
            army_reports,
            major_nations,
            minor_nations,
            help,
        })
    }
}

// TAmbitApplication and TSimMgr share the simulation prefix.
fn read_simulation(stream: &mut LegacyStream<'_>) -> LoadResult<LegacySimulationPrefix> {
    let version = stream.save_version;
    let language_code = if version < 0x2a {
        stream.skip(2);
        0x0065_7573
    } else {
        stream.read_le_u32()
    };
    let mut economic_turn = stream.read_le_i16();
    if version < 0x38 {
        let years = stream.read_le_i16();
        economic_turn = economic_turn.wrapping_add(years.wrapping_mul(4));
    }
    let active_nation = stream.read_le_i16();
    let turn_state_code = stream.read_le_i16();
    let mode = stream.read_le_i16();
    let previous_turn_state_code = stream.read_le_i16();
    let previous_mode = stream.read_le_i16();
    stream.skip(1);
    let nation_count = stream.read_le_i32();
    let minor_nation_count = stream.read_le_i32();
    let turn_flow_status_flags = stream.read_le_u32();
    let difficulty = stream.read_u8();
    let game_setup = read_game_setup(stream);
    let persistent_unit_id_counter = if version < 0x2e {
        0x2711
    } else {
        stream.read_le_i32()
    };
    let nation_availability = stream.read_array();
    let saved_multiplayer_role = stream.read_le_i32();
    let preference_slot_10 = (version >= 0x24).then(|| stream.read_le_i16());
    let selected_asset_set = if version >= 0x34 {
        stream.read_le_i16()
    } else {
        i16::from(game_setup.scenario_map_index_plus_one != 0)
    };
    let diplomacy_year_term_raw = if version >= 0x36 {
        stream.read_le_i16()
    } else {
        1914
    };
    let phase_state_by_decade = if version >= 0x3b {
        stream.read_array()
    } else {
        // TSimMgr::ReadFrom reconstructs the schedule from the final council year.
        let mut councils = [1; 12];
        councils[0] = 0;
        let decade = (i32::from(diplomacy_year_term_raw) - 1815) / 10;
        *councils
            .get_mut(decade as usize)
            .ok_or(InvalidRecord("final council year"))? = 2;
        councils
    };
    let nation_names = if version >= 0x3c {
        (0..NATION_COUNT)
            .map(|_| stream.read_mfc_string())
            .collect()
    } else {
        vec![String::new(); NATION_COUNT]
    };
    Ok(LegacySimulationPrefix {
        language_code,
        economic_turn,
        active_nation,
        turn_state_code,
        mode,
        previous_turn_state_code,
        previous_mode,
        nation_count,
        minor_nation_count,
        turn_flow_status_flags,
        difficulty,
        game_setup,
        persistent_unit_id_counter,
        nation_availability,
        saved_multiplayer_role,
        preference_slot_10,
        selected_asset_set,
        diplomacy_year_term_raw,
        phase_state_by_decade,
        nation_names,
    })
}

fn read_great_power_record(
    stream: &mut LegacyStream<'_>,
    foreign_policy_id: i16,
) -> LoadResult<LegacyGreatPowerState> {
    let country = LegacyCountryBase::read(stream);
    let prefix = LegacyGreatPowerPrefix::read(stream);
    let minister_presence_mask = stream.read_u8();
    Ok(LegacyGreatPowerState {
        country,
        prefix,
        ministers: read_great_power_ministers(stream, minister_presence_mask, foreign_policy_id),
        city: (minister_presence_mask & 8 != 0)
            .then(|| read_city(stream))
            .transpose()?,
        post_city: read_great_power_post_city(stream)?,
    })
}

fn read_auto_great_power_record(
    stream: &mut LegacyStream<'_>,
    foreign_policy_id: i16,
    archive: &mut Vec<Option<String>>,
) -> LoadResult<LegacyAutoGreatPowerState> {
    let great_power = read_great_power_record(stream, foreign_policy_id)?;
    let auto_prefix = LegacyAutoGreatPowerPrefix::read(stream);
    let mission_count = stream.read_list_count(13);
    let mut missions: Vec<_> = (0..mission_count)
        .map(|_| read_mfc_mission(stream, archive))
        .collect::<LoadResult<_>>()?;
    if stream.save_version < 0x39 {
        // TAutoGreatPower::ReadFrom creates this mission after the archived queue.
        missions.push(LegacyMission {
            source_nation: great_power.country.nation_slot,
            state: 2,
            importance_bits: 0.001_f32.to_bits(),
            flag: 0,
            path_marker: -1,
            marker: 0,
            payload: LegacyMissionPayload::ScatteredShips(LegacyNavyMission::default()),
        });
    }
    Ok(LegacyAutoGreatPowerState {
        great_power,
        auto_prefix,
        missions,
    })
}

fn read_help_manager(stream: &mut LegacyStream<'_>) -> LoadResult<HelpIndex> {
    HelpIndex::from_records(
        LegacyFixedRecordList::read(stream),
        if stream.save_version >= 0x2b {
            read_be_short_array(stream)
        } else {
            [0; 5]
        },
        if stream.save_version >= 0x37 {
            stream.read_le_i16()
        } else {
            1
        },
    )
}

pub(super) fn read_trade_market_row(stream: &mut LegacyStream<'_>) -> TradeMarketRow {
    // Before v39 TTradeMgr wrote the native, padded 160-byte rows.
    let native = stream.save_version < 0x27;
    let read_offers = if native {
        read_short_array
    } else {
        read_be_short_array
    };
    let row = TradeMarketRow {
        previous_price: i32::from(stream.read_le_i16()),
        price: i32::from(stream.read_le_i16()),
        request_count: i32::from(stream.read_le_i16()),
        offer_count: i32::from(stream.read_le_i16()),
        adjusted_offer_count: f64::from_le_bytes(stream.read_array()),
        amount_offered: i32::from(stream.read_le_i16()),
        base_price: i32::from(stream.read_le_i16()),
        current_offer_by_nation: NationTable::from_array(read_offers(stream)),
        accumulated_offer_by_nation: NationTable::from_array(read_offers(stream)),
        maximum_offer_by_nation: NationTable::from_array(read_offers(stream)),
    };
    if native {
        stream.skip(2);
    }
    row
}

pub(super) fn read_technology_state(stream: &mut LegacyStream<'_>) -> LegacyTechnologyState {
    LegacyTechnologyState {
        priority_slots: if stream.save_version < 0x27 {
            read_short_array(stream)
        } else {
            read_be_short_array(stream)
        },
        initial_capability_value_by_nation_and_resource: if stream.save_version < 0x27 {
            // The complete table is still serialized a second time below.
            let mut rows = [[0; RESOURCE_KIND_COUNT]; MAJOR_NATION_COUNT];
            rows[0] = read_short_array(stream);
            rows
        } else {
            std::array::from_fn(|_| read_be_short_array(stream))
        },
        tech_selector: stream.read_le_i16(),
        active_zone_index: stream.read_le_i16(),
        per_technology_unlock_flags: stream.read_array(),
        resource_type_enabled: stream.read_array(),
        init_flags_1ab: stream.read_array(),
        init_flags_1c9: stream.read_array(),
        active_prerequisite_pair: if stream.save_version >= 0x35 {
            read_short_array(stream)
        } else {
            [25, 0]
        },
        nation_capability_slots: std::array::from_fn(|_| read_be_short_array(stream)),
        research_status_by_nation: std::array::from_fn(|_| stream.read_array()),
        selected_resource_type_by_nation: std::array::from_fn(|_| stream.read_array()),
        ability_active_by_nation: std::array::from_fn(|_| stream.read_array()),
        university_recruitment_availability: std::array::from_fn(|_| stream.read_array()),
        completion_year_offsets: std::array::from_fn(|_| read_be_short_array(stream)),
        capability_value_by_nation_and_resource: std::array::from_fn(|_| {
            read_be_short_array(stream)
        }),
        marker: stream.read_le_i16(),
    }
}

fn read_map(stream: &mut LegacyStream<'_>) -> Option<LegacyMapState> {
    Some(LegacyMapState {
        view_origin_tile: stream.read_le_i16(),
        map_data_ready: stream.read_u8(),
        recruit_search_active: stream.read_u8(),
        city_score_total: stream.read_le_i32(),
        scenario_tag: stream.read_mfc_string(),
        no_horizontal_wrap: stream.read_u8(),
        tiles: (0..STRATEGIC_TILE_COUNT)
            .map(|_| MapFormat::Save.read_tile(stream))
            .collect::<Option<_>>()?,
        provinces: (0..super::PROVINCE_COUNT)
            .map(|_| MapFormat::Save.read_province(stream))
            .collect::<Option<_>>()?,
        pending_river_mouth_tile: if stream.save_version >= 0x33 {
            stream.read_le_i16()
        } else {
            -1
        },
    })
}

pub(super) fn read_army_reports(stream: &mut LegacyStream<'_>) -> Vec<LegacyBattleReport> {
    if stream.save_version < 0x25 {
        return Vec::new();
    }
    <Vec<_> as Field<ShortList>>::read(stream)
}

fn read_great_power_ministers(
    stream: &mut LegacyStream<'_>,
    presence_mask: u8,
    foreign_policy_id: i16,
) -> LegacyGreatPowerMinisters {
    LegacyGreatPowerMinisters {
        foreign: (presence_mask & 1 != 0).then(|| read_foreign_minister(stream, foreign_policy_id)),
        interior: (presence_mask & 2 != 0).then(|| LegacyInteriorMinisterState::read(stream)),
        defense: (presence_mask & 4 != 0).then(|| LegacyDefenseMinisterState::read(stream)),
    }
}

fn read_foreign_minister(
    stream: &mut LegacyStream<'_>,
    foreign_policy_id: i16,
) -> LegacyForeignMinisterState {
    LegacyForeignMinisterState {
        skill_index: stream.read_le_i16(),
        scalar_fields: read_short_array(stream),
        purchase_priority_by_resource: read_be_short_array(stream),
        preferred_resource_slots: read_be_short_array(stream),
        status_flag: stream.read_u8(),
        trade_partner_enabled: stream.read_array(),
        development_grant_by_nation: read_be_short_array(stream),
        bill_order_flag: (foreign_policy_id == 4).then(|| stream.read_u8()),
    }
}

fn read_city(stream: &mut LegacyStream<'_>) -> LoadResult<LegacyCityState> {
    Ok(LegacyCityState {
        production: LegacyCityProduction::read(stream),
        // TTaskList's inherited TSortedList stream hook is a no-op.
        tasks: (0..stream.read_list_count(9))
            .map(|_| {
                let kind = stream.read_u8();
                LegacyCityTask {
                    order_slot: stream.read_le_i16(),
                    remaining_attempts: stream.read_le_i16(),
                    requested_amount: stream.read_le_i16(),
                    already_queued: stream.read_le_i16(),
                    ship: (kind != 1).then(|| LegacyShipConstruction {
                        requested_ship_type: stream.read_le_i16(),
                        waiting_for_order_advance: stream.read_le_i16(),
                    }),
                }
            })
            .collect(),
        transport_requests: read_city_transport_requests(stream)?,
    })
}

fn read_city_transport_requests(
    stream: &mut LegacyStream<'_>,
) -> LoadResult<Vec<LegacyCityTransportRequest>> {
    let width = stream.read_le_u16();
    let count = stream.read_list_count(4);
    if stream.is_truncated() {
        return Err(Truncated);
    }
    if width != 4 {
        return Err(InvalidRecord("city transport record width"));
    }
    Ok((0..count)
        .map(|_| LegacyCityTransportRequest {
            resource_type: stream.read_le_i16(),
            requested_amount: stream.read_le_i16(),
        })
        .collect())
}

fn read_great_power_post_city(
    stream: &mut LegacyStream<'_>,
) -> LoadResult<LegacyGreatPowerPostCity> {
    Ok(LegacyGreatPowerPostCity {
        towns: <Vec<_> as Field>::read(stream),
        civilian_units: <Vec<_> as Field>::read(stream),
        candidate_nation_flags: stream.read_array(),
        diplomacy_budget_base: stream.read_le_i32(),
        escalation_counter: stream.read_i8(),
        pending_commitment_cost: stream.read_le_i32(),
        pressure_counter: stream.read_i8(),
        army_movement_budget: stream.read_le_i32(),
        turn_finished_flag: stream.read_u8(),
        special_resource_trade_balance: {
            // A nonempty polymorphic turn-start queue would require decoding
            // the concrete runtime classes before reading the remaining fields.
            if stream.read_le_u32() != 0 {
                return Err(LoadGameError::UnsupportedTurnStartQueue);
            }
            stream.read_le_i32_since(0x26)
        },
        aid_allocation_total: stream.read_le_i32_since(0x26),
        colony_boycott_flags: if stream.save_version >= 0x30 {
            stream.read_array()
        } else {
            [0; NATION_COUNT]
        },
        military_expenses: stream.read_le_i32_since(0x35),
    })
}

fn read_mfc_mission(
    stream: &mut LegacyStream<'_>,
    archive: &mut Vec<Option<String>>,
) -> LoadResult<LegacyMission> {
    const NEW_CLASS_TAG: u16 = 0xffff;
    const CLASS_TAG: u16 = 0x8000;
    const BIG_TAG: u16 = 0x7fff;

    let word_tag = stream.read_le_u16();
    let class_index = if word_tag == NEW_CLASS_TAG {
        stream.skip(2);
        let name_length = usize::from(stream.read_le_u16());
        let name = crate::windows_1252::decode(stream.read_bytes(name_length).ok_or(Truncated)?);
        archive.push(Some(name));
        archive.len() - 1
    } else {
        let (tag, class_bit) = if word_tag == BIG_TAG {
            (stream.read_le_u32(), 0x8000_0000)
        } else {
            (u32::from(word_tag), u32::from(CLASS_TAG))
        };
        if stream.is_truncated() {
            return Err(Truncated);
        }
        // An object reference has no class bit or inline mission payload.
        if tag & class_bit == 0 {
            return Err(InvalidRecord("mission class tag"));
        }
        (tag & !class_bit) as usize
    };

    // ReadObject reserves the object index before invoking Serialize, allowing cycles.
    archive.push(None);
    let class = archive
        .get(class_index)
        .and_then(Option::as_deref)
        .ok_or(InvalidRecord("mission class reference"))?;
    Ok(LegacyMission {
        source_nation: stream.read_le_i16(),
        state: stream.read_u8(),
        importance_bits: stream.read_le_u32(),
        flag: stream.read_u8(),
        path_marker: stream.read_le_i16(),
        marker: stream.read_u8(),
        payload: LegacyMissionPayload::read(stream, class)?,
    })
}

impl LegacyMissionPayload {
    fn read(stream: &mut LegacyStream<'_>, class: &str) -> LoadResult<Self> {
        Ok(match class {
            "TDefendProvinceMission" => Self::DefendProvince(read_army_mission(stream)?),
            "TAttackProvinceMission" => Self::AttackProvince(read_attack_mission(stream)?),
            "TInvadeMission" => Self::Invade {
                attack: read_attack_mission(stream)?,
                beachhead: read_navy_mission(stream),
            },
            "TControlSeaZoneMission" => Self::ControlSeaZone(read_navy_mission(stream)),
            "TEscortMission" => Self::Escort(read_navy_mission(stream)),
            "TScatteredShipsMission" => Self::ScatteredShips(read_navy_mission(stream)),
            "TBeachheadMission" => Self::Beachhead(read_navy_mission(stream)),
            "TBlockadePortMission" => Self::BlockadePort {
                navy: read_navy_mission(stream),
                port_zone: stream.read_le_i16(),
            },
            _ => return Err(LoadGameError::UnsupportedMission(class.to_owned())),
        })
    }
}

fn read_attack_mission(stream: &mut LegacyStream<'_>) -> LoadResult<LegacyAttackMission> {
    Ok(LegacyAttackMission {
        army: read_army_mission(stream)?,
        target_province: stream.read_le_i16(),
        amassing_province: stream.read_le_i16(),
    })
}

fn read_army_mission(stream: &mut LegacyStream<'_>) -> LoadResult<LegacyArmyMission> {
    let present_location = stream.read_le_i16();
    let required_equipage_bits = read_be_u32_array(stream);
    let count = usize::try_from(stream.read_le_i16())
        .map_err(|_| InvalidRecord("army mission unit count"))?;
    let unit_ordinals = stream
        .read_bytes(count * 2)
        .ok_or(Truncated)?
        .as_chunks::<2>()
        .0
        .iter()
        .copied()
        .map(i16::from_le_bytes)
        .collect();
    Ok(LegacyArmyMission {
        present_location,
        required_equipage_bits,
        unit_ordinals,
    })
}

fn read_navy_mission(stream: &mut LegacyStream<'_>) -> LegacyNavyMission {
    LegacyNavyMission {
        target_zone: stream.read_le_i16(),
        resolved_port_zone: stream.read_le_i16(),
        required_equipage_bits: read_be_u32_array(stream),
        ship_ordinals: std::iter::from_fn(|| {
            let ordinal = stream.read_le_i16();
            (ordinal >= 0 && !stream.is_truncated()).then_some(ordinal)
        })
        .collect(),
        state: stream.read_le_i32(),
    }
}

/// Saves and scenario maps use the same record offsets, but differ in byte order
/// and how the province name follows each fixed record.
#[derive(Clone, Copy)]
pub(super) enum MapFormat {
    Save,
    Scenario,
}

impl MapFormat {
    fn short_at(self, bytes: &[u8], offset: usize) -> i16 {
        let value = [bytes[offset], bytes[offset + 1]];
        match self {
            Self::Save => i16::from_le_bytes(value),
            Self::Scenario => i16::from_be_bytes(value),
        }
    }

    pub(super) fn read_tile(self, stream: &mut LegacyStream<'_>) -> Option<LegacyTerrainTile> {
        let bytes = stream.read_bytes(TERRAIN_TILE_SERIALIZED_SIZE)?;
        Some(LegacyTerrainTile {
            terrain_kind: bytes[0] as i8,
            sprite_variant: bytes[1],
            river_sprite: bytes[2],
            former_owner_nation: bytes[3] as i8,
            owner_nation: bytes[4] as i8,
            secondary_owner_nation: bytes[0x18] as i8,
            owner_border_mask: bytes[7],
            city_border_mask: bytes[8],
            water_adjacency_mask: bytes[9],
            region: bytes[5] as i8,
            adjacency_bits: bytes[6],
            adjacency_mask_a: bytes[0x0a],
            adjacency_mask_b: bytes[0x0b],
            development_classes: bytes[0x0c] as i8,
            pending_development_visibility: bytes[0x0d],
            recruit_search_visited: bytes[0x0e],
            per_tile_visited: if matches!(self, Self::Scenario) || stream.save_version >= 0x32 {
                bytes[0x0f] as i8
            } else {
                0
            },
            marker_slot_index: bytes[0x10] as i8,
            edge_resources: [bytes[0x11] as i8, bytes[0x12] as i8],
            gate: bytes[0x13] as i8,
            city_record_index: self.short_at(bytes, 0x14),
            action_state: bytes[0x16] as i8,
            rail_flags: bytes[0x17],
            tile_action_ordinal: self.short_at(bytes, 0x1a),
            active_flags: self.short_at(bytes, 0x1c) as u16,
        })
    }

    pub(super) fn read_province(self, stream: &mut LegacyStream<'_>) -> Option<LegacyProvince> {
        let bytes = stream.read_bytes(PROVINCE_FIXED_SERIALIZED_SIZE)?;
        let short = |offset| self.short_at(bytes, offset);
        let score = bytes[0x9c..0xa0].try_into().unwrap();
        Some(LegacyProvince {
            owner_nation: bytes[0] as i8,
            former_owner_nation: bytes[1] as i8,
            development_stage: bytes[2] as i8,
            fort_level: bytes[3] as i8,
            city_tile: short(4),
            last_turn_tick: short(6),
            adjacent_region_count: bytes[8] as i8,
            adjacent_region_ids: std::array::from_fn(|i| short(0x0a + i * 2)),
            adjacent_region_anchor_tiles: std::array::from_fn(|i| short(0x22 + i * 2)),
            linked_region_count: bytes[0x3a] as i8,
            secondary_neighbor_tile: short(0x3e),
            primary_neighbor_tile: short(0x40),
            linked_tile_indices: std::array::from_fn(|i| short(0x42 + i * 2)),
            resource_development_by_type: std::array::from_fn(|i| short(0x82 + i * 2)),
            city_score: match self {
                Self::Save => i32::from_le_bytes(score),
                Self::Scenario => i32::from_be_bytes(score),
            },
            navy_order_reachable: bytes[0xa0],
            explored_by_nation_mask: bytes[0xa1],
            resource_presence_mask: bytes[0xa2] as i8,
            region_class: bytes[0xa3] as i8,
            name: match self {
                Self::Save => stream.read_mfc_string(),
                Self::Scenario => {
                    stream.skip(SCENARIO_NAME_HEADER_BYTES);
                    fixed_text(stream.read_bytes(SCENARIO_NAME_BYTES)?)
                }
            },
        })
    }
}

pub(super) fn read_game_setup(stream: &mut LegacyStream<'_>) -> LegacyGameSetup {
    let multiplayer_game_active = stream.read_u8();
    stream.skip(1);
    let nation_control_modes = read_short_array(stream);
    let city_minister_policy_ids = read_short_array(stream);
    let foreign_minister_policy_ids = read_short_array(stream);
    let defense_minister_policy_ids = read_short_array(stream);
    let reload_political_map_state = stream.read_u8();
    stream.skip(1);
    let scenario_map_index_plus_one = if stream.save_version >= 0x2d {
        stream.read_le_i16()
    } else {
        0
    };
    LegacyGameSetup {
        multiplayer_game_active,
        nation_control_modes,
        city_minister_policy_ids,
        foreign_minister_policy_ids,
        defense_minister_policy_ids,
        reload_political_map_state,
        scenario_map_index_plus_one,
    }
}

fn read_short_array<const N: usize>(stream: &mut LegacyStream<'_>) -> [i16; N] {
    std::array::from_fn(|_| stream.read_le_i16())
}

fn read_be_short_array<const N: usize>(stream: &mut LegacyStream<'_>) -> [i16; N] {
    std::array::from_fn(|_| stream.read_be_i16())
}

fn read_be_u32_array<const N: usize>(stream: &mut LegacyStream<'_>) -> [u32; N] {
    std::array::from_fn(|_| u32::from_be_bytes(stream.read_array()))
}

pub(super) fn read_save_preview(stream: &mut LegacyStream) -> Option<SavePreview> {
    Some(SavePreview {
        owners: stream.read_bytes(STRATEGIC_TILE_COUNT)?.to_vec(),
        economic_year_offset: stream.read_le_i16(),
        difficulty: stream.read_u8(),
        active_nation: stream.read_u8(),
        active_nation_name: fixed_text(stream.read_bytes(ACTIVE_NATION_NAME_LENGTH)?),
    })
}
