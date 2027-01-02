use super::layout::{Field, ShortList};
use super::model::*;
use super::*;
use crate::legacy_stream::LegacyWriter;
use imperialism_model::*;

impl LegacySaveV62 {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut writer = LegacyWriter::new();
        writer.write_le_u32(super::slots::SAVE_MAGIC);
        // Imports are upgraded to the current layout on the next save.
        writer.write_le_u32(SAVE_FORMAT_VERSION);
        writer.write_le_i32(self.header.saved_session_slot);
        writer.write_fixed_text(&self.header.save_label, SAVE_LABEL_LENGTH);
        let preview = &self.header.preview;
        assert_eq!(preview.owners.len(), STRATEGIC_TILE_COUNT);
        writer.write_bytes(&preview.owners);
        writer.write_le_i16(preview.economic_year_offset);
        writer.write_u8(preview.difficulty);
        writer.write_u8(preview.active_nation);
        writer.write_fixed_text(&preview.active_nation_name, ACTIVE_NATION_NAME_LENGTH);

        writer.write_le_u32(self.simulation.language_code);
        writer.write_le_i16(self.simulation.economic_turn);
        writer.write_le_i16(self.simulation.active_nation);
        writer.write_le_i16(self.simulation.turn_state_code);
        writer.write_le_i16(self.simulation.mode);
        writer.write_le_i16(self.simulation.previous_turn_state_code);
        writer.write_le_i16(self.simulation.previous_mode);
        writer.write_u8(0);
        writer.write_le_i32(self.simulation.nation_count);
        writer.write_le_i32(self.simulation.minor_nation_count);
        writer.write_le_u32(self.simulation.turn_flow_status_flags);
        writer.write_u8(self.simulation.difficulty);
        write_game_setup(&mut writer, &self.simulation.game_setup);
        writer.write_le_i32(self.simulation.persistent_unit_id_counter);
        writer.write_bytes(&self.simulation.nation_availability);
        writer.write_le_i32(self.simulation.saved_multiplayer_role);
        // A raw v35 upgrade has no live preferences. The app supplies the
        // current value on every save, including after loading a v35 game.
        writer.write_le_i16(self.simulation.preference_slot_10.unwrap_or_default());
        writer.write_le_i16(self.simulation.selected_asset_set);
        writer.write_le_i16(self.simulation.diplomacy_year_term_raw);
        writer.write_bytes(&self.simulation.phase_state_by_decade);
        for name in &self.simulation.nation_names {
            writer.write_mfc_string(name);
        }

        writer.write_le_i32(self.animator_idle_frequency);
        for row in self.market.rows.values() {
            write_trade_market_row(&mut writer, row);
        }
        self.market_history.write(&mut writer);
        self.diplomacy.write(&mut writer);
        write_technology_state(&mut writer, &self.technology);
        write_map(&mut writer, &self.map);
        self.ocean.write(&mut writer);
        self.navy.write(&mut writer);
        <Vec<_> as Field<ShortList>>::write(&self.army_reports, &mut writer);

        let mut archive = vec![None];
        for nation in self.major_nations.values() {
            match nation {
                LegacyMajorNationState::Auto(auto) => {
                    write_great_power(&mut writer, &auto.great_power);
                    auto.auto_prefix.write(&mut writer);
                    writer.write_le_u32(auto.missions.len() as u32);
                    for mission in &auto.missions {
                        write_mfc_mission(&mut writer, mission, &mut archive);
                    }
                }
                LegacyMajorNationState::Other(power) => write_great_power(&mut writer, power),
            }
        }
        for nation in self.minor_nations.values() {
            nation.write(&mut writer);
        }
        write_help(&mut writer, &self.help);
        writer.into_bytes()
    }
}

fn write_game_setup(writer: &mut LegacyWriter, setup: &LegacyGameSetup) {
    writer.write_u8(setup.multiplayer_game_active);
    writer.write_u8(0);
    write_le_short_array(writer, &setup.nation_control_modes);
    write_le_short_array(writer, &setup.city_minister_policy_ids);
    write_le_short_array(writer, &setup.foreign_minister_policy_ids);
    write_le_short_array(writer, &setup.defense_minister_policy_ids);
    writer.write_u8(setup.reload_political_map_state);
    writer.write_u8(0);
    writer.write_le_i16(setup.scenario_map_index_plus_one);
}

fn write_trade_market_row(writer: &mut LegacyWriter, row: &TradeMarketRow) {
    writer.write_le_i16(row.previous_price as i16);
    writer.write_le_i16(row.price as i16);
    writer.write_le_i16(row.request_count as i16);
    writer.write_le_i16(row.offer_count as i16);
    writer.write_f64_le(row.adjusted_offer_count);
    writer.write_le_i16(row.amount_offered as i16);
    writer.write_le_i16(row.base_price as i16);
    write_be_short_array(writer, row.current_offer_by_nation.as_array());
    write_be_short_array(writer, row.accumulated_offer_by_nation.as_array());
    write_be_short_array(writer, row.maximum_offer_by_nation.as_array());
}

fn write_technology_state(writer: &mut LegacyWriter, technology: &LegacyTechnologyState) {
    write_be_short_array(writer, &technology.priority_slots);
    for row in &technology.initial_capability_value_by_nation_and_resource {
        write_be_short_array(writer, row);
    }
    writer.write_le_i16(technology.tech_selector);
    writer.write_le_i16(technology.active_zone_index);
    writer.write_bytes(&technology.per_technology_unlock_flags);
    writer.write_bytes(&technology.resource_type_enabled);
    writer.write_bytes(&technology.init_flags_1ab);
    writer.write_bytes(&technology.init_flags_1c9);
    write_le_short_array(writer, &technology.active_prerequisite_pair);
    for row in &technology.nation_capability_slots {
        write_be_short_array(writer, row);
    }
    for row in &technology.research_status_by_nation {
        writer.write_bytes(row);
    }
    for row in &technology.selected_resource_type_by_nation {
        writer.write_bytes(row);
    }
    for row in &technology.ability_active_by_nation {
        writer.write_bytes(row);
    }
    for row in &technology.university_recruitment_availability {
        writer.write_bytes(row);
    }
    for row in &technology.completion_year_offsets {
        write_be_short_array(writer, row);
    }
    for row in &technology.capability_value_by_nation_and_resource {
        write_be_short_array(writer, row);
    }
    writer.write_le_i16(technology.marker);
}

fn write_map(writer: &mut LegacyWriter, map: &LegacyMapState) {
    writer.write_le_i16(map.view_origin_tile);
    writer.write_u8(map.map_data_ready);
    writer.write_u8(map.recruit_search_active);
    writer.write_le_i32(map.city_score_total);
    writer.write_mfc_string(&map.scenario_tag);
    writer.write_u8(map.no_horizontal_wrap);
    for tile in map.tiles.iter() {
        write_terrain_tile(writer, tile);
    }
    for province in &map.provinces {
        write_province(writer, province);
    }
    writer.write_le_i16(map.pending_river_mouth_tile);
}

fn write_terrain_tile(writer: &mut LegacyWriter, tile: &LegacyTerrainTile) {
    let mut bytes = [0_u8; TERRAIN_TILE_SERIALIZED_SIZE];
    bytes[0] = tile.terrain_kind as u8;
    bytes[1] = tile.sprite_variant;
    bytes[2] = tile.river_sprite;
    bytes[3] = tile.former_owner_nation as u8;
    bytes[4] = tile.owner_nation as u8;
    bytes[5] = tile.region as u8;
    bytes[6] = tile.adjacency_bits;
    bytes[7] = tile.owner_border_mask;
    bytes[8] = tile.city_border_mask;
    bytes[9] = tile.water_adjacency_mask;
    bytes[0x0a] = tile.adjacency_mask_a;
    bytes[0x0b] = tile.adjacency_mask_b;
    bytes[0x0c] = tile.development_classes as u8;
    bytes[0x0d] = tile.pending_development_visibility;
    bytes[0x0e] = tile.recruit_search_visited;
    bytes[0x0f] = tile.per_tile_visited as u8;
    bytes[0x10] = tile.marker_slot_index as u8;
    bytes[0x11] = tile.edge_resources[0] as u8;
    bytes[0x12] = tile.edge_resources[1] as u8;
    bytes[0x13] = tile.gate as u8;
    bytes[0x14..0x16].copy_from_slice(&tile.city_record_index.to_le_bytes());
    bytes[0x16] = tile.action_state as u8;
    bytes[0x17] = tile.rail_flags;
    bytes[0x18] = tile.secondary_owner_nation as u8;
    bytes[0x1a..0x1c].copy_from_slice(&tile.tile_action_ordinal.to_le_bytes());
    bytes[0x1c..0x1e].copy_from_slice(&tile.active_flags.to_le_bytes());
    writer.write_bytes(&bytes);
}

fn write_province(writer: &mut LegacyWriter, province: &LegacyProvince) {
    let mut bytes = [0_u8; PROVINCE_FIXED_SERIALIZED_SIZE];
    bytes[0] = province.owner_nation as u8;
    bytes[1] = province.former_owner_nation as u8;
    bytes[2] = province.development_stage as u8;
    bytes[3] = province.fort_level as u8;
    bytes[4..6].copy_from_slice(&province.city_tile.to_le_bytes());
    bytes[6..8].copy_from_slice(&province.last_turn_tick.to_le_bytes());
    bytes[8] = province.adjacent_region_count as u8;
    for (index, value) in province.adjacent_region_ids.iter().enumerate() {
        let offset = 0x0a + index * 2;
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (index, value) in province.adjacent_region_anchor_tiles.iter().enumerate() {
        let offset = 0x22 + index * 2;
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[0x3a] = province.linked_region_count as u8;
    bytes[0x3e..0x40].copy_from_slice(&province.secondary_neighbor_tile.to_le_bytes());
    bytes[0x40..0x42].copy_from_slice(&province.primary_neighbor_tile.to_le_bytes());
    for (index, value) in province.linked_tile_indices.iter().enumerate() {
        let offset = 0x42 + index * 2;
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    for (index, value) in province.resource_development_by_type.iter().enumerate() {
        let offset = 0x82 + index * 2;
        bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }
    bytes[0x9c..0xa0].copy_from_slice(&province.city_score.to_le_bytes());
    bytes[0xa0] = province.navy_order_reachable;
    bytes[0xa1] = province.explored_by_nation_mask;
    bytes[0xa2] = province.resource_presence_mask as u8;
    bytes[0xa3] = province.region_class as u8;
    writer.write_bytes(&bytes);
    writer.write_mfc_string(&province.name);
}

fn write_great_power(writer: &mut LegacyWriter, power: &LegacyGreatPowerState) {
    power.country.write(writer);
    power.prefix.write(writer);
    writer.write_u8(minister_presence_mask(
        &power.ministers,
        power.city.is_some(),
    ));
    write_great_power_ministers(writer, &power.ministers);
    if let Some(city) = &power.city {
        write_city(writer, city);
    }
    write_great_power_post_city(writer, &power.post_city);
}

fn minister_presence_mask(ministers: &LegacyGreatPowerMinisters, has_city: bool) -> u8 {
    let mut mask = 0;
    if ministers.foreign.is_some() {
        mask |= 1;
    }
    if ministers.interior.is_some() {
        mask |= 2;
    }
    if ministers.defense.is_some() {
        mask |= 4;
    }
    if has_city {
        mask |= 8;
    }
    mask
}

fn write_great_power_ministers(writer: &mut LegacyWriter, ministers: &LegacyGreatPowerMinisters) {
    if let Some(foreign) = &ministers.foreign {
        writer.write_le_i16(foreign.skill_index);
        write_le_short_array(writer, &foreign.scalar_fields);
        write_be_short_array(writer, &foreign.purchase_priority_by_resource);
        write_be_short_array(writer, &foreign.preferred_resource_slots);
        writer.write_u8(foreign.status_flag);
        writer.write_bytes(&foreign.trade_partner_enabled);
        write_be_short_array(writer, &foreign.development_grant_by_nation);
        if let Some(flag) = foreign.bill_order_flag {
            writer.write_u8(flag);
        }
    }
    if let Some(interior) = &ministers.interior {
        interior.write(writer);
    }
    if let Some(defense) = &ministers.defense {
        defense.write(writer);
    }
}

fn write_city(writer: &mut LegacyWriter, city: &LegacyCityState) {
    city.production.write(writer);
    write_city_tasks(writer, &city.tasks);
    write_city_transport_requests(writer, &city.transport_requests);
}

pub(super) fn write_city_tasks(writer: &mut LegacyWriter, tasks: &[LegacyCityTask]) {
    writer.write_le_u32(tasks.len() as u32);
    for task in tasks {
        writer.write_u8(if task.ship.is_some() { 2 } else { 1 });
        writer.write_le_i16(task.order_slot);
        writer.write_le_i16(task.remaining_attempts);
        writer.write_le_i16(task.requested_amount);
        writer.write_le_i16(task.already_queued);
        if let Some(ship) = &task.ship {
            writer.write_le_i16(ship.requested_ship_type);
            writer.write_le_i16(ship.waiting_for_order_advance);
        }
    }
}

pub(super) fn write_city_transport_requests(
    writer: &mut LegacyWriter,
    requests: &[LegacyCityTransportRequest],
) {
    writer.write_le_u16(4);
    writer.write_le_u32(requests.len() as u32);
    for request in requests {
        writer.write_le_i16(request.resource_type);
        writer.write_le_i16(request.requested_amount);
    }
}

fn write_great_power_post_city(writer: &mut LegacyWriter, post: &LegacyGreatPowerPostCity) {
    <Vec<_> as Field>::write(&post.towns, writer);
    <Vec<_> as Field>::write(&post.civilian_units, writer);
    writer.write_bytes(&post.candidate_nation_flags);
    writer.write_le_i32(post.diplomacy_budget_base);
    writer.write_i8(post.escalation_counter);
    writer.write_le_i32(post.pending_commitment_cost);
    writer.write_i8(post.pressure_counter);
    writer.write_le_i32(post.army_movement_budget);
    writer.write_u8(post.turn_finished_flag);
    writer.write_le_u32(0);
    writer.write_le_i32(post.special_resource_trade_balance);
    writer.write_le_i32(post.aid_allocation_total);
    writer.write_bytes(&post.colony_boycott_flags);
    writer.write_le_i32(post.military_expenses);
}

fn write_help(writer: &mut LegacyWriter, help: &HelpIndex) {
    help.records().write(writer);
    write_be_short_array(writer, &help.civilian_completion_counters);
    writer.write_le_i16(help.trade_advice_detail_level);
}

fn write_mfc_mission(
    writer: &mut LegacyWriter,
    mission: &LegacyMission,
    archive: &mut Vec<Option<&'static str>>,
) {
    const NEW_CLASS_TAG: u16 = 0xffff;
    const CLASS_TAG: u16 = 0x8000;
    // Every concrete mission uses IMPLEMENT_SERIAL(..., 1). MFC rejects
    // a different schema before it dispatches the mission's ReadFrom.
    const MISSION_SCHEMA: u16 = 1;
    let class = mission.payload.class_name();
    if let Some(index) = archive.iter().position(|&entry| entry == Some(class)) {
        writer.write_le_u16(CLASS_TAG | index as u16);
    } else {
        writer.write_le_u16(NEW_CLASS_TAG);
        writer.write_le_u16(MISSION_SCHEMA);
        writer.write_le_u16(class.len() as u16);
        writer.write_bytes(class.as_bytes());
        archive.push(Some(class));
    }
    archive.push(None);
    writer.write_le_i16(mission.source_nation);
    writer.write_u8(mission.state);
    writer.write_le_u32(mission.importance_bits);
    writer.write_u8(mission.flag);
    writer.write_le_i16(mission.path_marker);
    writer.write_u8(mission.marker);
    mission.payload.write(writer);
}

impl LegacyMissionPayload {
    fn class_name(&self) -> &'static str {
        match self {
            Self::DefendProvince(_) => "TDefendProvinceMission",
            Self::AttackProvince(_) => "TAttackProvinceMission",
            Self::Invade { .. } => "TInvadeMission",
            Self::ControlSeaZone(_) => "TControlSeaZoneMission",
            Self::Escort(_) => "TEscortMission",
            Self::ScatteredShips(_) => "TScatteredShipsMission",
            Self::Beachhead(_) => "TBeachheadMission",
            Self::BlockadePort { .. } => "TBlockadePortMission",
        }
    }

    fn write(&self, writer: &mut LegacyWriter) {
        match self {
            Self::DefendProvince(army) => write_army_mission(writer, army),
            Self::AttackProvince(attack) => write_attack_mission(writer, attack),
            Self::Invade { attack, beachhead } => {
                write_attack_mission(writer, attack);
                write_navy_mission(writer, beachhead);
            }
            Self::ControlSeaZone(navy)
            | Self::Escort(navy)
            | Self::ScatteredShips(navy)
            | Self::Beachhead(navy) => write_navy_mission(writer, navy),
            Self::BlockadePort { navy, port_zone } => {
                write_navy_mission(writer, navy);
                writer.write_le_i16(*port_zone);
            }
        }
    }
}

fn write_attack_mission(writer: &mut LegacyWriter, attack: &LegacyAttackMission) {
    write_army_mission(writer, &attack.army);
    writer.write_le_i16(attack.target_province);
    writer.write_le_i16(attack.amassing_province);
}

fn write_army_mission(writer: &mut LegacyWriter, army: &LegacyArmyMission) {
    writer.write_le_i16(army.present_location);
    for value in army.required_equipage_bits {
        writer.write_be_u32(value);
    }
    writer.write_le_i16(army.unit_ordinals.len() as i16);
    for ordinal in &army.unit_ordinals {
        writer.write_le_i16(*ordinal);
    }
}

pub(super) fn write_navy_mission(writer: &mut LegacyWriter, navy: &LegacyNavyMission) {
    writer.write_le_i16(navy.target_zone);
    writer.write_le_i16(navy.resolved_port_zone);
    for value in navy.required_equipage_bits {
        writer.write_be_u32(value);
    }
    for ordinal in &navy.ship_ordinals {
        writer.write_le_i16(*ordinal);
    }
    writer.write_le_i16(-1);
    writer.write_le_i32(navy.state);
}

fn write_le_short_array<const N: usize>(writer: &mut LegacyWriter, values: &[i16; N]) {
    for value in values {
        writer.write_le_i16(*value);
    }
}

fn write_be_short_array<const N: usize>(writer: &mut LegacyWriter, values: &[i16; N]) {
    for value in values {
        writer.write_be_i16(*value);
    }
}
