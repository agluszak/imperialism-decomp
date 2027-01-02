use super::layout::*;
use super::*;
use crate::legacy_stream::{LegacyStream, LegacyWriter};
use imperialism_model::*;

// The declaration order is the retail stream order. Scalars default to little
// endian, strings to MFC CString and vectors to a 32-bit count. Use an explicit
// encoding for exceptions. Arrays apply the field encoding to every element.
macro_rules! records {
    ($(
        $(#[$attr:meta])*
        struct $name:ident {
            $($(#[$doc:meta])* $field:ident: $ty:ty $(=> $encoding:ty)?,)*
        }
    )+) => {$(
        $(#[$attr])*
        pub(crate) struct $name {
            $($(#[$doc])* pub $field: $ty,)*
        }

        impl Field for $name {
            fn read(stream: &mut LegacyStream<'_>) -> Self {
                Self {
                    $($field: <$ty as Field $(<$encoding>)?>::read(stream),)*
                }
            }

            fn write(&self, writer: &mut LegacyWriter) {
                $(<$ty as Field $(<$encoding>)?>::write(&self.$field, writer);)*
            }

            fn min_bytes(version: u32) -> usize {
                0 $(+ <$ty as Field $(<$encoding>)?>::min_bytes(version))*
            }
        }
    )+};
}

pub(crate) struct LegacySaveHeader {
    pub saved_session_slot: i32,
    pub save_label: String,
    pub preview: SavePreview,
}

/// The satellite map and summary in a retail header. These fields are
/// independent of simulation state and are used only by the slot browser.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SavePreview {
    pub(super) owners: Vec<u8>,
    pub economic_year_offset: i16,
    pub(super) difficulty: u8,
    pub(super) active_nation: u8,
    pub(super) active_nation_name: String,
}

impl SavePreview {
    pub fn owner_at(&self, tile: TileId) -> Option<TileOwnerTag> {
        let tag = self.owners[usize::from(tile.get())];
        (tag != u8::MAX).then(|| TileOwnerTag::new(tag))
    }

    pub fn active_nation(&self) -> Option<NationId> {
        NationId::try_new(self.active_nation)
    }

    pub fn difficulty(&self) -> Option<Difficulty> {
        Difficulty::try_from(self.difficulty).ok()
    }
}

pub(crate) struct LegacyGameSetup {
    pub multiplayer_game_active: u8,
    pub nation_control_modes: [i16; 7],
    pub city_minister_policy_ids: [i16; 7],
    pub foreign_minister_policy_ids: [i16; 7],
    pub defense_minister_policy_ids: [i16; 7],
    pub reload_political_map_state: u8,
    /// Retail stores zero for no scenario and otherwise a one-based scenario index.
    pub scenario_map_index_plus_one: i16,
}

pub(crate) struct LegacySimulationPrefix {
    pub language_code: u32,
    pub economic_turn: i16,
    pub active_nation: i16,
    pub turn_state_code: i16,
    pub mode: i16,
    pub previous_turn_state_code: i16,
    pub previous_mode: i16,
    pub nation_count: i32,
    pub minor_nation_count: i32,
    pub turn_flow_status_flags: u32,
    pub difficulty: u8,
    pub game_setup: LegacyGameSetup,
    pub persistent_unit_id_counter: i32,
    pub nation_availability: [u8; NATION_COUNT],
    pub saved_multiplayer_role: i32,
    pub preference_slot_10: Option<i16>,
    pub selected_asset_set: i16,
    pub diplomacy_year_term_raw: i16,
    pub phase_state_by_decade: [u8; 12],
    pub nation_names: Vec<String>,
}

records! {
    struct LegacyDiplomacyState {
        relation_standing_scores: [i16; NATION_COUNT * NATION_COUNT] => BigEndian,
        relation_propagation_matrix: [i16; NATION_COUNT * NATION_COUNT] => BigEndian,
        relation_turn_stamp_matrix: [i16; NATION_COUNT * NATION_COUNT] => BigEndianSince<0x2f, -1>,
        relation_code_matrix: [i16; super::PROVINCE_COUNT] => BigEndian,
        pending_policy_code_matrix: [i8; super::PROVINCE_COUNT],
        last_diplomatic_effort_turn: i16,
        relation_side_effect_matrix: [i16; NATION_COUNT * NATION_COUNT] => BigEndian,
        congress_leadership: [i16; 2] => BigEndian,
        congress_support: [i16; 3] => BigEndian,
        special_relation_source_slots: [i16; MINOR_NATION_COUNT] => BigEndian,
        special_relation_target_slots: [i16; MINOR_NATION_COUNT] => BigEndian,
    }
}

pub(crate) struct LegacyTechnologyState {
    pub priority_slots: [i16; Technology::LENGTH],
    pub initial_capability_value_by_nation_and_resource:
        [[i16; RESOURCE_KIND_COUNT]; MAJOR_NATION_COUNT],
    pub tech_selector: i16,
    pub active_zone_index: i16,
    pub per_technology_unlock_flags: [u8; Technology::LENGTH],
    pub resource_type_enabled: [u8; 14],
    pub init_flags_1ab: [u8; 30],
    pub init_flags_1c9: [u8; 9],
    pub active_prerequisite_pair: [i16; 2],
    pub nation_capability_slots: [[i16; 10]; MAJOR_NATION_COUNT],
    pub research_status_by_nation: [[u8; Technology::LENGTH]; MAJOR_NATION_COUNT],
    pub selected_resource_type_by_nation: [[u8; 14]; MAJOR_NATION_COUNT],
    pub ability_active_by_nation: [[u8; 30]; MAJOR_NATION_COUNT],
    pub university_recruitment_availability: [[u8; 9]; MAJOR_NATION_COUNT],
    pub completion_year_offsets: [[i16; Technology::LENGTH]; MAJOR_NATION_COUNT],
    pub capability_value_by_nation_and_resource: [[i16; RESOURCE_KIND_COUNT]; MAJOR_NATION_COUNT],
    pub marker: i16,
}

records! {
    struct LegacyZone {
        display_name: String,
        status_code: i16,
        tile_or_terrain_id: i32,
        seed_nation_id: i16,
        active_tile_index: i16,
        context_ordinal: i16,
    }

    struct LegacyPortZone {
        zone: LegacyZone,
        port_tile_index: i16,
    }

    struct LegacyOceanState {
        zones: Vec<LegacyZone> => ShortList,
        port_zones: Vec<LegacyPortZone> => ShortList,
        route_segments: Vec<[i32; 4]> => ShortList,
    }
}

records! {
    struct LegacyShip {
        ship_type: i16,
        aggression: i32,
        nation: i16,
        name: String,
        strength: i16,
        selection: i32,
        experience: i16,
        zone_ordinal: i16,
    }

    struct LegacyAdmiral {
        nation: i16,
        name: String,
        experience: i16,
        ship_index: i16,
    }

    struct LegacyTaskForce {
        aggression: i32,
        order: i32,
        target_ordinal: i16,
        location_ordinal: i16,
        nation: i16,
        defeated: u8,
        ingot_tile: i16,
        ships: Vec<[i16; 2]> => ShortList,
    }

    struct LegacyNavyState {
        /// Head-first runtime order, matching canonical snapshot IDs.
        ships: Vec<LegacyShip> => HeadFirstShips,
        admirals: Vec<LegacyAdmiral> => ShortList,
        task_forces: Vec<LegacyTaskForce> => ShortList,
    }
}

records! {
    struct LegacyMilitaryUnit {
        unit_type: i16,
        stationed_province: i16,
        order_target: i16,
        owner_nation: i16,
        roster_id: i16,
        registered: u8,
        order: i32,
        persistent_id: i32 => Since<0x2e>,
        name: String,
        order_target_tiles: [i16; 3] => BigEndian,
        order_target_mirrors: [i16; 3] => BigEndian,
        strength: i16,
        era: i16,
        experience: i16,
        battle_flags: i16,
    }

    struct LegacyCountryBase {
        identity: String,
        alternate_identity: String,
        nation_slot: i16,
        encoded_country_status: i16,
        unit_name_ordinal_by_type: MilitaryUnitTable<i16> => BigEndian,
        unit_name_counter: i16,
        treasury: i32,
        home_tile: i32,
        overlay_anchor_tile: i32,
        need_level_by_nation: [i16; NATION_COUNT] => BigEndian,
        military_units: Vec<LegacyMilitaryUnit>,
        owned_regions: Vec<i32>,
    }

    struct LegacyGreatPowerPrefix {
        diplomacy_eligible: u8,
        capacities: [i16; 4],
        grant_total_cost: i32 => GrantCost,
        unfilled_trade_offer_count: i16,
        diplomacy_policy_by_nation: [i16; NATION_COUNT] => BigEndian,
        diplomacy_grant_by_nation: [i16; NATION_COUNT] => BigEndian,
        need_current_by_type: ResourceTable<i16> => BigEndian,
        need_target_by_type: ResourceTable<i16> => BigEndian,
        relation_delta_current: ResourceTable<i16> => BigEndian,
        purchased_items_by_resource: ResourceTable<i16> => BigEndian,
        item_potentials: ResourceTable<i16> => BigEndian,
        unfilled_trade_turns_by_resource: ResourceTable<i16> => BigEndian,
        transported_items_by_resource: ResourceTable<i16> => BigEndian,
        remembered_trade_offers_by_resource: ResourceTable<i16> => BigEndian,
        budget_pool_base: i32,
        budget_pool_delta: i32,
        aid_allocation_by_minor_nation: [ResourceTable<i32>; MINOR_NATION_COUNT] => BigEndian,
        pending_action_status: [i8; PENDING_ACTION_COUNT],
        pending_action_payload_by_action: [i16; PENDING_ACTION_COUNT] => BigEndian,
        turn_event_queue: LegacyFixedRecordList,
        proposal_queue: LegacyFixedRecordList,
        diplomacy_tracked_slots: [LegacyFixedRecordList; TRADE_CATEGORY_COUNT],
    }
}

#[derive(Default)]
pub(crate) struct LegacyFixedRecordList {
    pub record_size: u16,
    pub records: Vec<Vec<u8>>,
}

records! {
    struct LegacyPopulationState {
        count: i16,
        strength: i16,
        extra: i16,
        phase_value: i16,
        // TPopulationMgr saves this block raw, unlike TCity's swapped arrays.
        predicted_need_by_resource: ResourceTable<i16>,
        count_float_bits: u32,
        baseline_labor: [i16; 3],
        production_labor: [i16; 3],
        pending_labor_delta: [i16; 3],
    }
}

pub(crate) struct LegacyCityTask {
    pub order_slot: i16,
    pub remaining_attempts: i16,
    pub requested_amount: i16,
    pub already_queued: i16,
    pub ship: Option<LegacyShipConstruction>,
}

pub(crate) struct LegacyShipConstruction {
    pub requested_ship_type: i16,
    pub waiting_for_order_advance: i16,
}

pub(crate) struct LegacyCityTransportRequest {
    pub resource_type: i16,
    pub requested_amount: i16,
}

pub(crate) struct LegacyCityState {
    pub production: LegacyCityProduction,
    pub tasks: Vec<LegacyCityTask>,
    pub transport_requests: Vec<LegacyCityTransportRequest>,
}

records! {
    struct LegacyCityProduction {
        power_plant_upgrade_queued: u8,
        low_production: u8,
        low_stock: u8,
        production_flags: [u8; CITY_PRODUCTION_SLOT_COUNT],
        food_substitution_count: i16,
        starvation_population_loss: i16,
        serialized_state: i16,
        phase_counter: i16,
        power_available: i16,
        military_recruit_count_by_kind: MilitaryUnitTable<i16> => BigEndian,
        civilian_recruit_count_by_kind: CivilianUnitTable<i16> => BigEndian,
        order_count_by_type: ShipTypeTable<i16> => BigEndian,
        stockpile: ResourceTable<i16> => BigEndian,
        production_orders: ProductionTable<i16> => BigEndian,
        production_accum: ProductionTable<i16> => BigEndian,
        unmet_resource_retries: ResourceTable<i16> => BigEndian,
        reserved_by_type: ResourceTable<i16> => BigEndian,
        production_current: [i16; CITY_PRODUCTION_SLOT_COUNT] => BigEndian,
        production_progress: [i16; CITY_PRODUCTION_SLOT_COUNT] => BigEndian,
        consumed_production_input_by_type: ResourceTable<i16> => BigEndian,
        rolling_item_production_score: i32 => Since<0x28>,
        population: LegacyPopulationState,
        orders: LegacyCityOrders,
    }

    struct LegacyProductionOrder {
        // TProductionOrder::WriteTo writes the resource ID twice. ReadFrom
        // overwrites this first copy with the one after the constraint.
        initial_resource_type_index: i16,
        quantity: i16,
        limiting_constraint: i16,
        resource_type_index: i16,
        tracking_slots: ResourceTable<i16>,
        accumulated_value: i32,
    }

    struct LegacyItemOrder {
        order: LegacyProductionOrder,
        requested_quantity: i16,
        primary_input_resource_id: i16,
        secondary_input_resource_id: i16,
        production_slot: i16,
    }

    struct LegacyUnitOrder {
        order: LegacyProductionOrder,
        primary_input_resource_id: i16,
        secondary_input_resource_id: i16,
        primary_input_per_unit: i16,
        secondary_input_per_unit: i16,
        cash_cost_per_unit: i16,
        workforce_mode: i16,
        specialist_mode: u8,
    }

    struct LegacyPowerPlantOrder {
        order: LegacyProductionOrder,
        desired_quantity: i16,
    }

    /// ICity constructs 47 concrete orders in this pointer-list order.
    struct LegacyCityOrders {
        food_processing: LegacyProductionOrder,
        items: ItemOrderTable<LegacyItemOrder>,
        training: TrainingOrderTable<LegacyProductionOrder>,
        military_recruitment: MilitaryRecruitOrderTable<LegacyUnitOrder>,
        civilian_recruitment: CivilianUnitTable<LegacyUnitOrder>,
        ships: ShipOrderTable<LegacyProductionOrder>,
        transport_capacity: LegacyItemOrder,
        power_plant: LegacyPowerPlantOrder,
        expansions: ExpansionOrderTable<LegacyItemOrder>,
        population_growth: LegacyProductionOrder,
    }
}

pub(crate) struct LegacyForeignMinisterState {
    pub skill_index: i16,
    pub scalar_fields: [i16; 7],
    pub purchase_priority_by_resource: [i16; 17],
    pub preferred_resource_slots: [i16; 4],
    pub status_flag: u8,
    pub trade_partner_enabled: [u8; 7],
    pub development_grant_by_nation: [i16; NATION_COUNT],
    pub bill_order_flag: Option<u8>,
}

records! {
    #[derive(Default)]
    struct LegacyInteriorMinisterState {
        skill_index: i16,
        scalar_prefix: [i16; 4],
        trailing_table: [i16; 7] => BigEndian,
        opaque_order_scalar_0: i16,
        pending_ship: i16,
        opaque_order_scalar_2: i16,
        pending_recruitment: i16,
        opaque_order_scalars_4_5: [i16; 2],
        railhead_target: i16,
        opaque_order_scalar_7: i16,
        resource_order_metrics: ResourceTable<i16> => BigEndian,
        training: TrainingOrderTable<i16> => BigEndian,
        military_recruitment: MilitaryRecruitOrderTable<i16> => BigEndian,
        opaque_order_metric_33: i16 => BigEndian,
        civilian_recruitment: CivilianUnitTable<i16> => BigEndian,
        ships: ShipOrderTable<i16> => BigEndian,
        transport_capacity: i16 => BigEndian,
        opaque_order_metric_52: i16 => BigEndian,
        expansions: ExpansionOrderTable<i16> => BigEndian,
        population_growth: i16 => BigEndian,
        deferred_labor_shortfall: i16,
        production_deficit_by_slot: ProductionTable<i16> => BigEndian,
        railhead_priority_by_resource: ResourceTable<i16> => BigEndian,
        exterior_need_by_resource: ResourceTable<i16> => BigEndian,
        historical_need_by_resource: ResourceTable<i16> => BigEndian,
        temporarily_reserved_ship_arms: i16,
        opaque_list_0: Vec<i32>,
        opaque_list_1: Vec<i32>,
        pending_development_actions: Vec<i32>,
        civilian_order_demand_by_resource: ResourceTable<i16> => BigEndian,
    }

    struct LegacyDefenseMinisterState {
        skill_index: i16,
        scalar_fields: [i16; 2],
        recruit_order_count_by_type: [i16; 30] => BigEndian,
        order_weight_by_type: [i16; 30] => BigEndian,
        thresholds: [i16; 4],
    }
}

#[derive(Default)]
pub(crate) struct LegacyGreatPowerMinisters {
    pub foreign: Option<LegacyForeignMinisterState>,
    pub interior: Option<LegacyInteriorMinisterState>,
    pub defense: Option<LegacyDefenseMinisterState>,
}

records! {
    struct LegacyTown {
        name: String => TownName,
        tile_index: i16,
        opaque_fields: [i16; 2],
        created_turn: i16,
        owner_nation: i16,
        resource_yield_by_type: ResourceTable<i16> => BigEndian,
        transport_linked: u8,
        enabled: u8,
        has_adjacent_city: u8,
        active: u8,
    }

    struct LegacyCivilianUnit {
        unit_type: i16,
        tile_index: i16,
        order_target: i16,
        owner_nation: i16,
        roster_id: i16,
        registered: u8,
        order: i32,
        persistent_id: i32 => Since<0x2e>,
        remaining_turns: i16,
    }
}

pub(crate) struct LegacyGreatPowerPostCity {
    pub towns: Vec<LegacyTown>,
    pub civilian_units: Vec<LegacyCivilianUnit>,
    pub candidate_nation_flags: [u8; NATION_COUNT],
    pub diplomacy_budget_base: i32,
    pub escalation_counter: i8,
    pub pending_commitment_cost: i32,
    pub pressure_counter: i8,
    pub army_movement_budget: i32,
    pub turn_finished_flag: u8,
    pub special_resource_trade_balance: i32,
    pub aid_allocation_total: i32,
    pub colony_boycott_flags: [u8; NATION_COUNT],
    pub military_expenses: i32,
}

records! {
    struct LegacyAutoGreatPowerPrefix {
        action_metric_by_quarter: ProcessedTradeCommodityTable<i16> => BigEndian,
        map_node_state_flags: [u8; 0x180],
        port_zone_state_flags: [u8; 0x70],
    }
}

pub(crate) struct LegacyGreatPowerState {
    pub country: LegacyCountryBase,
    pub prefix: LegacyGreatPowerPrefix,
    pub ministers: LegacyGreatPowerMinisters,
    pub city: Option<LegacyCityState>,
    pub post_city: LegacyGreatPowerPostCity,
}

pub(crate) struct LegacyAutoGreatPowerState {
    pub great_power: LegacyGreatPowerState,
    pub auto_prefix: LegacyAutoGreatPowerPrefix,
    pub missions: Vec<LegacyMission>,
}

records! {
    struct LegacyMinorState {
        country: LegacyCountryBase,
        need_current_by_type: ResourceTable<i16> => BigEndian,
        trade_offers_by_resource: ResourceTable<i16> => BigEndian,
        grant_amounts_by_resource: ResourceTable<i16> => BigEndian,
        diplomacy_thresholds: [i16; 7],
        diplomacy_policy_fields: [i16; 4],
        diplomacy_save_fields: [i16; 4] => BigEndian,
        diplomacy_save_extension: ResourceTable<i16> => BigEndianSince<0x3a, 0>,
    }
}

pub(crate) enum LegacyMajorNationState {
    Auto(Box<LegacyAutoGreatPowerState>),
    Other(Box<LegacyGreatPowerState>),
}

impl LegacyMajorNationState {
    pub(super) const fn great_power(&self) -> &LegacyGreatPowerState {
        match self {
            Self::Auto(nation) => &nation.great_power,
            Self::Other(nation) => nation,
        }
    }
}

pub(crate) struct LegacyArmyMission {
    pub present_location: i16,
    pub required_equipage_bits: [u32; 5],
    /// One-based ordinals in the owning nation's military-unit list.
    pub unit_ordinals: Vec<i16>,
}

pub(crate) struct LegacyNavyMission {
    pub target_zone: i16,
    pub resolved_port_zone: i16,
    pub required_equipage_bits: [u32; 4],
    /// Zero-based ordinals in the global ship list.
    pub ship_ordinals: Vec<i16>,
    pub state: i32,
}

impl Default for LegacyNavyMission {
    fn default() -> Self {
        Self {
            target_zone: -1,
            resolved_port_zone: -1,
            required_equipage_bits: [0; 4],
            ship_ordinals: Vec::new(),
            state: 0,
        }
    }
}

pub(crate) struct LegacyMission {
    pub source_nation: i16,
    pub state: u8,
    pub importance_bits: u32,
    pub flag: u8,
    pub path_marker: i16,
    pub marker: u8,
    pub payload: LegacyMissionPayload,
}

pub(crate) struct LegacyAttackMission {
    pub army: LegacyArmyMission,
    pub target_province: i16,
    pub amassing_province: i16,
}

pub(crate) enum LegacyMissionPayload {
    DefendProvince(LegacyArmyMission),
    AttackProvince(LegacyAttackMission),
    Invade {
        attack: LegacyAttackMission,
        beachhead: LegacyNavyMission,
    },
    ControlSeaZone(LegacyNavyMission),
    Escort(LegacyNavyMission),
    ScatteredShips(LegacyNavyMission),
    Beachhead(LegacyNavyMission),
    BlockadePort {
        navy: LegacyNavyMission,
        port_zone: i16,
    },
}

pub(crate) struct LegacyTerrainTile {
    pub terrain_kind: i8,
    pub sprite_variant: u8,
    pub river_sprite: u8,
    pub owner_nation: i8,
    pub former_owner_nation: i8,
    pub secondary_owner_nation: i8,
    pub owner_border_mask: u8,
    pub city_border_mask: u8,
    pub water_adjacency_mask: u8,
    pub region: i8,
    pub adjacency_bits: u8,
    pub adjacency_mask_a: u8,
    pub adjacency_mask_b: u8,
    pub city_record_index: i16,
    pub development_classes: i8,
    pub pending_development_visibility: u8,
    pub recruit_search_visited: u8,
    pub per_tile_visited: i8,
    pub marker_slot_index: i8,
    pub edge_resources: [i8; 2],
    pub gate: i8,
    pub rail_flags: u8,
    pub action_state: i8,
    pub tile_action_ordinal: i16,
    pub active_flags: u16,
}
pub(crate) struct LegacyProvince {
    pub owner_nation: i8,
    pub former_owner_nation: i8,
    pub development_stage: i8,
    pub fort_level: i8,
    pub city_tile: i16,
    pub last_turn_tick: i16,
    pub adjacent_region_count: i8,
    pub adjacent_region_ids: [i16; 12],
    pub adjacent_region_anchor_tiles: [i16; 12],
    pub linked_region_count: i8,
    pub secondary_neighbor_tile: i16,
    pub primary_neighbor_tile: i16,
    pub linked_tile_indices: [i16; 32],
    pub resource_development_by_type: [i16; 10],
    pub city_score: i32,
    pub navy_order_reachable: u8,
    pub explored_by_nation_mask: u8,
    pub resource_presence_mask: i8,
    pub region_class: i8,
    pub name: String,
}

pub(crate) struct LegacyMapState {
    pub view_origin_tile: i16,
    pub map_data_ready: u8,
    pub recruit_search_active: u8,
    pub city_score_total: i32,
    pub scenario_tag: String,
    /// The original field is inverted: zero enables horizontal wrapping.
    pub no_horizontal_wrap: u8,
    pub tiles: Vec<LegacyTerrainTile>,
    pub provinces: Vec<LegacyProvince>,
    pub pending_river_mouth_tile: i16,
}

records! {
    struct LegacyBattleReportChild {
        resource_type: i16,
        stock_or_required: i16,
        name: String => ReportText<0x20>,
        strength_bucket: i16,
        detail_identity: u32,
    }

    struct LegacyBattleReportSide {
        nation: u8,
        name: String => ReportText<0x20>,
        overlay: String => ReportText<0xff>,
        children: Vec<LegacyBattleReportChild> => ShortList,
    }

    struct LegacyBattleReport {
        participant_index: u8,
        displayed_participant: u8,
        kind: i32,
        node_id: i16,
        sides: [LegacyBattleReportSide; 2],
    }
}
