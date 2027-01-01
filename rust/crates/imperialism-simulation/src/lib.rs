//! The rules of the game: systems and the turn schedule, player commands, the AI and map
//! generation. They work on the state that `imperialism-model` defines.

#![forbid(unsafe_code)]

mod access;
mod advisory_missions;
mod ai;
mod ai_civilian;
mod army;
mod army_orders;
mod battle_report;
mod city;
mod city_economy;
mod city_site;
mod city_tasks;
mod city_transport_phase;
mod civilian_phase;
mod civilian_work;
mod civilians;
mod combat_moves;
mod create_random_game;
mod deal_book;
/// Retail-substep entry points and map-generation traces for C++ integration
/// tests. Gameplay must not enable the `oracle` feature or call these APIs;
/// use whole-phase operations such as `do_military` and `auto_resolve_land_battle`.
#[cfg(feature = "oracle")]
pub mod differential;
mod difficulty;
mod diplomacy;
mod diplomacy_phase;
pub use diplomacy_phase::{StatusMetric, diplomacy_phase_result, do_diplomacy};
mod game;
mod game_score;
mod map_geometry;
mod mapped_flavor_text;
mod military;
mod military_cleanup;
mod military_phase;
mod military_reports;
mod missions;
mod nations;
mod navy;
mod navy_orders;
mod news;
mod ocean;
mod order_cycle;
mod pending;
mod player;
mod provinces;
mod random_map;
mod random_map_terrain;
mod random_map_water_merge;
mod recruitment;
mod rng;
mod scenario;
mod simulation;
mod strategic_map;
mod strategic_orders;
mod tactical_battle;
mod technology;
mod territory;
#[cfg(test)]
pub(crate) mod test_support;
mod trade;
mod trade_phase;
mod transport;
mod turn_advice;
mod turn_flow;
mod turn_schedule;
mod turn_tail;
mod units;

pub use access::{Access, WorldAccess};
pub use army::{
    AdjustAvailability, Armies, ArmyAvailabilityChange, ArmyOrders, DismissMarked, FightingUnit,
    FightingUnits, RenameUnit, StandingOrders, StationedUnits, ToggleReady, UpgradeUnit,
};
pub use army_orders::{
    ArmyIdleOrderMode, ArmyMapCursorState, ArmyOrderIssue, ArmyToolbarCounts,
    apply_army_province_selection, army_map_cursor_state, army_toolbar_counts,
    find_next_selectable_army_province, issue_army_hostile_order, issue_army_redeploy,
    set_idle_unit_orders_on_province,
};
pub use battle_report::{
    BATTLE_REPORT_ARMY_IDENTITY, capture_battle_report_captions, has_battles_involving,
};
pub use city::{
    CIVILIAN_RESOURCE_SPECIALTIES, CityOrderId, FacilityExpansion, POWER_PLANT_UPGRADE_COST,
    ShipCapabilities, resource_development_yield, ship_capabilities, ship_order_costs,
};
pub use city_site::{
    CapitalSiteReport, CitySiteError, capital_site_report,
    is_valid_secondary_nation_home_tile_candidate, place_city, requires_capital_site_selection,
    supports_city_site_terrain, validate_capital_site_selection,
};
pub use civilian_work::{
    CivilianIdleOrderMode, CivilianOrderRejection, CivilianTileAction, EngineerConstructionChoice,
    EngineerConstructionOption, RailOrderRejection, activate_civilian_selection,
    advance_civilian_work, can_afford_developer_tile_purchase, civilian_tile_action,
    developer_tile_purchase_cost, do_civilians, engineer_construction_options,
    engineer_construction_previews, is_civilian_target_eligible, order_rail_construction,
    queue_engineer_construction, rail_construction_destinations, selectable_civilian_on_tile,
};
pub use civilians::{
    CivilianPlaces, CivilianWork, civilians_of, front_civilian, front_civilian_of, tile_of,
};
pub use combat_moves::{do_combat_moves, enter_land_battle, pending_land_battle};
pub use create_random_game::{
    capital_selection_view_origin, create_random_game, create_scenario_game,
};
pub use deal_book::{
    DealBookAidLine, DealBookBidRow, DealBookCategory, DealBookCategoryRow, DealBookDealLine,
    DealBookHistory, DealBookHistoryGroup, DealBookHistoryRow, DealBookOfferRow, DealBookPages,
    DealBookTotals, deal_book_category, deal_book_history, deal_book_tab_commodity,
    deal_book_tab_count, deal_book_tab_index,
};
pub use difficulty::DifficultyTable;
pub use diplomacy::{
    DiplomacyOfferPrompt, DiplomacyPhaseResult, PlayerDiplomacyRefusal, apply_player_trade_policy,
    diplomacy_exports, diplomacy_industry_band, diplomacy_military_power_band, diplomacy_standing,
    favorite_trade_partner, overlay_anchor_for_nation, player_diplomacy_map_action_is_valid,
    remember_overlay_anchors, representative_tile_for_nation, toggle_player_colony_boycott,
    toggle_player_diplomacy_grant, toggle_player_diplomacy_policy,
};
pub use game::OrderRefused;
pub use game_score::generate_game_score;
pub use military::Landings;
pub use military::{capitol_province, pay_for_military};
pub use military_reports::{
    ArmyReportModel, ArmyRosterModel, ArmyRosterRow, EnemyFleetReport, EnemyFleetSource,
    FleetAuthority, FleetReportKind, FleetReportModel, FriendlyFleetReport, GarrisonModel,
    GarrisonRow, GarrisonUpgrade, NavyRosterKind, NavyRosterRow, army_report_model,
    army_roster_model, fleet_report_model, garrison_dismissals, garrison_model, navy_roster_rows,
};
pub(crate) use nations::remove_major;
pub use nations::{NationAccess, towns_of};
pub(crate) use navy::FightingShip;
pub use navy::{
    FightingShips, LooseShips, RenameShip, SeaPatrols, SelectToolbarClass, SetAggression,
    ToggleShip,
};
pub use navy_orders::NavyBattleProgress;
pub(crate) use navy_orders::NavyRosterTarget;
pub use navy_orders::{NavyFocus, NavyMapAction, NavyOrder, NavyToolbarCounts};
pub use news::{can_reopen_newspaper, construct_newspaper_pages};
pub use order_cycle::{
    StrategicCycle, StrategicSelection, enter_terrain_map, first_idle_civilian,
    first_idle_civilian_tile,
};
pub use pending::mark_all_pending_status_flags_handled;
pub use player::{
    AdjustCityOrder, CloseTradeBoard, DiplomacyOrdered, DiplomacyRequest, EditTradeOrder,
    ExpandFacility, OpenTradeBoard, OpenTransportBoard, OrderDiplomacy, ResearchRefused,
    SetCityOrder, StepTransport, ToggleResearch, TransportStepped, UpgradePowerPlant, VisitScreen,
};
pub use provinces::ProvinceOwners;
pub use random_map::{
    COARSE_MAP_CELL_COUNT, COARSE_MAP_HEIGHT, COARSE_MAP_WIDTH, EXPANDED_MAP_HEIGHT,
    EXPANDED_MAP_WIDTH, RANDOM_MAP_CLASS_COUNT,
};
pub use random_map_terrain::{
    GeneratedMap, GeneratedProvince, GeneratedTerrainTile, RandomMapTuning, RandomSetupPreview,
    RandomSetupPreviewError, generate_random_map, generate_random_setup_preview,
    generate_random_setup_preview_with_clock_seed,
};
pub use simulation::{SimulationPlugin, StartGame};

pub use city::buildings::{
    can_afford_power_plant_upgrade, facility_expansion, order_power_plant_upgrade,
    set_facility_expansion, set_power_plant_upgrade,
};
pub use city::production::api::{
    adjust_city_order, city_order_limit, city_order_quantity, set_city_order_quantity,
};
pub use city_transport_phase::{
    advance_owned_region_development_counters_and_handle_events, do_city_and_transport,
};
pub use civilian_phase::{can_build_port_at_tile, rebuild_nation_resource_yields};
pub use diplomacy_phase::council::status::status_chart;
pub use diplomacy_phase::council::{
    council_vote_counts, newspaper_commodity_power, newspaper_military_power,
};
pub use mapped_flavor_text::generate_ethnic_name;
pub use military_cleanup::do_military_cleanup;
pub use military_phase::{do_military, nation_is_eligible_for_optional_phase};
pub use navy_orders::execution::pending_naval_battle;
pub use navy_orders::map_action::{FocusedFleet, navy_map_action};
pub use navy_orders::naval_battle::{
    apply_navy_action, ensure_navy_battle, navy_battle, set_navy_targeting, synchronize_navy_battle,
};
pub use navy_orders::player::{
    cancel_task_force, demand_task_force_for_zone, navy_toolbar_class_ship_type,
    navy_toolbar_counts, next_navy_order_zone, submit_navy_order, zone_for_sea_tile,
};
pub use recruitment::{
    finalize_home_city_setup, grant_opening_civilians_for_nation, produce_civilian_recruits,
    produce_military_recruits,
};
pub use rng::hash_retail_scenario_tag;
pub use strategic_map::{
    StrategicMapAction, StrategicMapClick, StrategicMapOutcome, strategic_map_action,
};
pub use strategic_orders::{
    click_strategic_map, disband_civilian, finish_army, finish_civilian, finish_fleet,
    free_player_ships, order_developer_purchase, order_engineer_construction, recall_civilian,
    recall_fleet, select_army, select_civilian_on_tile, select_roster_ship, wake_armies,
    wake_civilians,
};
pub use tactical_battle::{
    ArmyBattleControl, apply_army_control, army_action_at, army_battle, auto_resolve_land_battle,
    cycle_selected_army_target, ensure_army_battle, selected_army_unit,
    selected_army_unit_reachable_hexes, synchronize_army_battle,
};
pub use technology::{
    TechnologyResearchRejection, UpgradableUnits, acknowledge_technology_unlock,
    activate_slot_and_update_ui, check_technology_advances, toggle_technology_research,
};
pub use territory::{
    are_nations_border_linked, change_province_owner, do_nation_territories_share_region_class,
    set_country_status,
};
pub use trade::{
    PlayerTradeOrder, TradeOrderEdit, TradeRowStatus, add_aid_allocation, can_add_trade_bid,
    commit_purchased_items, decrement_trade_policy_score, edit_trade_order,
    increase_merchant_marine, open_trade_board, player_trade_order, purchase_item,
    recalculate_trade_prices, recall_trade_bids, refresh_merchant_capacity, remember_trade_bids,
    reset_diplomacy_commitments, set_diplomacy_grant, set_player_trade_order, set_trade_policy,
    trade_capacity, trade_row_status,
};
pub use trade_phase::advice::{trade_advice, trade_shortage};
pub use trade_phase::prepare::{prepare_capital_trade_bids, reset_player_trade_phase};
pub use trade_phase::{
    TradeAdvice, TradeProgress, begin_trade_phase, pending_trade_offer, pending_trade_offer_cursor,
    reply_to_trade_offer,
};
pub use transport::{
    TransportRowStatus, add_created_items, allocate_transport_needs, direct_transport,
    increase_rolling_stock, settle_transported_items, step_transport_allocation,
    transport_row_status,
};
pub use turn_advice::{
    city_advice, newspaper_advice, newspaper_messages_due, pending_land_sales,
    visit_management_screen,
};
pub use turn_flow::{
    CinematicKind, CouncilDecision, InvalidTurnAnswer, TurnAnswer, TurnOptions, advance_turn,
    answer, begin_campaign, council_stage, current_debt_notice, current_technology_report,
    current_town_naming, opening_cinematic_movie, reset_turn_flags,
};
pub use turn_schedule::{AdvanceTurn, TurnSet};
pub use turn_tail::{
    EliminationOutcome, QuarterGateResult, advance_season_phase, diplomacy_offer_gate,
    do_elimination_phase, do_great_power_pressure_phase, quarter_gate, return_to_map,
    show_turn_alerts, update_great_power_pressure,
};
pub use units::{
    StrategicCombatClass, StrategicCombatClassTable, deserialize_army_category_table,
    deserialize_army_unit_category,
};
