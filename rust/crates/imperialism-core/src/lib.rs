#![forbid(unsafe_code)]

mod advisory_missions;
mod ai;
mod ai_civilian;
mod army_orders;
mod battle_report;
mod city;
mod city_economy;
mod city_industry;
mod city_site;
mod city_tasks;
mod city_transport_phase;
mod civilian_phase;
mod civilian_work;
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
pub use diplomacy_phase::StatusMetric;
mod game;
mod game_score;
mod ids;
mod map;
mod map_geometry;
mod mapped_flavor_text;
mod market;
mod military;
mod military_cleanup;
mod military_phase;
mod military_reports;
mod nation_economy;
mod nations;
mod navy;
mod navy_orders;
mod news;
mod ocean;
mod order_cycle;
mod pending;
mod player_actions;
mod population;
mod random_map;
mod random_map_terrain;
mod random_map_water_merge;
mod recruitment;
mod resources;
mod rng;
mod scenario;
mod strategic_map;
mod strategic_orders;
mod tables;
mod tactical_battle;
mod tactical_movement;
mod tactical_tables;
mod technology;
mod territory;
#[cfg(test)]
pub(crate) mod test_support;
mod trade;
mod trade_phase;
mod transport;
mod turn_advice;
mod turn_flow;
mod turn_tail;
mod units;

pub use ai::{
    AiCityOrderDemand, AiTargetState, AiTradeState, DefenseMinisterPersonality,
    ForeignMinisterPersonality, InteriorCivilianState, PendingDevelopmentAction,
};
pub use army_orders::{
    ArmyAvailabilityChange, ArmyIdleOrderMode, ArmyMapCursorState, ArmyOrderIssue,
    ArmyToolbarCounts,
};
pub use battle_report::{
    BATTLE_REPORT_ARMY_IDENTITY, BATTLE_REPORT_ITEM_IDENTITY, BATTLE_REPORT_MERC_IDENTITY,
    BATTLE_REPORT_NAVY_IDENTITY, BATTLE_REPORT_RUPT_IDENTITY, BattleReport, BattleReportCaption,
    BattleReportKind, BattleReportSide, BattleReportSideSlot, BattleReportSideTable,
    BattleReportUnit, BattleReportUnitKind, LandBattleOutcome,
};
pub(crate) use city::EXPANSION_INPUTS;
pub use city::{
    CIVILIAN_RESOURCE_SPECIALTIES, CityFacilitySlot, CityOrderId, CityOrders, CityState,
    CityTaskOperation, CityTaskState, CityTransportRequest, ExpandableFacility,
    ExpansionOrderTable, FacilityExpansion, IndustryCapabilitySlot, IndustryCapabilityTable,
    ItemInputs, ItemOrderTable, ManufacturedItem, MilitaryRecruitOrderState,
    MilitaryRecruitOrderTable, MilitaryRecruitmentCategory, OrderLimit, PowerPlantOrderState,
    ProductionConstraint, ProductionProgress, RecruitmentOrderSpec, RequestedCityOrderState,
    ResourceCost, ShipCapabilities, ShipMaterials, ShipOrderSlot, ShipOrderState, ShipOrderTable,
    Stockpile, TownState, TrainingLevel, TrainingOrderTable, civilian_recruitment_spec,
    military_recruitment_spec, resource_development_yield, ship_capabilities, ship_order_costs,
};
pub use city_site::{
    CapitalSite, CapitalSiteReport, CitySiteError, capital_site_report,
    is_valid_secondary_nation_home_tile_candidate, place_city, requires_capital_site_selection,
    supports_city_site_terrain, validate_capital_site_selection,
};
pub use civilian_work::{
    CivilianCompletion, CivilianIdleOrderMode, CivilianOrderRejection, CivilianTileAction,
    CivilianWorkOrder, EngineerConstructionChoice, EngineerConstructionOption, RailOrderRejection,
    RailSegment,
};
pub use combat_moves::{CombatMovesContinuation, PendingLandBattle};
pub use create_random_game::{
    RandomGameNames, capital_selection_view_origin, create_random_game, create_scenario_game,
};
pub use deal_book::{
    DealBookAidLine, DealBookBidRow, DealBookCategory, DealBookCategoryRow, DealBookDealLine,
    DealBookHistory, DealBookHistoryGroup, DealBookHistoryRow, DealBookOfferRow, DealBookPages,
    DealBookTotals, deal_book_tab_commodity, deal_book_tab_count, deal_book_tab_index,
};
pub use difficulty::{Difficulty, DifficultyTable};
pub use diplomacy::{
    DiplomacyGrant, DiplomacyMapAction, DiplomacyOfferPrompt, DiplomacyPhaseResult,
    DiplomacyPolicy, DiplomacyState, DiplomacyWarJoinKind, DiplomacyWarJoinPrompt,
    DiplomaticCongressState, DiplomaticMissionLevel, DiplomaticRelationship,
    PlayerDiplomacyRefusal, PlayerDiplomacyRejection, TradePolicyScore,
};
pub use game::{GameData, GameState, GameStateParts, OrderRefused};
pub use game_score::GameScore;
pub use ids::{
    AdmiralId, CivilianUnitId, MajorNationId, MilitaryUnitId, MinorNationId, MissionId, NationId,
    OceanZoneId, ProvinceId, ShipId, TaskForceId, TileId, TileOwnerTag,
};
pub use map::{
    DevelopmentLevel, MapMgr, RegionId, RiverSegment, RiverSprite, TerrainKind, TerrainKindTable,
    TileAction, TileDevelopment, TileFlags, TileRendering, TileState, TileTransportLinks,
};
pub use map_geometry::{
    HexDirection, HexDirectionTable, MapGeometry, MapTopology, STRATEGIC_MAP_HEIGHT,
    STRATEGIC_MAP_WIDTH, STRATEGIC_TILE_COUNT,
};
pub use market::{
    DealBookEntryKind, ProcessedTradeCommodity, ProcessedTradeCommodityTable, TradeCommodity,
    TradeCommodityTable, TradeDealBookEntry, TradeMarketRow, TradeMarketState,
    TradePartnerCommodity, TradePartnerCommodityTable,
};
pub use military::{
    AdmiralState, ArmyMissionState, AttackMissionState, MissionData, MissionState, NavalAggression,
    NavyMissionSelection, NavyMissionState, ObjectIdAllocator, ShipSelection, ShipState,
    TaskForceOrder, TaskForceTarget,
};
pub use military_reports::{
    ArmyReportModel, ArmyRosterModel, ArmyRosterRow, EnemyFleetReport, EnemyFleetSource,
    FleetAuthority, FleetReportKind, FleetReportModel, FriendlyFleetReport, GarrisonModel,
    GarrisonRow, GarrisonUpgrade, NavyRosterKind, NavyRosterRow,
};
pub use nation_economy::{
    ForeignTradeBid, ForeignTradeState, GreatPowerState, MinorTradeState, MinorTradeThresholds,
};
pub use nations::{AutoGreatPowerState, MajorNation, MinorNation, NationCommonState, Nations};
pub use navy::{InvalidNavy, Navy, TaskForceState};
pub(crate) use navy_orders::NavyRosterTarget;
pub use navy_orders::{
    NavalBattleAction, NavyActionRejection, NavyBattle, NavyBattleProgress, NavyBattleStage,
    NavyTargeting, NavyUnit,
};
pub use navy_orders::{NavyFocus, NavyMapAction, NavyOrder, NavyToolbarClass, NavyToolbarCounts};
pub use navy_orders::{NavyOrdersContinuation, PendingNavalBattle};
pub use news::{
    DiplomacyNotice, DiplomacyProposal, InterNationNewsKind, LandSale, NEWS_TEMPLATE_COUNT,
    NationPendingWork, NewsArgument, NewsPage, NewsState, NewsStory, PendingNewspaperEvent,
    PendingWorkState, ProducedUnit, TurnStartEvent, TurnSummary, WarTransition,
};
pub use ocean::{Ocean, OceanRoute, PortZone, Zone, ZoneKind};
pub use order_cycle::{StrategicCycle, StrategicSelection};
pub use pending::{PendingActionState, PendingActionStatus, TurnReward};
pub(crate) use player_actions::Change;
pub use player_actions::PlayerActions;
pub use population::{
    FoodOutcome, LaborPool, PopulationAccumulator, PopulationState, SkillBand, StrikePhase,
};
pub use random_map::{
    COARSE_MAP_CELL_COUNT, COARSE_MAP_HEIGHT, COARSE_MAP_WIDTH, EXPANDED_MAP_HEIGHT,
    EXPANDED_MAP_WIDTH, RANDOM_MAP_CLASS_COUNT,
};
pub use random_map_terrain::{
    GeneratedMap, GeneratedProvince, GeneratedTerrainTile, RandomMapTuning, RandomSetupPreview,
    RandomSetupPreviewError, generate_random_map, generate_random_setup_preview,
    generate_random_setup_preview_with_clock_seed,
};

pub use mapped_flavor_text::generate_ethnic_name;
pub(crate) use resources::all_resources;
pub use resources::{ResourceKind, ResourceTable};
pub use rng::{RetailCrtRng, RetailLcg, RngState, hash_retail_scenario_tag};
pub use scenario::ScenarioInstruction;
pub use strategic_map::{StrategicMapAction, StrategicMapClick, StrategicMapOutcome};
pub use tables::{
    MAJOR_NATION_COUNT, MINOR_NATION_COUNT, MajorNationTable, MinorNationTable, NATION_COUNT,
    NationCapacities, NationTable, PENDING_ACTION_COUNT, PROVINCE_COUNT, PendingActionKind,
    PendingActionTable, ProductionTable, ProvinceTable, ShipType, ShipTypeTable,
};
pub use tactical_battle::{
    ArmyAction, ArmyActionRejection, ArmyBattle, ArmyBattleControl, ArmyBattleEvent,
    ArmyBattleProgress, ArmyBattleStage, ArmyBattleSummary, ArmyTargetCycle, ArmyTileView,
    ArmyUnitId, ArmyUnitView, BattleSide, HoverAction, MoveResult, TacticalHex, TacticalResult,
};
pub use technology::{
    CivilianTerrainAccess, Technology, TechnologyOffer, TechnologyResearchRejection,
    TechnologyResearchStatus, TechnologyState, TechnologyTable, UniversityRequirementLevel,
    UniversityTechnologyState,
};
pub use territory::{
    CountryStatus, FortLevel, FortLevelTable, ProvinceDevelopmentStage, ProvinceState,
};
pub use trade::{PlayerTradeOrder, TradeBoard, TradeOrderEdit, TradeRowStatus};
pub use trade_phase::{PendingTradeOffer, TradeAdvice, TradeProgress, TradeSession};
pub use transport::{TransportAllocation, TransportRowStatus};
pub use turn_advice::{CityGap, ManagementScreen, TurnAdvice};
pub use turn_flow::{
    CinematicKind, CouncilDecision, CouncilStage, Decade, DecadeTable, InvalidTurnAnswer,
    PhaseCode, ScenarioMapId, TownNaming, TurnAnswer, TurnContinuation, TurnOptions, TurnState,
    TurnStop,
};
pub use turn_tail::{DebtNotice, EliminationOutcome, QuarterGateResult, TurnAlert};
pub use units::{
    ArmyCategoryTable, ArmyUnitCategory, CivilianLocation, CivilianUnitKind, CivilianUnitState,
    CivilianUnitTable, MilitaryEra, MilitaryOrder, MilitaryOrderCode, MilitaryUnitKind,
    MilitaryUnitState, MilitaryUnitTable, StrategicCombatClass, StrategicCombatClassTable,
    TacticalCombatClass, TacticalCombatClassTable, UnitIdAllocator,
    deserialize_army_category_table, deserialize_army_unit_category,
};
