//! The state of a game: components, relationships, resources, identifiers and the
//! calculations on them that need no world.

#![forbid(unsafe_code)]

mod ai;
mod ai_civilian;
mod army;
mod army_orders;
mod battle_report;
mod city;
mod city_economy;
mod city_industry;
mod city_site;
mod city_tasks;
mod civilian_work;
mod civilians;
mod combat_moves;
mod components;
mod create_random_game;
mod difficulty;
mod diplomacy;
mod diplomacy_phase;
mod game;
mod game_score;
mod ids;
mod map;
mod map_geometry;
mod market;
mod military;
mod missions;
mod nation_economy;
mod nations;
mod navy;
mod navy_orders;
mod news;
mod ocean;
mod pending;
mod population;
mod provinces;
mod resources;
mod rng;
mod scenario;
mod tables;
mod tactical_battle;
mod tactical_movement;
mod tactical_tables;
mod technology;
mod territory;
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
pub use ai_civilian::is_map_resource;
pub use army::{
    MilitaryOrder, RetailUnitFields, RosterNumber, Seniority, StationedIn, insert_unit,
};
pub use battle_report::{
    BATTLE_REPORT_ITEM_IDENTITY, BATTLE_REPORT_MERC_IDENTITY, BATTLE_REPORT_NAVY_IDENTITY,
    BATTLE_REPORT_RUPT_IDENTITY, BattleReport, BattleReportCaption, BattleReportKind,
    BattleReportSide, BattleReportSideSlot, BattleReportSideTable, BattleReportUnit,
    BattleReportUnitKind, BattleReports, LandBattleOutcome,
};
pub use city::buildings::{
    CityFacilitySlot, IndustryCapabilitySlot, IndustryCapabilityTable, region_capacity,
};
pub use city::production::order_items::ProductionRecipe;
pub use city::production::specs::{
    EXPANSION_INPUTS, RecruitmentOrderSpec, UNIVERSITY_REQUIREMENT_LEVEL_BY_RETAIL_ID,
    civilian_recruitment_spec, military_recruitment_spec, resource_yield_at_offset,
};
pub use city::production::types::{
    CityOrders, ExpandableFacility, ExpansionOrderTable, ItemInputs, ItemOrderTable,
    ManufacturedItem, MilitaryRecruitOrderState, MilitaryRecruitOrderTable,
    MilitaryRecruitmentCategory, OrderLimit, PowerPlantOrderState, ProductionConstraint,
    ProductionProgress, RequestedCityOrderState, ResourceCost, ShipMaterials, ShipOrderSlot,
    ShipOrderState, ShipOrderTable, TrainingLevel, TrainingOrderTable,
};
pub use city::state::{
    CityCondition, CityPhase, CityState, CityTaskOperation, CityTaskState, CityTasks,
    CityTransportRequest, OutputCounts, Production, Stockpile, TownState,
};
pub use city_site::CapitalSite;
pub use civilian_work::{CivilianCompletion, CivilianWorkOrder, RailSegment};
pub use civilians::{
    CurrentWork, CycleOrder, FinishedWork, Registered, StackDepth, StandingCivilians,
    insert_civilian,
};
pub use combat_moves::{ArmyStack, CombatMovesContinuation, PendingLandBattle};
pub use components::{Experience, Owner, Strength, UnitName};
pub use create_random_game::RandomGameNames;
pub use difficulty::Difficulty;
pub use diplomacy::{
    DiplomacyGrant, DiplomacyMapAction, DiplomacyPolicy, DiplomacyState, DiplomacyWarJoinKind,
    DiplomacyWarJoinPrompt, DiplomaticCongressState, DiplomaticMissionLevel,
    DiplomaticRelationship, PlayerDiplomacyRejection, TradePolicyScore,
};
pub use diplomacy_phase::at_war;
pub use game::{
    CivilianUnitRecords, GameData, GamePart, GameSnapshot, MilitaryUnitRecords, MissionRecords,
};
pub use game_score::GameScore;
pub use ids::{
    AdmiralId, CivilianUnitId, MajorNationId, MilitaryUnitId, MinorNationId, MissionId, NationId,
    OceanZoneId, ProvinceId, ShipId, TaskForceId, TileId, TileOwnerTag,
};
pub use map::{
    BorderInfluenceMode, DevelopmentLevel, MapMgr, RegionId, RiverSegment, RiverSprite,
    TerrainKind, TerrainKindTable, TileAction, TileDevelopment, TileFlags, TileRendering,
    TileState, TileTransportLinks,
};
pub use map_geometry::{
    HexDirection, HexDirectionTable, MapGeometry, MapTopology, STRATEGIC_MAP_HEIGHT,
    STRATEGIC_MAP_WIDTH, STRATEGIC_TILE_COUNT,
};
pub use market::{
    DealBookEntryKind, ProcessedTradeCommodity, ProcessedTradeCommodityTable, TradeCommodity,
    TradeCommodityTable, TradeDealBookEntry, TradeMarket, TradeMarketRow, TradePartnerCommodity,
    TradePartnerCommodityTable, all_trade_commodities, market_price,
};
pub use military::{
    ActionClassScores, ArmyMissionState, AttackMissionState, MissionData, MissionRecord,
    NavalAggression, NavyMissionSelection, NavyMissionState, ObjectIdAllocator, ShipSelection,
    TACTICAL_COMPOSITION, TaskForceOrder, TaskForceTarget, UNIT_TYPE_STATS, UnitTypeStats,
    insert_ship,
};
pub use missions::{
    ArmyAssignment, Attack, Held, Importance, Links, MissionMarker, MissionObjective,
    MissionRoster, MissionStage, NavyAssignment, PathNation, spawn_mission,
};
pub use nation_economy::{
    AidAllocation, BudgetPool, CampaignProgress, ColonyBoycotts, Credit, DealBook,
    DevelopmentGrants, DiplomacyEligible, ForeignPolicies, ForeignTradeBid, ForeignTradeState,
    GreatPowerState, MilitaryBudget, Ministers, MinorTradeState, MinorTradeThresholds,
    PendingActions, PendingShip, Rivals, TradeLedger, TransportNeeds,
};
pub use nations::{
    AutoGreatPowerState, Consortium, CountryName, Holdings, HomeTile, MajorNation, MinorNation,
    NationCommonState, NationEntities, NationRecords, OverlayAnchor, TownOf, TownTile, Towns,
    TradePolicies, Treasury, UnitNaming,
};
pub use navy::record::{AdmiralRecord, InvalidNavy, NavyRecord, ShipRecord, TaskForceRecord};
pub use navy::{
    Defeated, Flagship, FleetMembers, FleetRoster, JoinsOrder, Leads, LedBy, MemberOf, OrderMarker,
    SeaZone, finest, hire_admiral, insert_task_force,
};
pub use navy_orders::execution::{NavyOrdersContinuation, NavyPass, PendingNavalBattle};
pub use navy_orders::naval_battle::{
    Exchange, NavalBattleAction, NavyActionRejection, NavyBattle, NavyBattleStage, NavyTargeting,
    NavyUnit,
};
pub use navy_orders::{NAVY_DESCRIPTORS, NavyToolbarClass};
pub use news::{
    DiplomacyNotice, DiplomacyProposal, InterNationNewsKind, LandSale, NEWS_TEMPLATE_COUNT,
    NationPendingWork, NewsArgument, NewsPage, NewsState, NewsStory, NewsTemplates, PAGE_SIDE,
    PendingNewspaperEvent, PendingWorkState, ProducedUnit, TurnStartEvent, TurnSummary,
    WarTransition, nation_mask_arg,
};
pub use ocean::{Ocean, OceanRoute, PortZone, Zone, ZoneKind};
pub use pending::{PendingActionState, PendingActionStatus, TurnReward};
pub use population::{
    FoodOutcome, LaborPool, PopulationAccumulator, SkillBand, StrikePhase, Workforce,
};
pub use provinces::{
    CityScore, Development, ExploredBy, Fortification, ProvinceEntities, ProvinceLand,
    ProvinceName, ProvinceOwner, ProvinceRecord, ProvinceRecords,
};
pub use resources::{ResourceKind, ResourceTable, all_resources};
pub use rng::{RetailCrtRng, RetailLcg, SimulationRng};
pub use scenario::ScenarioInstruction;
pub use tables::{
    MAJOR_NATION_COUNT, MINOR_NATION_COUNT, MajorNationTable, MinorNationTable, NATION_COUNT,
    NationCapacities, NationTable, PENDING_ACTION_COUNT, PROVINCE_COUNT, PendingActionKind,
    PendingActionTable, ProductionTable, ProvinceTable, ShipType, ShipTypeTable,
};
pub use tactical_battle::{
    ArmyAction, ArmyActionRejection, ArmyBattle, ArmyBattleEvent, ArmyBattleProgress,
    ArmyBattleStage, ArmyBattleSummary, ArmyTargetCycle, ArmyTileView, ArmyUnitId, ArmyUnitView,
    Battle, BattleOutcome, BattleSide, DeployedUnits, HoverAction, LandMovement, MoveResult,
    TacticalHex, TacticalResult, TacticalUnitState, hex_distance,
};
pub use tactical_movement::{MoveMap, fixed_grid};
pub use tactical_tables::AI_CLASS;
pub use technology::{
    CivilianTerrainAccess, TECH_ITEM_PURCHASE_COST, Technology, TechnologyOffer,
    TechnologyResearchStatus, TechnologyState, TechnologyTable, UniversityRequirementLevel,
    UniversityTechnologyState,
};
pub use territory::{CountryStatus, FortLevel, FortLevelTable, ProvinceDevelopmentStage};
pub use trade_phase::{
    DEAL_CATEGORY_ORDER, MANUFACTURED_COMMODITIES, PendingTradeOffer, RAW_COMMODITIES, RankedDeal,
    TradePhase, TradeSession,
};
pub use transport::TransportAllocation;
pub use turn_advice::{CityGap, ManagementScreen, TurnAdvice};
pub use turn_flow::{
    CouncilKind, CouncilStage, Decade, PhaseCode, ScenarioMapId, TownNaming, TurnContinuation,
    TurnState, TurnStop, resume_retail_save_on_strategic_map,
};
pub use turn_tail::{DebtNotice, TurnAlert};
pub use units::{
    ArmyCategoryTable, ArmyUnitCategory, CivilianLocation, CivilianUnitKind, CivilianUnitRecord,
    CivilianUnitTable, MilitaryEra, MilitaryOrderCode, MilitaryOrderRecord, MilitaryUnitKind,
    MilitaryUnitRecord, MilitaryUnitTable, TacticalCombatClass, TacticalCombatClassTable,
    UnitIdAllocator,
};
