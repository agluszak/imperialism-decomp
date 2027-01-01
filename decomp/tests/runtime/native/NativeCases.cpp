#include "NativeCases.h"

#include "game/globals/shared_globals.h"
#include "game/nation/TGreatPower.h"
#include "game/ui_screens/TSimMgr.h"

#include <string.h>

RuntimeActionResult RunCityItemOrderIncrease(NativeTransition& transition);
RuntimeActionResult RunCityItemOrderDecrease(NativeTransition& transition);
RuntimeActionResult RunPowerPlantUpgrade(NativeTransition& transition);
RuntimeActionResult RunCreatedItemsPhase(NativeTransition& transition);

RuntimeActionResult RunDirectTransport(NativeTransition& transition);
RuntimeActionResult RunTransportNeedAllocation(NativeTransition& transition);
RuntimeActionResult RunTransportedItemsPhase(NativeTransition& transition);
RuntimeActionResult RunRollingStockSuccess(NativeTransition& transition);
RuntimeActionResult RunRollingStockInsufficient(NativeTransition& transition);
RuntimeActionResult RunMerchantMarine(NativeTransition& transition);

RuntimeActionResult RunMajorTradeSettlement(NativeTransition& transition);
RuntimeActionResult RunPurchasedItemsPhase(NativeTransition& transition);
RuntimeActionResult RunRecallTradeBids(NativeTransition& transition);
RuntimeActionResult RunPlayerTradePhaseReset(NativeTransition& transition);
RuntimeActionResult RunAiCapitalSelectionTradeBids(NativeTransition& transition);
RuntimeActionResult RunTradeCapacityRefresh(NativeTransition& transition);
RuntimeActionResult RunTradeMarketPrice(NativeTransition& transition);
RuntimeActionResult RunTradePolicySet(NativeTransition& transition);
RuntimeActionResult RunTradePolicyStep(NativeTransition& transition);
RuntimeActionResult RunTradePhase(NativeTransition& transition);
RuntimeActionResult RunTradePhaseSellOnly(NativeTransition& transition);
RuntimeActionResult RunSecondTurnTradePhase(NativeTransition& transition);

RuntimeActionResult RunAidAllocation(NativeTransition& transition);
RuntimeActionResult RunDiplomacyAllyScores(NativeTransition& transition);
RuntimeActionResult RunDiplomacyGrantEntry(NativeTransition& transition);
RuntimeActionResult RunDiplomacyReset(NativeTransition& transition);
RuntimeActionResult RunDiplomacyPhase(NativeTransition& transition);
RuntimeActionResult RunSecondTurnDiplomacyPhase(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostConsulate(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyRejectConsulateOnMajor(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostJoinEmpire(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostAlliance(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyNeedsAllianceEntanglement(NativeTransition& transition);
RuntimeActionResult
RunPlayerDiplomacyPolicyConfirmsAllianceEntanglement(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostNonAggressionPact(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostPeaceTreaty(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostDeclareWar(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyPostEmbassy(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyRetractEmbassy(NativeTransition& transition);
RuntimeActionResult
RunPlayerDiplomacyPolicyCannotAffordCommittedConsulate(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicyRejectColony(NativeTransition& transition);
RuntimeActionResult RunPlayerDiplomacyPolicySelectSelf(NativeTransition& transition);
RuntimeActionResult RunPlayerTradePolicyPostSubsidy(NativeTransition& transition);
RuntimeActionResult RunPlayerTradePolicyRetractSubsidy(NativeTransition& transition);
RuntimeActionResult RunPlayerTradePolicyBoycottClearsGrant(NativeTransition& transition);
RuntimeActionResult RunPlayerTradePolicyRejectsAlliedBoycott(NativeTransition& transition);
RuntimeActionResult RunPlayerColonyBoycottPostsAndPropagates(NativeTransition& transition);
RuntimeActionResult RunPlayerColonyBoycottRetractsAndPropagates(NativeTransition& transition);
RuntimeActionResult RunPlayerColonyBoycottOwnColonyNoOp(NativeTransition& transition);

RuntimeActionResult RunNationResourceYieldRebuild(NativeTransition& transition);
RuntimeActionResult RunAiNationResourceYieldRebuildClampsTargets(NativeTransition& transition);
RuntimeActionResult RunNationResourceYieldRebuildMultipleTowns(NativeTransition& transition);

RuntimeActionResult RunSpecialistRecruitment(NativeTransition& transition);
RuntimeActionResult RunMilitaryMaintenance(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhase(NativeTransition& transition);
RuntimeActionResult RunSecondTurnMilitaryPhase(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseShipsWithoutOrders(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseNavalEncounter(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseNavalEscalation(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseNavalTierExhaustion(NativeTransition& transition);
RuntimeActionResult RunStrategicNavalBattleMatrix(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseLandCombat(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseLandInteractive(NativeTransition& transition);
RuntimeActionResult RunMilitaryPhaseLandRetreat(NativeTransition& transition);
RuntimeActionResult RunNavyBattleAcceptedDeployTiles(NativeTransition& transition);
RuntimeActionResult RunNavyBattlePlayerAsDefender(NativeTransition& transition);
RuntimeActionResult RunAdvisoryMapMissionsCase16(NativeTransition& transition);
RuntimeActionResult RunArmyMovementGiveOrders(NativeTransition& transition);
RuntimeActionResult RunCombatMovesUncontested(NativeTransition& transition);
RuntimeActionResult RunCombatMovesCreatesBattle(NativeTransition& transition);
RuntimeActionResult RunAutoResolveLandBattle(NativeTransition& transition);
RuntimeActionResult RunInteractiveArmyBattleDone(NativeTransition& transition);
RuntimeActionResult RunInteractiveArmyBattleMove(NativeTransition& transition);
RuntimeActionResult RunInteractiveArmyBattleMelee(NativeTransition& transition);
RuntimeActionResult RunInteractiveArmyBattleRanged(NativeTransition& transition);
RuntimeActionResult RunInteractiveArmyBattleRetreat(NativeTransition& transition);
RuntimeActionResult RunCombatMovesResumesAfterBattle(NativeTransition& transition);
RuntimeActionResult RunCombatMovesBattleThenLaterMovement(NativeTransition& transition);
RuntimeActionResult RunSecondTurnMilitaryCleanup(NativeTransition& transition);
RuntimeActionResult RunAiNavalIndustryDevelopment(NativeTransition& transition);
RuntimeActionResult RunTurnStateAiReplanPerturbed(NativeTransition& transition);
RuntimeActionResult RunTurnStateAiReassessDamagedShip(NativeTransition& transition);
RuntimeActionResult RunReassessControlSeaMissions(NativeTransition& transition);
RuntimeActionResult RunReassessControlSeaMissionsDamagedShip(NativeTransition& transition);
RuntimeActionResult RunRecomputeNationOrderPriorityMetrics(NativeTransition& transition);

RuntimeActionResult RunCompletedRailSection(NativeTransition& transition);
RuntimeActionResult RunRailSectionAtZeroTurns(NativeTransition& transition);
RuntimeActionResult RunIssuedRailSection(NativeTransition& transition);
RuntimeActionResult RunIssuedDepot(NativeTransition& transition);
RuntimeActionResult RunIssuedPort(NativeTransition& transition);
RuntimeActionResult RunIssuedFort(NativeTransition& transition);
RuntimeActionResult RunCompletedResourceDevelopment(NativeTransition& transition);
RuntimeActionResult RunOwnedRegionDevelopment(NativeTransition& transition);
RuntimeActionResult RunCityAndTransportPhase(NativeTransition& transition);
RuntimeActionResult RunNavyGrowthPending(NativeTransition& transition);
RuntimeActionResult RunCiviliansPhase(NativeTransition& transition);
RuntimeActionResult RunSecondTurnCiviliansPhase(NativeTransition& transition);
RuntimeActionResult RunProvinceLossWithStationedUnit(NativeTransition& transition);
RuntimeActionResult RunProvinceOwnerOceanContext(NativeTransition& transition);

RuntimeActionResult RunCheckTechnologyAdvances(NativeTransition& transition);
RuntimeActionResult RunCheckTechnologyAdvancesAiPurchase(NativeTransition& transition);
RuntimeActionResult RunTechnologyNavalCapabilityUpgrade(NativeTransition& transition);
RuntimeActionResult RunTechnologyNavalCapabilitySequence(NativeTransition& transition);
RuntimeActionResult RunTechnologyTurnStop(NativeTransition& transition);
RuntimeActionResult RunConstructNewspaperPage(NativeTransition& transition);
RuntimeActionResult RunConstructNewspaperPageMiscEvent(NativeTransition& transition);
RuntimeActionResult RunNewspaperTurnStop(NativeTransition& transition);
RuntimeActionResult RunSecondTurnSequence(NativeTransition& transition);
RuntimeActionResult RunConsecutiveTurnSequence(NativeTransition& transition);
RuntimeActionResult RunTradeTurnStop(NativeTransition& transition);

RuntimeActionResult RunGreatPowerPressureHumanDebt(NativeTransition& transition);
RuntimeActionResult RunGreatPowerPressureForcedSale(NativeTransition& transition);
RuntimeActionResult RunGreatPowerPressureBankruptcy(NativeTransition& transition);
RuntimeActionResult RunGreatPowerPressureAiNoop(NativeTransition& transition);
RuntimeActionResult RunSeasonAdvanceClearsStatusFlags(NativeTransition& transition);
RuntimeActionResult RunTurnAlertsSkipFirstEconomicTurn(NativeTransition& transition);
RuntimeActionResult RunTurnAlertsLaterTurn(NativeTransition& transition);
RuntimeActionResult RunDiplomacyOfferGate(NativeTransition& transition);
RuntimeActionResult RunQuarterGateOffDecade(NativeTransition& transition);
RuntimeActionResult RunReturnToMapClearsNoticeQueues(NativeTransition& transition);
RuntimeActionResult RunTurnStateDiplomacyPhase(NativeTransition& transition);
RuntimeActionResult RunTurnStateDiplomacyOfferGate(NativeTransition& transition);
RuntimeActionResult RunTurnStateQuarterGate(NativeTransition& transition);
RuntimeActionResult RunTurnStateReturnToMap(NativeTransition& transition);
RuntimeActionResult RunTurnStateCombatMoves(NativeTransition& transition);
RuntimeActionResult RunTurnStateMilitaryCleanup(NativeTransition& transition);
RuntimeActionResult RunNewspaperNavyGrowthRewardLevels(NativeTransition& transition);
RuntimeActionResult RunEliminationPhaseWithLandedGreatPowers(NativeTransition& transition);
RuntimeActionResult RunOpeningCivilianGrant(NativeTransition& transition);
RuntimeActionResult RunOpeningHomeCitySetup(NativeTransition& transition);
RuntimeActionResult RunNewspaperPendingStatus(NativeTransition& transition);
RuntimeActionResult RunArmyGrowthSelectedGeneral(NativeTransition& transition);
RuntimeActionResult RunDealBookTurnStop(NativeTransition& transition);
RuntimeActionResult RunCityAndTransportTurnStop(NativeTransition& transition);
RuntimeActionResult RunArmyToolbarCounts(NativeTransition& transition);
RuntimeActionResult RunArmySelectCategory(NativeTransition& transition);
RuntimeActionResult RunArmySetOrderMode(NativeTransition& transition);
RuntimeActionResult RunArmySelectProvince(NativeTransition& transition);
RuntimeActionResult RunArmyClickBlocked(NativeTransition& transition);
RuntimeActionResult RunArmyClickFriendly(NativeTransition& transition);
RuntimeActionResult RunArmyClickHostile(NativeTransition& transition);
RuntimeActionResult RunArmySelectionCycling(NativeTransition& transition);
RuntimeActionResult RunNavyCoastalScore(NativeTransition& transition);
RuntimeActionResult RunNavyPortOrder(NativeTransition& transition);
RuntimeActionResult RunNavyToolbarCounts(NativeTransition& transition);
RuntimeActionResult RunNavySelectShip(NativeTransition& transition);
RuntimeActionResult RunNavySetAggression(NativeTransition& transition);
RuntimeActionResult RunNavySubmitOrder(NativeTransition& transition);
RuntimeActionResult RunNavyCancelOrder(NativeTransition& transition);
RuntimeActionResult RunNavyZoneTarget(NativeTransition& transition);
RuntimeActionResult RunNavyProvinceTarget(NativeTransition& transition);
RuntimeActionResult RunNavySelectionCycling(NativeTransition& transition);

namespace {

const NativeCase kCases[] = {
    {"city_item_order_increase", RunCityItemOrderIncrease},
    {"city_item_order_decrease", RunCityItemOrderDecrease},
    {"power_plant_upgrade", RunPowerPlantUpgrade},
    {"created_items_phase", RunCreatedItemsPhase},
    {"direct_transport", RunDirectTransport},
    {"transport_need_allocation", RunTransportNeedAllocation},
    {"transported_items_phase", RunTransportedItemsPhase},
    {"rolling_stock", RunRollingStockSuccess},
    {"rolling_stock_insufficient_resources", RunRollingStockInsufficient},
    {"merchant_marine", RunMerchantMarine},
    {"major_trade_settlement", RunMajorTradeSettlement},
    {"purchased_items_phase", RunPurchasedItemsPhase},
    {"recall_trade_bids", RunRecallTradeBids},
    {"player_trade_phase_reset", RunPlayerTradePhaseReset},
    {"ai_capital_selection_trade_bids", RunAiCapitalSelectionTradeBids},
    {"trade_capacity_refresh", RunTradeCapacityRefresh},
    {"trade_market_price", RunTradeMarketPrice},
    {"trade_policy_set", RunTradePolicySet},
    {"trade_policy_step", RunTradePolicyStep},
    {"trade_phase", RunTradePhase},
    {"trade_phase_sell_only", RunTradePhaseSellOnly},
    {"second_turn_trade_phase", RunSecondTurnTradePhase},
    {"aid_allocation", RunAidAllocation},
    {"diplomacy_ally_scores", RunDiplomacyAllyScores},
    {"diplomacy_grant_entry_updates_treasury", RunDiplomacyGrantEntry},
    {"diplomacy_reset_preserves_recurring_grants", RunDiplomacyReset},
    {"diplomacy_phase_applies_grant_and_consulate", RunDiplomacyPhase},
    {"second_turn_diplomacy_phase", RunSecondTurnDiplomacyPhase},
    {"player_diplomacy_policy_posts_consulate", RunPlayerDiplomacyPolicyPostConsulate},
    {"player_diplomacy_policy_rejects_consulate_on_major",
     RunPlayerDiplomacyPolicyRejectConsulateOnMajor},
    {"player_diplomacy_policy_posts_join_empire", RunPlayerDiplomacyPolicyPostJoinEmpire},
    {"player_diplomacy_policy_posts_alliance", RunPlayerDiplomacyPolicyPostAlliance},
    {"player_diplomacy_policy_needs_alliance_entanglement",
     RunPlayerDiplomacyPolicyNeedsAllianceEntanglement},
    {"player_diplomacy_policy_confirms_alliance_entanglement",
     RunPlayerDiplomacyPolicyConfirmsAllianceEntanglement},
    {"player_diplomacy_policy_posts_non_aggression_pact",
     RunPlayerDiplomacyPolicyPostNonAggressionPact},
    {"player_diplomacy_policy_posts_peace_treaty", RunPlayerDiplomacyPolicyPostPeaceTreaty},
    {"player_diplomacy_policy_posts_declare_war", RunPlayerDiplomacyPolicyPostDeclareWar},
    {"player_diplomacy_policy_posts_embassy", RunPlayerDiplomacyPolicyPostEmbassy},
    {"player_diplomacy_policy_retracts_embassy", RunPlayerDiplomacyPolicyRetractEmbassy},
    {"player_diplomacy_policy_cannot_afford_committed_consulate",
     RunPlayerDiplomacyPolicyCannotAffordCommittedConsulate},
    {"player_diplomacy_policy_rejects_colony", RunPlayerDiplomacyPolicyRejectColony},
    {"player_diplomacy_policy_selects_self", RunPlayerDiplomacyPolicySelectSelf},
    {"player_trade_policy_posts_subsidy", RunPlayerTradePolicyPostSubsidy},
    {"player_trade_policy_retracts_subsidy", RunPlayerTradePolicyRetractSubsidy},
    {"player_trade_policy_boycott_clears_grant", RunPlayerTradePolicyBoycottClearsGrant},
    {"player_trade_policy_rejects_allied_boycott", RunPlayerTradePolicyRejectsAlliedBoycott},
    {"player_colony_boycott_posts_and_propagates", RunPlayerColonyBoycottPostsAndPropagates},
    {"player_colony_boycott_retracts_and_propagates", RunPlayerColonyBoycottRetractsAndPropagates},
    {"player_colony_boycott_own_colony_no_op", RunPlayerColonyBoycottOwnColonyNoOp},
    {"nation_resource_yield_rebuild", RunNationResourceYieldRebuild},
    {"ai_nation_resource_yield_rebuild_clamps_targets",
     RunAiNationResourceYieldRebuildClampsTargets},
    {"nation_resource_yield_rebuild_multiple_towns", RunNationResourceYieldRebuildMultipleTowns},
    {"specialist_recruitment", RunSpecialistRecruitment},
    {"military_maintenance", RunMilitaryMaintenance},
    {"military_phase", RunMilitaryPhase},
    {"second_turn_military_phase", RunSecondTurnMilitaryPhase},
    {"military_phase_ships_without_orders", RunMilitaryPhaseShipsWithoutOrders},
    {"military_phase_naval_encounter", RunMilitaryPhaseNavalEncounter},
    {"military_phase_naval_escalation", RunMilitaryPhaseNavalEscalation},
    {"military_phase_naval_tier_exhaustion", RunMilitaryPhaseNavalTierExhaustion},
    {"strategic_naval_battle_matrix", RunStrategicNavalBattleMatrix},
    {"military_phase_land_combat", RunMilitaryPhaseLandCombat},
    {"military_phase_land_interactive", RunMilitaryPhaseLandInteractive},
    {"military_phase_land_retreat", RunMilitaryPhaseLandRetreat},
    {"navy_battle_accepted_deploy_tiles", RunNavyBattleAcceptedDeployTiles},
    {"navy_battle_player_as_defender", RunNavyBattlePlayerAsDefender},
    {"advisory_map_missions_case16", RunAdvisoryMapMissionsCase16},
    {"army_movement_give_orders", RunArmyMovementGiveOrders},
    {"combat_moves_uncontested", RunCombatMovesUncontested},
    {"combat_moves_creates_battle", RunCombatMovesCreatesBattle},
    {"auto_resolve_land_battle", RunAutoResolveLandBattle},
    {"interactive_army_battle_done", RunInteractiveArmyBattleDone},
    {"interactive_army_battle_move", RunInteractiveArmyBattleMove},
    {"interactive_army_battle_melee", RunInteractiveArmyBattleMelee},
    {"interactive_army_battle_ranged", RunInteractiveArmyBattleRanged},
    {"interactive_army_battle_retreat", RunInteractiveArmyBattleRetreat},
    {"combat_moves_resumes_after_battle", RunCombatMovesResumesAfterBattle},
    {"combat_moves_battle_then_later_movement", RunCombatMovesBattleThenLaterMovement},
    {"second_turn_military_cleanup", RunSecondTurnMilitaryCleanup},
    {"ai_naval_industry_development", RunAiNavalIndustryDevelopment},
    {"turn_state_ai_replan_perturbed", RunTurnStateAiReplanPerturbed},
    {"turn_state_ai_reassess_damaged_ship", RunTurnStateAiReassessDamagedShip},
    {"reassess_control_sea_missions", RunReassessControlSeaMissions},
    {"reassess_control_sea_missions_damaged_ship", RunReassessControlSeaMissionsDamagedShip},
    {"recompute_nation_order_priority_metrics", RunRecomputeNationOrderPriorityMetrics},
    {"completed_rail_section", RunCompletedRailSection},
    {"rail_section_at_zero_turns", RunRailSectionAtZeroTurns},
    {"issued_rail_section", RunIssuedRailSection},
    {"issued_depot", RunIssuedDepot},
    {"issued_port", RunIssuedPort},
    {"issued_fort", RunIssuedFort},
    {"completed_resource_development", RunCompletedResourceDevelopment},
    {"owned_region_development", RunOwnedRegionDevelopment},
    {"city_and_transport_phase", RunCityAndTransportPhase},
    {"navy_growth_pending", RunNavyGrowthPending},
    {"civilians_phase", RunCiviliansPhase},
    {"second_turn_civilians_phase", RunSecondTurnCiviliansPhase},
    {"province_loss_with_stationed_unit", RunProvinceLossWithStationedUnit},
    {"province_owner_ocean_context", RunProvinceOwnerOceanContext},
    {"check_technology_advances", RunCheckTechnologyAdvances},
    {"check_technology_advances_ai_purchase", RunCheckTechnologyAdvancesAiPurchase},
    {"technology_naval_capability_upgrade", RunTechnologyNavalCapabilityUpgrade},
    {"technology_naval_capability_sequence", RunTechnologyNavalCapabilitySequence},
    {"turn_stop_technology", RunTechnologyTurnStop},
    {"construct_newspaper_page", RunConstructNewspaperPage},
    {"construct_newspaper_page_misc_event", RunConstructNewspaperPageMiscEvent},
    {"turn_stop_newspaper", RunNewspaperTurnStop},
    {"second_turn_sequence", RunSecondTurnSequence},
    {"consecutive_turn_sequence", RunConsecutiveTurnSequence},
    {"turn_stop_trade", RunTradeTurnStop},
    {"great_power_pressure_human_debt", RunGreatPowerPressureHumanDebt},
    {"great_power_pressure_forced_sale", RunGreatPowerPressureForcedSale},
    {"great_power_pressure_bankruptcy", RunGreatPowerPressureBankruptcy},
    {"great_power_pressure_ai_noop", RunGreatPowerPressureAiNoop},
    {"season_advance_clears_status_flags", RunSeasonAdvanceClearsStatusFlags},
    {"turn_alerts_skip_first_economic_turn", RunTurnAlertsSkipFirstEconomicTurn},
    {"turn_alerts_later_turn", RunTurnAlertsLaterTurn},
    {"diplomacy_offer_gate", RunDiplomacyOfferGate},
    {"quarter_gate_off_decade", RunQuarterGateOffDecade},
    {"return_to_map_clears_notice_queues", RunReturnToMapClearsNoticeQueues},
    {"turn_state_diplomacy_phase", RunTurnStateDiplomacyPhase},
    {"turn_state_diplomacy_offer_gate", RunTurnStateDiplomacyOfferGate},
    {"turn_state_quarter_gate", RunTurnStateQuarterGate},
    {"turn_state_return_to_map", RunTurnStateReturnToMap},
    {"turn_state_combat_moves", RunTurnStateCombatMoves},
    {"turn_state_military_cleanup", RunTurnStateMilitaryCleanup},
    {"newspaper_navy_growth_reward_levels", RunNewspaperNavyGrowthRewardLevels},
    {"elimination_phase_with_landed_great_powers", RunEliminationPhaseWithLandedGreatPowers},
    {"opening_civilian_grant", RunOpeningCivilianGrant},
    {"opening_home_city_setup", RunOpeningHomeCitySetup},
    {"newspaper_pending_status", RunNewspaperPendingStatus},
    {"army_growth_selected_general", RunArmyGrowthSelectedGeneral},
    {"turn_stop_deal_book", RunDealBookTurnStop},
    {"turn_stop_city_and_transport", RunCityAndTransportTurnStop},
    {"army_toolbar_counts", RunArmyToolbarCounts},
    {"army_select_category", RunArmySelectCategory},
    {"army_set_order_mode", RunArmySetOrderMode},
    {"army_select_province", RunArmySelectProvince},
    {"army_click_blocked", RunArmyClickBlocked},
    {"army_click_friendly", RunArmyClickFriendly},
    {"army_click_hostile", RunArmyClickHostile},
    {"army_selection_cycling", RunArmySelectionCycling},
    {"navy_coastal_score", RunNavyCoastalScore},
    {"navy_port_order", RunNavyPortOrder},
    {"navy_toolbar_counts", RunNavyToolbarCounts},
    {"navy_select_ship", RunNavySelectShip},
    {"navy_set_aggression", RunNavySetAggression},
    {"navy_submit_order", RunNavySubmitOrder},
    {"navy_cancel_order", RunNavyCancelOrder},
    {"navy_zone_target", RunNavyZoneTarget},
    {"navy_province_target", RunNavyProvinceTarget},
    {"navy_selection_cycling", RunNavySelectionCycling},
};

} // namespace

const NativeCase* FindNativeCase(const char* name) {
  if (name == 0) {
    return 0;
  }
  for (int index = 0; index < (int)(sizeof(kCases) / sizeof(kCases[0])); ++index) {
    if (strcmp(kCases[index].name, name) == 0) {
      return &kCases[index];
    }
  }
  return 0;
}

TGreatPower* ActiveNation() {
  return g_apNationStates[g_pSimMgr->GetPlayerCountry()];
}

short ActiveNationSlot() {
  return g_pSimMgr->GetPlayerCountry();
}
