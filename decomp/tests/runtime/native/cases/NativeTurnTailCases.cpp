#include "NativeCases.h"
#include "JsonArray.h"
#include "JsonObject.h"
#include "screens/ModalScreen.h"

#include "game/city/TCity.h"
#include "game/civilian_domain_types.h"
#include "game/globals/navy_globals.h"
#include "game/globals/nation_globals.h"
#include "game/globals/shared_globals.h"
#include "game/globals/ui_core_globals.h"
#include "game/globals/ui_widgets_globals.h"
#include "game/map/TMapMgr.h"
#include "game/military/TCivUnit.h"
#include "game/military/TArmyMgr.h"
#include "game/military_ui/TDiplomacyMgr.h"
#include "game/nation/TGreatPower.h"
#include "game/nation/TMinor.h"
#include "game/nation/TTurnStartEvent.h"
#include "game/navy/TShip.h"
#include "game/resource_domain_types.h"
#include "game/ui_core/THelpMgr.h"
#include "game/ui_screens/TSimMgr.h"

#include <stdlib.h>

namespace {

short OtherGreatPowerSlot(short activeNationSlot) {
  return activeNationSlot == 0 ? 1 : 0;
}

RuntimeActionResult RunProductionTurnState(NativeTransition& transition,
                                           eGamePhaseNewStyle turnStateCode) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  g_pSimMgr->turnStateCode = turnStateCode;
  srand(0x1234);

  JsonObject args;
  args.Set("turn_state", turnStateCode);
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  g_pSimMgr->AdvanceGlobalTurnStateMachine();
  return transition.Finish();
}

RuntimeActionResult CheckHumanDebt(NativeTransition& transition, signed char pressure,
                                   int messageCount) {
  TGreatPower* nation = ActiveNation();
  if (nation == 0 || g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("great-power pressure state is unavailable");
  }

  g_pSimMgr->difficultyLevel = kDifficultyEasy;
  nation->treasuryValue = pressure == 0 ? -100 : -10000;
  nation->diplomacyBudgetBase = 50000;
  nation->escalationCounter = 10;
  nation->pressureCounter = pressure;
  if (pressure == 4) {
    nation->city->stockByType[kResourceHardware] = 3;
    nation->city->stockByType[kResourceFurniture] = 1;
    nation->city->VerifyStocks();
  }

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  for (int message = 0; message < messageCount; ++message) {
    RuntimeActionResult armed = ModalScreen::PreArmOkay();
    if (!armed.Succeeded()) {
      return armed;
    }
  }
  char lost = 0;
  for (int nationSlot = 6; nationSlot >= 0; --nationSlot) {
    TGreatPower* slotNation = g_apNationStates[nationSlot];
    if (slotNation == 0) {
      continue;
    }
    if (slotNation->CheckBankruptcy()) {
      lost = 1;
    }
  }
  return transition.Finish(lost != 0);
}

} // namespace

RuntimeActionResult RunGreatPowerPressureHumanDebt(NativeTransition& transition) {
  return CheckHumanDebt(transition, 0, 0);
}

RuntimeActionResult RunGreatPowerPressureForcedSale(NativeTransition& transition) {
  // Acknowledge the warning, then the itemized report of goods sold.
  return CheckHumanDebt(transition, 4, 2);
}

RuntimeActionResult RunGreatPowerPressureBankruptcy(NativeTransition& transition) {
  return CheckHumanDebt(transition, 5, 1);
}

RuntimeActionResult RunGreatPowerPressureAiNoop(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("great-power pressure state is unavailable");
  }

  const short aiNationSlot = OtherGreatPowerSlot(ActiveNationSlot());
  TGreatPower* aiNation = g_apNationStates[aiNationSlot];
  if (aiNation == 0) {
    return RuntimeActionResult::Failure("the loaded game has no AI great-power slot");
  }

  aiNation->treasuryValue = -10000;
  aiNation->pressureCounter = 4;

  JsonObject args;
  args.Set("nation", static_cast<int>(aiNationSlot));
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  const char lost = aiNation->CheckBankruptcy();
  return transition.Finish(lost != 0);
}

RuntimeActionResult RunSeasonAdvanceClearsStatusFlags(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  g_pSimMgr->economicTurn = 4;
  g_pSimMgr->turnFlowStatusFlags = 0x51;
  g_pSimMgr->turnStateCode = kGamePhaseAdvanceSeason;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  g_pSimMgr->turnStateCode = kGamePhaseTechnology;
  g_pSimMgr->turnFlowStatusFlags = 0;
  g_pSimMgr->AdvanceSeason();
  return transition.Finish();
}

RuntimeActionResult RunTurnAlertsSkipFirstEconomicTurn(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  g_pSimMgr->economicTurn = 1;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  const char shown = ShowTurnAlertsForActiveNation();
  return transition.Finish(shown != 0);
}

RuntimeActionResult RunTurnAlertsLaterTurn(NativeTransition& transition) {
  if (g_pSimMgr == 0 || g_pDiplomacyTurnStateManager == 0) {
    return RuntimeActionResult::Failure("turn-alert state is unavailable");
  }

  g_pSimMgr->economicTurn = 3;
  g_pSimMgr->preferenceValues[8] = 1;
  g_pSimMgr->turnFlowStatusFlags = 0x1010;
  g_pDiplomacyTurnStateManager->lastDiplomaticEffortTurn = 0;
  g_lastTurnAlertTick = 0;
  g_nTurnCooldownDeferCounter = 0;
  ResetTurnAlertObservationForRuntimeTest();
  SetTurnAlertObservationOnlyForRuntimeTest(true);

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    SetTurnAlertObservationOnlyForRuntimeTest(false);
    return started;
  }

  ShowTurnAlertsForActiveNation();
  SetTurnAlertObservationOnlyForRuntimeTest(false);
  JsonArray alerts;
  for (int index = 0; index < TurnAlertObservationCountForRuntimeTest(); ++index) {
    alerts.Add(static_cast<int>(TurnAlertBodyIndexForRuntimeTest(index)));
  }
  return transition.Finish(alerts.Release());
}

RuntimeActionResult RunDiplomacyOfferGate(NativeTransition& transition) {
  if (g_pSimMgr == 0 || g_pMapContextActionManager == 0) {
    return RuntimeActionResult::Failure("diplomacy-offer gate state is unavailable");
  }

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  const bool showOffer = g_pMapContextActionManager->HasBattlesToReport() &&
                         g_pSimMgr->ReallyInTheGame(ActiveNationSlot());
  return transition.Finish(showOffer);
}

RuntimeActionResult RunQuarterGateOffDecade(NativeTransition& transition) {
  if (g_pSimMgr == 0 || g_pDiplomacyTurnStateManager == 0) {
    return RuntimeActionResult::Failure("quarter-gate state is unavailable");
  }

  g_pSimMgr->economicTurn = 1;
  g_pDiplomacyTurnStateManager->lastProcessedNationSlot = ActiveNationSlot();

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  g_pSimMgr->turnStateCode = kGamePhaseAdvanceSeason;
  if (g_pDiplomacyTurnStateManager->lastProcessedNationSlot != -1) {
    const short lastProcessed = g_pDiplomacyTurnStateManager->lastProcessedNationSlot;
    g_pSimMgr->turnStateCode = lastProcessed == g_pSimMgr->activeNationSlot
                                   ? kGamePhaseCouncilVictory
                                   : kGamePhaseCouncilDefeat;
  }

  const short tick = g_pSimMgr->GetEconomicTurn();
  const bool decadeCinematic = (tick % 0x28) == 0 && g_pSimMgr->councilByDecade[tick / 0x28] != 0;
  return transition.Finish(decadeCinematic);
}

RuntimeActionResult RunReturnToMapClearsNoticeQueues(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  g_pSimMgr->turnStateCode = kGamePhaseTurnStart;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  g_pSimMgr->turnStateCode = kGamePhaseEndTurn;
  for (short nationSlot = 0; nationSlot < 7; ++nationSlot) {
    TGreatPower* nation = g_apNationStates[nationSlot];
    if (nation == 0) {
      continue;
    }
    if (!g_pSimMgr->ReallyInTheGame(nationSlot)) {
      continue;
    }
    if (nationSlot == ActiveNationSlot()) {
      // The base event's retail Execute is empty. These real objects exercise queue
      // insertion and destruction without displaying a modal or changing the world.
      // Insert after Begin: retail's non-serializable event classes cannot be saved.
      int priorCount = nation->turnStartEvents->GetCount();
      TTurnStartEvent* first = new TTurnStartEvent();
      TTurnStartEvent* second = new TTurnStartEvent();
      nation->AddTurnStartEvent(first);
      nation->AddTurnStartEvent(second);
      if (nation->turnStartEvents->GetCount() != priorCount + 2 ||
          nation->turnStartEvents->GetEntryByOrdinal(priorCount + 1) != first ||
          nation->turnStartEvents->GetEntryByOrdinal(priorCount + 2) != second) {
        return RuntimeActionResult::Failure("turn-start events were not appended in order");
      }
    }
    nation->InitializeDiplomacyNotices();
    nation->DisplayTurnStartEvents();
    if (nation->turnStartEvents->GetCount() != 0) {
      return RuntimeActionResult::Failure("displayed turn-start events were not freed");
    }
  }
  return transition.Finish();
}

RuntimeActionResult RunTurnStateDiplomacyPhase(NativeTransition& transition) {
  return RunProductionTurnState(transition, kGamePhaseDiplomacy);
}

RuntimeActionResult RunTurnStateDiplomacyOfferGate(NativeTransition& transition) {
  if (g_pMapContextActionManager == 0) {
    return RuntimeActionResult::Failure("diplomacy-offer gate state is unavailable");
  }
  g_pMapContextActionManager->battlesToReport = false;
  return RunProductionTurnState(transition, kGamePhaseBattleReport);
}

RuntimeActionResult RunTurnStateQuarterGate(NativeTransition& transition) {
  if (g_pSimMgr == 0 || g_pDiplomacyTurnStateManager == 0) {
    return RuntimeActionResult::Failure("quarter-gate state is unavailable");
  }
  g_pSimMgr->economicTurn = 1;
  g_pDiplomacyTurnStateManager->lastProcessedNationSlot = ActiveNationSlot();
  return RunProductionTurnState(transition, kGamePhaseCouncil);
}

RuntimeActionResult RunTurnStateReturnToMap(NativeTransition& transition) {
  return RunProductionTurnState(transition, kGamePhaseTurnStart);
}

RuntimeActionResult RunTurnStateCombatMoves(NativeTransition& transition) {
  return RunProductionTurnState(transition, kGamePhaseCombat);
}

RuntimeActionResult RunTurnStateMilitaryCleanup(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }
  g_pSimMgr->economicTurn = 2;
  return RunProductionTurnState(transition, kGamePhaseProduction);
}

RuntimeActionResult RunNewspaperNavyGrowthRewardLevels(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  if (nation == 0) {
    return RuntimeActionResult::Failure("the loaded fixture has no active great power");
  }

  nation->pendingActionStatus.byAction[0] = 0x32;
  nation->pendingActionPayload[0] = 1;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  for (short nationSlot = 0; nationSlot < 7; ++nationSlot) {
    if (!g_pSimMgr->ReallyInTheGame(nationSlot)) {
      continue;
    }
    TGreatPower* slotNation = g_apNationStates[nationSlot];
    if (slotNation != 0) {
      slotNation->MarkAllPendingStatusFlagsHandled();
    }
  }
  return transition.Finish();
}

RuntimeActionResult RunEliminationPhaseWithLandedGreatPowers(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("elimination state is unavailable");
  }

  srand(0x1234);
  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  // 0x19: the elimination/game-over case of AdvanceGlobalTurnStateMachine —
  // player-loss check, region-less major removal, minor-slot status updates,
  // then victory/next-phase dispatch.
  g_pSimMgr->turnStateCode = kGamePhaseEliminations;
  g_pSimMgr->AdvanceGlobalTurnStateMachine();
  return transition.Finish();
}

RuntimeActionResult RunOpeningCivilianGrant(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  if (nation == 0 || nation->city == 0 || g_pSimMgr == 0 || g_pGlobalMapState == 0) {
    return RuntimeActionResult::Failure("opening civilian grant state is unavailable");
  }

  g_pSimMgr->difficultyLevel = kDifficultyIntroductory;
  g_pSimMgr->scenarioMapIndexPlusOne = 0;
  nation->diplomacyEligibility = 1;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  TCity* city = nation->city;
  short result1 = g_pGlobalMapState->FindRecruitTile(nation->homeTileIndex, 0);
  TCivUnit* civ1 = new TCivUnit();
  civ1->ICivUnit(kCivilianUnitProspector, result1, nation->nationSlot);

  short result2 = g_pGlobalMapState->FindRecruitTile(nation->homeTileIndex, 1);
  TCivUnit* civ2 = new TCivUnit();
  civ2->ICivUnit(kCivilianUnitEngineer, result2, nation->nationSlot);

  city->orderCountByType[1] += 2;

  if (g_pSimMgr->difficultyLevel == kDifficultyIntroductory && nation->diplomacyEligibility) {
    city->orderCountByType[1] += 6;

    short result3 = g_pGlobalMapState->FindRecruitTile(nation->homeTileIndex, 0);
    TCivUnit* civ3 = new TCivUnit();
    civ3->ICivUnit(kCivilianUnitProspector, result3, nation->nationSlot);

    short result4 = g_pGlobalMapState->FindRecruitTile(nation->homeTileIndex, 0);
    TCivUnit* civ4 = new TCivUnit();
    civ4->ICivUnit(kCivilianUnitMiner, result4, nation->nationSlot);

    short result5 = g_pGlobalMapState->FindRecruitTile(nation->homeTileIndex, 0);
    TCivUnit* civ5 = new TCivUnit();
    civ5->ICivUnit(kCivilianUnitFarmer, result5, nation->nationSlot);
  }

  return transition.Finish();
}

RuntimeActionResult RunDealBookTurnStop(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }
  g_pSimMgr->turnStateCode = kGamePhaseDealBook;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }
  g_pSimMgr->AdvanceGlobalTurnStateMachine();
  return transition.FinishTurnStop("deal_book", json_value_init_string("DealBook"));
}

RuntimeActionResult RunCityAndTransportTurnStop(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }
  g_pSimMgr->turnStateCode = kGamePhaseCityAndTransport;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }
  g_pSimMgr->turnStateCode = kGamePhaseLossCheck;
  g_pSimMgr->DoCityAndTransport();
  return transition.Finish();
}

RuntimeActionResult RunOpeningHomeCitySetup(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  g_bMultiplayerScenarioSetupActive = 0;

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  for (int nationSlot = 0; nationSlot < 7; ++nationSlot) {
    TGreatPower* nation = g_apNationStates[nationSlot];
    if (nation == 0 || nation->IsRemote() || g_bMultiplayerScenarioSetupActive != 0) {
      continue;
    }
    nation->PlaceCity(-1, 0);
  }

  return transition.Finish();
}

RuntimeActionResult RunNewspaperPendingStatus(NativeTransition& transition) {
  if (g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("turn state is unavailable");
  }

  for (short nationSlot = 0; nationSlot < 7; ++nationSlot) {
    if (!g_pSimMgr->ReallyInTheGame(nationSlot)) {
      continue;
    }
    TGreatPower* nation = g_apNationStates[nationSlot];
    if (nation == 0) {
      continue;
    }
    nation->pendingActionStatus.byAction[0] = 0x32;
    nation->pendingActionPayload[0] = 3;
    nation->pendingActionStatus.byAction[1] = 0x32;
    nation->pendingActionPayload[1] = 6;
    nation->pendingActionStatus.byAction[3] = 0x32;
    nation->pendingActionPayload[3] = -1;
  }

  RuntimeActionResult started = transition.Begin(JsonNullValue());
  if (!started.Succeeded()) {
    return started;
  }

  for (short eligibleSlot = 0; eligibleSlot < 7; ++eligibleSlot) {
    if (!g_pSimMgr->ReallyInTheGame(eligibleSlot)) {
      continue;
    }
    TGreatPower* nation = g_apNationStates[eligibleSlot];
    if (nation != 0) {
      nation->MarkAllPendingStatusFlagsHandled();
    }
  }
  return transition.Finish();
}
