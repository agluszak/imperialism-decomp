#include "NativeCases.h"
#include "JsonArray.h"
#include "JsonObject.h"

#include "game/city/TCity.h"
#include "game/city/TShipOrder.h"
#include "game/city/TUnitOrder.h"
#include "game/civilian_domain_types.h"
#include "game/city_ui/TCountry.h"
#include "game/city_ui/TLongintList.h"
#include "game/globals/navy_globals.h"
#include "game/globals/nation_globals.h"
#include "game/globals/shared_globals.h"
#include "game/globals/game_session_globals.h"
#include "game/globals/tactical_ui_globals.h"
#include "game/map/TMapMgr.h"
#include "game/map/map_records.h"
#include "game/military/TMilitaryUnit.h"
#include "game/military_domain_types.h"
#include "game/nation/TGreatPower.h"
#include "game/navy/TAdmiral.h"
#include "game/navy/TOcean.h"
#include "game/navy/TShip.h"
#include "game/resource_domain_types.h"
#include "game/tactical_ui/TTechMgr.h"
#include "game/ui_core/CIterator.h"
#include "game/ui_screens/TSimMgr.h"

#include <stdlib.h>
#include <string.h>

namespace {

short SeedNonCapitalOwnedRegionDevelopment(TGreatPower* nation) {
  if (nation == 0 || nation->city == 0 || nation->ownedRegionList == 0) {
    return -1;
  }

  const short economicTurn = g_pSimMgr->GetEconomicTurn();
  const short homeTile = static_cast<short>(nation->homeTileIndex);
  TLongintList* regions = nation->ownedRegionList;
  const int totalRegions = regions->GetSize();
  short chosenId = -1;

  for (int ordinal = 1; ordinal <= totalRegions; ++ordinal) {
    const short regionId = static_cast<short>(regions->At(ordinal));
    Province& record = g_pGlobalMapState->cityScoreTable[regionId];
    record.lastTurnTick = economicTurn;
    if (chosenId == -1 && record.cityTileIndex != homeTile && record.linkedRegionCount > 0) {
      chosenId = regionId;
    }
  }
  if (chosenId == -1) {
    return -1;
  }

  Province& chosen = g_pGlobalMapState->cityScoreTable[chosenId];
  chosen.lastTurnTick = static_cast<short>(economicTurn - 6);
  chosen.developmentStage = 0;
  memset(chosen.resourceDevelopmentCounts, 0, sizeof(chosen.resourceDevelopmentCounts));

  const StrategicTileIndex linked = chosen.linkedTileIndices[0];
  TTerrainStateRecord& tile = g_pGlobalMapState->terrainStateTable[linked];
  tile.resourceTypeByEdge[0] = static_cast<signed char>(kResourceCotton);
  tile.resourceTypeByEdge[1] = static_cast<signed char>(kResourceKindNone);
  tile.developmentClassNibbles = 3;

  nation->city->productionOrderTable[1] = 4;
  return chosenId;
}

} // namespace

RuntimeActionResult RunOwnedRegionDevelopment(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  const short regionId = SeedNonCapitalOwnedRegionDevelopment(nation);
  if (regionId < 0) {
    return RuntimeActionResult::Failure(
        "the loaded fixture has no non-capital owned province with linked tiles");
  }

  JsonObject args;
  args.Set("nation", static_cast<int>(ActiveNationSlot()));
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  nation->AdvanceRegionDevelopment();
  const Province& record = g_pGlobalMapState->cityScoreTable[regionId];
  JsonObject province;
  province.Set("province", static_cast<int>(regionId));
  province.Set("owner", static_cast<int>(record.ownerNationCode));
  province.Set("dev_stage", static_cast<int>(record.developmentStage));
  province.Set("last_turn", static_cast<int>(record.lastTurnTick));
  JsonArray devCounts;
  for (int index = 0; index < 10; ++index) {
    devCounts.Add(static_cast<int>(record.resourceDevelopmentCounts[index]));
  }
  province.Set("dev_counts", devCounts.Release());
  JsonObject result;
  result.Set("provinces", province.Release());
  return transition.Finish(result.Release());
}

RuntimeActionResult RunCityAndTransportPhase(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  if (SeedNonCapitalOwnedRegionDevelopment(nation) < 0) {
    return RuntimeActionResult::Failure(
        "the loaded fixture has no non-capital owned province with linked tiles");
  }
  // Exercise an early civilian order, two shipyard rows and the merchant
  // award together, so both summary order and RNG consumption are observable.
  nation->city->buildOrderSlots[9 + kCivilianUnitForester]->quantity = 1;
  nation->city->shipOrderSlots[0]->quantity = 2;
  nation->city->shipOrderSlots[1]->quantity = 1;
  nation->pendingActionStatus.byAction[10] = 0x32;

  JsonObject args;
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  // Deterministic CRT seed so retail-vs-recomp differentials see identical
  // rand() streams (interior-minister tie-breaks consume rand()).
  srand(0x1234);
  g_pSimMgr->DoCityAndTransport();
  return transition.Finish();
}

RuntimeActionResult RunNavyGrowthPending(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  if (nation == 0) {
    return RuntimeActionResult::Failure("the loaded fixture has no active great power");
  }
  if (g_pNavyPrimaryOrderListHead != 0 || g_pNavySecondaryOrderListHead != 0) {
    return RuntimeActionResult::Failure("the loaded fixture already has navy objects");
  }
  if (g_pActiveMapOrderContext == 0 ||
      g_pActiveMapOrderContext->GetPortZone(ActiveNationSlot()) == 0) {
    return RuntimeActionResult::Failure(
        "the loaded fixture has no port zone for the active nation");
  }

  nation->pendingActionStatus.byAction[0] = 0x32;

  JsonObject args;
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  g_pSimMgr->DoCityAndTransport();
  return transition.Finish();
}

RuntimeActionResult RunArmyGrowthSelectedGeneral(NativeTransition& transition) {
  TGreatPower* nation = ActiveNation();
  if (nation == 0 || g_pTechMgr == 0 || g_pSimMgr == 0) {
    return RuntimeActionResult::Failure("the loaded fixture has no active great power");
  }

  nation->pendingActionStatus.byAction[1] = 0x32;

  JsonObject args;
  RuntimeActionResult started = transition.Begin(args.Release());
  if (!started.Succeeded()) {
    return started;
  }

  g_pTechMgr->ActivateLandUnit(kMilitaryUnitGeneralEra2, ActiveNationSlot());
  g_pSimMgr->DoCityAndTransport();
  return transition.Finish();
}
