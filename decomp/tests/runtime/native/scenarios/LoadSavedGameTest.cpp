#include "RuntimeScriptBases.h"
#include "RuntimeScriptMacros.h"
#include "RuntimeGameStateCapture.h"
#include "RuntimeTestFactory.h"
#include "screens/StrategicMapScreen.h"

#include "game/assets/TAssetMgr.h"
#include "game/core/global_data_tables.h"
#include "game/globals/shared_globals.h"
#include "game/globals/ui_core_globals.h"
#include "game/map/TMapMgr.h"
#include "game/map/TMapUberPicture.h"
#include "game/map/TNavyMission.h"
#include "game/map/TZone.h"
#include "game/map_ui/TMapDialog.h"
#include "game/nation/TGreatPower.h"
#include "game/navy/TMapOrderChildLinkNode.h"
#include "game/navy/TOcean.h"
#include "game/navy/TShip.h"
#include "game/turn_event_codes.h"
#include "game/ui_core/TMacViewMgr.h"
#include "game/ui_screens/TSimMgr.h"

namespace {

// A retail save loads into a playable map: the turn is sane, the map view built both of the
// children the load path is responsible for, the viewport lands tile-aligned, and no commodity
// carries both a purchase and a sale in its history -- mixed history is the signature of a
// misread trade record rather than of a real game state.
class LoadFixtureTestCase : public LoadedMapScriptScenario {
protected:
  virtual RuntimeActionResult CheckFixtureScores() {
    return RuntimeActionResult::Success();
  }

  void Script() override {
    RT_BEGIN();

    // Publish the loaded save plus runtime-only state immediately after the fixture
    // reaches its stable script boundary, before any viewport/UI operation below.
    RT_REQUIRE(CaptureSaveBackedGameState(RunState(), "game_state"));
    RT_REQUIRE(g_pSimMgr->economicTurn >= 0);
    // Reloading the map replaces the mini flags and keeps the naval gauges alive.
    RT_REQUIRE(g_pMacViewMgr != 0);
    RT_REQUIRE(g_pMacViewMgr->flagWorld != 0);
    RT_REQUIRE(g_pMacViewMgr->gaugeWorld != 0);

    // The map view can exist a tick before its children do, so these wait rather than failing
    // outright; a genuinely absent child still fails, as a timeout naming the specific
    // condition instead of a spurious first-tick failure. Reported separately because they are
    // built by different paths.
    RT_AWAIT(StrategicMap().HasMiniMap(), kObserveUiStateChanged);
    RT_AWAIT(StrategicMap().HasEndTurnControl(), kObserveUiStateChanged);

    RT_REQUIRE(StrategicMap().HasDialog());
    RT_DO("centre the loaded viewport", StrategicMap().SetViewportCell(2, 2));
    RT_REQUIRE(ViewportIsTileAligned());

    RT_REQUIRE_EQ(-1, FirstResourceWithMixedTradeHistory());
    RT_DO("check the loaded map scores", CheckFixtureScores());
    RT_PASS();

    RT_END();
  }

private:
  bool ViewportIsTileAligned() const {
    const int x = StrategicMap().ViewportOriginX();
    const int y = StrategicMap().ViewportOriginY();
    return x >= 0 && y >= 0 && (x & 0x3f) == 0;
  }

  // -1 when every commodity's history is consistent; otherwise the first offending resource,
  // so the assertion reports which one rather than only that one exists.
  short FirstResourceWithMixedTradeHistory() const {
    TGreatPower* player = g_apNationStates[g_pSimMgr->GetPlayerCountry()];
    if (player == 0) {
      return -1;
    }
    for (short resource = 0; resource < 0x11; ++resource) {
      bool sawPurchase = false;
      bool sawSale = false;
      short entryCount = player->GetNumDealsIn(resource);
      for (short ordinal = 1; ordinal <= entryCount; ++ordinal) {
        short kind = 0;
        short value = 0;
        short targetNation = 0;
        int payload = 0;
        player->GetDealInfo(resource, ordinal, &kind, &value, &targetNation, &payload);
        sawPurchase = sawPurchase || kind == kTrackedSlotOfferEntry;
        sawSale = sawSale || kind == kTrackedSlotAcceptEntry;
      }
      if (sawPurchase && sawSale) {
        return resource;
      }
    }
    return -1;
  }
};

class LoadSavedGameTestCase : public LoadFixtureTestCase {
protected:
  RuntimeActionResult CheckFixtureScores() override {
    // Each tile borders one matching province and five tiles of the same sea zone.
    TZone* zone = g_pActiveMapOrderContext->Seath(17);
    Province* provinces = g_pGlobalMapState->cityScoreTable;
    return RuntimeActionResult::Require(
        TZone::ScoreCoastalTile(245, zone, &provinces[4]) == 5100 &&
            TZone::ScoreCoastalTile(246, zone, &provinces[5]) == 5100,
        "expected the retail coastal score of 5100 for tiles 245 and 246");
  }
};

class LoadMidgameNavyTestCase : public LoadFixtureTestCase {
protected:
  RuntimeActionResult CheckFixtureScores() override {
    // The save contains one full-strength frigate each for nations 0 and 6.
    const short nations[2] = {0, 6};
    TShip* frigate = TShip::GetFirst();
    TShip* ship = frigate;
    for (int i = 0; i < 2; ++i) {
      short nation = nations[i];
      if (ship == 0 || ship->nation != nation || ship->type != 3 || ship->strength != 900) {
        return RuntimeActionResult::Failure("missing full-strength frigate in midgame navy save");
      }
      float score = TNavyMission::ScoreNationMatch(nation, ship->location);
      if (!(score > 153.399f && score < 153.401f)) {
        return RuntimeActionResult::Failure("expected the retail frigate score of 153.4");
      }
      ship = ship->next;
    }

    // One point of damage drops categories 0-2 to zero but retains all 50 points of category 3.
    TMapOrderChildLinkNode order(frigate, 0);
    TNavyMission mission;
    int lack[9] = {0};
    --frigate->strength;
    mission.orderList = &order;
    int total = mission.AccumulateLack(lack, true);
    ++frigate->strength;
    return RuntimeActionResult::Require(total == -50 && lack[8] == -50,
                                        "a damaged frigate must retain its fourth category");
  }
};

class LoadMidgameCityTasksTestCase : public LoadFixtureTestCase {};
class LoadMidgameTransportRequestsTestCase : public LoadFixtureTestCase {};

// The harness's fallback when IMPERIALISM_RUNTIME_TEST names a test this binary does not have.
// Failing loudly beats passing vacuously: a typo in the name would otherwise look like a green
// run of nothing.
class UnknownRuntimeTestCase : public ManagersReadyScriptScenario {
protected:
  void Script() override {
    RT_BEGIN();
    RT_FAIL("unknown compiled runtime test: IMPERIALISM_RUNTIME_TEST names a test that is not "
            "in this binary");
    RT_END();
  }
};

} // namespace

RUNTIME_TEST_FACTORY(LoadSavedGameTestCase, LoadSavedGameTest)
RUNTIME_TEST_FACTORY(LoadMidgameNavyTestCase, LoadMidgameNavyTest)
RUNTIME_TEST_FACTORY(LoadMidgameCityTasksTestCase, LoadMidgameCityTasksTest)
RUNTIME_TEST_FACTORY(LoadMidgameTransportRequestsTestCase, LoadMidgameTransportRequestsTest)
RUNTIME_TEST_FACTORY(UnknownRuntimeTestCase, UnknownRuntimeTest)
