#include "RuntimeScriptBases.h"
#include "RuntimeScriptMacros.h"
#include "RuntimeTestFactory.h"

#include "game/city/TCity.h"
#include "game/city/TTown.h"
#include "game/city_ui/TCityInteriorMinister.h"
#include "game/civilian_domain_types.h"
#include "game/globals/nation_globals.h"
#include "game/globals/shared_globals.h"
#include "game/globals/tactical_ui_globals.h"
#include "game/globals/trade_ui_globals.h"
#include "game/map/TMapMgr.h"
#include "game/nation/TForeignMinister.h"
#include "game/nation/TGreatPower.h"
#include "game/tactical_ui/TTechMgr.h"
#include "game/ui_screens/TSimMgr.h"
#include "game/ui_widgets/TTradeMgr.h"

#include <stdlib.h>
#include <string.h>

namespace {

class CityMinisterTestCase : public LoadedMapScriptScenario {
protected:
  void Script() override {
    RT_BEGIN();

    {
      // Retail scores immediately after loading beginning_of_game.imp.
      TGreatPower* first = g_apNationStates[0];
      RT_REQUIRE_NOT_NULL(first);
      RT_REQUIRE_NOT_NULL(g_apNationStates[1]);
      RT_REQUIRE_NOT_NULL(g_apSecondaryNationStateSlots[7]);
      RT_REQUIRE(first->GetPeaceThreat(1) == 0.0f);
      RT_REQUIRE(first->GetArmyRatioWithAlly(1, 7) == 2.5f);
      RT_REQUIRE(first->GetNavyRatioWithAlly(1, 7) == 1.5f);

      TGreatPower* ai = g_apNationStates[g_pSimMgr->GetPlayerCountry() == 0 ? 1 : 0];
      TCityInteriorMinister* minister = ai->interiorMinister;
      RT_REQUIRE_NOT_NULL(minister);
      RT_REQUIRE_NOT_NULL(ai->city);
      RT_REQUIRE_NOT_NULL(ai->foreignMinister);

      // The first MSVC rand() % 100 is 74 for seed 11 and 75 for seed 42. The roll
      // selects the textile resource, while both bids use the full requested amount.
      short* priority = ai->foreignMinister->purchasePriorityByResource;
      priority[kResourceCotton] = priority[kResourceWool] = 0;
      memset(minister->orderMetricTable, 0, sizeof(minister->orderMetricTable));
      minister->orderMetricTable[0] = 4;
      srand(11);
      minister->DetermineTradeBid(ai->city);
      RT_REQUIRE_EQ(4, priority[kResourceCotton]);
      RT_REQUIRE_EQ(0, priority[kResourceWool]);
      srand(42);
      minister->DetermineTradeBid(ai->city);
      RT_REQUIRE_EQ(4, priority[kResourceCotton]);
      RT_REQUIRE_EQ(4, priority[kResourceWool]);

      // Retail consumes ten tie breaks here. Deferring swaps until the end of each
      // pass picks the same winner but leaves the next turn four draws behind.
      const short scores[] = {0, 0, 1, 0, 1, 2, -1};
      memcpy(minister->orderShortTableDC, scores, sizeof(scores));
      minister->orderMetricTable[0] = 0;
      srand(1053939610);
      minister->ChooseAndMarkNextCityProductionCommand();
      RT_REQUIRE_EQ(22565, rand());
    }

    {
      // Nation 1 has Bill as foreign minister. With two free cargo slots, the first
      // timber offer can use both, but a one-unit deal leaves no quota for a second.
      TGreatPower* buyer = g_apNationStates[1];
      TForeignMinister* minister = buyer->foreignMinister;
      RT_REQUIRE_NOT_NULL(minister);
      RT_REQUIRE_NOT_NULL(g_apSecondaryNationStateSlots[17]);
      RT_REQUIRE_NOT_NULL(g_apSecondaryNationStateSlots[19]);
      g_pTradeMgr->UpdatePrice(kResourceCoal, 105);
      g_pTradeMgr->UpdatePrice(kResourceIron, 105);
      buyer->availableMerchantCapacity = 2;
      minister->purchasePriorityByResource[kResourceTimber] = 0;
      minister->tradePartnerEnabled[kResourceTimber] = 1;
      short before = buyer->purchasedItemsByResource[kResourceTimber];
      minister->ReplyToTradeOffer(17, 1, 101, kResourceTimber);
      RT_REQUIRE_EQ(before + 1, buyer->purchasedItemsByResource[kResourceTimber]);
      minister->ReplyToTradeOffer(19, 11, 101, kResourceTimber);
      RT_REQUIRE_EQ(before + 1, buyer->purchasedItemsByResource[kResourceTimber]);
    }

    {
      // Nation 5 starts with no miner. Its city minister requests one for coal,
      // even though the map's company filter has no civilian entry for coal.
      TGreatPower* owner = g_apNationStates[5];
      RT_REQUIRE_NOT_NULL(owner);
      TCityInteriorMinister* minister = owner->interiorMinister;
      RT_REQUIRE_NOT_NULL(minister);
      g_pTechMgr->universityRecruitmentAvailabilityByNation[5]
          .availableByCategory[kCivilianUnitMiner] = 1;
      memset(minister->civilianOrderDemandByResourceType, 0,
             sizeof(minister->civilianOrderDemandByResourceType));
      minister->civilianOrderDemandByResourceType[kResourceCoal] = 4;
      minister->pendingRecruitmentCommandIndex = -1;
      minister->ShopForCivilians();
      RT_REQUIRE_EQ(kCivilianUnitMiner, minister->pendingRecruitmentCommandIndex);
    }

    {
      // Only the center tile changes. Gate 2 uses the owner's technology (four
      // cotton), while gate 4 uses the tile's development level (one cotton).
      TCity* city = g_apNationStates[0]->city;
      RT_REQUIRE_NOT_NULL(city);
      RT_REQUIRE_NOT_NULL(city->homeTownMarker);
      TTown town;
      town.ITown("Cotton", city->HomeTownTileId(), true, 0);
      TTerrainStateRecord& tile = g_pGlobalMapState->terrainStateTable[town.tileIndex];
      tile.ownerNationTag = 0;
      tile.resourceTypeByEdge[0] = kResourceCotton;
      tile.developmentClassNibbles = 0;
      g_pTechMgr->capabilityValueByNationAndResource[0][kResourceCotton] = 3;
      tile.gateFlag = 2;
      town.CalculateCityResources();
      short upgraded = town.resourceYieldByType[kResourceCotton];
      tile.gateFlag = 4;
      town.CalculateCityResources();
      RT_REQUIRE_EQ(upgraded - 3, town.resourceYieldByType[kResourceCotton]);
    }

    {
      // The AI values fish toward a two-unit food shortage. A city at the
      // proposed site raises that contribution from two to three.
      TGreatPower* owner = g_apNationStates[5];
      TCityInteriorMinister* minister = owner->interiorMinister;
      short site = g_pGlobalMapState->cityScoreTable[4].cityTileIndex;
      RT_REQUIRE(site >= 0);
      TTerrainStateRecord& tile = g_pGlobalMapState->terrainStateTable[site];
      tile.ownerNationTag = 5;
      tile.developmentClassNibbles = 0;
      tile.resourceTypeByEdge[1] = kResourceKindNone;
      owner->needCurrentByType[kResourceFish] = 0;
      owner->needCurrentByType[kResourceLivestock] =
          owner->city->GetUnmetNeeds()[kResourceLivestock] - 2;
      tile.resourceTypeByEdge[0] = kResourceGems;
      short withGems = minister->EvaluateResources(site);
      tile.resourceTypeByEdge[0] = kResourceFish;
      RT_REQUIRE_EQ(withGems + 3, minister->EvaluateResources(site));
    }

    {
      // With seed 1, draw six (24) clears the price test. Draw seven (78) fails.
      // Oil Drilling moves horses from the sixth roll to the seventh.
      TGreatPower* seller = g_apNationStates[1];
      seller->merchantCapacity = 5;
      seller->city->stockByType[kResourceOil] = 8;
      seller->city->stockByType[kResourceHorses] = 6;
      g_pTradeMgr->UpdatePrice(kResourceOil, 225);
      g_pTradeMgr->UpdatePrice(kResourceHorses, 225);
      for (int researched = 0; researched <= 1; ++researched) {
        g_pTechMgr->techStatusRows[1].techStatusByTechId[19] = researched ? 2 : 0;
        seller->itemPotentials[kResourceOil] = 0;
        seller->itemPotentials[kResourceHorses] = 0;
        srand(1);
        seller->foreignMinister->DoUsualSubsidyRule();
        RT_REQUIRE_EQ(researched ? 4 : 0, seller->itemPotentials[kResourceOil]);
        RT_REQUIRE_EQ(researched ? 0 : 3, seller->itemPotentials[kResourceHorses]);
        RT_REQUIRE_EQ(researched ? 29358 : 11478, rand());
      }
    }

    RT_PASS();
    RT_END();
  }
};

} // namespace

RUNTIME_TEST_FACTORY(CityMinisterTestCase, CityMinisterTest)
