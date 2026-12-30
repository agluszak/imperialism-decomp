#include "RuntimeScriptBases.h"
#include "RuntimeScriptMacros.h"
#include "RuntimeTestFactory.h"

#include "game/city/TCity.h"
#include "game/city_ui/TCityInteriorMinister.h"
#include "game/globals/nation_globals.h"
#include "game/globals/shared_globals.h"
#include "game/globals/trade_ui_globals.h"
#include "game/nation/TForeignMinister.h"
#include "game/nation/TGreatPower.h"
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

    RT_PASS();
    RT_END();
  }
};

} // namespace

RUNTIME_TEST_FACTORY(CityMinisterTestCase, CityMinisterTest)
