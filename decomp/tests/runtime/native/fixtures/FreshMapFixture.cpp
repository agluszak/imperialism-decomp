#include "FreshMapFixture.h"

#include "game/city/TCity.h"
#include "game/city/TTown.h"
#include "game/globals/nation_globals.h"
#include "game/map/TMission.h"
#include "game/nation/TAutoGreatPower.h"
#include "game/nation/TGreatPower.h"
#include "game/ui_core/TSortedList.h"

namespace FreshMapFixture {

void InitializeHomeMarkers() {
  // ITown leaves this byte untouched on the initial home marker. Give the
  // fresh fixture a known value before any turn or save can observe it.
  for (int slot = 0; slot < kMajorNationCount; ++slot) {
    TGreatPower* nation = g_apNationStates[slot];
    TCity* city = nation != 0 ? nation->city : 0;
    if (city != 0 && city->homeTownMarker != 0) {
      city->homeTownMarker->hasAdjacentCity = false;
    }
  }
}

// TMission leaves onHold uninitialized, but the save records it verbatim.
// Exercise both values in the same round trip.
void SetMissionHoldsForSave() {
  for (int slot = 0; slot < kMajorNationCount; ++slot) {
    TGreatPower* nation = g_apNationStates[slot];
    if (nation == 0 || !nation->IsKindOf(RUNTIME_CLASS(TAutoGreatPower))) {
      continue;
    }
    TSortedList* queue = static_cast<TAutoGreatPower*>(nation)->missionQueue;
    const int count = queue != 0 ? queue->GetCount() : 0;
    for (int ordinal = 1; ordinal <= count; ++ordinal) {
      TMission* mission = static_cast<TMission*>(queue->GetEntryByOrdinal(ordinal));
      mission->Hold(ordinal == 1);
    }
  }
}

} // namespace FreshMapFixture
