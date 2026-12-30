#include "RuntimeScriptBases.h"
#include "RuntimeScriptMacros.h"
#include "RuntimeTestFactory.h"
#include "fixtures/FreshMapFixture.h"
#include "flows/EndTurnFlow.h"

#include "game/globals/game_session_globals.h"
#include "game/ui_screens/TSimMgr.h"

namespace {

// One end turn on Easy. The economic turn must advance by exactly one and the game must come
// back to a playable strategic map, rather than into the game-over/opening-cinematic path.
class EndTurnTestCase : public EasyMapScriptScenario {
public:
protected:
  void Script() override {
    RT_BEGIN();

    FreshMapFixture::InitializeHomeMarkers();
    // After world setup, mute CD playback for this deterministic turn.
    // Time-dependent track selection consumes the simulation's rand() stream.
    g_pSimMgr->preferenceValues[kCdAudioVolumePreference] = 0;
    RT_RUN(endTurn.RejectOffers().ExpectExactlyOneTurn().ToNextStrategicMap(*this));
    RT_REQUIRE_EQ(endTurn.StartingTurn() + 1, endTurn.EndingTurn());
    RT_PASS();

    RT_END();
  }

private:
  enum { kCdAudioVolumePreference = 3 };
  EndTurnFlow endTurn;
};

} // namespace

RUNTIME_TEST_FACTORY(EndTurnTestCase, EndTurnTest)
