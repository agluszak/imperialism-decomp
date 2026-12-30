#include "NativeCases.h"

#include "RuntimeGameStateCapture.h"
#include "RuntimeRun.h"
#include "flows/LoadGameFlow.h"
#include "game/globals/assets_globals.h"
#include "game/globals/map_globals.h"
#include "game/ui_widgets/TSoundPlayer.h"
#include "scenarios/RuntimeScenario.h"
#include "scenarios/RuntimeTestFactory.h"

#include <stdlib.h>

namespace {

class NativeTransitionOracleCase : public RuntimeScenario {
public:
  bool RequiresFixture() const override {
    return true;
  }

protected:
  RuntimeFlow* NavigationFlow() override {
    return &loadGameFlow;
  }

  void OnCombinedMapReady() override {
    const char* name = getenv("IMPERIALISM_NATIVE_CASE");
    if (name == 0 || name[0] == '\0') {
      FailScenario("IMPERIALISM_NATIVE_CASE is unset");
      return;
    }

    NativeTransition transition(RunState());
    // LoadGameFlow skips TViewMgr::SetUpMainMenuScreen. Restore its active
    // track before seeding so Deal Book requests poll the same playlist.
    g_pSfxPlaybackSystem->ResetPlayList();
    g_pSfxPlaybackSystem->AddToPlayList(6);
    g_pSfxPlaybackSystem->PlayRandomTrack();
    srand(0x1234);
    g_mapGenLcgState = 0x1234;
    g_zoneStatusCodePrngSeed = 0x1234;
    // Idle audio polls before map load must not advance the seeded CRT stream.
    g_randomAudioCuePollCounter = 0;
    RunState().SetCapture("rng_contract_before", CaptureRuntimeRngStateForTests());
    const NativeCase* nativeCase = FindNativeCase(name);
    if (nativeCase == 0) {
      FailScenario("unknown native transition case");
      return;
    }

    RunState().SetCapture("native_case", json_value_init_string(nativeCase->name));
    RuntimeActionResult result = nativeCase->run(transition);
    if (!result.Succeeded()) {
      FailScenarioText((LPCSTR)result.FailureMessage());
      return;
    }
    RunState().SetCapture("rng_contract_after", CaptureRuntimeRngStateForTests());

    Pass();
  }

private:
  LoadGameFlow loadGameFlow;
};

} // namespace

RUNTIME_TEST_FACTORY(NativeTransitionOracleCase, NativeTransitionOracle)
