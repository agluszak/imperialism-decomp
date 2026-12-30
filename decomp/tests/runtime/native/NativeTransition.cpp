#include "NativeTransition.h"

#include "RuntimeGameStateCapture.h"
#include "RuntimeRun.h"
#include "game/globals/military_ui_globals.h"
#include "game/military_ui/TDiplomacyMgr.h"

NativeTransition::NativeTransition(RuntimeRun& run) : run_(run) {
  // ReadFrom leaves this transient table uninitialized. Seed ConveneCouncil's no-vote
  // sentinel before case setup so transitions without a ballot never publish heap residue.
  TDiplomacyMgr* diplomacy = g_pDiplomacyTurnStateManager;
  if (diplomacy != 0) {
    for (int province = 0; province < kDiplomacyPairMatrixEntries; ++province) {
      diplomacy->pendingPolicyTierMatrix[province] = -1;
    }
  }
}

RuntimeActionResult NativeTransition::Begin(JSON_Value* caseCapture) {
  if (caseCapture == 0) {
    return RuntimeActionResult::Failure("the transition case capture is unavailable");
  }
  TDiplomacyMgr* diplomacy = g_pDiplomacyTurnStateManager;
  if (diplomacy == 0 ||
      !CaptureSaveBackedGameState(run_, "before", diplomacy->pendingPolicyTierMatrix)) {
    json_value_free(caseCapture);
    return RuntimeActionResult::Failure("the before save-backed capture is unavailable");
  }
  run_.SetCapture("case", caseCapture);
  if (!run_.HasCapture("case")) {
    return RuntimeActionResult::Failure("the transition case capture is unavailable");
  }
  return RuntimeActionResult::Success();
}

RuntimeActionResult NativeTransition::Finish() {
  return CaptureResult(json_value_init_null());
}

RuntimeActionResult NativeTransition::Finish(bool result) {
  return CaptureResult(json_value_init_boolean(result ? 1 : 0));
}

RuntimeActionResult NativeTransition::Finish(int result) {
  return CaptureResult(json_value_init_number(result));
}

RuntimeActionResult NativeTransition::Finish(JSON_Value* result) {
  return CaptureResult(result);
}

RuntimeActionResult NativeTransition::FinishTurnStop(const char* stop, JSON_Value* continuation) {
  RuntimeActionResult finished = Finish(json_value_init_string(stop));
  if (!finished.Succeeded()) {
    json_value_free(continuation);
    return finished;
  }
  if (json_object_dotset_value(run_.Captures(), "after.ephemeral.continuation", continuation) !=
      JSONSuccess) {
    json_value_free(continuation);
    return RuntimeActionResult::Failure("turn continuation capture failed");
  }
  return finished;
}

RuntimeRun& NativeTransition::Run() const {
  return run_;
}

RuntimeActionResult NativeTransition::CaptureResult(JSON_Value* resultValue) {
  if (resultValue == 0) {
    return RuntimeActionResult::Failure("the transition result capture is unavailable");
  }
  run_.SetCapture("result", resultValue);
  if (!run_.HasCapture("result")) {
    return RuntimeActionResult::Failure("the transition result capture is unavailable");
  }
  TDiplomacyMgr* diplomacy = g_pDiplomacyTurnStateManager;
  if (diplomacy == 0 ||
      !CaptureSaveBackedGameState(run_, "after", diplomacy->pendingPolicyTierMatrix)) {
    return RuntimeActionResult::Failure("the after save-backed capture is unavailable");
  }
  return RuntimeActionResult::Success();
}
