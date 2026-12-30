#include "EngineerDialogScreen.h"

#include "ModalScreen.h"
#include "RuntimeUiDriver.h"

#include "game/ui_screens/TUpDownPictureButton.h"
#include "game/ui_tags_city.h"
#include "game/ui_tags_common.h"

namespace {

RuntimeActionResult ArmChoice(unsigned long tag) {
  return ModalScreen::PreArmDismiss(
      RuntimeControlSelector(kControlTagDialog, tag, RUNTIME_CLASS(TUpDownPictureButton)));
}

} // namespace

RuntimeActionResult EngineerDialogScreen::ArmCancel() {
  return ArmChoice(kControlTagCncl);
}

RuntimeActionResult EngineerDialogScreen::ArmConstruction(UnitOrder order) {
  switch (order) {
  case kUnitOrderBuildDepot:
    return ArmChoice(kSummaryTagRail);
  case kUnitOrderBuildPort:
    return ArmChoice(kControlTagPort);
  case kUnitOrderBuildFort:
    return ArmChoice(kControlTagFort);
  default:
    return RuntimeActionResult::Failure("unsupported engineer construction order");
  }
}
