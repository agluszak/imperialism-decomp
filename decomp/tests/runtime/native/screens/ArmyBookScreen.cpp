#include "ArmyBookScreen.h"

#include "game/assets/TAssetMgr.h"
#include "game/core/global_data_tables.h"
#include "game/military/TGarrisonView.h"
#include "game/military_ui/TArmyCheckBox.h"
#include "game/turn_event_codes.h"
#include "game/ui_core/TView.h"
#include "game/ui_core/TWindow.h"
#include "game/ui_tags_common.h"

ArmyBookScreen::ArmyBookScreen() : book(0) {}

RuntimeActionResult ArmyBookScreen::Open() {
  if (book != 0) {
    return RuntimeActionResult::Success();
  }
  if (g_pAssetMgr == 0) {
    return RuntimeActionResult::Failure("cannot open the army book: no asset manager");
  }
  book = static_cast<TWindow*>(g_pAssetMgr->GetDialog(kTurnEventGarrison));
  if (book == 0) {
    return RuntimeActionResult::Failure(
        "cannot open the army book: the garrison turn event resolved no dialog node");
  }
  if (GarrisonPage() == 0) {
    return RuntimeActionResult::Failure(
        "the army book opened without building a TGarrisonView content page");
  }
  return RuntimeActionResult::Success();
}

bool ArmyBookScreen::IsOpen() const {
  return book != 0;
}

TGarrisonView* ArmyBookScreen::GarrisonPage() const {
  if (book == 0) {
    return 0;
  }
  TView* page = book->FindSubView(kControlTagPage);
  return page != 0 && page->IsKindOf(RUNTIME_CLASS(TGarrisonView)) != 0
             ? static_cast<TGarrisonView*>(page)
             : 0;
}

RuntimeActionResult ArmyBookScreen::ShowProvince(short province) {
  TGarrisonView* garrison = GarrisonPage();
  if (garrison == 0) {
    return RuntimeActionResult::Failure("cannot show a province: the army book has no page");
  }
  garrison->StuffValues(province);
  return RuntimeActionResult::Success();
}

bool ArmyBookScreen::HasUnitSpritePage() const {
  TGarrisonView* garrison = GarrisonPage();
  return garrison != 0 && garrison->primaryUnitAtlas != 0;
}

RuntimeActionResult ArmyBookScreen::ToggleIdleUnitCheckBoxTwice() {
  TGarrisonView* page = GarrisonPage();
  POSITION row = page != 0 && page->childList != 0 ? page->childList->GetHeadPosition() : 0;
  while (row != 0) {
    TView* unit = page->childList->GetNext(row);
    TArmyCheckBox* box = static_cast<TArmyCheckBox*>(unit->FindSubView(kControlTagChec));
    if (box == 0 || !box->IsEnabled() || !box->IsOn()) {
      continue;
    }

    // Send only the checkbox command. The separate order command would change the garrison.
    box->HandleEvent(kControlCommandHiliteToggle, box, 0);
    if (box->IsOn()) {
      return RuntimeActionResult::Failure("the idle unit stayed checked");
    }
    box->HandleEvent(kControlCommandHiliteToggle, box, 0);
    if (!box->IsOn()) {
      return RuntimeActionResult::Failure("the unchecked unit could not be checked again");
    }
    return RuntimeActionResult::Success();
  }
  return RuntimeActionResult::Failure("the garrison has no checked idle unit");
}

RuntimeActionResult ArmyBookScreen::Close() {
  if (book == 0) {
    return RuntimeActionResult::Failure("cannot close the army book: it is not open");
  }
  // Close then Free, matching the game's own teardown of a resolved dialog node.
  book->Close();
  book->Free();
  book = 0;
  return RuntimeActionResult::Success();
}
