#pragma once

#ifndef IMPERIALISM_RUNTIME_TESTS
#error FreshMapFixture is test-only
#endif

// Initial values for fields left unwritten by the retail constructors.
// Apply only to newly generated maps, never to a loaded game.
namespace FreshMapFixture {
void InitializeHomeMarkers();
void SetMissionHoldsForSave();
} // namespace FreshMapFixture
