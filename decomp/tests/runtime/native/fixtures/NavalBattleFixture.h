#pragma once

#ifndef IMPERIALISM_RUNTIME_TESTS
#error NavalBattleFixture is test-only
#endif

// Retail 0x55b136 reads two stack bytes on exits before the first volley.
// In the tier-exhaustion military phase both were zero. Across the direct
// battle probes only the right byte was consistently zero.
enum NavalBattleFixture {
  kNoNavalBattleFixture,
  kMilitaryPhaseBattleFixture,
  kDirectBattleFixture
};

extern NavalBattleFixture g_navalBattleFixture;
