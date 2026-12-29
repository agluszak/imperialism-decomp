//! Select a side's strategy from ready units and assign per-unit tactics.

use super::*;

/// Calculated from the ready units each time a player selects a strategy.
#[derive(Default)]
struct SideMetrics {
    baseline_similarity: f32,
    composition_similarity: f32,
    armor: f32,
    max_range: i32,
    max_non_artillery_range: i32,
    has_active: bool,
    has_artillery: bool,
    has_engineers: bool,
}

impl Battle {
    fn side_metrics(&self, side: BattleSide) -> SideMetrics {
        let mut metrics = SideMetrics::default();
        let mut sums = ActionClassScores::default();
        for &idx in &self.sides[side].units {
            let unit = &self.units[idx];
            if unit.state != TacticalUnitState::Ready {
                continue;
            }
            sums.add_assign(unit.projection());
            let range = self.unit_range(idx);
            metrics.max_range = metrics.max_range.max(range);
            metrics.has_active = true;
            metrics.has_engineers |=
                unit.unit_type.tactical_category() == ArmyUnitCategory::Engineers;
            if AI_CLASS[unit.unit_type] == TacticalCombatClass::Artillery {
                metrics.has_artillery = true;
            } else {
                metrics.max_non_artillery_range = metrics.max_non_artillery_range.max(range);
            }
        }
        let profile = if self.fort_level != FortLevel::None {
            TACTICAL_COMPOSITION.fort_siege
        } else {
            TACTICAL_COMPOSITION.open_field
        };
        metrics.armor = sums.armor;
        metrics.baseline_similarity = sums.similarity(TACTICAL_COMPOSITION.baseline);
        metrics.composition_similarity = sums.similarity(profile);
        metrics
    }

    fn site_is_home_capital(&self, state: &GameState, side: BattleSide) -> bool {
        let Some(home) = state.nations.home_tile(self.sides[side].nation) else {
            return false;
        };
        state.map[home].province == Some(self.battle_site)
    }

    pub(super) fn fort_breached(&self) -> bool {
        if self.fort_level == FortLevel::None {
            return true;
        }
        self.fort_strength.iter().any(|&pool| pool <= 0)
    }

    fn opponent_has_artillery(&self, side: BattleSide) -> bool {
        let enemy = side.opponent();
        self.sides[enemy].units.iter().any(|&idx| {
            self.units[idx].tile >= 0
                && AI_CLASS[self.units[idx].unit_type] == TacticalCombatClass::Artillery
                && self.units[idx].state == TacticalUnitState::Ready
        })
    }

    pub(super) fn update_stance(&mut self, state: &GameState, side: BattleSide) {
        let own = self.side_metrics(side);
        let enemy = self.side_metrics(side.opponent());
        let stance = self.preferred_stance(state, side, &own, &enemy);
        let army = &mut self.sides[side];
        army.allow_broken_targets = !enemy.has_active || stance == TacticalStance::Retreat;
        if army.last_stance == Some(stance) {
            return;
        }
        army.last_stance = Some(stance);
        self.assign_tactics(side, stance, enemy.max_non_artillery_range);
    }

    #[allow(clippy::neg_cmp_op_on_partial_ord)] // Preserve unordered results of retail ratio tests.
    fn preferred_stance(
        &self,
        state: &GameState,
        side: BattleSide,
        own: &SideMetrics,
        enemy: &SideMetrics,
    ) -> TacticalStance {
        use TacticalStance::*;

        if self.sides[side].retreat_ordered {
            return Retreat;
        }
        if side == BattleSide::Defender {
            let ratio = own.composition_similarity / enemy.composition_similarity;
            if !enemy.has_active {
                Unopposed
            } else if !enemy.has_artillery && !enemy.has_engineers && !self.fort_breached() {
                Garrison
            } else if ratio > CURSOR_STRONG_RATIO {
                if self.fort_breached() || ratio > CURSOR_OVERWHELM_RATIO {
                    Bombard
                } else {
                    Hold
                }
            } else if own.baseline_similarity / enemy.composition_similarity < CURSOR_WEAK_RATIO
                && !self.site_is_home_capital(state, side)
            {
                Retreat
            } else if own.max_range < enemy.max_range {
                Bombard
            } else {
                Hold
            }
        } else {
            let ratio = own.composition_similarity / enemy.baseline_similarity;
            if !self.fort_breached() {
                if !own.has_engineers
                    && (!own.has_artillery || own.armor / enemy.armor < CURSOR_ARTILLERY_PARITY)
                {
                    Retreat
                } else {
                    Siege
                }
            } else if !enemy.has_active {
                Unopposed
            } else if ratio > CURSOR_STRONG_RATIO {
                Assault
            } else if !(own.armor / enemy.armor < CURSOR_ARTILLERY_SUPERIORITY) && own.has_artillery
            {
                Siege
            } else if !(ratio < CURSOR_ASSAULT_RATIO) {
                Assault
            } else if ratio < CURSOR_RETREAT_RATIO && !self.site_is_home_capital(state, side) {
                Retreat
            } else {
                Standoff
            }
        }
    }

    /// The tactic of each unit indexes a row of HEURISTIC_WEIGHTS. Hold and
    /// Bombard leave broken units' prior tactics untouched.
    fn assign_tactics(&mut self, side: BattleSide, stance: TacticalStance, opponent_range: i32) {
        use TacticalCombatClass::*;
        use TacticalStance::*;

        let enemy_artillery = self.opponent_has_artillery(side);
        for &idx in &self.sides[side].units {
            let unit = &self.units[idx];
            let category = unit.unit_type.tactical_category();
            let class = AI_CLASS[unit.unit_type];
            self.units[idx].ai_state = match stance {
                Retreat if category == ArmyUnitCategory::Garrison => 7,
                Retreat => 12,
                Garrison => 19,
                Hold | Bombard if unit.state != TacticalUnitState::Ready => continue,
                Hold | Bombard | Unopposed => match class {
                    Infantry if stance == Hold => 0,
                    Infantry => 7,
                    Artillery if stance == Hold => 9,
                    Artillery => 8,
                    Cavalry | Armor if stance == Hold => 14,
                    Cavalry | Armor => 5,
                    Support if category == ArmyUnitCategory::Generals => 11,
                    Support => 12,
                },
                Siege | Assault | Standoff => match class {
                    Infantry if self.unit_range(idx) > opponent_range => 17,
                    Infantry if category == ArmyUnitCategory::LightInfantry => {
                        if enemy_artillery {
                            16
                        } else {
                            10
                        }
                    }
                    Infantry if stance == Siege => 1,
                    Infantry => 7,
                    Cavalry | Armor if stance == Siege => 14,
                    Cavalry | Armor if stance == Assault => 5,
                    Cavalry | Armor => 2,
                    Artillery if category == ArmyUnitCategory::FieldArtillery => 17,
                    Artillery => 8,
                    Support if category == ArmyUnitCategory::Engineers => {
                        if stance == Siege && self.tiles[174].deploy_mark.is_fort_wall() {
                            13
                        } else {
                            12
                        }
                    }
                    Support => 11,
                },
            };
        }
    }
}
