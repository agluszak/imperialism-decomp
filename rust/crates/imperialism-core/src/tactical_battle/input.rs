//! Local orders and their hover hints share the same selection and targeting rules.
//! Hints also distinguish actions that are out of range or unavailable this turn.

use super::*;

enum SpecialAction {
    Mine,
    Dig,
    Rally(usize),
}

impl ArmyBattle {
    pub fn hover_action(&self, hex: TacticalHex, active_nation: NationId) -> HoverAction {
        let battle = &self.inner;
        if !battle.controlled_by(active_nation) {
            return HoverAction::Wait;
        }
        let target = hex.index;
        let tile = battle.tiles[target as usize];
        if !battle.live {
            return if tile
                .occupant
                .is_some_and(|idx| battle.units[idx].side == battle.current_side)
            {
                HoverAction::Undeploy
            } else if battle.can_deploy(target) {
                HoverAction::Deploy
            } else {
                HoverAction::Invalid
            };
        }
        let Some(selected) = battle.selected else {
            return HoverAction::None;
        };
        if let Some(action) = battle.special_action(selected, target) {
            return match action {
                SpecialAction::Mine => HoverAction::Mine,
                SpecialAction::Dig => HoverAction::Dig,
                SpecialAction::Rally(_) => HoverAction::Rally,
            };
        }
        let unit = &battle.units[selected];
        let category = unit.unit_type.tactical_category();
        let intact_fort = battle.intact_wall(target);
        let bombard = intact_fort && !direct_fire(category);
        let enemy = tile
            .occupant
            .is_some_and(|idx| battle.units[idx].side != battle.current_side);
        let can_reach = || battle.in_firing_range(selected, target);
        // The fort hint takes precedence even on an otherwise walkable wall.
        if bombard && unit.can_fire && can_reach() {
            return HoverAction::Attack;
        }
        if battle.cost(target) > 0 && tile.occupant.is_none() {
            return HoverAction::Move;
        }
        if !intact_fort {
            if enemy && category != ArmyUnitCategory::Engineers && unit.can_fire && can_reach() {
                return if battle.adjacent(unit.tile, target) {
                    HoverAction::Melee
                } else {
                    HoverAction::Attack
                };
            }
            if tile.occupant == Some(selected) {
                return HoverAction::Done;
            }
        }
        if enemy || (bombard && unit.side == BattleSide::Attacker) {
            return if can_reach() {
                HoverAction::CanAttack
            } else {
                HoverAction::Unreachable
            };
        }
        HoverAction::None
    }
}

impl Battle {
    fn controlled_by(&self, active_nation: NationId) -> bool {
        let side = &self.sides[self.current_side];
        side.nation == active_nation && !side.auto_play
    }

    pub(super) fn selected_unit_for_action(
        &self,
        active_nation: NationId,
    ) -> Result<usize, ArmyActionRejection> {
        let idx = self.selected.ok_or(ArmyActionRejection::NoSelectedUnit)?;
        if self.units[idx].side != self.current_side || !self.controlled_by(active_nation) {
            return Err(ArmyActionRejection::NotControlled);
        }
        Ok(idx)
    }

    pub(super) fn selected_unit_reachable_hexes(
        &self,
        active_nation: NationId,
    ) -> Vec<TacticalHex> {
        let Ok(idx) = self.selected_unit_for_action(active_nation) else {
            return Vec::new();
        };
        if self.live && self.units[idx].tile < 0 {
            return Vec::new();
        }
        (0..TACTICAL_TILE_COUNT as i32)
            .filter(|&tile| {
                if self.live {
                    self.cost(tile) > 0
                } else {
                    self.can_deploy(tile)
                }
            })
            .filter_map(TacticalHex::from_index)
            .collect()
    }

    fn special_action(&self, selected: usize, target: i32) -> Option<SpecialAction> {
        let unit = &self.units[selected];
        let tile = self.tiles[target as usize];
        match unit.unit_type.tactical_category() {
            ArmyUnitCategory::Engineers if self.adjacent(unit.tile, target) => {
                if self.intact_wall(target) {
                    Some(SpecialAction::Mine)
                } else if unit.action_points >= unit.base_action_points() / 2
                    && tile.trench_mask & 0xc0 == 0
                    && self.tiles[unit.tile as usize].trench_mask & 0x40 == 0
                    && tile.occupant.is_none()
                    && tile.terrain != TacticalTerrain::Impassable
                {
                    Some(SpecialAction::Dig)
                } else {
                    None
                }
            }
            ArmyUnitCategory::Generals if self.adjacent(unit.tile, target) => tile
                .occupant
                .filter(|&idx| self.units[idx].side == unit.side)
                .map(SpecialAction::Rally),
            _ => None,
        }
    }

    pub(super) fn action_at(
        &mut self,
        target: TacticalHex,
        idx: usize,
        rng: &mut RetailCrtRng,
    ) -> Result<ArmyAction, ArmyActionRejection> {
        let unit = ArmyUnitId(self.units[idx].source);
        let tile = self.tiles[target.index as usize];
        if !self.live {
            if let Some(occupant) = tile.occupant
                && self.units[occupant].side == self.current_side
            {
                let unit = ArmyUnitId(self.units[occupant].source);
                self.units[occupant].tile = -2;
                self.tiles[target.index as usize].occupant = None;
                return Ok(ArmyAction::Undeploy { unit });
            }
            if !self.can_deploy(target.index) {
                return Err(ArmyActionRejection::InvalidTarget);
            }
            self.deploy_to_tile(idx, target.index);
            return Ok(ArmyAction::Deploy { unit, target });
        }
        let from =
            TacticalHex::from_index(self.units[idx].tile).ok_or(ArmyActionRejection::Unplaced)?;
        self.compute_reachable(idx);
        let moved = |battle: &Battle, path| MoveResult {
            unit,
            from,
            to: TacticalHex::from_index(battle.units[idx].tile).unwrap_or(target),
            path,
        };
        match self.special_action(idx, target.index) {
            Some(SpecialAction::Mine) => {
                self.mine(rng, idx, target.index);
                return Ok(ArmyAction::Mine { unit, target });
            }
            Some(SpecialAction::Dig) => {
                let path = self.dig(rng, idx, target.index);
                return Ok(ArmyAction::Dig(moved(self, path)));
            }
            Some(SpecialAction::Rally(occupant)) => {
                let target = ArmyUnitId(self.units[occupant].source);
                self.rally(rng, idx, occupant);
                return Ok(ArmyAction::Rally { unit, target });
            }
            None => {}
        }
        if self.cost(target.index) > 0 && tile.occupant.is_none() {
            let path = self.move_and_maybe_finish(rng, idx, target.index);
            return Ok(ArmyAction::Move(moved(self, path)));
        }
        if tile.occupant == Some(idx) {
            self.finish_action();
            return Ok(ArmyAction::Done);
        }
        let category = self.units[idx].unit_type.tactical_category();
        let enemy = tile
            .occupant
            .is_some_and(|occupant| self.units[occupant].side != self.units[idx].side);
        let attackable = self.units[idx].can_fire
            && category != ArmyUnitCategory::Engineers
            && ((!direct_fire(category) && self.intact_wall(target.index)) || enemy)
            && self.in_firing_range(idx, target.index);
        if !attackable {
            return Err(ArmyActionRejection::InvalidTarget);
        }
        self.fire_and_maybe_finish(idx, target.index);
        Ok(ArmyAction::Attack {
            attacker: unit,
            target,
        })
    }

    pub(super) fn cycle_target(
        &mut self,
        active_nation: NationId,
    ) -> Result<ArmyTargetCycle, ArmyActionRejection> {
        let selected = self.selected_unit_for_action(active_nation)?;
        if !self.live {
            return Err(ArmyActionRejection::InvalidTarget);
        }
        let side = self.units[selected].side;
        let opponents = &self.sides[side.opponent()].units;
        if opponents.is_empty() {
            self.units[selected].attack_target = None;
            return Ok(ArmyTargetCycle {
                center: None,
                has_target: false,
            });
        }
        let target = self.units[selected].attack_target.and_then(|source| {
            opponents
                .iter()
                .position(|&idx| self.units[idx].source == source)
        });
        let mut marker = target.map(|position| opponents[position]);
        let mut position = target.map_or(0, |position| position + 1);
        let reachable = |candidate: usize| {
            self.units[candidate].state == TacticalUnitState::Ready
                && self.units[selected].can_fire
                && self.in_firing_range(selected, self.units[candidate].tile)
        };
        let mut center = marker
            .filter(|&candidate| reachable(candidate))
            .and_then(|candidate| TacticalHex::from_index(self.units[candidate].tile));
        if position == 0 || position == opponents.len() {
            position = 1;
        }
        let mut cursor = position;
        let mut result = None;
        loop {
            let next = if cursor + 1 > opponents.len() {
                1
            } else {
                cursor + 1
            };
            let candidate = opponents[next - 1];
            if reachable(candidate) {
                if marker.is_none() {
                    center = TacticalHex::from_index(self.units[candidate].tile);
                    marker = Some(candidate);
                } else {
                    result = Some(self.units[candidate].source);
                }
            }
            cursor = next;
            if cursor == position || result.is_some() {
                break;
            }
        }
        self.units[selected].attack_target = result;
        Ok(ArmyTargetCycle {
            center,
            has_target: result.is_some(),
        })
    }
}
