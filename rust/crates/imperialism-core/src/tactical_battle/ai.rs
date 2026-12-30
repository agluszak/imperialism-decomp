//! Tactical AI actions, destination scoring and target choice.

use super::*;

fn category_value(category: ArmyUnitCategory) -> i32 {
    match category {
        ArmyUnitCategory::Garrison
        | ArmyUnitCategory::LightInfantry
        | ArmyUnitCategory::LineInfantry
        | ArmyUnitCategory::EliteInfantry => 0x1f4,
        ArmyUnitCategory::LightCavalry => 0x258,
        ArmyUnitCategory::HeavyCavalry => 0x2bc,
        ArmyUnitCategory::FieldArtillery => 0x320,
        ArmyUnitCategory::SiegeArtillery => 0x384,
        ArmyUnitCategory::Engineers => 0x64,
        ArmyUnitCategory::Generals => 0x190,
    }
}

impl Battle {
    pub(super) fn advance_auto_pulse(&mut self, state: &mut GameState, side: BattleSide) {
        if self.sides[side].skip_to_engineers {
            let has_engineer = self.sides[side].units.iter().any(|&idx| {
                self.units[idx].unit_type.tactical_category() == ArmyUnitCategory::Engineers
                    && self.units[idx].state == TacticalUnitState::Ready
            });
            if has_engineer
                && self.selected.is_none_or(|sel| {
                    self.units[sel].unit_type.tactical_category() != ArmyUnitCategory::Engineers
                })
            {
                self.finish_action();
            } else {
                self.sides[side].skip_to_engineers = false;
            }
            return;
        }
        let Some(unit) = self.selected else {
            self.finish_action();
            return;
        };
        if AI_CLASS[self.units[unit].unit_type] != TacticalCombatClass::Artillery
            || self.units[unit].side == BattleSide::Defender
        {
            self.update_stance(state, side);
        }

        self.run_auto_controller(&mut state.rng.crt_rand, side, unit);
    }

    fn run_auto_controller(&mut self, rng: &mut RetailCrtRng, side: BattleSide, unit: usize) {
        let home = self.units[unit].tile;
        let category = self.units[unit].unit_type.tactical_category();
        let mut target = if category == ArmyUnitCategory::Engineers
            && self.units[unit].ai_state != 12
        {
            if self.fort_breached() {
                self.best_tile(rng, unit, side, 12)
            } else if self.tiles[home as usize].trench_mask != 0 || self.threat[home as usize] != 0
            {
                home
            } else {
                self.best_tile(rng, unit, side, 13)
            }
        } else if (self.units[unit].ai_state == 5
            || self.units[unit].ai_state == 2
            || category == ArmyUnitCategory::LightCavalry)
            && self.round < 2
        {
            home
        } else if category == ArmyUnitCategory::FieldArtillery && self.round < 2 {
            self.best_tile(rng, unit, side, 18)
        } else {
            self.best_tile(rng, unit, side, self.units[unit].ai_state)
        };
        if target == -1 {
            target = self.units[unit].tile;
        }
        if target != self.units[unit].tile {
            let mut guard = 200;
            while self.action_in_progress
                && self.units[unit].state == TacticalUnitState::Ready
                && self.units[unit].tile != target
            {
                if guard == 0 {
                    break;
                }
                guard -= 1;
                self.move_and_maybe_finish(rng, unit, target);
            }
        }
        if self.action_in_progress && self.units[unit].state == TacticalUnitState::Ready {
            if category == ArmyUnitCategory::Generals {
                let neighbors = LandMovement::neighbors(self.units[unit].tile);
                let mut rally = None;
                for &neighbor in neighbors.values() {
                    if neighbor == -1 {
                        continue;
                    }
                    if let Some(occupant) = self.tiles[neighbor as usize].occupant
                        && self.units[occupant].side == self.units[unit].side
                        && self.units[occupant].morale < self.units[occupant].strength
                    {
                        rally = Some(occupant);
                        break;
                    }
                }
                if let Some(target_unit) = rally {
                    self.rally(rng, unit, target_unit);
                }
            } else if category == ArmyUnitCategory::Engineers {
                if self.units[unit].tile == home {
                    while self.units[unit].action_points
                        >= BASE_ACTION_POINTS[self.units[unit].unit_type] / 2
                    {
                        let wall = self.units[unit].tile + 1;
                        if wall < 0 || wall >= TACTICAL_TILE_COUNT as i32 {
                            break;
                        }
                        if self.tiles[wall as usize].deploy_mark.is_fort_wall() {
                            self.mine(rng, unit, wall);
                            return;
                        }
                        if self.tiles[wall as usize].occupant.is_none()
                            && self.tiles[wall as usize].trench_mask == 0
                        {
                            self.dig(rng, unit, wall);
                        } else {
                            break;
                        }
                    }
                }
            } else if self.units[unit].can_fire {
                let fire_tile = self.best_target(rng, unit, side, true);
                let fire_target = if fire_tile != -1 {
                    self.tiles[fire_tile as usize].occupant
                } else {
                    None
                };
                if let Some(target_unit) = fire_target {
                    let tile = self.units[target_unit].tile;
                    self.fire_and_maybe_finish(unit, tile);
                    if self.action_in_progress
                        && AI_CLASS[self.units[unit].unit_type] == TacticalCombatClass::Cavalry
                        && self.units[unit].action_points != 0
                    {
                        let ai_state = self.units[unit].ai_state;
                        if ai_state == 2 || ai_state == 5 || ai_state == 14 {
                            let advance = self.best_tile(rng, unit, side, ai_state + 1);
                            if advance != self.units[unit].tile {
                                let mut guard = 200;
                                while self.selected == Some(unit)
                                    && self.units[unit].state == TacticalUnitState::Ready
                                    && self.units[unit].tile != advance
                                {
                                    if guard == 0 {
                                        break;
                                    }
                                    guard -= 1;
                                    self.move_and_maybe_finish(rng, unit, advance);
                                }
                            }
                        }
                    }
                }
            }
        }
        if self.action_in_progress {
            self.finish_action();
        }
    }

    fn best_tile(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        row: i32,
    ) -> i32 {
        let row = row.clamp(0, 19) as usize;
        self.select_best_tile(rng, unit, side, HEURISTIC_WEIGHTS[row])
    }

    fn select_best_tile(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        weights: [i32; 15],
    ) -> i32 {
        let mut best_tile = -1;
        let mut best_score = -99999;
        let uses_distance = weights[8] > 0;
        if uses_distance {
            self.build_distance_field(side);
        }
        for tile in 0..TACTICAL_TILE_COUNT as i32 {
            let column = tile % TACTICAL_STRIDE;
            if self.movement.cost(tile) == -1 {
                continue;
            }
            if !uses_distance && (column == 0 || column == self.column_count - 1) {
                continue;
            }
            let mut score = 0;

            for (heuristic, weight) in weights.iter().copied().enumerate() {
                if weight != 0 {
                    score += self.score_heuristic(rng, unit, side, tile, heuristic) * weight;
                }
            }
            let cheaper =
                best_tile != -1 && self.movement.cost(tile) < self.movement.cost(best_tile);
            if score > best_score || (score == best_score && (best_tile == -1 || cheaper)) {
                best_tile = tile;
                best_score = score;
            }
        }
        best_tile
    }

    fn score_heuristic(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        tile: i32,
        heuristic: usize,
    ) -> i32 {
        match heuristic {
            0 => i32::from(self.units[unit].tile == tile) * 0x64,
            1 => self.score_fire_opportunity(rng, unit, side, tile),
            2 => self.score_sapper_column(unit, tile),
            3 => self.score_adjacent_enemy(unit, side, tile),
            4 => self.score_exposure(unit, side, tile, false),
            5 => self.score_retreat_edge(side, tile),
            6 => {
                let terrain = self.tiles[tile as usize].terrain;
                i32::from(matches!(
                    terrain,
                    TacticalTerrain::Class1 | TacticalTerrain::Class2
                )) * 0x64
            }
            7 => self.score_rally(unit, tile),
            8 => {
                let value = self.distance_field[tile as usize];
                if value != -1 { 0x64 - value } else { 0 }
            }
            9 => self.score_artillery_spacing(side, tile),
            10 => self.score_firing_lane(tile),
            11 => self.score_exposure(unit, side, tile, true),
            12 => self.score_standoff(rng, unit, side, tile),
            13 => self.score_hunt_artillery(unit, tile),
            14 => i32::from(tile % TACTICAL_STRIDE > self.column_count - 5) * 0x64,
            _ => 0,
        }
    }

    fn score_fire_opportunity(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        tile: i32,
    ) -> i32 {
        let mut score = 0;
        let mut scan = 0;
        while score == 0 && scan < TACTICAL_TILE_COUNT as i32 {
            if let Some(occupant) = self.tiles[scan as usize].occupant
                && self.units[occupant].side != self.units[unit].side
                && (self.units[occupant].state == TacticalUnitState::Ready
                    || self.sides[side].allow_broken_targets)
            {
                let category = self.units[unit].unit_type.tactical_category();
                if self.reachable_for_action(
                    tile,
                    scan,
                    direct_fire(category),
                    self.unit_range(unit),
                ) {
                    score = 0x32;
                }
            }
            scan += 1;
        }
        let target = self.best_target(rng, unit, side, false);
        if target != -1
            && (AI_CLASS[self.units[unit].unit_type] != TacticalCombatClass::Artillery
                || score == 0)
        {
            score += 0x32 - hex_distance(tile, target);
        }
        score
    }

    fn score_sapper_column(&self, unit: usize, tile: i32) -> i32 {
        if tile % TACTICAL_STRIDE != 6 {
            return 0;
        }
        let mut score = if self.tiles[tile as usize].deploy_mark.is_present() {
            0x14
        } else {
            0
        } + 0x50;
        if tile + 1 < TACTICAL_TILE_COUNT as i32
            && let Some(right) = self.tiles[(tile + 1) as usize].occupant
            && self.units[right].side == self.units[unit].side
        {
            score -= 0x14;
        }
        if tile > 0
            && let Some(left) = self.tiles[(tile - 1) as usize].occupant
            && self.units[left].side == self.units[unit].side
        {
            score -= 0x14;
        }
        score
    }

    fn score_adjacent_enemy(&self, unit: usize, side: BattleSide, tile: i32) -> i32 {
        for &neighbor in LandMovement::neighbors(tile).values() {
            if neighbor == -1 {
                continue;
            }
            if let Some(occupant) = self.tiles[neighbor as usize].occupant
                && self.units[occupant].side != self.units[unit].side
                && (self.units[occupant].state == TacticalUnitState::Ready
                    || self.sides[side].allow_broken_targets)
            {
                return 0x64;
            }
        }
        0
    }

    fn score_exposure(
        &self,
        _unit: usize,
        side: BattleSide,
        tile: i32,
        artillery_only: bool,
    ) -> i32 {
        let enemy = side.opponent();
        let mut count = 0;
        for &idx in &self.sides[enemy].units {
            if self.units[idx].tile < 0 {
                continue;
            }
            if artillery_only
                && AI_CLASS[self.units[idx].unit_type] != TacticalCombatClass::Artillery
            {
                continue;
            }
            let category = self.units[idx].unit_type.tactical_category();
            if self.reachable_for_action(
                tile,
                self.units[idx].tile,
                direct_fire(category),
                self.unit_range(idx),
            ) {
                count += 1;
            }
        }
        count
    }

    fn score_retreat_edge(&self, side: BattleSide, tile: i32) -> i32 {
        let row = tile / TACTICAL_STRIDE;
        if self.sides[side].retreat_toward_north {
            if row <= 1 {
                0x64
            } else {
                (0xf - row) * 50 / 15
            }
        } else if row >= 0xd {
            0x64
        } else {
            row * 50 / 15
        }
    }

    fn score_rally(&self, unit: usize, tile: i32) -> i32 {
        for &neighbor in LandMovement::neighbors(tile).values() {
            if neighbor == -1 {
                continue;
            }
            if let Some(occupant) = self.tiles[neighbor as usize].occupant
                && self.units[occupant].side == self.units[unit].side
                && self.units[occupant].morale < self.units[occupant].strength
            {
                return 0x64;
            }
        }
        0
    }

    fn score_artillery_spacing(&self, side: BattleSide, tile: i32) -> i32 {
        let mut best = 0;
        for &idx in &self.sides[side].units {
            if AI_CLASS[self.units[idx].unit_type] != TacticalCombatClass::Artillery {
                continue;
            }
            let distance = hex_distance(tile, self.units[idx].tile);
            if distance <= 2 {
                return 0;
            }
            let score = 0x64 - distance * 100 / 10;
            if score > best {
                best = score;
            }
        }
        best
    }

    fn score_firing_lane(&self, tile: i32) -> i32 {
        let column = tile % TACTICAL_STRIDE;
        let wall = self.column_count - 6;
        if column < wall {
            for scan in column..wall {
                let scan_tile = tile - column + scan;
                if self.tiles[scan_tile as usize].terrain == TacticalTerrain::Impassable {
                    return 0;
                }
            }
        }
        if self.threat[tile as usize] != 0 || column > wall {
            return 0;
        }
        column
    }

    fn score_standoff(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        tile: i32,
    ) -> i32 {
        let range = self.unit_range(unit);
        let mut score = 0;
        let target = self.best_target(rng, unit, side, false);
        let category = self.units[unit].unit_type.tactical_category();
        for scan in 0..TACTICAL_TILE_COUNT as i32 {
            if let Some(occupant) = self.tiles[scan as usize].occupant
                && self.units[occupant].side != self.units[unit].side
                && self.units[occupant].state == TacticalUnitState::Ready
                && self.reachable_for_action(tile, scan, direct_fire(category), range)
            {
                let candidate = hex_distance(tile, scan) + 0x32;
                if score == 0 || candidate < score {
                    score = candidate;
                }
            }
        }
        if score > 0 {
            if target != -1 && self.reachable_for_action(tile, target, direct_fire(category), range)
            {
                score += 5;
            }
            if score > 0 {
                return score;
            }
        }
        if target != -1 {
            0x32 - hex_distance(tile, target)
        } else {
            0
        }
    }

    fn score_hunt_artillery(&self, unit: usize, tile: i32) -> i32 {
        let range = self.unit_range(unit);
        let category = self.units[unit].unit_type.tactical_category();
        for scan in 0..TACTICAL_TILE_COUNT as i32 {
            if let Some(occupant) = self.tiles[scan as usize].occupant
                && self.units[occupant].side != self.units[unit].side
                && self.units[occupant].state == TacticalUnitState::Ready
                && AI_CLASS[self.units[occupant].unit_type] == TacticalCombatClass::Artillery
                && self.reachable_for_action(tile, scan, direct_fire(category), range)
            {
                return 0x64;
            }
        }
        0
    }

    fn best_target(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        side: BattleSide,
        require_reach: bool,
    ) -> i32 {
        let enemy = side.opponent();
        let neighbors = LandMovement::neighbors(self.units[unit].tile);
        let mut best_tile = -1;
        let mut best_score = 0;
        for &idx in &self.sides[enemy].units {
            let broken_ok = self.sides[side].allow_broken_targets
                && self.units[idx].state == TacticalUnitState::MoraleBroken;
            if !broken_ok && self.units[idx].state != TacticalUnitState::Ready {
                continue;
            }

            if require_reach && !self.in_firing_range(unit, self.units[idx].tile) {
                continue;
            }
            let category = self.units[idx].unit_type.tactical_category();
            let mut score = category_value(category);
            if self.sides[side].allow_broken_targets {
                score += 0x1f4 - self.units[idx].morale;
            } else {
                score += self.units[idx].strength;
            }
            let record_tile = self.units[idx].tile;
            let adjacent = neighbors.values().any(|&neighbor| neighbor == record_tile);
            if adjacent {
                if self.tiles[record_tile as usize].deploy_mark == DeployMark::UnitCover {
                    score += score;
                }
                if AI_CLASS[self.units[unit].unit_type] == TacticalCombatClass::Cavalry {
                    score += score;
                }
            }
            if best_tile == -1 || score > best_score {
                best_tile = record_tile;
                best_score = score;
            }
        }
        if best_tile == -1
            && self.units[unit].side == BattleSide::Attacker
            && !direct_fire(self.units[unit].unit_type.tactical_category())
            && !self.fort_breached()
        {
            if self.sides[side].cached_bombard_tile == -1 {
                loop {
                    let rolled = (rng.next_rand() % 0xd) * 29 + self.column_count + 0x17;
                    self.sides[side].cached_bombard_tile = rolled;
                    if !self.fort_gun_slot(rolled) {
                        break;
                    }
                }
            }
            best_tile = self.sides[side].cached_bombard_tile;
        }
        best_tile
    }
}
