//! Grid traversal and tactical combat. Only paths and actions with a random
//! outcome can advance the active CRT stream.

use super::*;

fn cover_damage(category: ArmyUnitCategory, mark: DeployMark) -> f32 {
    match mark {
        DeployMark::Clear => COVER_DAMAGE[category][0],
        DeployMark::UnitCover => COVER_DAMAGE[category][1],
        DeployMark::FortWallLevelOne => COVER_DAMAGE[category][2],
        DeployMark::FortWallLevelTwo => COVER_DAMAGE[category][3],
        DeployMark::FortWallLevelThree => COVER_DAMAGE[category][4],
    }
}

impl Battle {
    fn can_pass_wall(&self, side: BattleSide, tile: i32) -> bool {
        !self.intact_wall(tile) || (side == BattleSide::Defender && self.fort_gun_slot(tile))
    }

    pub(super) fn adjacent(&self, from: i32, to: i32) -> bool {
        self.neighbors(from)
            .values()
            .any(|&neighbor| neighbor == to)
    }

    pub(super) fn in_firing_range(&self, attacker: usize, target: i32) -> bool {
        let unit = &self.units[attacker];
        self.reachable_for_action(
            unit.tile,
            target,
            direct_fire(unit.unit_type.tactical_category()),
            self.unit_range(attacker),
        )
    }

    pub(super) fn compute_reachable(&mut self, unit: usize) {
        let category = self.units[unit].unit_type.tactical_category();
        let action_points = self.units[unit].action_points;
        self.clear_move_costs();
        let start = self.units[unit].tile;
        if start < 0 || start >= TACTICAL_TILE_COUNT as i32 {
            return;
        }
        let edge_column = if self.units[unit].side == BattleSide::Attacker {
            self.column_count - 1
        } else {
            0
        };
        self.set_cost(start, 0);
        let mut cost_level = 0;
        while cost_level <= action_points {
            let mut column = 0;
            for tile in TACTICAL_STRIDE..TACTICAL_TILE_COUNT as i32 {
                if column < self.column_count
                    && column != edge_column
                    && self.cost(tile) >= cost_level as i16
                {
                    let neighbors = self.neighbors(tile);
                    for direction in HexDirection::ALL {
                        let neighbor = neighbors[direction];

                        if neighbor < TACTICAL_STRIDE {
                            continue;
                        }
                        let record = self.tiles[neighbor as usize];
                        if record.occupant.is_some()
                            || !self.can_pass_wall(self.units[unit].side, neighbor)
                        {
                            continue;
                        }
                        let new_cost = MOVE_COST[category][record.terrain] + self.cost(tile);
                        if i32::from(new_cost) > action_points {
                            continue;
                        }
                        let existing = self.cost(neighbor);
                        if existing != -1 && existing <= new_cost {
                            continue;
                        }
                        let mut blocked = false;
                        let prev_neighbor = neighbors[direction.previous_clockwise()];
                        if prev_neighbor != -1
                            && let Some(prev) = self.tiles[prev_neighbor as usize].occupant
                            && self.units[prev].side != self.units[unit].side
                        {
                            blocked = true;
                        }
                        // The retail code mistakenly checks East for directions 0..4,
                        // and NorthEast only for direction 5, rather than the next
                        // clockwise neighbor.
                        let next_neighbor = neighbors[retail_second_flank_direction(direction)];
                        if next_neighbor != -1
                            && let Some(next) = self.tiles[next_neighbor as usize].occupant
                            && self.units[next].side != self.units[unit].side
                        {
                            blocked = true;
                        }
                        if blocked || neighbor % TACTICAL_STRIDE == edge_column {
                            continue;
                        }
                        self.set_cost(neighbor, new_cost);
                    }
                }
                column += 1;
                if column == TACTICAL_STRIDE {
                    column = 0;
                }
            }
            cost_level += 10;
        }
        self.propagate_threat(unit);
    }

    fn propagate_threat(&mut self, unit: usize) {
        let side = self.units[unit].side;
        for tile in 0..TACTICAL_TILE_COUNT {
            if let Some(occupant) = self.tiles[tile].occupant
                && self.units[occupant].side != side
                && self.units[occupant].state == TacticalUnitState::Ready
            {
                self.threat[tile] = (self.unit_range(occupant) + 1) as i8;
            } else {
                self.threat[tile] = 0;
            }
        }
        for level in (1..=0x13).rev() {
            for tile in 0..TACTICAL_TILE_COUNT {
                if self.threat[tile] == level {
                    for &neighbor in self.neighbors(tile as i32).values() {
                        if neighbor != -1 && self.threat[neighbor as usize] < level - 1 {
                            self.threat[neighbor as usize] = level - 1;
                        }
                    }
                }
            }
        }
    }

    pub(super) fn build_distance_field(&mut self, side: BattleSide) {
        self.distance_field = [-1; TACTICAL_TILE_COUNT];
        let edge = match side {
            BattleSide::Attacker => 0,
            BattleSide::Defender => self.column_count - 1,
        };
        for tile in (edge as usize..TACTICAL_TILE_COUNT).step_by(TACTICAL_STRIDE as usize) {
            if self.tiles[tile].terrain != TacticalTerrain::Impassable {
                self.distance_field[tile] = 0;
            }
        }
        let mut distance = 0;
        loop {
            let mut expanded = false;
            for tile in 0..TACTICAL_TILE_COUNT {
                if self.distance_field[tile] != distance {
                    continue;
                }
                for &neighbor in self.neighbors(tile as i32).values() {
                    if neighbor == -1 || self.distance_field[neighbor as usize] != -1 {
                        continue;
                    }
                    let record = self.tiles[neighbor as usize];

                    if record.occupant.is_some() || !self.can_pass_wall(side, neighbor) {
                        continue;
                    }
                    if record.terrain != TacticalTerrain::Impassable {
                        expanded = true;
                        self.distance_field[neighbor as usize] = distance + 1;
                    }
                }
            }
            distance += 1;
            if !expanded {
                break;
            }
        }
    }

    pub(super) fn reachable_for_action(
        &self,
        attacker_tile: i32,
        target_tile: i32,
        direct_fire: bool,
        range: i32,
    ) -> bool {
        if hex_distance(attacker_tile, target_tile) > range {
            return false;
        }
        let target = &self.tiles[target_tile as usize];
        if let Some(occupant) = target.occupant
            && self.units[occupant].unit_type.tactical_category() == ArmyUnitCategory::Engineers
            && target.trench_mask != 0
            && !self.adjacent(attacker_tile, target_tile)
        {
            return false;
        }
        if !direct_fire {
            return true;
        }
        let wall = self.wall_on_firing_line(target_tile, attacker_tile);

        if wall == 0 || !self.intact_wall(wall) {
            return true;
        }
        let target_column = target_tile % TACTICAL_STRIDE;
        let attacker_column = attacker_tile % TACTICAL_STRIDE;
        target_column <= self.column_count - 5 || attacker_column == self.column_count - 5
    }

    fn wall_on_firing_line(&self, target: i32, attacker: i32) -> i32 {
        let wall_x = (2 * self.column_count - 12) as f32;
        let mut x1 = 2 * (target % TACTICAL_STRIDE) + ((target / TACTICAL_STRIDE) & 1);
        let mut y1 = 2 * (target / TACTICAL_STRIDE);
        let mut x2 = 2 * (attacker % TACTICAL_STRIDE) + ((attacker / TACTICAL_STRIDE) & 1);
        let mut y2 = 2 * (attacker / TACTICAL_STRIDE);
        if x2 == x1 {
            return 0;
        }
        if x2 > x1 {
            std::mem::swap(&mut x1, &mut x2);
            std::mem::swap(&mut y1, &mut y2);
        }
        let left_x = x2 as f32;
        if left_x > wall_x || (x1 as f32) < wall_x {
            return 0;
        }
        if y1 == y2 {
            return TACTICAL_STRIDE * y1 / 2 + self.column_count - 6;
        }
        self.column_count
            - ((y2 as f32 + (wall_x - left_x) * ((y1 - y2) as f32 / (x1 - x2) as f32)) * -0.5)
                as i32
                * TACTICAL_STRIDE
            - 6
    }

    fn consume_fort(&mut self, tile: i32, amount: i32) {
        let pool = (tile / TACTICAL_STRIDE / 2) as usize;
        let remaining = self.fort_strength[pool] - amount;
        self.fort_strength[pool] = remaining.max(0);
    }

    pub(super) fn move_and_maybe_finish(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        target: i32,
    ) -> Vec<TacticalHex> {
        let path = self.move_toward(rng, unit, target);
        if self.units[unit].unit_type.tactical_category() == ArmyUnitCategory::SiegeArtillery {
            self.units[unit].can_fire = false;
        }
        if self.units[unit].state == TacticalUnitState::Ready
            && self.outcome == BattleOutcome::InProgress
        {
            if self.units[unit].can_fire && self.has_followup(unit) {
                return path;
            }
            if self.has_adjacent_reachable(unit) {
                return path;
            }
        }
        self.finish_action();
        path
    }

    pub(super) fn fire_and_maybe_finish(&mut self, unit: usize, target: i32) {
        self.resolve_action(unit, target);
        let category = self.units[unit].unit_type.tactical_category();
        if matches!(
            category,
            ArmyUnitCategory::LightCavalry | ArmyUnitCategory::HeavyCavalry
        ) && self.has_adjacent_reachable(self.selected.unwrap_or(unit))
        {
            if self.outcome != BattleOutcome::InProgress {
                self.finish_action();
            }
            return;
        }
        self.finish_action();
    }

    fn has_adjacent_reachable(&self, unit: usize) -> bool {
        for &neighbor in self.neighbors(self.units[unit].tile).values() {
            if neighbor != -1 {
                let cost = self.cost(neighbor);
                if cost != -1 && i32::from(cost) <= self.units[unit].action_points {
                    return true;
                }
            }
        }
        false
    }

    fn has_followup(&self, unit: usize) -> bool {
        let category = self.units[unit].unit_type.tactical_category();
        if category == ArmyUnitCategory::Generals {
            return self
                .neighbors(self.units[unit].tile)
                .values()
                .any(|&neighbor| {
                    neighbor != -1
                        && self.tiles[neighbor as usize]
                            .occupant
                            .is_some_and(|occ| self.units[occ].side == self.units[unit].side)
                });
        }
        if category == ArmyUnitCategory::Engineers {
            return false;
        }
        let enemy = self.units[unit].side.opponent();
        self.sides[enemy].units.iter().any(|&idx| {
            self.units[idx].tile >= 0
                && self.units[unit].can_fire
                && self.reachable_for_action(
                    self.units[unit].tile,
                    self.units[idx].tile,
                    direct_fire(self.units[unit].unit_type.tactical_category()),
                    self.unit_range(unit),
                )
        })
    }

    fn move_toward(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        target: i32,
    ) -> Vec<TacticalHex> {
        let mut moved = TacticalHex::from_index(self.units[unit].tile)
            .into_iter()
            .collect::<Vec<_>>();
        let mut path = [0; 12];
        path[0] = target;
        let mut step_count = self.build_path(target, 0, self.units[unit].tile, &mut path, rng);
        if step_count == -1 {
            return moved;
        }
        if step_count != 0 {
            let mut stopped = false;
            while step_count != 0 && !stopped {
                let from = path[step_count as usize];
                let to = path[(step_count - 1) as usize];
                self.move_between(unit, from, to);
                if let Some(hex) = TacticalHex::from_index(to) {
                    moved.push(hex);
                }
                step_count -= 1;
                stopped = self.reaction_fire(path[step_count as usize]);
            }
        }
        self.units[unit].action_points -= i32::from(self.cost(path[step_count as usize]));
        let arrived = path[step_count as usize];
        let exit_column = (((arrived / 29) & 1) + 2 * (arrived % 29)) / 2;
        let side = self.units[unit].side;
        if (side == BattleSide::Defender && exit_column >= self.column_count - 1)
            || (side == BattleSide::Attacker && exit_column == 0)
        {
            // Headless unbroken-morale path leaves unitMayLeave uninitialized in retail.
            // Use 0 (do not leave) for determinism.
            let unit_may_leave = self.units[unit].state == TacticalUnitState::MoraleBroken;
            if unit_may_leave {
                self.units[unit].state = TacticalUnitState::Retreated;
                self.tiles[arrived as usize].occupant = None;
                self.units[unit].tile = -2;
                self.evaluate_outcome();
            }
        }
        self.compute_reachable(unit);
        moved
    }

    fn build_path(
        &self,
        walk: i32,
        depth: i32,
        goal: i32,
        out: &mut [i32; 12],
        rng: &mut RetailCrtRng,
    ) -> i32 {
        // Retail writes a 12-slot path buffer with no depth cap.
        if depth < 0 || depth >= out.len() as i32 {
            return -1;
        }
        if walk == goal {
            out[depth as usize] = walk;
            return depth;
        }
        let walk_cost = self.cost(walk);
        let neighbors = self.neighbors(walk);
        let mut candidates = [0; 6];
        let mut count = 0;
        for &neighbor in neighbors.values() {
            let neighbor_cost = self.cost(neighbor);
            if neighbor_cost != -1 && neighbor_cost < walk_cost {
                candidates[count] = neighbor;
                count += 1;
            }
        }
        if count == 0 {
            return -1;
        }
        if count > 1 {
            for outer in 0..count - 1 {
                for inner in 1..count {
                    let next_tile = candidates[inner];
                    let cur_tile = candidates[outer];
                    let mut swap = self.cost(next_tile) < self.cost(cur_tile);
                    if !swap && self.cost(next_tile) == self.cost(cur_tile) {
                        let next_threat = self.threat.get(next_tile as usize).copied().unwrap_or(0);
                        let cur_threat = self.threat.get(cur_tile as usize).copied().unwrap_or(0);
                        if next_threat == 0 {
                            swap = if cur_threat != 0 {
                                true
                            } else {
                                rng.next_rand() & 1 != 0
                            };
                        } else if cur_threat != 0 {
                            swap = rng.next_rand() & 1 != 0;
                        }
                    }
                    if swap {
                        candidates[outer] = next_tile;
                        candidates[inner] = cur_tile;
                    }
                }
            }
        }
        for &candidate in candidates.iter().take(count) {
            let found = self.build_path(candidate, depth + 1, goal, out, rng);
            if found != -1 {
                out[depth as usize] = walk;
                return found;
            }
        }
        -1
    }

    fn move_between(&mut self, unit: usize, from: i32, to: i32) {
        if let (Some(from), Some(to)) = (TacticalHex::from_index(from), TacticalHex::from_index(to))
        {
            self.events.push(ArmyBattleEvent::Move {
                unit: ArmyUnitId(self.units[unit].source),
                from,
                to,
            });
        }
        self.tiles[from as usize].occupant = None;
        self.units[unit].tile = to;
        self.tiles[to as usize].occupant = Some(unit);
    }

    fn reaction_fire(&mut self, tile: i32) -> bool {
        let Some(occupant) = self.tiles[tile as usize].occupant else {
            return false;
        };
        let reacting = self.units[occupant].side.opponent();

        let mut fired = false;
        for index in 0..self.sides[reacting].units.len() {
            let reactor = self.sides[reacting].units[index];
            if self.units[reactor].state == TacticalUnitState::Ready
                && self.units[reactor].can_fire
                && self.in_firing_range(reactor, tile)
            {
                self.resolve_action(reactor, tile);
                fired = true;
            }
            if self.units[occupant].strength == 0 {
                break;
            }
        }
        fired
    }

    fn resolve_action(&mut self, attacker: usize, target: i32) {
        let defender = self.tiles[target as usize].occupant;
        let fort_wall_targeted = self.intact_wall(target) && defender.is_none();
        if let Some(target) = TacticalHex::from_index(target) {
            self.events.push(ArmyBattleEvent::Attack {
                attacker: ArmyUnitId(self.units[attacker].source),
                target,
                fort_target: fort_wall_targeted,
            });
        }
        let wall = self.wall_on_firing_line(target, self.units[attacker].tile);

        let covered = wall != 0 && self.intact_wall(wall);
        let melee = !covered && self.adjacent(self.units[attacker].tile, target);
        let attacker_category = self.units[attacker].unit_type.tactical_category();
        let mut strength_factor = 1.0 - f64::from(self.units[attacker].quality) * -0.1;
        strength_factor *= f64::from(BASE_ATTACK_POWER[self.units[attacker].unit_type]);
        if melee {
            strength_factor *= f64::from(MELEE_MULTIPLIER[attacker_category]);
        }
        let attack_power = self.units[attacker].strength as f32
            * strength_factor as f32
            * ATTACK_TERRAIN[attacker_category]
                [self.tiles[self.units[attacker].tile as usize].terrain];
        if fort_wall_targeted {
            self.consume_fort(wall, (0.001 * attack_power) as i32);
            return;
        }
        let Some(defender) = defender else {
            return;
        };
        let defender_category = self.units[defender].unit_type.tactical_category();
        let mut damage = DEFENSE_TERRAIN[defender_category][self.tiles[target as usize].terrain]
            * DAMAGE_SCALE[self.units[defender].unit_type]
            * attack_power;

        if covered {
            if !direct_fire(attacker_category) {
                self.consume_fort(wall, (0.001 * attack_power) as i32);
            }
            damage *= cover_damage(defender_category, self.tiles[wall as usize].deploy_mark);
        }
        if self.tiles[target as usize].deploy_mark == DeployMark::UnitCover
            && hex_distance(self.units[attacker].tile, target) > 1
        {
            damage *= COVER_DAMAGE[defender_category][1];
        }
        let mut leader = 2.0f32;
        let defender_side = self.units[defender].side;
        for &idx in &self.sides[defender_side].units {
            if self.units[idx].unit_type.tactical_category() == ArmyUnitCategory::Generals
                && self.units[idx].state == TacticalUnitState::Ready
            {
                let value = (2.0 - f64::from(self.units[idx].quality) * 0.2 - 0.2) as f32;
                if value < leader {
                    leader = value;
                }
            }
        }
        let morale_damage = leader * damage;
        self.apply_damage(defender, damage as i32, morale_damage as i32);
        self.units[attacker].can_fire = false;
        self.sides[defender_side].skip_to_engineers = false;
    }

    fn apply_damage(&mut self, target: usize, damage_a: i32, damage_b: i32) {
        self.units[target].morale -= damage_b;
        if self.units[target].morale <= 0 {
            self.units[target].morale = 0;
            self.units[target].state = TacticalUnitState::MoraleBroken;
        }
        self.units[target].strength -= damage_a;
        if self.units[target].strength <= 0 {
            self.units[target].strength = 0;
            self.units[target].state = TacticalUnitState::Destroyed;
        }
        if self.units[target].state == TacticalUnitState::Destroyed {
            let tile = self.units[target].tile;
            if tile >= 0 {
                self.tiles[tile as usize].occupant = None;
            }
            self.units[target].tile = -1;
        }
        self.evaluate_outcome();
    }

    pub(super) fn process_morale_broken(&mut self, rng: &mut RetailCrtRng, unit: usize) {
        let original = self.units[unit].tile;
        self.build_distance_field(self.units[unit].side);
        let mut best_distance = 999;
        let mut best_tile = original;
        for tile in 0..TACTICAL_TILE_COUNT as i32 {
            if self.cost(tile) != -1
                && self.distance_field[tile as usize] != -1
                && (self.distance_field[tile as usize] < best_distance
                    || (self.distance_field[tile as usize] == best_distance
                        && rng.next_rand() & 1 != 0))
            {
                best_distance = self.distance_field[tile as usize];
                best_tile = tile;
            }
        }
        if best_tile != self.units[unit].tile {
            let _ = self.move_toward(rng, unit, best_tile);
        }
        if self.units[unit].state == TacticalUnitState::MoraleBroken {
            let enemy = self.units[unit].side.opponent();
            let mut nearby = 0;
            for &idx in &self.sides[enemy].units {
                if self.units[idx].state != TacticalUnitState::Ready {
                    continue;
                }
                if hex_distance(self.units[unit].tile, self.units[idx].tile) < 3 {
                    nearby += (BASE_ATTACK_POWER[self.units[idx].unit_type]
                        * self.units[idx].strength as f32) as i32;
                }
            }
            let own = (BASE_ATTACK_POWER[self.units[unit].unit_type]
                * (self.units[unit].strength * 3) as f32) as i32;
            if nearby > own {
                nearby = own;
            }
            let mut destroy = true;
            if self.units[unit].tile != original {
                destroy = false;
                if nearby > 0 {
                    let remainder = rng.next_rand() % nearby;
                    if (BASE_ATTACK_POWER[self.units[unit].unit_type]
                        * (self.units[unit].strength as f32))
                        < (remainder as f32)
                    {
                        destroy = true;
                    }
                }
            }
            if destroy {
                let strength = self.units[unit].strength;
                self.apply_damage(unit, strength, 0);
            }
        }
        self.evaluate_outcome();
        self.finish_action();
    }

    pub(super) fn advance_mine_run(&mut self, unit: usize) {
        let target = self.units[unit].sap_target;
        if !self.tiles[target as usize].deploy_mark.is_fort_wall() {
            self.units[unit].sap_target = -1;
            return;
        }
        let mut run = self.units[unit].tile;
        if run != target {
            loop {
                if self.tiles[run as usize].mine_run == MineRun::None {
                    break;
                }
                run -= TACTICAL_STRIDE;
                if run == target {
                    break;
                }
            }
        }
        if run == target {
            self.tiles[self.units[unit].sap_target as usize].deploy_mark = DeployMark::Clear;
            self.units[unit].sap_target = -1;
        } else if ((run / TACTICAL_STRIDE) & 1) != 0 {
            self.tiles[run as usize].mine_run = MineRun::First;
        } else {
            self.tiles[run as usize].mine_run = MineRun::Second;
        }
        if self.units[unit].action_points == 0 {
            self.finish_action();
            return;
        }
        self.units[unit].action_points = 0;
    }

    pub(super) fn mine(&mut self, rng: &mut RetailCrtRng, unit: usize, tile: i32) {
        if let Some(target) = TacticalHex::from_index(tile) {
            self.events.push(ArmyBattleEvent::Mine { target });
        }
        let amount = rng.next_rand() % 400 + self.units[unit].unit_type as i32 * 250 - 5600;
        self.consume_fort(tile, amount);
        self.finish_action();
    }

    pub(super) fn dig(
        &mut self,
        rng: &mut RetailCrtRng,
        unit: usize,
        tile: i32,
    ) -> Vec<TacticalHex> {
        let before = self.units[unit].action_points;
        self.dig_trench(unit, tile);
        let path = self.move_toward(rng, unit, tile);
        self.units[unit].action_points =
            before - BASE_ACTION_POINTS[self.units[unit].unit_type] / 2;
        self.compute_reachable(unit);
        if self.units[unit].action_points == 0 {
            self.finish_action();
        }
        path
    }

    fn dig_trench(&mut self, unit: usize, target: i32) {
        let from = self.units[unit].tile;
        let neighbors = self.neighbors(from);
        let direction = HexDirection::ALL
            .into_iter()
            .find(|&direction| neighbors[direction] == target)
            .expect("trench target must neighbor its source");
        let src = self.tiles[from as usize].trench_mask;
        if src == 0 {
            self.tiles[from as usize].trench_mask = 0x80;
        } else {
            self.tiles[from as usize].trench_mask = (src & 0x7f) | 0x40;
        }
        self.tiles[from as usize].trench_mask |= direction.bit();
        let dst = self.tiles[target as usize].trench_mask;
        if dst != 0 {
            self.tiles[target as usize].trench_mask = (dst & 0x7f) | 0x40;
        }
        self.tiles[target as usize].trench_mask |= direction.opposite().bit();
    }

    pub(super) fn rally(&mut self, rng: &mut RetailCrtRng, rallier: usize, target: usize) {
        self.events.push(ArmyBattleEvent::Rally);
        let mut new_state = self.units[target].state;
        let mut new_morale = self.units[target].morale;
        if new_state == TacticalUnitState::Ready {
            new_morale +=
                self.units[target].strength / 10 * (i32::from(self.units[rallier].quality) + 3);
        } else if new_state == TacticalUnitState::MoraleBroken {
            let quality = i32::from(self.units[rallier].quality);
            if rng.next_rand() % 100 < (quality + 5) * 10 {
                new_morale = self.units[target].strength / 10 + 20;
                new_state = TacticalUnitState::Ready;
            }
        }
        let strength = self.units[target].strength;
        self.units[target].state = new_state;
        self.units[target].morale = new_morale.min(strength);
        self.finish_action();
    }
}
