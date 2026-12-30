#![allow(clippy::needless_range_loop)]

use super::*;
use crate::tactical_battle::hex_distance as navy_hit_distance;
use serde::{Deserialize, Serialize};

const TILE_COUNT: usize = 0xb4;
const TILE_STRIDE: i32 = 6;
/// `DeployTacticalUnitToTile` / hit-distance row width. Original `0x005a55c0` uses
/// signed-divide-by-29 magic (`0x8d3dcb09`); `InitTacticalBattle` (`0x005a5540`)
/// still sets `tacticalTileStride40 = 6` for neighbor walks and auto-deploy origins.
const DEPLOY_ROW_WIDTH: i32 = TacticalHex::COLUMNS;
const MOVE_COSTS: [i16; 6] = [15, 10, 20, 40, 20, 10];
const UNIT_TYPE_BY_SHIP_TYPE: [i8; 14] = [-1, -1, -1, 0, 1, -1, -1, 2, 3, 4, -1, 5, 6, 7];
const ATTACK_POWER: [f32; 8] = [3.0, 3.5, 4.0, 4.0, 8.0, 8.0, 15.0, 15.0];
const DAMAGE_SCALE: [f32; 8] = [0.045, 0.04, 0.04, 0.022, 0.02, 0.025, 0.015, 0.022];
const DEFENDER_AUTO_DEPLOY_START: i32 = 0x29;
const ROUND_LIMIT: i32 = 0x23;

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NavyTargeting {
    #[default]
    Hull,
    Crew,
    Sail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyBattleStage {
    Deploying,
    Live,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavalBattleAction {
    Click(i32),
    Done,
    Auto,
    Retreat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NavyActionRejection {
    NoLiveBattle,
    NoSelectedUnit,
    NotControlled,
    Unplaced,
    InvalidTarget,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyUnitView {
    pub ship: ShipId,
    pub side: BattleSide,
    pub tile: i32,
    pub strength: i32,
    pub secondary_strength: i32,
    pub action_points: i32,
    pub destroyed: bool,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum NavyUnitState {
    Ready,
    Retreated,
    Destroyed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct NavyUnit {
    ship: ShipId,
    ship_type: ShipType,
    unit_type: usize,
    side: BattleSide,
    tile: i32,
    strength: i32,
    secondary_strength: i32,
    base_action_points: i32,
    action_points: i32,
    quality: i16,
    order_seed: i16,
    #[serde(rename = "selected")] // Keep the existing saved field name.
    can_fire: bool,
    state: NavyUnitState,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct NavySide {
    ready: bool,
    auto_play: bool,
    nation: NationId,
    cursor: i32,
    units: Vec<usize>,
    secondary: Vec<usize>,
    targeting: NavyTargeting,
}

/// Deployment can lack a selected ship. In combat a single unit identifies
/// both the active side and the cursor in the initiative order.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum NavyTurn {
    Deploying {
        side: BattleSide,
        selected: Option<usize>,
    },
    Acting(usize),
    AdvanceAfter(usize),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyBattle {
    units: Vec<NavyUnit>,
    occupants: Vec<Option<usize>>,
    move_costs: Vec<i16>,
    turn: NavyTurn,
    round: i32,
    outcome: Option<BattleSide>,
    records: Vec<usize>,
    sides: EnumMap<BattleSide, NavySide>,
    battlefield_column_count: i32,
    move_cost_rotation_start: usize,
}

impl NavyBattle {
    fn new(
        forces: [&TaskForceState; 2],
        ships: &IndexMap<ShipId, ShipState>,
        player: Option<NationId>,
        rng: &mut RetailCrtRng,
    ) -> Self {
        let forces = EnumMap::from_array(forces);
        let mut units = Vec::new();
        let mut sides = EnumMap::<BattleSide, _>::from_fn(|side| {
            let nation = forces[side].nation;
            NavySide {
                ready: false,
                auto_play: player != Some(nation),
                nation,
                cursor: 0,
                units: Vec::new(),
                secondary: Vec::new(),
                targeting: NavyTargeting::Hull,
            }
        });
        for (side, force) in forces {
            for (ship_id, _) in force.ships() {
                let ship = &ships[&ship_id];
                let unit_type = UNIT_TYPE_BY_SHIP_TYPE[usize::from(ship.ship_type.retail())];
                if unit_type < 0 {
                    continue;
                }
                let descriptor = NAVY_DESCRIPTORS[ship.ship_type];
                let speed =
                    (i32::from(ship.experience / 100) + 5 + descriptor.navy_priority_weight * 10)
                        / 10;
                let strength = i32::from(ship.strength);
                let idx = units.len();
                sides[side].units.push(idx);
                units.push(NavyUnit {
                    ship: ship_id,
                    ship_type: ship.ship_type,
                    unit_type: unit_type as usize,
                    side,
                    tile: -2,
                    strength,
                    secondary_strength: strength,
                    base_action_points: speed * 10,
                    action_points: speed * 10,
                    quality: 0,
                    order_seed: rng.next_rand() as i16,
                    can_fire: side == BattleSide::Defender,
                    state: NavyUnitState::Ready,
                });
            }
        }
        let battlefield_column_count = units
            .iter()
            .map(|unit| NAVY_DESCRIPTORS[unit.ship_type].calculate_weight)
            .max()
            .unwrap_or(0)
            + 11;
        let records: Vec<usize> = (0..units.len()).collect();
        Self {
            units,
            occupants: vec![None; TILE_COUNT],
            move_costs: vec![-1; TILE_COUNT + 1],
            turn: NavyTurn::Deploying {
                side: BattleSide::Defender,
                selected: None,
            },
            round: 0,
            outcome: None,
            records,
            sides,
            battlefield_column_count,
            // The map rotation draw follows every ship's initiative draw.
            move_cost_rotation_start: (rng.next_rand() % 6) as usize,
        }
    }

    pub fn units(&self) -> impl Iterator<Item = NavyUnitView> + '_ {
        self.units.iter().map(|unit| unit.view())
    }

    pub fn current_side(&self) -> BattleSide {
        match self.turn {
            NavyTurn::Deploying { side, .. } => side,
            NavyTurn::Acting(unit) | NavyTurn::AdvanceAfter(unit) => self.units[unit].side,
        }
    }

    fn selected(&self) -> Option<usize> {
        match self.turn {
            NavyTurn::Deploying { selected, .. } => selected,
            NavyTurn::Acting(unit) | NavyTurn::AdvanceAfter(unit) => Some(unit),
        }
    }

    pub fn selected_ship(&self) -> Option<ShipId> {
        self.selected().map(|idx| self.units[idx].ship)
    }

    pub fn round(&self) -> i32 {
        self.round
    }

    pub fn stage(&self) -> NavyBattleStage {
        match self.turn {
            NavyTurn::Deploying { .. } => NavyBattleStage::Deploying,
            NavyTurn::Acting(_) | NavyTurn::AdvanceAfter(_) => NavyBattleStage::Live,
        }
    }

    pub fn targeting(&self) -> NavyTargeting {
        self.sides[self.current_side()].targeting
    }

    pub const fn battlefield_column_count(&self) -> i32 {
        self.battlefield_column_count
    }

    pub const fn move_cost_rotation_start(&self) -> usize {
        self.move_cost_rotation_start
    }

    pub fn move_costs_by_direction(&self) -> [i16; 6] {
        let mut costs = MOVE_COSTS;
        costs.rotate_right(self.move_cost_rotation_start);
        costs
    }

    pub const fn tile_stride() -> i32 {
        TILE_STRIDE
    }

    pub const fn tile_count() -> i32 {
        TILE_COUNT as i32
    }

    /// Tiles `DeployTacticalUnitToTile` would accept for `side` on the empty 180-cell grid.
    pub fn deployable_tiles(&self, side: BattleSide) -> Vec<i32> {
        (0..TILE_COUNT as i32)
            .filter(|&tile| self.can_deploy(side, tile))
            .collect()
    }

    /// Deployment band, or live move-cost tiles already computed for the selection.
    pub fn selected_reachable_tiles(&self) -> Vec<i32> {
        let Some(selected) = self.selected() else {
            return Vec::new();
        };
        if let NavyTurn::Deploying { side, .. } = self.turn {
            return self.deployable_tiles(side);
        }
        if self.units[selected].tile < 0 {
            return Vec::new();
        }
        (0..TILE_COUNT as i32)
            .filter(|&tile| self.cost(tile) > 0)
            .collect()
    }

    fn select_deployment(&mut self, side: BattleSide) {
        self.turn = NavyTurn::Deploying {
            side,
            selected: self.select_next_undeployed(side),
        };
    }

    fn auto_deploy(&mut self) {
        let side = self.current_side();
        let mut tile = if side == BattleSide::Attacker {
            self.battlefield_column_count * TILE_STRIDE - 25
        } else {
            DEFENDER_AUTO_DEPLOY_START
        };
        let mut attempts = 0;
        while self.stage() == NavyBattleStage::Deploying
            && !self.sides[self.current_side()].ready
            && attempts < TILE_COUNT as i32
        {
            if tile < 0 {
                break;
            }
            if let Some(unit) = self.selected() {
                self.place_and_advance(unit, tile);
            }
            tile -= 1;
            attempts += 1;
        }
        if !self.sides[side].ready {
            self.sides[side].ready = true;
            self.handover_after_side_ready();
        }
    }

    fn deploy_click(&mut self, tile: i32) -> bool {
        let side = self.current_side();
        // TNavyHumanPlayer::DeploymentClick scans in list order.
        if let Some(&unit) = self.sides[side]
            .units
            .iter()
            .find(|&&idx| self.units[idx].tile == -2)
        {
            return self.place_and_advance(unit, tile);
        }
        self.sides[side].ready = true;
        false
    }

    fn place_and_advance(&mut self, unit: usize, tile: i32) -> bool {
        if !self.can_deploy(self.units[unit].side, tile) {
            return false;
        }
        self.units[unit].tile = tile;
        self.occupants[tile as usize] = Some(unit);
        let side = self.current_side();
        self.select_deployment(side);
        if self.sides[side].ready {
            self.handover_after_side_ready();
        }
        true
    }

    fn can_deploy(&self, side: BattleSide, tile: i32) -> bool {
        if !(0..TILE_COUNT as i32).contains(&tile) || self.occupants[tile as usize].is_some() {
            return false;
        }
        let row = tile / DEPLOY_ROW_WIDTH;
        deploy_rows(side, self.battlefield_column_count).contains(&row)
    }

    fn can_fire_on(&self, unit: usize, tile: i32) -> bool {
        if !self.units[unit].can_fire {
            return false;
        }
        let Some(target) = self.occupants.get(tile as usize).copied().flatten() else {
            return false;
        };
        if self.units[target].side == self.units[unit].side
            || self.units[target].state != NavyUnitState::Ready
        {
            return false;
        }
        let range = NAVY_DESCRIPTORS[self.units[unit].ship_type].calculate_weight;
        navy_hit_distance(self.units[unit].tile, tile) <= range
    }

    fn handover_after_side_ready(&mut self) {
        let incoming = self.current_side().opponent();
        self.select_deployment(incoming);
        if self.sides[incoming].ready {
            self.finalize_turn_state();
            return;
        }
        if self.sides[incoming].auto_play {
            self.auto_deploy();
        }
    }

    fn finalize_turn_state(&mut self) {
        for (_, side) in &mut self.sides {
            side.units.retain(|&idx| {
                let deployed = self.units[idx].tile != -2;
                if !deployed {
                    side.secondary.push(idx);
                }
                deployed
            });
        }
        self.records.retain(|&idx| self.units[idx].tile != -2);
        navy_retail_sort(&mut self.records, |a, b| {
            compare_turn_order(&self.units[a], &self.units[b])
        });
        if let Some(&last) = self.records.last() {
            self.turn = NavyTurn::AdvanceAfter(last);
        } else {
            self.evaluate_outcome();
        }
    }

    fn select_next_undeployed(&mut self, side: BattleSide) -> Option<usize> {
        let side = &mut self.sides[side];
        let count = side.units.len();
        for _ in 0..count {
            side.cursor = side.cursor % count as i32 + 1;
            let unit = side.units[side.cursor as usize - 1];
            if self.units[unit].tile == -2 {
                return Some(unit);
            }
        }
        side.ready = true;
        side.units.get(side.cursor.max(1) as usize - 1).copied()
    }

    fn selected_unit_for_action(
        &self,
        active_nation: NationId,
    ) -> Result<usize, NavyActionRejection> {
        let idx = self.selected().ok_or(NavyActionRejection::NoSelectedUnit)?;
        let side = &self.sides[self.current_side()];
        if self.units[idx].side != self.current_side()
            || side.nation != active_nation
            || side.auto_play
        {
            return Err(NavyActionRejection::NotControlled);
        }
        Ok(idx)
    }

    fn apply(
        &mut self,
        action: NavalBattleAction,
        active: NationId,
        rng: &mut RetailCrtRng,
    ) -> Result<(), NavyActionRejection> {
        let side = self.current_side();
        let deploying = self.stage() == NavyBattleStage::Deploying;
        match action {
            NavalBattleAction::Auto => {
                for side in self.sides.values_mut() {
                    side.auto_play = true;
                }
                if deploying {
                    self.auto_deploy();
                }
            }
            NavalBattleAction::Click(tile) => {
                self.click(self.selected_unit_for_action(active)?, tile, rng)?
            }
            NavalBattleAction::Done => {
                let unit = self.selected_unit_for_action(active)?;
                if deploying {
                    self.select_deployment(side);
                } else {
                    self.turn = NavyTurn::AdvanceAfter(unit);
                }
            }
            NavalBattleAction::Retreat => {
                let unit = self.selected_unit_for_action(active)?;
                if deploying {
                    self.handover_after_side_ready();
                } else {
                    self.sides[side].auto_play = true;
                    self.advance_auto_pulse(rng, unit);
                }
            }
        }
        Ok(())
    }

    /// The tactical simulation can only change its own state and the CRT stream.
    /// Fleet mutation and resuming strategic orders happen after a winner is known.
    fn pump_until_active_input(
        &mut self,
        active: NationId,
        rng: &mut RetailCrtRng,
    ) -> Option<BattleSide> {
        for _ in 0..20_000 {
            if self.outcome.is_some() {
                return self.outcome;
            }
            match self.turn {
                NavyTurn::Deploying { .. } => return None,
                NavyTurn::AdvanceAfter(previous) => self.advance_turn(previous),
                NavyTurn::Acting(unit) => {
                    if self.selected_unit_for_action(active).is_ok()
                        && self.units[unit].state == NavyUnitState::Ready
                    {
                        return None;
                    }
                    self.advance_auto_pulse(rng, unit);
                }
            }
        }
        panic!("interactive naval pump did not reach an input boundary")
    }

    fn advance_turn(&mut self, previous: usize) {
        let mut position = self
            .records
            .iter()
            .position(|&idx| idx == previous)
            .expect("the acting ship is in the initiative order");
        loop {
            position += 1;
            if position == self.records.len() {
                self.round += 1;
                if self.round >= ROUND_LIMIT {
                    self.evaluate_outcome();
                    return;
                }
                position = 0;
            }
            let unit = self.records[position];
            if self.units[unit].state != NavyUnitState::Destroyed {
                self.set_current_selection(unit);
                return;
            }
        }
    }

    fn set_current_selection(&mut self, unit: usize) {
        self.turn = NavyTurn::Acting(unit);
        self.units[unit].action_points = self.units[unit].base_action_points;
        self.units[unit].can_fire = true;
        self.compute_reachable(unit);
    }

    fn advance_auto_pulse(&mut self, rng: &mut RetailCrtRng, unit: usize) {
        self.turn = NavyTurn::AdvanceAfter(unit);
        if self.units[unit].state != NavyUnitState::Ready || self.units[unit].tile < 0 {
            return;
        }
        self.compute_reachable(unit);
        let Some(target) = self.closest_enemy(unit) else {
            return;
        };
        let target_tile = self.units[target].tile;
        let mut destination = self.units[unit].tile;
        let mut best = navy_hit_distance(destination, target_tile);
        for tile in 0..TILE_COUNT as i32 {
            if self.cost(tile) != -1 {
                let approach = navy_hit_distance(tile, target_tile);
                if approach < best {
                    destination = tile;
                    best = approach;
                }
            }
        }
        while self.units[unit].tile != destination {
            self.move_toward(rng, unit, destination);
        }
        if best <= NAVY_DESCRIPTORS[self.units[unit].ship_type].calculate_weight {
            self.resolve_shot(rng, unit, target_tile);
        }
    }

    fn closest_enemy(&self, unit: usize) -> Option<usize> {
        let enemy = self.units[unit].side.opponent();
        let current = self.units[unit].tile;
        self.sides[enemy]
            .units
            .iter()
            .copied()
            .filter(|&idx| {
                self.units[idx].tile >= 0 && self.units[idx].state == NavyUnitState::Ready
            })
            .min_by_key(|&idx| navy_hit_distance(current, self.units[idx].tile))
    }

    fn click(
        &mut self,
        unit: usize,
        tile: i32,
        rng: &mut RetailCrtRng,
    ) -> Result<(), NavyActionRejection> {
        use NavyActionRejection::*;
        if self.stage() == NavyBattleStage::Deploying {
            return self.deploy_click(tile).then_some(()).ok_or(InvalidTarget);
        }
        if self.units[unit].tile < 0 {
            return Err(Unplaced);
        }
        if self.can_fire_on(unit, tile) {
            self.resolve_shot(rng, unit, tile);
        } else {
            if !(0..TILE_COUNT as i32).contains(&tile) || self.occupants[tile as usize].is_some() {
                return Err(InvalidTarget);
            }
            self.compute_reachable(unit);
            if self.cost(tile) <= 0 {
                return Err(InvalidTarget);
            }
            self.move_toward(rng, unit, tile);
        }
        if self.units[unit].state != NavyUnitState::Ready
            || (!self.units[unit].can_fire && !self.has_adjacent_reachable(unit))
        {
            self.turn = NavyTurn::AdvanceAfter(unit);
        }
        Ok(())
    }

    fn has_adjacent_reachable(&self, unit: usize) -> bool {
        if self.units[unit].tile < 0 {
            return false;
        }
        for neighbor in navy_neighbors(self.units[unit].tile) {
            if neighbor != -1 {
                let cost = self.cost(neighbor);
                if cost != -1 && i32::from(cost) <= self.units[unit].action_points {
                    return true;
                }
            }
        }
        false
    }

    fn move_toward(&mut self, rng: &mut RetailCrtRng, unit: usize, target: i32) {
        let mut path = [0; 12];
        path[0] = target;
        let mut step_count = self.build_path(target, 0, self.units[unit].tile, &mut path, rng);
        if step_count == -1 {
            return;
        }
        if step_count != 0 {
            let mut stopped = false;
            while step_count != 0 && !stopped {
                let from = path[step_count as usize];
                let to = path[(step_count - 1) as usize];
                self.move_between(unit, from, to);
                step_count -= 1;
                stopped = self.reaction_fire(rng, path[step_count as usize]);
            }
        }
        self.units[unit].action_points -= i32::from(self.cost(path[step_count as usize]));
        let arrived = path[step_count as usize];
        let exit_column = (((arrived / 29) & 1) + 2 * (arrived % 29)) / 2;
        let side = self.units[unit].side;
        if (side == BattleSide::Defender && exit_column >= self.battlefield_column_count - 1)
            || (side == BattleSide::Attacker && exit_column == 0)
        {
            let unit_may_leave = self.units[unit].state != NavyUnitState::Ready;
            if unit_may_leave {
                self.units[unit].state = NavyUnitState::Retreated;
                if arrived >= 0 {
                    self.occupants[arrived as usize] = None;
                }
                self.units[unit].tile = -2;
                self.evaluate_outcome();
            }
        }
        self.compute_reachable(unit);
    }

    fn build_path(
        &mut self,
        walk: i32,
        depth: i32,
        goal: i32,
        out: &mut [i32; 12],
        rng: &mut RetailCrtRng,
    ) -> i32 {
        if depth < 0 || depth >= out.len() as i32 {
            return -1;
        }
        if walk == goal {
            out[depth as usize] = walk;
            return depth;
        }
        let walk_cost = self.cost(walk);
        let neighbors = navy_neighbors(walk);
        let mut candidates = [0; 6];
        let mut count = 0;
        for neighbor in neighbors {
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
                        swap = (rng.next_rand() & 1) != 0;
                    }
                    if swap {
                        candidates[outer] = next_tile;
                        candidates[inner] = cur_tile;
                    }
                }
            }
        }
        for candidate in candidates.iter().take(count) {
            let found = self.build_path(*candidate, depth + 1, goal, out, rng);
            if found != -1 {
                out[depth as usize] = walk;
                return found;
            }
        }
        -1
    }

    fn move_between(&mut self, unit: usize, from: i32, to: i32) {
        self.occupants[from as usize] = None;
        self.units[unit].tile = to;
        self.occupants[to as usize] = Some(unit);
    }

    fn reaction_fire(&mut self, rng: &mut RetailCrtRng, tile: i32) -> bool {
        let Some(occupant) = self.occupants[tile as usize] else {
            return false;
        };
        let reacting = self.units[occupant].side.opponent();
        let reactors = self.sides[reacting].units.clone();
        let mut fired = false;
        for reactor in reactors {
            if self.units[reactor].state == NavyUnitState::Ready
                && self.units[reactor].can_fire
                && self.units[reactor].tile >= 0
            {
                let range = NAVY_DESCRIPTORS[self.units[reactor].ship_type].calculate_weight;
                if navy_hit_distance(self.units[reactor].tile, tile) <= range {
                    self.resolve_shot(rng, reactor, tile);
                    fired = true;
                }
            }
            if self.units[occupant].strength == 0 {
                break;
            }
        }
        fired
    }

    fn compute_reachable(&mut self, unit: usize) {
        self.move_costs.fill(-1);
        let start = self.units[unit].tile;
        if !(0..TILE_COUNT as i32).contains(&start) {
            return;
        }
        self.move_costs[start as usize] = 0;
        let action_points = self.units[unit].action_points;
        let costs = self.move_costs_by_direction();
        for band in (0..=action_points).step_by(10) {
            for tile in 0..TILE_COUNT as i32 {
                let cost = self.move_costs[tile as usize];
                if cost < band as i16 {
                    continue;
                }
                for (direction, neighbor) in navy_neighbors(tile).into_iter().enumerate() {
                    if neighbor < 0 || self.occupants[neighbor as usize].is_some() {
                        continue;
                    }
                    let step = if self.units[unit].unit_type < 2 {
                        costs[direction]
                    } else {
                        10
                    };
                    let next = cost + step;
                    if next <= action_points as i16
                        && (self.move_costs[neighbor as usize] == -1
                            || next < self.move_costs[neighbor as usize])
                    {
                        self.move_costs[neighbor as usize] = next;
                    }
                }
            }
        }
    }

    fn cost(&self, tile: i32) -> i16 {
        if !(0..TILE_COUNT as i32).contains(&tile) {
            return self.move_costs[TILE_COUNT];
        }
        self.move_costs[tile as usize]
    }

    fn resolve_shot(&mut self, rng: &mut RetailCrtRng, attacker: usize, target_tile: i32) {
        let Some(target) = self.occupants[target_tile as usize] else {
            return;
        };
        if self.units[attacker].state != NavyUnitState::Ready
            || self.units[target].state != NavyUnitState::Ready
            || self.units[attacker].side == self.units[target].side
            || self.units[attacker].tile < 0
        {
            return;
        }
        let distance = navy_hit_distance(self.units[attacker].tile, target_tile);
        let range = NAVY_DESCRIPTORS[self.units[attacker].ship_type].calculate_weight;
        let ratio = distance as f64 / (range as f64 * 0.5);
        let threshold =
            (f64::from(self.units[attacker].quality) * 5.0 + 80.0 / (ratio.powi(3) + 1.0)) as f32;
        if ((rng.next_rand() % 100) as f32) < threshold {
            let damage = DAMAGE_SCALE[self.units[target].unit_type]
                * self.units[attacker].strength as f32
                * ATTACK_POWER[self.units[attacker].unit_type];
            let targeting = self.sides[self.units[attacker].side].targeting;
            self.apply_damage(rng, target, damage, targeting);
        }
        self.units[attacker].can_fire = false;
        self.evaluate_outcome();
    }

    fn apply_damage(
        &mut self,
        rng: &mut RetailCrtRng,
        target: usize,
        damage: f32,
        targeting: NavyTargeting,
    ) {
        let (strength, secondary, action_points) = match targeting {
            NavyTargeting::Hull => ((damage * 0.25) as i32, damage as i32, 0),
            NavyTargeting::Crew => ((damage * 0.75) as i32, (damage * 0.25) as i32, 0),
            NavyTargeting::Sail => (
                0,
                (damage * 0.25) as i32,
                i32::from(((rng.next_rand() % 10) as f32) < damage) * 10,
            ),
        };
        let unit = &mut self.units[target];
        unit.strength -= strength;
        unit.secondary_strength -= secondary;
        unit.base_action_points -= action_points;
        if unit.strength <= 0 || unit.secondary_strength <= 0 {
            unit.strength = 0;
            unit.secondary_strength = 0;
            unit.state = NavyUnitState::Destroyed;
            if unit.tile >= 0 {
                self.occupants[unit.tile as usize] = None;
                unit.tile = -1;
            }
        }
    }

    fn evaluate_outcome(&mut self) {
        let live = [BattleSide::Attacker, BattleSide::Defender].map(|side| {
            self.records.iter().any(|&idx| {
                self.units[idx].side == side && self.units[idx].state == NavyUnitState::Ready
            })
        });
        if live[0] && live[1] && self.round < ROUND_LIMIT {
            return;
        }
        self.outcome = Some(if live[0] && self.round < ROUND_LIMIT {
            BattleSide::Attacker
        } else {
            BattleSide::Defender
        });
    }

    pub(super) fn commit_outcome(&self, state: &mut GameState, pending: &PendingNavalBattle) {
        for unit in &self.units {
            if let Some(ship) = state.ships.get_mut(&unit.ship) {
                ship.strength = unit.strength.clamp(0, i32::from(i16::MAX)) as i16;
            }
        }
        for force in [pending.attacker, pending.defender] {
            if let Some(force_state) = state.task_forces.get_mut(&force) {
                force_state.defeated = true;
            }
            state.prune_sunk_force_ships(force);
        }
    }
}

impl NavyUnit {
    fn view(&self) -> NavyUnitView {
        NavyUnitView {
            ship: self.ship,
            side: self.side,
            tile: self.tile,
            strength: self.strength,
            secondary_strength: self.secondary_strength,
            action_points: self.action_points,
            destroyed: self.state == NavyUnitState::Destroyed,
        }
    }
}

impl NavyOrdersContinuation {
    fn start_battle(
        &mut self,
        forces: &IndexMap<TaskForceId, TaskForceState>,
        ships: &IndexMap<ShipId, ShipState>,
        player: Option<NationId>,
        rng: &mut RetailCrtRng,
    ) {
        let mut battle = Box::new(NavyBattle::new(
            [
                &forces[&self.battle.attacker],
                &forces[&self.battle.defender],
            ],
            ships,
            player,
            rng,
        ));
        battle.select_deployment(BattleSide::Defender);
        if battle.sides[BattleSide::Defender].auto_play {
            battle.auto_deploy();
        }
        self.navy_battle = Some(battle);
    }
}

impl GameState {
    pub fn navy_battle(&self) -> Option<&NavyBattle> {
        match &self.continuation {
            crate::turn_flow::TurnContinuation::NavalBattle(continuation) => {
                continuation.navy_battle.as_deref()
            }
            _ => None,
        }
    }

    pub fn ensure_navy_battle(&mut self) -> &NavyBattle {
        let stop = self.synchronize_navy_battle();
        assert!(
            stop.is_none(),
            "interactive navy battle ended before reaching local input"
        );
        self.navy_battle()
            .expect("interactive navy battle was just stored")
    }

    pub fn synchronize_navy_battle(&mut self) -> Option<TacticalResult> {
        let TurnContinuation::NavalBattle(orders) = &mut self.continuation else {
            return None;
        };
        if orders.navy_battle.is_some() {
            return None;
        }
        orders.start_battle(
            &self.task_forces,
            &self.ships,
            Some(self.turn.active_nation),
            &mut self.rng.crt_rand,
        );
        self.pump_navy_battle()
    }

    pub fn selected_navy_unit(&self) -> Option<NavyUnitView> {
        let battle = self.navy_battle()?;
        Some(battle.units[battle.selected()?].view())
    }

    pub fn selected_navy_unit_reachable_tiles(&self) -> Vec<i32> {
        self.navy_battle()
            .map(NavyBattle::selected_reachable_tiles)
            .unwrap_or_default()
    }

    pub fn set_navy_targeting(&mut self, targeting: NavyTargeting) {
        if let TurnContinuation::NavalBattle(orders) = &mut self.continuation
            && let Some(battle) = &mut orders.navy_battle
        {
            let side = battle.current_side();
            battle.sides[side].targeting = targeting;
        }
    }

    /// Apply one command to the encounter held by the current orders scan.
    /// Only headless Auto can start a pending encounter without first synchronizing it.
    pub fn apply_navy_action(
        &mut self,
        action: NavalBattleAction,
    ) -> Result<Option<TacticalResult>, NavyActionRejection> {
        let TurnContinuation::NavalBattle(orders) = &mut self.continuation else {
            return Err(NavyActionRejection::NoLiveBattle);
        };
        if let Some(battle) = &mut orders.navy_battle {
            battle.apply(action, self.turn.active_nation, &mut self.rng.crt_rand)?;
        } else if action == NavalBattleAction::Auto {
            orders.start_battle(&self.task_forces, &self.ships, None, &mut self.rng.crt_rand);
        } else {
            return Err(NavyActionRejection::NoLiveBattle);
        }
        Ok(self.pump_navy_battle())
    }

    fn pump_navy_battle(&mut self) -> Option<TacticalResult> {
        let TurnContinuation::NavalBattle(orders) = &mut self.continuation else {
            return None;
        };
        let battle = orders.navy_battle.as_mut()?;
        let winner =
            battle.pump_until_active_input(self.turn.active_nation, &mut self.rng.crt_rand)?;
        let winner = battle.sides[winner].nation;
        Some(TacticalResult {
            winner: Some(winner),
            stop: self.resume_after_naval_battle(),
        })
    }

    #[cfg(feature = "oracle")]
    pub(crate) fn navy_tactical_init_snapshot(
        &mut self,
        our: TaskForceId,
        enemy: TaskForceId,
    ) -> crate::differential::NavyTacticalInitSnapshot {
        let battle = NavyBattle::new(
            [&self.task_forces[&our], &self.task_forces[&enemy]],
            &self.ships,
            Some(self.turn.active_nation),
            &mut self.rng.crt_rand,
        );
        crate::differential::NavyTacticalInitSnapshot {
            column_count: battle.battlefield_column_count,
            current_side: battle.current_side() as i32,
            side0_nation: i32::from(battle.sides[BattleSide::Attacker].nation.get()),
            side1_nation: i32::from(battle.sides[BattleSide::Defender].nation.get()),
            side0_selected: i32::from(
                battle
                    .units
                    .iter()
                    .any(|unit| unit.side == BattleSide::Attacker && unit.can_fire),
            ),
            side1_selected: i32::from(
                battle
                    .units
                    .iter()
                    .any(|unit| unit.side == BattleSide::Defender && unit.can_fire),
            ),
            side0_tiles: battle.deployable_tiles(BattleSide::Attacker),
            side1_tiles: battle.deployable_tiles(BattleSide::Defender),
        }
    }
}

fn deploy_rows(side: BattleSide, column_count: i32) -> std::ops::RangeInclusive<i32> {
    // `TNavyBattle::DeployTacticalUnitToTile` (0x005a55c0) uses row = tile / 29.
    // Auto-deploy origins still use stride 6 (`column_count * 6 - 25` and tile 0x29).
    if side == BattleSide::Attacker {
        column_count - 6..=column_count - 5
    } else {
        5..=6
    }
}

fn navy_retail_sort(list: &mut [usize], cmp: impl Fn(usize, usize) -> i16) {
    list.sort_by(|&left, &right| {
        if left == right {
            return std::cmp::Ordering::Equal;
        }
        match cmp(left, right) {
            ..=-1 => std::cmp::Ordering::Less,
            0 => std::cmp::Ordering::Equal,
            1.. => std::cmp::Ordering::Greater,
        }
    });
}

fn compare_turn_order(a: &NavyUnit, b: &NavyUnit) -> i16 {
    if b.base_action_points < a.base_action_points {
        return -1;
    }
    if b.base_action_points > a.base_action_points {
        return 1;
    }
    if b.quality < a.quality {
        return -1;
    }
    if b.quality > a.quality {
        return 1;
    }
    match a.order_seed.cmp(&b.order_seed) {
        std::cmp::Ordering::Greater => -1,
        _ => 1,
    }
}

fn navy_neighbors(tile: i32) -> [i32; 6] {
    crate::map_geometry::battle_neighbors(tile, TILE_STRIDE, TILE_COUNT)
}

#[cfg(test)]
mod tests {
    use super::super::tests::opposing_forces;
    use super::*;
    use crate::test_support::game_state;

    fn unit(ship: usize, side: BattleSide, tile: i32, unit_type: usize) -> NavyUnit {
        NavyUnit {
            ship: ShipId::new(ship),
            ship_type: ShipType::Frigate,
            unit_type,
            side,
            tile,
            strength: 100,
            secondary_strength: 100,
            base_action_points: 40,
            action_points: 40,
            quality: 0,
            order_seed: 0,
            can_fire: true,
            state: NavyUnitState::Ready,
        }
    }

    fn battle(units: Vec<NavyUnit>) -> NavyBattle {
        let mut occupants = vec![None; TILE_COUNT];
        let mut sides = EnumMap::from_fn(|side: BattleSide| NavySide {
            ready: true,
            auto_play: false,
            nation: NationId::new(side as u8),
            cursor: 1,
            units: Vec::new(),
            secondary: Vec::new(),
            targeting: NavyTargeting::Hull,
        });
        for (index, unit) in units.iter().enumerate() {
            if unit.tile >= 0 {
                occupants[unit.tile as usize] = Some(index);
            }
            sides[unit.side].units.push(index);
        }
        let records: Vec<usize> = (0..units.len()).collect();
        NavyBattle {
            units,
            occupants,
            move_costs: vec![-1; TILE_COUNT + 1],
            turn: NavyTurn::Acting(0),
            round: 0,
            outcome: None,
            records,
            sides,
            battlefield_column_count: 16,
            move_cost_rotation_start: 0,
        }
    }

    #[test]
    fn navy_neighbors_use_the_recovered_six_tile_stride() {
        assert_eq!(navy_neighbors(6), [1, 7, 13, 12, -1, 0]);
        assert_eq!(navy_neighbors(11), [-1, -1, -1, 17, 10, 5]);
    }

    #[test]
    fn navy_hit_distance_keeps_the_retail_fixed_29_wide_conversion() {
        assert_eq!(navy_hit_distance(29, 31), 2);
        assert_eq!(navy_hit_distance(31, 29), 2);
        assert_eq!(navy_hit_distance(0, 58), 2);
    }

    #[test]
    fn navy_deployment_uses_the_retail_29_wide_row_index() {
        let attacker = unit(1, BattleSide::Attacker, -2, 0);
        let defender = unit(2, BattleSide::Defender, -2, 0);
        let mut battle = battle(vec![attacker, defender]);
        battle.turn = NavyTurn::Deploying {
            side: BattleSide::Attacker,
            selected: Some(0),
        };
        battle.occupants.fill(None);
        assert!(battle.can_deploy(BattleSide::Defender, 5 * DEPLOY_ROW_WIDTH));
        assert!(battle.can_deploy(BattleSide::Defender, 6 * DEPLOY_ROW_WIDTH));
        assert!(battle.place_and_advance(1, 5 * DEPLOY_ROW_WIDTH));
        assert!(!battle.can_deploy(BattleSide::Defender, 4 * DEPLOY_ROW_WIDTH + 28));
        assert!(!battle.can_deploy(BattleSide::Defender, DEFENDER_AUTO_DEPLOY_START));
        assert!(
            battle.deployable_tiles(BattleSide::Attacker).is_empty(),
            "frigate column_count 16 puts attacker rows 10-11 off the 180-cell grid"
        );
        assert_eq!(
            battle.deployable_tiles(BattleSide::Defender),
            (5 * DEPLOY_ROW_WIDTH..TILE_COUNT as i32)
                .filter(|&tile| battle.occupants[tile as usize].is_none())
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn navy_reachability_rotates_costs_for_the_first_two_ship_classes() {
        let mut battle = battle(vec![unit(1, BattleSide::Attacker, 7, 0)]);
        battle.units[0].action_points = 15;
        battle.compute_reachable(0);
        let costs = &battle.move_costs;
        let neighbors = navy_neighbors(7);
        for (direction, neighbor) in neighbors.into_iter().enumerate() {
            if neighbor >= 0 {
                let expected = (MOVE_COSTS[direction] <= 15).then_some(MOVE_COSTS[direction]);
                assert_eq!(
                    (costs[neighbor as usize] >= 0).then_some(costs[neighbor as usize]),
                    expected
                );
            }
        }
    }

    #[test]
    fn navy_hull_damage_uses_the_recovered_quarter_and_full_pools() {
        let mut state = game_state();
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 29, 0),
            unit(2, BattleSide::Defender, 31, 0),
        ]);
        battle.apply_damage(&mut state.rng.crt_rand, 1, 40.0, NavyTargeting::Hull);
        assert_eq!(battle.units[1].strength, 90);
        assert_eq!(battle.units[1].secondary_strength, 60);
        assert_ne!(battle.units[1].state, NavyUnitState::Destroyed);
    }

    #[test]
    fn navy_move_consumes_action_points_from_the_reachable_cost() {
        let mut state = game_state();
        let mut battle = battle(vec![unit(1, BattleSide::Attacker, 7, 0)]);
        battle.units[0].action_points = 15;
        battle.compute_reachable(0);
        let neighbor = navy_neighbors(7)
            .into_iter()
            .find(|&tile| tile >= 0 && battle.cost(tile) > 0)
            .expect("reachable neighbor");
        let cost = battle.cost(neighbor);
        battle.move_toward(&mut state.rng.crt_rand, 0, neighbor);
        assert_eq!(battle.units[0].tile, neighbor);
        assert_eq!(battle.units[0].action_points, 15 - i32::from(cost));
    }

    #[test]
    fn navy_shot_consumes_rng_and_applies_hull_split_on_a_guaranteed_hit() {
        let mut state = game_state();
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 8, 0),
        ]);
        battle.units[0].quality = 20;
        let before = state.rng;
        battle.resolve_shot(&mut state.rng.crt_rand, 0, 8);
        assert_ne!(state.rng, before, "naval firing consumes CRT rand");
        assert!(
            battle.units[1].strength < 100 || battle.units[1].secondary_strength < 100,
            "guaranteed hull hit must damage a combat pool"
        );
        assert!(!battle.units[0].can_fire);
    }

    #[test]
    fn navy_done_advances_the_round_cursor_to_the_next_record() {
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 41, 0),
        ]);
        let mut rng = RetailCrtRng::from_state(1);
        battle
            .apply(NavalBattleAction::Done, NationId::new(0), &mut rng)
            .unwrap();
        assert_eq!(battle.turn, NavyTurn::AdvanceAfter(0));
        assert_eq!(
            battle.pump_until_active_input(NationId::new(1), &mut rng),
            None
        );
        assert_eq!(battle.selected(), Some(1));
        assert_eq!(battle.current_side(), BattleSide::Defender);
        assert_eq!(
            battle.units[1].action_points,
            battle.units[1].base_action_points
        );
    }

    #[test]
    fn navy_outcome_ignores_undeployed_reserve_ships() {
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Attacker, -2, 0),
            unit(3, BattleSide::Defender, 41, 0),
        ]);
        battle.finalize_turn_state();
        assert_eq!(battle.sides[BattleSide::Attacker].secondary, vec![1]);
        assert!(!battle.records.contains(&1));
        battle.units[0].state = NavyUnitState::Destroyed;
        battle.evaluate_outcome();
        assert_eq!(
            battle.outcome,
            Some(BattleSide::Defender),
            "a Ready ship retired to reserve must not keep its side alive"
        );
    }

    fn attach_live_battle(state: &mut GameState, battle: NavyBattle) {
        state.turn.active_nation = NationId::new(0);
        let mut orders =
            NavyOrdersContinuation::player_encounter(TaskForceId::new(1), TaskForceId::new(2));
        orders.navy_battle = Some(Box::new(battle));
        state.continuation = TurnContinuation::NavalBattle(orders);
    }

    #[test]
    fn navy_fire_rejects_a_second_shot_during_the_same_activation() {
        let mut state = game_state();
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 8, 0),
        ]);
        battle.units[0].quality = 20;
        battle.compute_reachable(0);
        attach_live_battle(&mut state, battle);
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(8)),
            Ok(None)
        );
        let before = state.clone();
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(8)),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(state.navy_battle(), before.navy_battle());
        assert_eq!(state.rng, before.rng);
    }

    #[test]
    fn navy_fire_rejects_an_out_of_range_shot_without_advancing_rng() {
        let mut state = game_state();
        let battle = battle(vec![
            unit(1, BattleSide::Attacker, 0, 0),
            unit(2, BattleSide::Defender, 6 * DEPLOY_ROW_WIDTH, 0),
        ]);
        attach_live_battle(&mut state, battle);
        let before = state.rng;
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(6 * DEPLOY_ROW_WIDTH)),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(state.rng, before);
    }

    #[test]
    fn navy_move_rejects_an_out_of_grid_tile() {
        let mut state = game_state();
        attach_live_battle(
            &mut state,
            battle(vec![unit(1, BattleSide::Attacker, 7, 0)]),
        );
        let before = state.rng;
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(TILE_COUNT as i32)),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(10_000)),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(state.rng, before);
    }

    #[test]
    fn navy_round_limit_completes_the_battle() {
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 41, 0),
        ]);
        battle.round = ROUND_LIMIT;
        battle.evaluate_outcome();
        assert_eq!(battle.outcome, Some(BattleSide::Defender));
    }

    #[test]
    fn player_as_defender_deployment_reaches_a_live_selected_ship() {
        let mut state = game_state();
        let player = NationId::new(0);
        let hostile = NationId::new(1);
        state.turn.active_nation = player;
        state.diplomacy.relationships[player][hostile] = DiplomaticRelationship::War;
        state.diplomacy.relationships[hostile][player] = DiplomaticRelationship::War;
        opposing_forces(&mut state, hostile, player, OceanZoneId::new(0));
        let continuation = state.carry_out_navy_orders().expect("player encounter");
        state.continuation = crate::turn_flow::TurnContinuation::NavalBattle(continuation);
        state.ensure_navy_battle();
        assert_eq!(
            state.navy_battle().map(NavyBattle::stage),
            Some(NavyBattleStage::Deploying)
        );
        assert_eq!(
            state.navy_battle().map(NavyBattle::current_side),
            Some(BattleSide::Defender)
        );
        let before = state.clone();
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Click(-1)),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert!(
            state == before,
            "invalid deployment preserves the battle and RNG"
        );
        let deploy_tile = 5 * DEPLOY_ROW_WIDTH;
        assert!(
            state
                .selected_navy_unit_reachable_tiles()
                .contains(&deploy_tile)
        );
        assert_eq!(
            state
                .apply_navy_action(NavalBattleAction::Click(deploy_tile))
                .expect("deploy click"),
            None
        );
        let battle = state.navy_battle().expect("live battle remains");
        assert_eq!(battle.stage(), NavyBattleStage::Live);
        assert!(state.selected_navy_unit().is_some());
        state.set_navy_targeting(NavyTargeting::Crew);
        assert_eq!(
            state.navy_battle().map(NavyBattle::targeting),
            Some(NavyTargeting::Crew)
        );
    }

    #[test]
    fn only_auto_can_start_a_pending_encounter_and_commit_it_once() {
        let mut state = game_state();
        let [(_, attacker), (_, defender)] = opposing_forces(
            &mut state,
            NationId::new(0),
            NationId::new(1),
            OceanZoneId::new(0),
        );
        state.continuation = TurnContinuation::NavalBattle(
            NavyOrdersContinuation::player_encounter(attacker, defender),
        );
        let before = state.clone();
        assert_eq!(
            state.apply_navy_action(NavalBattleAction::Done),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(state == before);
        let auto = NavalBattleAction::Auto;
        assert!(state.apply_navy_action(auto).unwrap().is_some());
        assert!(state.pending_naval_battle().is_none());
        let after = state.clone();
        assert_eq!(
            state.apply_navy_action(auto),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(state == after);
    }
}
