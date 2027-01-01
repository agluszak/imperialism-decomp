#![allow(clippy::needless_range_loop)]

use super::*;
use crate::components::{Experience, Owner, Strength};
use crate::navy_orders::execution::{prune_sunk_force_ships, resume_after_naval_battle};
use crate::tactical_battle::hex_distance as navy_hit_distance;
use crate::tactical_movement::MoveMap;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

type NavalMovement = MoveMap<TILE_STRIDE, TILE_COUNT>;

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

/// A naval command includes any automatic moves and reaction fire it triggers.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct NavyBattleProgress {
    pub completion: Option<TacticalResult>,
    pub damaged_tiles: Vec<i32>,
}

/// Keep only ships that move or take a hit during this command. Roster
/// indices give stable order and coalesce repeated hits on the same ship.
struct Exchange<'a> {
    rng: &'a mut RetailCrtRng,
    touched: Option<BTreeMap<usize, (i32, i32)>>,
}

impl<'a> Exchange<'a> {
    fn new(rng: &'a mut RetailCrtRng, report_damage: bool) -> Self {
        Self {
            rng,
            touched: report_damage.then(BTreeMap::new),
        }
    }

    fn touch(&mut self, index: usize, unit: &NavyUnit) {
        if let Some(touched) = &mut self.touched {
            touched
                .entry(index)
                .or_insert((unit.tile, unit.secondary_strength));
        }
    }

    fn damaged_tiles(self, units: &[NavyUnit]) -> Vec<i32> {
        self.touched
            .into_iter()
            .flatten()
            .filter_map(|(index, (origin, strength))| {
                let unit = &units[index];
                // Use the last visible position when a ship sank during a move.
                (unit.secondary_strength < strength).then(|| unit.tile().unwrap_or(origin))
            })
            .collect()
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum NavyUnitState {
    Ready,
    Retreated,
    Destroyed,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyUnit {
    pub ship: ShipId,
    pub ship_type: ShipType,
    unit_type: usize,
    pub side: BattleSide,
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
    movement: NavalMovement,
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
        roster: &FleetRoster,
        forces: &Query<(&Owner, Option<&FleetMembers>)>,
        ships: &Query<(&ShipId, &ShipType, &Strength, &Experience)>,
        met: [TaskForceId; 2],
        player: Option<NationId>,
        rng: &mut RetailCrtRng,
    ) -> Self {
        let forces = EnumMap::from_array(met.map(|force| {
            let force = roster.task_force(force).expect("the fleets met");
            forces.get(force).expect("the fleets met")
        }));
        let mut units = Vec::new();
        let mut sides = EnumMap::<BattleSide, _>::from_fn(|side| {
            let nation = forces[side].0.0;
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
        for (side, (_, members)) in forces {
            let members = members.into_iter().flat_map(FleetMembers::iter);
            for (&ship, &ship_type, strength, experience) in ships.iter_many(members).flatten() {
                let unit_type = UNIT_TYPE_BY_SHIP_TYPE[usize::from(ship_type.retail())];
                if unit_type < 0 {
                    continue;
                }
                let descriptor = NAVY_DESCRIPTORS[ship_type];
                let speed =
                    (i32::from(experience.0 / 100) + 5 + descriptor.navy_priority_weight * 10) / 10;
                let strength = i32::from(strength.0);
                let idx = units.len();
                sides[side].units.push(idx);
                units.push(NavyUnit {
                    ship,
                    ship_type,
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
            movement: NavalMovement::default(),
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

    pub fn units(&self) -> impl Iterator<Item = &NavyUnit> {
        self.units.iter()
    }

    pub fn unit_at(&self, tile: i32) -> Option<&NavyUnit> {
        let index = (*self.occupants.get(tile as usize)?)?;
        self.units.get(index)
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

    pub fn selected_unit(&self) -> Option<&NavyUnit> {
        self.selected().map(|idx| &self.units[idx])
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

    /// Deployment band, or the live move costs already computed for the selection.
    pub fn selected_reachable_tiles(&self) -> impl Iterator<Item = i32> + '_ {
        let selected = self.selected_unit();
        (0..TILE_COUNT as i32).filter(move |&tile| match self.turn {
            NavyTurn::Deploying { side, .. } => selected.is_some() && self.can_deploy(side, tile),
            _ => selected.is_some_and(|unit| unit.tile >= 0) && self.movement.cost(tile) > 0,
        })
    }

    #[cfg(any(test, feature = "oracle"))]
    fn deployable_tiles(&self, side: BattleSide) -> Vec<i32> {
        (0..TILE_COUNT as i32)
            .filter(|&tile| self.can_deploy(side, tile))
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
        exchange: &mut Exchange,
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
                self.click(self.selected_unit_for_action(active)?, tile, exchange)?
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
                    self.advance_auto_pulse(exchange, unit);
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
        exchange: &mut Exchange,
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
                    self.advance_auto_pulse(exchange, unit);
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

    fn advance_auto_pulse(&mut self, exchange: &mut Exchange, unit: usize) {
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
            if self.movement.cost(tile) != -1 {
                let approach = navy_hit_distance(tile, target_tile);
                if approach < best {
                    destination = tile;
                    best = approach;
                }
            }
        }
        while self.units[unit].tile != destination {
            let from = self.units[unit].tile;
            self.move_toward(exchange, unit, destination);
            // TNavyAutoPlayer stops when MoveAndCycle loses the acting ship.
            // A failed path also leaves no step to retry.
            if self.units[unit].state != NavyUnitState::Ready || self.units[unit].tile == from {
                return;
            }
        }
        if best <= NAVY_DESCRIPTORS[self.units[unit].ship_type].calculate_weight {
            self.resolve_shot(exchange, unit, target_tile);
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
        exchange: &mut Exchange,
    ) -> Result<(), NavyActionRejection> {
        use NavyActionRejection::*;
        if self.stage() == NavyBattleStage::Deploying {
            return self.deploy_click(tile).then_some(()).ok_or(InvalidTarget);
        }
        if self.units[unit].tile < 0 {
            return Err(Unplaced);
        }
        if self.can_fire_on(unit, tile) {
            self.resolve_shot(exchange, unit, tile);
        } else {
            if !(0..TILE_COUNT as i32).contains(&tile) || self.occupants[tile as usize].is_some() {
                return Err(InvalidTarget);
            }
            self.compute_reachable(unit);
            if self.movement.cost(tile) <= 0 {
                return Err(InvalidTarget);
            }
            self.move_toward(exchange, unit, tile);
        }
        let selected = &self.units[unit];
        if selected.state != NavyUnitState::Ready
            || (!selected.can_fire
                && !self
                    .movement
                    .can_step(selected.tile, selected.action_points))
        {
            self.turn = NavyTurn::AdvanceAfter(unit);
        }
        Ok(())
    }

    fn move_toward(&mut self, exchange: &mut Exchange, unit: usize, target: i32) {
        let Some(path) = self
            .movement
            .path(self.units[unit].tile, target, &[], exchange.rng)
        else {
            return;
        };
        exchange.touch(unit, &self.units[unit]);
        let arrived = path.follow(|from, to| {
            self.occupants[from as usize] = None;
            self.units[unit].tile = to;
            self.occupants[to as usize] = Some(unit);
            self.reaction_fire(exchange, to)
        });
        let mover = &mut self.units[unit];
        mover.action_points -= i32::from(self.movement.cost(arrived));
        if mover.side.at_exit(arrived, self.battlefield_column_count)
            && mover.state != NavyUnitState::Ready
        {
            mover.state = NavyUnitState::Retreated;
            self.occupants[arrived as usize] = None;
            mover.tile = -2;
            self.evaluate_outcome();
        }
        self.compute_reachable(unit);
    }

    fn reaction_fire(&mut self, exchange: &mut Exchange, tile: i32) -> bool {
        let Some(occupant) = self.occupants[tile as usize] else {
            return false;
        };
        let reacting = self.units[occupant].side.opponent();
        let mut fired = false;
        // Shots change ship state but never remove entries from the side roster.
        for index in 0..self.sides[reacting].units.len() {
            let reactor = self.sides[reacting].units[index];
            if self.units[reactor].state == NavyUnitState::Ready
                && self.units[reactor].can_fire
                && self.units[reactor].tile >= 0
            {
                let range = NAVY_DESCRIPTORS[self.units[reactor].ship_type].calculate_weight;
                if navy_hit_distance(self.units[reactor].tile, tile) <= range {
                    self.resolve_shot(exchange, reactor, tile);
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
        let mover = &self.units[unit];
        let costs = if mover.unit_type < 2 {
            self.move_costs_by_direction()
        } else {
            [10; 6]
        };
        self.movement =
            NavalMovement::calculate(mover.tile, mover.action_points, |_, dir, neighbors| {
                self.occupants[neighbors[dir] as usize]
                    .is_none()
                    .then_some(costs[dir as usize])
            });
    }

    fn resolve_shot(&mut self, exchange: &mut Exchange, attacker: usize, target_tile: i32) {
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
        if ((exchange.rng.next_rand() % 100) as f32) < threshold {
            let damage = DAMAGE_SCALE[self.units[target].unit_type]
                * self.units[attacker].strength as f32
                * ATTACK_POWER[self.units[attacker].unit_type];
            let targeting = self.sides[self.units[attacker].side].targeting;
            exchange.touch(target, &self.units[target]);
            self.apply_damage(exchange.rng, target, damage, targeting);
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

    pub(super) fn commit_outcome(&self, pending: &PendingNavalBattle, world: &mut World) {
        let roster = world.resource::<FleetRoster>();
        let forces = [pending.attacker, pending.defender]
            .map(|force| roster.task_force(force).expect("the fleets met"));
        let ships: Vec<_> = self
            .units
            .iter()
            .map(|unit| (roster.ship(unit.ship).expect("the ship fought"), unit))
            .collect();
        for (ship, unit) in ships {
            let strength = unit.strength.clamp(0, i32::from(i16::MAX)) as i16;
            world.entity_mut(ship).insert(Strength(strength));
        }
        for force in forces {
            world.entity_mut(force).insert(Defeated(true));
        }
        for force in forces {
            prune_sunk_force_ships(force, world);
        }
    }
}

impl NavyUnit {
    /// Undeployed, withdrawn and sunk ships have no board position.
    pub fn tile(&self) -> Option<i32> {
        (self.tile >= 0).then_some(self.tile)
    }
}

impl NavyOrdersContinuation {
    fn start_battle(
        &mut self,
        roster: &FleetRoster,
        forces: &Query<(&Owner, Option<&FleetMembers>)>,
        ships: &Query<(&ShipId, &ShipType, &Strength, &Experience)>,
        player: Option<NationId>,
        rng: &mut RetailCrtRng,
    ) -> &mut NavyBattle {
        let mut battle = Box::new(NavyBattle::new(
            roster,
            forces,
            ships,
            [self.battle.attacker, self.battle.defender],
            player,
            rng,
        ));
        battle.select_deployment(BattleSide::Defender);
        if battle.sides[BattleSide::Defender].auto_play {
            battle.auto_deploy();
        }
        self.navy_battle.insert(battle)
    }
}

pub fn navy_battle(continuation_state: &TurnContinuation) -> Option<&NavyBattle> {
    match continuation_state {
        crate::turn_flow::TurnContinuation::NavalBattle(continuation) => {
            continuation.navy_battle.as_deref()
        }
        _ => None,
    }
}

pub fn ensure_navy_battle(options: TurnOptions, world: &mut World) {
    let stop = synchronize_navy_battle(options, world);
    assert!(
        stop.is_none(),
        "interactive navy battle ended before reaching local input"
    );
}

pub fn synchronize_navy_battle(options: TurnOptions, world: &mut World) -> Option<TacticalResult> {
    let winner = world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>,
         mut continuation: ResMut<TurnContinuation>| {
            let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
                return None;
            };
            if orders.navy_battle.is_some() {
                return None;
            }
            let active = turn.active_nation;
            let mut exchange = Exchange::new(&mut rng.crt_rand, false);
            let battle = orders.start_battle(&roster, &forces, &ships, Some(active), exchange.rng);
            let side = battle.pump_until_active_input(active, &mut exchange)?;
            Some(battle.sides[side].nation)
        },
    )?;
    Some(finish_navy_battle(winner, options, world))
}

pub fn set_navy_targeting(targeting: NavyTargeting, continuation: &mut TurnContinuation) {
    if let TurnContinuation::NavalBattle(orders) = continuation
        && let Some(battle) = &mut orders.navy_battle
    {
        let side = battle.current_side();
        battle.sides[side].targeting = targeting;
    }
}

/// Apply one command to the encounter held by the current orders scan.
/// Only headless Auto can start a pending encounter without first synchronizing it.
pub fn apply_navy_action(
    action: NavalBattleAction,
    options: TurnOptions,
    world: &mut World,
) -> Result<NavyBattleProgress, NavyActionRejection> {
    let (winner, damaged_tiles) = world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>,
         mut continuation: ResMut<TurnContinuation>| {
            let TurnContinuation::NavalBattle(orders) = &mut *continuation else {
                return Err(NavyActionRejection::NoLiveBattle);
            };
            let active = turn.active_nation;
            let report_damage = action != NavalBattleAction::Auto
                && orders
                    .navy_battle
                    .as_ref()
                    .is_some_and(|battle| battle.stage() == NavyBattleStage::Live);
            let mut exchange = Exchange::new(&mut rng.crt_rand, report_damage);
            let battle = if let Some(battle) = &mut orders.navy_battle {
                battle.apply(action, active, &mut exchange)?;
                battle.as_mut()
            } else if action == NavalBattleAction::Auto {
                orders.start_battle(&roster, &forces, &ships, None, exchange.rng)
            } else {
                return Err(NavyActionRejection::NoLiveBattle);
            };
            Ok(
                match battle.pump_until_active_input(active, &mut exchange) {
                    Some(side) => (Some(battle.sides[side].nation), Vec::new()),
                    None => (None, exchange.damaged_tiles(&battle.units)),
                },
            )
        },
    )?;
    Ok(NavyBattleProgress {
        completion: winner.map(|winner| finish_navy_battle(winner, options, world)),
        damaged_tiles,
    })
}

fn finish_navy_battle(winner: NationId, options: TurnOptions, world: &mut World) -> TacticalResult {
    TacticalResult {
        winner: Some(winner),
        stop: resume_after_naval_battle(options, world),
    }
}

#[cfg(feature = "oracle")]
pub(crate) fn navy_tactical_init_snapshot(
    our: TaskForceId,
    enemy: TaskForceId,
    turn: &TurnState,
    rng: &mut RngState,
    roster: &FleetRoster,
    forces: &Query<(&Owner, Option<&FleetMembers>)>,
    ships: &Query<(&ShipId, &ShipType, &Strength, &Experience)>,
) -> crate::differential::NavyTacticalInitSnapshot {
    let battle = NavyBattle::new(
        roster,
        forces,
        ships,
        [our, enemy],
        Some(turn.active_nation),
        &mut rng.crt_rand,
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

#[cfg(test)]
mod tests {
    use super::super::tests::opposing_forces;
    use super::*;
    use crate::navy_orders::execution::{carry_out_navy_orders, pending_naval_battle};
    use crate::test_support::navy_record;
    use crate::test_support::{OPTIONS, game_state};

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
            movement: NavalMovement::default(),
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
        assert_eq!(
            NavalMovement::neighbors(6).into_array(),
            [1, 7, 13, 12, -1, 0]
        );
        assert_eq!(
            NavalMovement::neighbors(11).into_array(),
            [-1, -1, -1, 17, 10, 5]
        );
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
        let neighbors = NavalMovement::neighbors(7).into_array();
        for (direction, neighbor) in neighbors.into_iter().enumerate() {
            if neighbor >= 0 {
                let expected = (MOVE_COSTS[direction] <= 15).then_some(MOVE_COSTS[direction]);
                assert_eq!(
                    (battle.movement.cost(neighbor) >= 0).then_some(battle.movement.cost(neighbor)),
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
    fn damage_follows_survivors_and_counts_each_ship_once_in_roster_order() {
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 10, 0),
            unit(3, BattleSide::Defender, 12, 0),
        ]);
        battle.units[0].quality = 20;
        battle.units[1].quality = 20;
        let mut rng = RetailCrtRng::from_state(1);
        let mut exchange = Exchange::new(&mut rng, true);
        battle.resolve_shot(&mut exchange, 0, 10);
        battle.resolve_shot(&mut exchange, 1, 7);
        battle.resolve_shot(&mut exchange, 0, 10);
        battle.compute_reachable(0);
        battle.units[2].can_fire = false;
        battle.move_toward(&mut exchange, 0, 8);
        assert!(battle.unit_at(7).is_none());
        assert_eq!(battle.unit_at(8).unwrap().ship, ShipId::new(1));
        assert_eq!(exchange.damaged_tiles(&battle.units), [8, 10]);
    }

    #[test]
    fn navy_move_consumes_action_points_from_the_reachable_cost() {
        let mut state = game_state();
        let mut battle = battle(vec![unit(1, BattleSide::Attacker, 7, 0)]);
        battle.units[0].action_points = 15;
        battle.compute_reachable(0);
        let neighbor = NavalMovement::neighbors(7)
            .into_array()
            .into_iter()
            .find(|&tile| tile >= 0 && battle.movement.cost(tile) > 0)
            .expect("reachable neighbor");
        let cost = battle.movement.cost(neighbor);
        battle.move_toward(
            &mut Exchange::new(&mut state.rng.crt_rand, true),
            0,
            neighbor,
        );
        assert_eq!(battle.units[0].tile, neighbor);
        assert_eq!(battle.units[0].action_points, 15 - i32::from(cost));
    }

    #[test]
    fn automatic_move_ends_when_reaction_fire_sinks_the_acting_ship() {
        let mut battle = battle(vec![
            unit(1, BattleSide::Attacker, 7, 0),
            unit(2, BattleSide::Defender, 10, 0),
        ]);
        battle.units[0].strength = 1;
        battle.units[1].quality = 20;
        let mut rng = RetailCrtRng::from_state(1);
        let mut exchange = Exchange::new(&mut rng, true);
        battle.advance_auto_pulse(&mut exchange, 0);
        assert_eq!(exchange.damaged_tiles(&battle.units), [7]);
        assert_eq!(battle.units[0].state, NavyUnitState::Destroyed);
        assert_eq!(battle.units[0].tile, -1);
        assert_eq!(battle.outcome, Some(BattleSide::Defender));
        assert_eq!(battle.units[1].strength, 100);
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
        let mut exchange = Exchange::new(&mut state.rng.crt_rand, true);
        battle.resolve_shot(&mut exchange, 0, 8);
        assert_eq!(exchange.damaged_tiles(&battle.units), [8]);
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
        let mut exchange = Exchange::new(&mut rng, true);
        battle
            .apply(NavalBattleAction::Done, NationId::new(0), &mut exchange)
            .unwrap();
        assert_eq!(battle.turn, NavyTurn::AdvanceAfter(0));
        assert_eq!(
            battle.pump_until_active_input(NationId::new(1), &mut exchange),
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

    fn attach_live_battle(state: &mut GameSnapshot, battle: NavyBattle) {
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
        let world = &mut state.start();
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(8), OPTIONS, world),
            Ok(NavyBattleProgress {
                completion: None,
                damaged_tiles: vec![8]
            })
        );
        let before = GameSnapshot::capture(world);
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(8), OPTIONS, world),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(
            navy_battle(world.resource()),
            navy_battle(&before.continuation)
        );
        assert_eq!(*world.resource::<RngState>(), before.rng);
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
        let world = &mut state.start();
        assert_eq!(
            apply_navy_action(
                NavalBattleAction::Click(6 * DEPLOY_ROW_WIDTH),
                OPTIONS,
                world
            ),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(*world.resource::<RngState>(), before);
    }

    #[test]
    fn navy_move_rejects_an_out_of_grid_tile() {
        let mut state = game_state();
        attach_live_battle(
            &mut state,
            battle(vec![unit(1, BattleSide::Attacker, 7, 0)]),
        );
        let before = state.rng;
        let world = &mut state.start();
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(TILE_COUNT as i32), OPTIONS, world),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(10_000), OPTIONS, world),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert_eq!(*world.resource::<RngState>(), before);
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
        let world = &mut state.start();
        let continuation = carry_out_navy_orders(world).expect("player encounter");
        *world.resource_mut::<TurnContinuation>() =
            crate::turn_flow::TurnContinuation::NavalBattle(continuation);
        ensure_navy_battle(OPTIONS, world);
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::stage),
            Some(NavyBattleStage::Deploying)
        );
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::current_side),
            Some(BattleSide::Defender)
        );
        let before = GameSnapshot::capture(world);
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(-1), OPTIONS, world),
            Err(NavyActionRejection::InvalidTarget)
        );
        assert!(
            GameSnapshot::capture(world) == before,
            "invalid deployment preserves the battle and RNG"
        );
        let deploy_tile = 5 * DEPLOY_ROW_WIDTH;
        assert!(
            navy_battle(world.resource())
                .unwrap()
                .selected_reachable_tiles()
                .any(|tile| tile == deploy_tile)
        );
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(deploy_tile), OPTIONS, world)
                .expect("deploy click"),
            NavyBattleProgress::default()
        );
        let battle = navy_battle(world.resource()).expect("live battle remains");
        assert_eq!(battle.stage(), NavyBattleStage::Live);
        assert!(battle.selected_unit().is_some());
        set_navy_targeting(NavyTargeting::Crew, &mut world.resource_mut());
        assert_eq!(
            navy_battle(world.resource()).map(NavyBattle::targeting),
            Some(NavyTargeting::Crew)
        );
    }

    #[test]
    fn manual_move_and_fire_commit_a_sinking_and_resume_orders() {
        let mut state = game_state();
        let player = state.turn.active_nation;
        let [(ship, attacker), (target, defender)] =
            opposing_forces(&mut state, player, NationId::new(1), OceanZoneId::new(0));
        state.navy[target].strength = 1;
        let mut orders = NavyOrdersContinuation::player_encounter(attacker, defender);
        let world = &mut state.start();
        world.access(
            |mut rng: ResMut<RngState>,
             roster: Res<FleetRoster>,
             forces: Query<(&Owner, Option<&FleetMembers>)>,
             ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>| {
                orders.start_battle(&roster, &forces, &ships, Some(player), &mut rng.crt_rand);
            },
        );
        // Frigate attacker deployment rows fall outside the retail board.
        // Start from an already deployed tactical position for live input.
        let battle = orders.navy_battle.as_mut().unwrap();
        for (index, tile) in [7, 9].into_iter().enumerate() {
            battle.units[index].tile = tile;
            battle.occupants[tile as usize] = Some(index);
        }
        battle.units[1].can_fire = false;
        battle.set_current_selection(0);
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::NavalBattle(orders);
        assert!(
            navy_battle(world.resource())
                .unwrap()
                .selected_reachable_tiles()
                .any(|tile| tile == 8)
        );
        assert_eq!(
            apply_navy_action(NavalBattleAction::Click(8), OPTIONS, world),
            Ok(NavyBattleProgress::default())
        );
        let moved = navy_battle(world.resource())
            .unwrap()
            .selected_unit()
            .unwrap();
        assert_eq!((moved.ship, moved.tile), (ship, 8));
        set_navy_targeting(NavyTargeting::Crew, &mut world.resource_mut());
        let result = apply_navy_action(NavalBattleAction::Click(9), OPTIONS, world)
            .unwrap()
            .completion
            .expect("ship sank");
        assert_eq!(result.winner, Some(player));
        assert_eq!(result.stop, crate::TurnStop::PlayerOrders);
        assert!(!navy_record(world).ships().any(|(id, _)| id == target));
        assert!(navy_record(world).ships().any(|(id, _)| id == ship));
        assert!(pending_naval_battle(world.resource()).is_none());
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
        let world = &mut state.start();
        assert_eq!(
            apply_navy_action(NavalBattleAction::Done, OPTIONS, world),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(GameSnapshot::capture(world) == before);
        let auto = NavalBattleAction::Auto;
        assert!(
            apply_navy_action(auto, OPTIONS, world)
                .unwrap()
                .completion
                .is_some()
        );
        assert!(pending_naval_battle(world.resource()).is_none());
        let after = GameSnapshot::capture(world);
        assert_eq!(
            apply_navy_action(auto, OPTIONS, world),
            Err(NavyActionRejection::NoLiveBattle)
        );
        assert!(GameSnapshot::capture(world) == after);
    }
}
