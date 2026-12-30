//! Battle setup, legal deployment zones and the retail placement and initiative order.

use super::*;

const TACTICAL_TERRAIN: [&str; 4] = [
    concat!(
        "333433333333333333333333333333300000033443333333333343333333133330000440000333333000044",
        "333333333300440003333333111043333133333300000333003333333000033100000000001110000000000",
        "000000100000000000000000000000010000000000000000000000000000000011010000000000000000000",
        "000000011100000000000000001000000000000000400000000000001000000000000004000000000000000",
        "000100000000100000000000000000001100044000000000000000000000000000040000000000000000000",
        "000000000000000"
    ),
    concat!(
        "100000000000000000000111111111110000000011100000000001111111100000000000100000000211111",
        "111001000000000000000022111111111001000001000000000022011111111000100011000000002220000",
        "111111100000000000000020000000011111000000000000110200000001111111000000000000002200000",
        "010111111000000000000222100000001111111000001000000222000100440011111000000001000000000",
        "000400001111000000000000000010110000001111110110011100001110000000011111110011111110010",
        "110101111101111"
    ),
    concat!(
        "000000000000400100000000000001000000000000001100000000000011110000001000011000000000000",
        "000000000000000100000000000004001000000004400100044000000000001000010004401010444000000",
        "000011040011000000010444044000000011000000000000010000000000000111100000000001000000000",
        "000000011100100000000000000110000000011110001100000000000010000000000111111000000004400",
        "000000000000111111110110000000410000000000111111110001000444144000040001111111111100011",
        "111110000100111"
    ),
    concat!(
        "041111140444414400444440440440011111404004000001000000001100001414404000000000000000000",
        "000001100000000000000040000000000000000000400000004000000000000000000044000000000000000",
        "010000410000040000000040004000000000414000044000100004000000001100114000000000444000000",
        "000000011040004000004000000000000000000440004000000140010000000000000400000000000014004",
        "001001100000040000011000000004000000000000440110000000400004000400000011100000000001110",
        "000001110000011"
    ),
];

impl Battle {
    pub(super) fn init(state: &mut GameState) -> Self {
        let TurnContinuation::LandBattle(continuation) = &state.continuation else {
            panic!("army battle requires a pending land battle");
        };
        let battle = &continuation.battle;
        let fort_level = state.map.provinces[battle.province].fort_level();
        let composition = classify_city_gate_terrain(state, battle.province);

        let empty_side = |nation: NationId, retreat_toward_north: bool| Side {
            ready: false,
            auto_play: nation != state.turn.active_nation,
            at_home_capital: state
                .nations
                .home_tile(nation)
                .is_some_and(|home| state.map[home].province == Some(battle.province)),
            nation,
            deployment_cursor: 0,
            units: Vec::new(),
            reserves: Vec::new(),
            skip_to_engineers: false,
            allow_broken_targets: false,
            retreat_ordered: false,
            last_stance: None,
            retreat_toward_north,
            cached_bombard_tile: -1,
        };
        let our_retreat_toward_north = state.rng.next_crt_rand() & 1 != 0;
        let enemy_retreat_toward_north = state.rng.next_crt_rand() & 1 != 0;
        let mut this = Self {
            tiles: [Tile {
                terrain: TacticalTerrain::Class0,
                occupant: None,
                deploy_mark: DeployMark::Clear,
                mine_run: MineRun::None,
                trench_mask: 0,
            }; TACTICAL_TILE_COUNT],
            movement: LandMovement::default(),
            threat: [0; TACTICAL_TILE_COUNT],
            distance_field: [0; TACTICAL_TILE_COUNT],
            units: Vec::new(),
            sides: BattleSideTable::from_array([
                empty_side(battle.attacker_nation, our_retreat_toward_north),
                empty_side(battle.defender_nation, enemy_retreat_toward_north),
            ]),
            records: Vec::new(),
            current_side: BattleSide::Defender,
            selected: None,
            column_count: 0,
            outcome: BattleOutcome::InProgress,
            action_in_progress: false,
            fort_level,
            fort_strength: [0; 8],
            battle_site: battle.province,
            round: 0,
            composition_class: composition,
            live: false,
            events: Vec::new(),
        };

        // The attackers are inserted first, so initiative rolls and the initial action
        // order both follow source stack order. Missing units consume no roll.
        for (side, ids) in [
            (BattleSide::Attacker, &battle.attacker_units),
            (BattleSide::Defender, &battle.defender_units),
        ] {
            for &source in ids {
                if let Some(unit) = state.military_units.get(&source) {
                    let initiative_roll = state.rng.next_crt_rand() as i16;
                    this.push_unit(unit, source, side, initiative_roll);
                }
            }
        }
        this.selected = this.select_next_undeployed(BattleSide::Defender);
        this.column_count = this
            .records
            .iter()
            .map(|&idx| this.unit_range(idx))
            .max()
            .unwrap_or(0)
            + 11;
        this.load_setup();
        this
    }

    fn push_unit(
        &mut self,
        unit: &MilitaryUnitState,
        source: MilitaryUnitId,
        side: BattleSide,
        initiative_roll: i16,
    ) {
        let unit_type = unit.unit_type;
        let idx = self.units.len();
        self.units.push(TacUnit {
            source,
            unit_type,
            tile: -2,
            can_fire: side == BattleSide::Defender,
            state: TacticalUnitState::Ready,
            action_points: BASE_ACTION_POINTS[unit_type],
            ai_state: 0,
            strength: i32::from(unit.strength),
            morale: i32::from(unit.strength),
            quality: unit.experience / 100,
            sap_target: -1,
            provides_cover: unit.order.code == MilitaryOrderCode::Sleep
                && AI_CLASS[unit_type] == TacticalCombatClass::Infantry,
            side,
            initiative_roll,
            attack_target: None,
        });
        self.sides[side].units.push(idx);
        self.records.push(idx);
    }

    fn load_setup(&mut self) {
        let terrain = TACTICAL_TERRAIN[self.composition_class as usize].as_bytes();
        let margin = (TACTICAL_STRIDE - self.column_count) as usize;
        for row in 0..TACTICAL_ROWS as usize {
            for column in 0..self.column_count as usize {
                let source_column = margin + column;
                let terrain = if self.fort_level != FortLevel::None && source_column > 23 {
                    b'0'
                } else {
                    terrain[row * (TACTICAL_STRIDE as usize + 1) + source_column]
                };
                self.tiles[row * TACTICAL_STRIDE as usize + column].terrain = match terrain {
                    b'0' => TacticalTerrain::Class0,
                    b'1' => TacticalTerrain::Class1,
                    b'2' => TacticalTerrain::Class2,
                    b'3' => TacticalTerrain::Class3,
                    b'4' => TacticalTerrain::Impassable,
                    _ => unreachable!("retail tactical terrain uses classes 0 through 4"),
                };
            }
        }
        let (wall, points) = match self.fort_level {
            FortLevel::None => return,
            FortLevel::One => (
                DeployMark::FortWallLevelOne,
                FORT_STRENGTH_BY_LEVEL[FortLevel::One],
            ),
            FortLevel::Two => (
                DeployMark::FortWallLevelTwo,
                FORT_STRENGTH_BY_LEVEL[FortLevel::Two],
            ),
            FortLevel::Three => (
                DeployMark::FortWallLevelThree,
                FORT_STRENGTH_BY_LEVEL[FortLevel::Three],
            ),
        };
        {
            let mut tile = self.column_count - 6;
            while tile < TACTICAL_TILE_COUNT as i32 {
                self.tiles[tile as usize].deploy_mark = wall;
                tile += TACTICAL_STRIDE;
            }
            self.fort_strength = [points; 8];
        }
    }

    pub(super) fn start(&mut self, rng: &mut RetailCrtRng) {
        self.start_side(rng, BattleSide::Defender);
        if self.sides[BattleSide::Defender].ready {
            self.handover_deployment(rng);
        }
    }

    fn start_side(&mut self, rng: &mut RetailCrtRng, side: BattleSide) {
        self.current_side = side;
        self.selected = self.select_next_undeployed(side);
        if self.sides[side].auto_play {
            self.update_stance(side);
            self.auto_deploy(rng, side);
        }
    }

    pub(super) fn handover_deployment(&mut self, rng: &mut RetailCrtRng) {
        let incoming = self.current_side.opponent();
        self.current_side = incoming;
        self.selected = self.select_next_undeployed(incoming);
        if self.sides[incoming].ready {
            self.finalize_turn_state(rng);
            return;
        }
        self.start_side(rng, incoming);
        if self.sides[incoming].ready {
            let next = incoming.opponent();
            self.current_side = next;
            self.selected = self.select_next_undeployed(next);
            if self.sides[next].ready {
                self.finalize_turn_state(rng);
            }
        }
    }

    pub(super) fn can_deploy(&self, tile: i32) -> bool {
        if tile < TACTICAL_STRIDE {
            return false;
        }
        let record = &self.tiles[tile as usize];
        if record.terrain == TacticalTerrain::Impassable || record.occupant.is_some() {
            return false;
        }
        let column = tile % TACTICAL_STRIDE;
        match self.current_side {
            BattleSide::Attacker => (3..=5).contains(&column),
            BattleSide::Defender => {
                (self.column_count - 5..=self.column_count - 3).contains(&column)
            }
        }
    }

    pub(super) fn auto_deploy(&mut self, rng: &mut RetailCrtRng, side: BattleSide) {
        self.current_side = side;
        let free = (0..TACTICAL_TILE_COUNT as i32)
            .filter(|&tile| self.can_deploy(tile))
            .count();
        if self.sides[side].units.len() > free {
            self.prune_to(side, free);
        }
        retail_sort(&mut self.sides[side].units, rng, |a, b| {
            compare_deploy_priority(&self.units[a], &self.units[b])
        });
        for index in 0..self.sides[side].units.len() {
            let idx = self.sides[side].units[index];
            if let Some(tile) = self.best_deployment_tile(AI_CLASS[self.units[idx].unit_type]) {
                self.deploy_to_tile(idx, tile);
            }
        }
        self.sides[side].ready = true;
    }

    fn best_deployment_tile(&self, class: TacticalCombatClass) -> Option<i32> {
        // Strict comparison keeps the first highest-scoring tile in grid order.
        let mut best_score = 0;
        let mut best_tile = None;
        for tile in 0..TACTICAL_TILE_COUNT as i32 {
            if !self.can_deploy(tile) {
                continue;
            }
            let row = tile / TACTICAL_STRIDE;
            let column = tile % TACTICAL_STRIDE;
            let position = match self.current_side {
                BattleSide::Attacker => {
                    let slot = (11 - 2 * column - (row & 1)) as usize;
                    ATTACKER_DEPLOY_ZONE_SCORES[class][slot]
                }
                BattleSide::Defender => {
                    let zone = (row & 1) + 2 * (column - self.column_count) + 10;
                    let base = match class {
                        TacticalCombatClass::Infantry => (7 - zone) * 10,
                        TacticalCombatClass::Artillery if zone == 0 => 10,
                        TacticalCombatClass::Artillery => (7 - zone) * 10,
                        _ => (self.column_count - 5) * 20,
                    };
                    base + self.defender_adjacency(class, tile)
                }
            };
            let score = position + row.min(TACTICAL_ROWS - row);
            if score > best_score {
                best_score = score;
                best_tile = Some(tile);
            }
        }
        best_tile
    }

    fn defender_adjacency(&self, class: TacticalCombatClass, tile: i32) -> i32 {
        LandMovement::neighbors(tile)
            .values()
            .filter(|&&neighbor| neighbor != -1)
            .filter_map(|&neighbor| self.tiles[neighbor as usize].occupant)
            .map(|occupant| {
                let artillery =
                    AI_CLASS[self.units[occupant].unit_type] == TacticalCombatClass::Artillery;
                match class {
                    TacticalCombatClass::Infantry | TacticalCombatClass::Artillery if artillery => {
                        100
                    }
                    TacticalCombatClass::Artillery => 0,
                    _ => 10,
                }
            })
            .max()
            .unwrap_or(0)
    }

    pub(super) fn deploy_to_tile(&mut self, unit: usize, tile: i32) {
        debug_assert!(self.can_deploy(tile));
        self.place_deployed(unit, tile);
        self.select_next_deployment();
    }

    pub(super) fn select_next_deployment(&mut self) {
        self.selected = self.select_next_undeployed(self.current_side);
        self.movement = LandMovement::default();
    }

    fn select_next_undeployed(&mut self, side: BattleSide) -> Option<usize> {
        let army = &mut self.sides[side];
        let count = army.units.len();
        let mut last = None;
        for _ in 0..count {
            if army.deployment_cursor >= count {
                army.deployment_cursor = 0;
            }
            let idx = army.units[army.deployment_cursor];
            army.deployment_cursor += 1;
            if self.units[idx].tile == -2 {
                return Some(idx);
            }
            last = Some(idx);
        }
        army.ready = true;
        last
    }

    pub(super) fn place_deployed(&mut self, unit: usize, tile: i32) {
        self.units[unit].tile = tile;
        self.tiles[tile as usize].occupant = Some(unit);
        if self.units[unit].provides_cover && self.fort_level == FortLevel::None {
            self.tiles[tile as usize].deploy_mark = DeployMark::UnitCover;
        }
    }

    fn finalize_turn_state(&mut self, rng: &mut RetailCrtRng) {
        self.retire_undeployed(BattleSide::Attacker);
        self.retire_undeployed(BattleSide::Defender);

        retail_sort(&mut self.records, rng, |a, b| {
            compare_turn_order(&self.units[a], &self.units[b])
        });
        self.selected = self.records.last().copied();
        self.live = true;
        self.action_in_progress = false;
    }

    fn retire_undeployed(&mut self, side: BattleSide) {
        let army = &mut self.sides[side];
        let mut undeployed: Vec<_> = army
            .units
            .extract_if(.., |&mut idx| self.units[idx].tile == -2)
            .collect();
        undeployed.append(&mut army.reserves);
        army.reserves = undeployed;
        self.records.retain(|idx| !army.reserves.contains(idx));
    }

    fn prune_to(&mut self, side: BattleSide, max_count: usize) {
        // SelectBestUnits uses the opposite fort/open-field rows to CalculateAttributes.
        let profile = if side == BattleSide::Defender {
            TACTICAL_COMPOSITION.baseline
        } else if self.fort_level == FortLevel::None {
            TACTICAL_COMPOSITION.fort_siege
        } else {
            TACTICAL_COMPOSITION.open_field
        };
        let mut reserves: Vec<_> = self.sides[side]
            .units
            .iter()
            .map(|&idx| (idx, self.units[idx].projection()))
            .collect();
        self.sides[side].units.clear();
        let mut remaining = max_count;
        if remaining != 0
            && let Some(pos) = reserves.iter().position(|&(idx, _)| {
                self.units[idx].unit_type.tactical_category() == ArmyUnitCategory::Generals
            })
        {
            let (kept, _) = reserves.remove(pos);
            self.sides[side].units.push(kept);
            remaining -= 1;
        }
        let mut kept_sum = ActionClassScores::default();
        for _ in 0..remaining {
            let mut best_ordinal = 0;
            let mut best_score = 0.0f32;
            for candidate_ordinal in 1..reserves.len() {
                let (_, projection) = reserves[candidate_ordinal - 1];
                kept_sum.add_assign(projection);
                let score = kept_sum.similarity(profile);
                if score > best_score {
                    best_score = score;
                    best_ordinal = candidate_ordinal as i32;
                }
                kept_sum.subtract_assign(projection);
            }
            if best_ordinal == 0 || best_ordinal as usize > reserves.len() {
                continue;
            }
            let (kept, projection) = reserves.remove((best_ordinal - 1) as usize);
            self.sides[side].units.push(kept);
            kept_sum.add_assign(projection);
        }
        self.sides[side].reserves = reserves.into_iter().map(|(idx, _)| idx).collect();

        self.records
            .retain(|idx| !self.sides[side].reserves.contains(idx));
    }
}

fn classify_city_gate_terrain(state: &GameState, province: ProvinceId) -> i32 {
    let city = &state.map.provinces[province];
    if let Some(tile) = city.city_tile()
        && state.map[tile].flags.has_base_transport()
    {
        return 3;
    }
    let mut tally_a = 0;
    let mut tally_b = 0;
    let mut tally_c = 0;
    for &tile in &city.linked_tiles {
        let gate = i32::from(state.map[tile].gate);
        if !(1..=15).contains(&gate) {
            continue;
        }
        match GATE_FLAG_SCORE_BUCKET[(gate - 1) as usize] {
            0 => tally_b += 1,
            1 => tally_b += 2,
            2 => tally_a += 2,
            3 => tally_a += 4,
            4 => tally_c += 6,
            _ => {}
        }
    }
    if tally_c > tally_a && tally_c > tally_b {
        2
    } else if tally_a > tally_b {
        1
    } else {
        0
    }
}

fn compare_deploy_priority(a: &TacUnit, b: &TacUnit) -> i16 {
    const PRIORITY: TacticalCombatClassTable<i16> =
        TacticalCombatClassTable::from_array([1, 0, 2, 0, 0]);
    let priority_a = PRIORITY[AI_CLASS[a.unit_type]];
    let priority_b = PRIORITY[AI_CLASS[b.unit_type]];
    if priority_a < priority_b {
        1
    } else {
        -i16::from(priority_a != priority_b)
    }
}

fn compare_turn_order(a: &TacUnit, b: &TacUnit) -> i16 {
    let ap_a = a.base_action_points();
    let ap_b = b.base_action_points();
    if ap_b < ap_a {
        return -1;
    }
    if ap_b > ap_a {
        return 1;
    }
    if b.quality < a.quality {
        return -1;
    }
    if b.quality > a.quality {
        return 1;
    }
    i16::from(a.initiative_roll <= b.initiative_roll) * 2 - 1
}

fn retail_sort(list: &mut [usize], rng: &mut RetailCrtRng, cmp: impl Fn(usize, usize) -> i16) {
    if !list.is_empty() {
        // TSortedList comparators return 0 for the same object; without that, Hoare
        // partition can return `hi` unchanged and QuickSort(lo, hi) never shrinks.
        retail_quicksort(list, 1, list.len() as i32, rng, &|a, b| {
            if a == b { 0 } else { cmp(a, b) }
        });
    }
}

fn retail_quicksort(
    list: &mut [usize],
    lo: i32,
    hi: i32,
    rng: &mut RetailCrtRng,
    cmp: &impl Fn(usize, usize) -> i16,
) {
    if lo < hi {
        let pivot = retail_partition(list, lo, hi, rng, cmp);
        retail_quicksort(list, lo, pivot, rng, cmp);
        retail_quicksort(list, pivot + 1, hi, rng, cmp);
    }
}

fn retail_partition(
    list: &mut [usize],
    lo: i32,
    hi: i32,
    rng: &mut RetailCrtRng,
    cmp: &impl Fn(usize, usize) -> i16,
) -> i32 {
    let mut pivot_ordinal = lo;
    if lo != hi {
        pivot_ordinal = rng.next_rand() % (hi - lo).abs() + lo;
    }
    list.swap((lo - 1) as usize, (pivot_ordinal - 1) as usize);
    retail_partition_core(list, lo, hi, cmp)
}

fn retail_partition_core(
    list: &mut [usize],
    lo: i32,
    hi: i32,
    cmp: &impl Fn(usize, usize) -> i16,
) -> i32 {
    if lo >= hi {
        return hi;
    }
    let pivot = list[(lo - 1) as usize];
    let mut below = lo - 1;
    let mut above = hi + 1;
    loop {
        loop {
            above -= 1;
            if cmp(pivot, list[(above - 1) as usize]) > -1 {
                break;
            }
        }
        loop {
            below += 1;
            if cmp(pivot, list[(below - 1) as usize]) < 1 {
                break;
            }
        }
        if above <= below {
            return above;
        }
        list.swap((below - 1) as usize, (above - 1) as usize);
    }
}
