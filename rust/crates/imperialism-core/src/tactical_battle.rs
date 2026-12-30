//! Retail `TArmyBattle` simulation. Hover classification returns [`HoverAction`];
//! combat records [`ArmyBattleEvent`]s as ordered observable effects.

mod ai;
mod combat;
mod deployment;
mod input;
mod persistence;
mod strategy;
#[cfg(test)]
mod tests;

use crate::military::{ActionClassScores, TACTICAL_COMPOSITION};
use crate::tactical_tables::*;
use crate::turn_flow::TurnContinuation;
use crate::*;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

/// Stable identity for a unit inside one army battle (`TTacticalUnit` source id).
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct ArmyUnitId(MilitaryUnitId);

impl ArmyUnitId {
    pub const fn source(self) -> MilitaryUnitId {
        self.0
    }
}

/// Linear tactical-grid index (`TacticalTileIndex`), 15×29.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct TacticalHex {
    index: i32,
}

impl TacticalHex {
    pub const COLUMNS: i32 = TACTICAL_STRIDE;
    pub const ROWS: i32 = TACTICAL_ROWS;

    pub const fn from_index(index: i32) -> Option<Self> {
        if index >= 0 && index < TACTICAL_TILE_COUNT as i32 {
            Some(Self { index })
        } else {
            None
        }
    }

    pub const fn from_row_column(row: i32, column: i32) -> Option<Self> {
        if row >= 0 && row < Self::ROWS && column >= 0 && column < Self::COLUMNS {
            Self::from_index(row * Self::COLUMNS + column)
        } else {
            None
        }
    }

    pub const fn index(self) -> i32 {
        self.index
    }

    pub const fn row(self) -> i32 {
        self.index / Self::COLUMNS
    }

    pub const fn column(self) -> i32 {
        self.index % Self::COLUMNS
    }
}

/// Attacker is side 0 (`TTacticalBattle::currentSideC`).
#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, PartialEq, Serialize)]
pub enum BattleSide {
    Attacker,
    Defender,
}

/// Snapshot of one deployed or retired tactical unit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArmyUnitView {
    pub id: ArmyUnitId,
    pub side: BattleSide,
    pub unit_type: MilitaryUnitKind,
    pub hex: Option<TacticalHex>,
    pub strength: i32,
    pub morale: i32,
    pub action_points: i32,
    pub quality: i16,
    /// Retail readiness marker. The current unit comes from GameState::selected_army_unit.
    pub can_fire: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArmyTargetCycle {
    pub center: Option<TacticalHex>,
    pub has_target: bool,
}

/// Presentation state read by `TTacArmyView::DrawTacticalTileInClipRect`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArmyTileView {
    pub hex: TacticalHex,
    pub trench_mask: u8,
    pub fort_wall: bool,
    pub fort_wall_intact: bool,
    pub occupied: bool,
    pub unit_cover: bool,
    pub threatened: bool,
}

/// Actual endpoints of the whole action. Each step and any reaction fire
/// are already recorded in order in `ArmyBattleProgress::events`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MoveResult {
    pub unit: ArmyUnitId,
    pub from: TacticalHex,
    pub to: TacticalHex,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ArmyAction {
    Deploy {
        unit: ArmyUnitId,
        target: TacticalHex,
    },
    Move(MoveResult),
    Dig(MoveResult),
    Mine {
        unit: ArmyUnitId,
        target: TacticalHex,
    },
    Rally {
        unit: ArmyUnitId,
        target: ArmyUnitId,
    },
    Undeploy {
        unit: ArmyUnitId,
    },
    Attack {
        attacker: ArmyUnitId,
        target: TacticalHex,
    },
    Done,
}

/// Ordered observable combat effect from one army-battle mutation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyBattleEvent {
    Move {
        unit: ArmyUnitId,
        unit_type: MilitaryUnitKind,
        from: TacticalHex,
        to: TacticalHex,
    },
    Attack {
        attacker: ArmyUnitId,
        unit_type: MilitaryUnitKind,
        target: TacticalHex,
        fort_target: bool,
    },
    Mine {
        target: TacticalHex,
    },
    Rally,
    Result(ArmyBattleSummary),
}

/// The view shows this encounter's losses before the next stack can fight
/// over the same province. Only destroyed units count toward the two totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArmyBattleSummary {
    pub province: ProvinceId,
    pub attacker: NationId,
    pub defender: NationId,
    pub winner: NationId,
    pub attacker_losses: usize,
    pub defender_losses: usize,
}

/// Outcome of this encounter, before resuming the turn can resolve more battles.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TacticalResult {
    pub winner: Option<NationId>,
    pub stop: TurnStop,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ArmyBattleProgress {
    pub completion: Option<TacticalResult>,
    pub events: Vec<ArmyBattleEvent>,
}

/// Semantic hover result for a tactical hex (`ComputeTacticalHoverCursorStateIndex`
/// plus the reachability refinement in `ResolveTacticalHoverCursorResourceId`).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HoverAction {
    None,
    Wait,
    Invalid,
    Deploy,
    Move,
    Attack,
    Done,
    Dig,
    Rally,
    Mine,
    Melee,
    Undeploy,
    CanAttack,
    Unreachable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyBattleStage {
    Deploying,
    Live,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyActionRejection {
    NoLiveBattle,
    NoSelectedUnit,
    NotControlled,
    Unplaced,
    InvalidTarget,
}

/// Live `TArmyBattle` for one pending land battle. Mechanics stay in the private grid.
#[derive(Clone, PartialEq)]
pub struct ArmyBattle {
    inner: Battle,
}

impl std::fmt::Debug for ArmyBattle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ArmyBattle")
            .field("units", &self.inner.units.len())
            .field("column_count", &self.inner.column_count)
            .field("round", &self.inner.round)
            .finish_non_exhaustive()
    }
}

impl ArmyBattle {
    pub fn units(&self) -> impl Iterator<Item = ArmyUnitView> + '_ {
        self.inner.units.iter().filter_map(TacUnit::view)
    }

    pub fn unit(&self, id: ArmyUnitId) -> Option<ArmyUnitView> {
        self.inner
            .units
            .iter()
            .find(|unit| unit.source == id.source())?
            .view()
    }

    pub fn tiles(&self) -> impl Iterator<Item = ArmyTileView> + '_ {
        self.inner.tiles.iter().enumerate().map(|(index, tile)| {
            let fort_wall = tile.deploy_mark.is_fort_wall();
            ArmyTileView {
                hex: TacticalHex::from_index(index as i32).expect("tactical grid index is valid"),
                trench_mask: tile.trench_mask,
                fort_wall,
                fort_wall_intact: self.inner.intact_wall(index as i32),
                occupied: tile.occupant.is_some(),
                unit_cover: tile.deploy_mark == DeployMark::UnitCover,
                threatened: self.inner.threat[index] != 0,
            }
        })
    }

    pub fn active_side(&self) -> BattleSide {
        self.inner.current_side
    }

    pub fn nation(&self, side: BattleSide) -> NationId {
        self.inner.sides[side].nation
    }

    pub fn unit_at(&self, hex: TacticalHex) -> Option<ArmyUnitView> {
        self.inner.tiles[hex.index as usize]
            .occupant
            .and_then(|idx| self.inner.units[idx].view())
    }

    pub fn column_count(&self) -> i32 {
        self.inner.column_count
    }

    pub fn composition_class(&self) -> i32 {
        self.inner.composition_class
    }

    pub fn fort_level(&self) -> FortLevel {
        self.inner.fort_level
    }

    pub fn stage(&self) -> ArmyBattleStage {
        if self.inner.live {
            ArmyBattleStage::Live
        } else {
            ArmyBattleStage::Deploying
        }
    }
}
#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum TacticalUnitState {
    Ready,
    MoraleBroken,
    Retreated,
    Destroyed,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum MineRun {
    None,
    First,
    Second,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum DeployMark {
    Clear,
    UnitCover,
    FortWallLevelOne,
    FortWallLevelTwo,
    FortWallLevelThree,
}

impl DeployMark {
    const fn is_fort_wall(self) -> bool {
        matches!(
            self,
            Self::FortWallLevelOne | Self::FortWallLevelTwo | Self::FortWallLevelThree
        )
    }

    const fn is_present(self) -> bool {
        !matches!(self, Self::Clear)
    }
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum TacticalStance {
    Hold,
    Retreat,
    Bombard,
    Siege,
    Assault,
    Standoff,
    Unopposed,
    Garrison,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
enum BattleOutcome {
    InProgress,
    AttackerWon,
    DefenderWon,
}

impl BattleSide {
    pub(crate) const fn opponent(self) -> Self {
        match self {
            Self::Attacker => Self::Defender,
            Self::Defender => Self::Attacker,
        }
    }
}

type BattleSideTable<T> = EnumMap<BattleSide, T>;

#[derive(Clone, Copy, Deserialize, PartialEq, Serialize)]
struct Tile {
    terrain: TacticalTerrain,
    #[serde(skip)]
    occupant: Option<usize>,
    deploy_mark: DeployMark,
    mine_run: MineRun,
    trench_mask: u8,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
struct TacUnit {
    source: MilitaryUnitId,
    unit_type: MilitaryUnitKind,
    tile: i32,
    can_fire: bool,
    state: TacticalUnitState,
    action_points: i32,
    ai_state: i32,
    strength: i32,
    morale: i32,
    quality: i16,
    sap_target: i32,
    provides_cover: bool,
    side: BattleSide,
    initiative_roll: i16,
    attack_target: Option<MilitaryUnitId>,
}

#[derive(Clone, Deserialize, PartialEq, Serialize)]
struct Side {
    ready: bool,
    auto_play: bool,
    nation: NationId,
    deployment_cursor: usize,
    #[serde(skip)]
    units: Vec<usize>,
    #[serde(skip)]
    reserves: Vec<usize>,
    skip_to_engineers: bool,
    allow_broken_targets: bool,
    retreat_ordered: bool,
    last_stance: Option<TacticalStance>,
    retreat_toward_north: bool,
    cached_bombard_tile: i32,
}

#[derive(Clone, Deserialize, Serialize)]
struct Battle {
    #[serde(with = "persistence::tile_array")]
    tiles: [Tile; TACTICAL_TILE_COUNT],
    #[serde(skip, default = "empty_move_costs")]
    move_costs: [i16; TACTICAL_TILE_COUNT + 1],
    #[serde(skip, default = "empty_threat")]
    threat: [i8; TACTICAL_TILE_COUNT],
    #[serde(skip, default = "empty_i32_grid")]
    distance_field: [i32; TACTICAL_TILE_COUNT],
    units: Vec<TacUnit>,
    sides: BattleSideTable<Side>,
    #[serde(skip)]
    records: Vec<usize>,
    current_side: BattleSide,
    #[serde(skip)]
    selected: Option<usize>,
    column_count: i32,
    outcome: BattleOutcome,
    action_in_progress: bool,
    fort_level: FortLevel,
    fort_strength: [i32; 8],
    battle_site: ProvinceId,
    round: i32,
    composition_class: i32,
    live: bool,
    #[serde(skip)]
    events: Vec<ArmyBattleEvent>,
}

impl PartialEq for Battle {
    fn eq(&self, other: &Self) -> bool {
        // Reachability, threat and distance grids are rebuilt as needed.
        // Events are drained into ArmyBattleProgress before suspending play.
        self.tiles == other.tiles
            && self.units == other.units
            && self.sides == other.sides
            && self.records == other.records
            && self.current_side == other.current_side
            && self.selected == other.selected
            && self.column_count == other.column_count
            && self.outcome == other.outcome
            && self.action_in_progress == other.action_in_progress
            && self.fort_level == other.fort_level
            && self.fort_strength == other.fort_strength
            && self.battle_site == other.battle_site
            && self.round == other.round
            && self.composition_class == other.composition_class
            && self.live == other.live
    }
}

const fn empty_move_costs() -> [i16; TACTICAL_TILE_COUNT + 1] {
    [0; TACTICAL_TILE_COUNT + 1]
}

const fn empty_threat() -> [i8; TACTICAL_TILE_COUNT] {
    [0; TACTICAL_TILE_COUNT]
}

const fn empty_i32_grid() -> [i32; TACTICAL_TILE_COUNT] {
    [0; TACTICAL_TILE_COUNT]
}

impl GameState {
    #[cfg(feature = "oracle")]
    pub(crate) fn auto_deploy_army_battle_for_differential(&mut self) {
        self.ensure_army_battle();
        let mut battle = self.take_army_battle().expect("live army battle");
        while !battle.inner.live {
            let side = battle.inner.current_side;
            battle.inner.sides[side].auto_play = true;
            battle.inner.auto_deploy(&mut self.rng.crt_rand, side);
            battle.inner.handover_deployment(self);
        }
        for side in [BattleSide::Attacker, BattleSide::Defender] {
            battle.inner.sides[side].auto_play =
                battle.inner.sides[side].nation != self.turn.active_nation;
        }
        assert!(!battle.inner.pump_until_active_input(self));
        self.store_army_battle(battle);
    }

    #[cfg(feature = "oracle")]
    pub(crate) fn army_battle_differential_snapshot(
        &self,
    ) -> Option<crate::differential::ArmyBattleSnapshot> {
        use crate::differential::{ArmyBattleSnapshot, ArmyBattleUnitSnapshot};

        let battle = &self.army_battle()?.inner;
        let mut units = battle
            .units
            .iter()
            .map(|unit| ArmyBattleUnitSnapshot {
                source: unit.source,
                side: match unit.side {
                    BattleSide::Attacker => 0,
                    BattleSide::Defender => 1,
                },
                tile: unit.tile,
                action_points: unit.action_points,
                strength: unit.strength,
                morale: unit.morale,
                state: match unit.state {
                    TacticalUnitState::Ready => 0,
                    TacticalUnitState::MoraleBroken => 1,
                    TacticalUnitState::Retreated => 2,
                    TacticalUnitState::Destroyed => 3,
                },
            })
            .collect::<Vec<_>>();
        units.sort_by_key(|unit| unit.source.get());
        Some(ArmyBattleSnapshot {
            selected: battle.selected.map(|unit| battle.units[unit].source),
            current_side: match battle.current_side {
                BattleSide::Attacker => 0,
                BattleSide::Defender => 1,
            },
            round: battle.round,
            outcome: match battle.outcome {
                BattleOutcome::InProgress => 0,
                BattleOutcome::AttackerWon => 1,
                BattleOutcome::DefenderWon => 2,
            },
            units,
            fort_strength: battle.fort_strength,
            crt_rand: self.rng.crt_rand.state(),
        })
    }

    /// Applies retail's tactical-battle preference and participant watch flags.
    /// Unwatched battles run headlessly until the next observable turn stop.
    pub fn apply_land_battle_watch_policy(
        &mut self,
        mut stop: TurnStop,
        tactical_battles_enabled: bool,
    ) -> TurnStop {
        while stop == TurnStop::LandBattle
            && !self.pending_land_battle_is_watched(tactical_battles_enabled)
        {
            stop = self.auto_resolve_land_battle();
        }
        stop
    }

    fn pending_land_battle_is_watched(&self, tactical_battles_enabled: bool) -> bool {
        if !tactical_battles_enabled {
            return false;
        }
        let battle = self
            .pending_land_battle()
            .expect("land-battle stop retains its participants");
        [battle.attacker_nation, battle.defender_nation]
            .into_iter()
            .filter_map(MajorNationId::from_nation)
            .any(|nation| self.nations.major(nation).economy.diplomacy_eligible)
    }

    pub(crate) fn start_unwatched_army_battle(&mut self) -> ArmyBattle {
        let mut inner = Battle::init(self);
        inner.sides[BattleSide::Attacker].auto_play = true;
        inner.sides[BattleSide::Defender].auto_play = true;
        inner.start(self);
        ArmyBattle { inner }
    }

    /// Headless retail Auto: TArmyPlayer auto-deploy + Auto turn pump + ApplyChanges
    /// + ApplyPostBattleStackOutcomeAndGrowUnitMeters, then remaining combat-moves.
    pub fn auto_resolve_land_battle(&mut self) -> TurnStop {
        let TurnContinuation::LandBattle(_) = &self.continuation else {
            panic!("land-battle auto-resolve requires a combat-moves continuation");
        };
        let mut battle = match self.take_army_battle() {
            Some(mut live) => {
                let was_live = live.inner.live;
                if !was_live {
                    let side = live.inner.current_side;
                    live.inner.sides[side].auto_play = true;
                    live.inner.auto_deploy(&mut self.rng.crt_rand, side);
                    live.inner.handover_deployment(self);
                }
                if was_live && live.inner.outcome == BattleOutcome::InProgress {
                    live.inner.advance_auto_pulse(self, live.inner.current_side);
                }
                live.inner
            }
            None => self.start_unwatched_army_battle().inner,
        };
        let mut guard = 20_000;
        loop {
            assert!(guard > 0, "tactical auto did not terminate");
            guard -= 1;
            if battle.next_move(self) {
                break;
            }
        }
        self.resume_after_land_battle()
    }

    pub fn army_battle(&self) -> Option<&ArmyBattle> {
        match &self.continuation {
            TurnContinuation::LandBattle(continuation) => continuation.army_battle.as_deref(),
            _ => None,
        }
    }

    fn army_battle_mut(&mut self) -> Option<&mut ArmyBattle> {
        match &mut self.continuation {
            TurnContinuation::LandBattle(continuation) => continuation.army_battle.as_deref_mut(),
            _ => None,
        }
    }

    /// Opens the pending land battle and pumps to local deployment or live input.
    pub fn ensure_army_battle(&mut self) -> &ArmyBattle {
        let stop = self
            .synchronize_army_battle()
            .and_then(|progress| progress.completion);
        assert!(
            stop.is_none(),
            "interactive army battle ended before reaching local input"
        );
        self.army_battle()
            .expect("interactive army battle was just stored")
    }

    /// Creates the live battle for the current combat-moves continuation, if needed.
    ///
    /// Returns a turn stop only if forced/opponent actions finish the battle before
    /// the active nation receives input.
    pub fn synchronize_army_battle(&mut self) -> Option<ArmyBattleProgress> {
        if self.army_battle().is_some() {
            return None;
        }
        let TurnContinuation::LandBattle(_) = &self.continuation else {
            return None;
        };
        let mut inner = Battle::init(self);
        inner.start(self);

        Some(self.finish_interactive_army_action(Box::new(ArmyBattle { inner })))
    }

    pub fn selected_army_unit(&self) -> Option<ArmyUnitView> {
        let battle = &self.army_battle()?.inner;
        battle.units[battle.selected?].view()
    }

    pub fn selected_army_unit_reachable_hexes(&self) -> Vec<TacticalHex> {
        let Some(battle) = self.army_battle() else {
            return Vec::new();
        };
        battle
            .inner
            .selected_unit_reachable_hexes(self.turn.active_nation)
    }

    pub fn army_action_at(
        &mut self,
        target: TacticalHex,
    ) -> Result<(ArmyAction, ArmyBattleProgress), ArmyActionRejection> {
        let (action, battle) = self.dispatch_army_action(target)?;
        Ok((action, self.finish_interactive_army_action(battle)))
    }

    #[cfg(feature = "oracle")]
    pub(crate) fn army_action_before_commit(
        &mut self,
        target: TacticalHex,
    ) -> Result<ArmyAction, ArmyActionRejection> {
        let (action, mut battle) = self.dispatch_army_action(target)?;
        assert!(battle.inner.live);
        battle.inner.pump_until_active_input(self);
        self.store_army_battle(battle);
        Ok(action)
    }

    fn dispatch_army_action(
        &mut self,
        target: TacticalHex,
    ) -> Result<(ArmyAction, Box<ArmyBattle>), ArmyActionRejection> {
        let (mut battle, selected) = self.take_controlled_army_battle()?;
        let result = match battle
            .inner
            .action_at(target, selected, &mut self.rng.crt_rand)
        {
            Ok(result) => result,
            Err(error) => {
                self.store_army_battle(battle);
                return Err(error);
            }
        };
        if !battle.inner.live && battle.inner.sides[battle.inner.current_side].ready {
            battle.inner.handover_deployment(self);
        }
        Ok((result, battle))
    }

    pub fn finish_selected_army_unit_action(
        &mut self,
    ) -> Result<ArmyBattleProgress, ArmyActionRejection> {
        let (mut battle, _) = self.take_controlled_army_battle()?;
        if battle.inner.live {
            battle.inner.finish_action();
        } else {
            battle.inner.select_next_deployment();
        }
        Ok(self.finish_interactive_army_action(battle))
    }

    pub fn cycle_selected_army_target(&mut self) -> Result<ArmyTargetCycle, ArmyActionRejection> {
        let active_nation = self.turn.active_nation;
        self.army_battle_mut()
            .ok_or(ArmyActionRejection::NoLiveBattle)?
            .inner
            .cycle_target(active_nation)
    }

    pub fn auto_play_army_battle_side(
        &mut self,
    ) -> Result<ArmyBattleProgress, ArmyActionRejection> {
        let (mut battle, _) = self.take_controlled_army_battle()?;
        let side = battle.inner.current_side;
        battle.inner.sides[side].auto_play = true;
        if battle.inner.live {
            battle.inner.update_stance(self, side);
            battle.inner.advance_auto_pulse(self, side);
        } else {
            battle.inner.auto_deploy(&mut self.rng.crt_rand, side);
            battle.inner.handover_deployment(self);
        }
        Ok(self.finish_interactive_army_action(battle))
    }

    pub fn skip_selected_army_unit_action(
        &mut self,
    ) -> Result<ArmyBattleProgress, ArmyActionRejection> {
        let (mut battle, selected) = self.take_controlled_army_battle()?;
        if battle.inner.units[selected].unit_type.tactical_category() == ArmyUnitCategory::Engineers
        {
            return Ok(self.suspend_army_battle(battle));
        }
        battle.inner.sides[battle.inner.current_side].skip_to_engineers = true;
        battle.inner.finish_action();
        Ok(self.pump_army_battle(battle))
    }

    pub fn retreat_from_army_battle(&mut self) -> Result<ArmyBattleProgress, ArmyActionRejection> {
        let (mut battle, _) = self.take_controlled_army_battle()?;
        if battle.inner.live {
            let side = battle.inner.current_side;
            battle.inner.sides[side].retreat_ordered = true;
            battle.inner.sides[side].auto_play = true;
            battle.inner.sides[side].last_stance = None;
            battle.inner.update_stance(self, side);
            battle.inner.advance_auto_pulse(self, side);
        } else {
            battle.inner.handover_deployment(self);
        }
        Ok(self.finish_interactive_army_action(battle))
    }

    fn finish_interactive_army_action(&mut self, battle: Box<ArmyBattle>) -> ArmyBattleProgress {
        if battle.inner.live {
            self.pump_army_battle(battle)
        } else {
            self.suspend_army_battle(battle)
        }
    }

    fn pump_army_battle(&mut self, mut battle: Box<ArmyBattle>) -> ArmyBattleProgress {
        if battle.inner.pump_until_active_input(self) {
            let summary = battle.inner.summary();
            battle.inner.events.push(ArmyBattleEvent::Result(summary));
            battle.inner.commit_outcome(self);
            ArmyBattleProgress {
                completion: Some(TacticalResult {
                    winner: Some(summary.winner),
                    stop: self.resume_after_land_battle(),
                }),
                events: battle.inner.events,
            }
        } else {
            self.suspend_army_battle(battle)
        }
    }

    fn suspend_army_battle(&mut self, mut battle: Box<ArmyBattle>) -> ArmyBattleProgress {
        let events = std::mem::take(&mut battle.inner.events);
        self.store_army_battle(battle);
        ArmyBattleProgress {
            completion: None,
            events,
        }
    }

    fn take_controlled_army_battle(
        &mut self,
    ) -> Result<(Box<ArmyBattle>, usize), ArmyActionRejection> {
        let selected = self
            .army_battle()
            .ok_or(ArmyActionRejection::NoLiveBattle)?
            .inner
            .selected_unit_for_action(self.turn.active_nation)?;
        Ok((
            self.take_army_battle().expect("checked battle is present"),
            selected,
        ))
    }

    fn take_army_battle(&mut self) -> Option<Box<ArmyBattle>> {
        match &mut self.continuation {
            TurnContinuation::LandBattle(continuation) => continuation.army_battle.take(),
            _ => None,
        }
    }

    fn store_army_battle(&mut self, battle: Box<ArmyBattle>) {
        let TurnContinuation::LandBattle(continuation) = &mut self.continuation else {
            panic!("interactive army battle requires a combat-moves continuation");
        };
        continuation.army_battle = Some(battle);
    }
}

impl Battle {
    fn selected_unit_is_controlled(&self, active_nation: NationId) -> bool {
        self.selected_unit_for_action(active_nation)
            .is_ok_and(|idx| self.units[idx].state == TacticalUnitState::Ready)
    }

    /// Synchronous `TNextMoveCommand::DoIt` pump for an interactive battle.
    /// Returns true at a terminal outcome, before the next move commits it to
    /// the strategic map. Returns false at local input.
    fn pump_until_active_input(&mut self, state: &mut GameState) -> bool {
        let mut guard = 20_000;
        loop {
            assert!(
                guard > 0,
                "interactive tactical pump did not reach an input boundary"
            );
            guard -= 1;
            if self.outcome != BattleOutcome::InProgress {
                return true;
            }
            if self.action_in_progress {
                if self.selected_unit_is_controlled(state.turn.active_nation) {
                    return false;
                }
                self.advance_auto_pulse(state, self.current_side);
                continue;
            }
            self.action_in_progress = true;
            self.advance_turn_step(state, true);
        }
    }

    fn select_next_record_unit(&mut self) -> Option<usize> {
        let mut position = if let Some(selected) = self.selected {
            1 + self
                .records
                .iter()
                .position(|&idx| idx == selected)
                .unwrap_or(0) as i32
        } else {
            1
        };
        loop {
            let total = self.records.len() as i32;
            if total == 0 {
                return None;
            }
            if position == total {
                self.round += 1;
                if self.round >= 0x23 {
                    self.evaluate_outcome();
                    self.finish_action();
                    return None;
                }
                position = 1;
            } else {
                position += 1;
            }
            let idx = self.records[(position - 1) as usize];
            if self.units[idx].state != TacticalUnitState::Destroyed {
                return Some(idx);
            }
        }
    }

    fn next_move(&mut self, state: &mut GameState) -> bool {
        if self.outcome != BattleOutcome::InProgress {
            self.commit_outcome(state);
            return true;
        }
        self.action_in_progress = true;
        self.advance_turn_step(state, false);
        false
    }

    /// TTacticalBattle::CheckForVictory reads recordList before ApplyChanges.
    fn summary(&self) -> ArmyBattleSummary {
        let mut losses = BattleSideTable::<usize>::default();
        for &idx in &self.records {
            let unit = &self.units[idx];
            if unit.state == TacticalUnitState::Destroyed {
                losses[unit.side] += 1;
            }
        }
        let winning_side = match self.outcome {
            BattleOutcome::AttackerWon => BattleSide::Attacker,
            BattleOutcome::DefenderWon => BattleSide::Defender,
            BattleOutcome::InProgress => unreachable!("only a terminal battle has a summary"),
        };
        ArmyBattleSummary {
            province: self.battle_site,
            attacker: self.sides[BattleSide::Attacker].nation,
            defender: self.sides[BattleSide::Defender].nation,
            winner: self.sides[winning_side].nation,
            attacker_losses: losses[BattleSide::Attacker],
            defender_losses: losses[BattleSide::Defender],
        }
    }

    fn commit_outcome(&mut self, state: &mut GameState) {
        let attacker_won = self.outcome == BattleOutcome::AttackerWon;
        let destroyed = self.apply_changes(state);
        state.resolve_land_battle(attacker_won);
        if !destroyed.is_empty() {
            state.remove_military_units_where(|id, _| destroyed.contains(&id));
        }
    }

    fn finish_action(&mut self) {
        self.action_in_progress = false;
    }

    fn advance_turn_step(&mut self, state: &mut GameState, stop_for_active_nation: bool) {
        let Some(candidate) = self.select_next_record_unit() else {
            return;
        };
        self.set_current_selection(candidate);
        if self.units[candidate].state == TacticalUnitState::MoraleBroken {
            self.process_morale_broken(&mut state.rng.crt_rand, candidate);
            return;
        }
        if self.units[candidate].unit_type.tactical_category() == ArmyUnitCategory::Engineers
            && self.units[candidate].sap_target != -1
        {
            self.advance_mine_run(candidate);
            return;
        }
        self.current_side = self.units[candidate].side;
        if stop_for_active_nation && self.selected_unit_is_controlled(state.turn.active_nation) {
            return;
        }
        self.advance_auto_pulse(state, self.current_side);
    }

    fn set_current_selection(&mut self, unit: usize) {
        self.current_side = self.units[unit].side;
        self.units[unit].action_points = self.units[unit].base_action_points();
        self.units[unit].can_fire = true;
        self.selected = Some(unit);
        self.compute_reachable(unit);
    }

    fn apply_changes(&self, state: &mut GameState) -> indexmap::IndexSet<MilitaryUnitId> {
        let mut destroyed = indexmap::IndexSet::new();
        for side in [BattleSide::Attacker, BattleSide::Defender] {
            let army = &self.sides[side];
            for &idx in army.units.iter().chain(&army.reserves) {
                let unit = &self.units[idx];
                let strength = unit.strength as i16;
                state.military_units[&unit.source].strength = strength;
                if strength == 0 {
                    destroyed.insert(unit.source);
                }
            }
        }
        destroyed
    }
    fn evaluate_outcome(&mut self) {
        let mut live = BattleSideTable::default();
        for &idx in &self.records {
            if self.units[idx].state == TacticalUnitState::Ready
                || self.units[idx].state == TacticalUnitState::MoraleBroken
            {
                live[self.units[idx].side] = true;
                if live[BattleSide::Attacker] && live[BattleSide::Defender] {
                    break;
                }
            }
        }
        if live[BattleSide::Attacker] && live[BattleSide::Defender] && self.round < 0x23 {
            return;
        }
        self.outcome = if live[BattleSide::Attacker] && self.round < 0x23 {
            BattleOutcome::AttackerWon
        } else {
            BattleOutcome::DefenderWon
        };
    }
    fn unit_range(&self, idx: usize) -> i32 {
        let mut range = UNIT_RANGE[self.units[idx].unit_type];
        if self.units[idx].side == BattleSide::Defender
            && AI_CLASS[self.units[idx].unit_type] == TacticalCombatClass::Artillery
        {
            range += 1;
        }
        range
    }

    fn cost(&self, tile: i32) -> i16 {
        self.move_costs[(tile + 1) as usize]
    }

    fn set_cost(&mut self, tile: i32, value: i16) {
        self.move_costs[(tile + 1) as usize] = value;
    }

    fn clear_move_costs(&mut self) {
        self.move_costs = [-1; TACTICAL_TILE_COUNT + 1];
    }

    fn neighbors(&self, tile: i32) -> HexDirectionTable<i32> {
        neighbor_list(tile)
    }

    fn intact_wall(&self, tile: i32) -> bool {
        self.tiles[tile as usize].deploy_mark.is_fort_wall()
            && self.fort_strength[(tile / TACTICAL_STRIDE / 2) as usize] > 0
    }

    fn fort_gun_slot(&self, tile: i32) -> bool {
        matches!(tile / TACTICAL_STRIDE, 5 | 7 | 9)
            && tile % TACTICAL_STRIDE == self.column_count - 6
    }
}
fn direct_fire(category: ArmyUnitCategory) -> bool {
    !matches!(
        category,
        ArmyUnitCategory::FieldArtillery | ArmyUnitCategory::SiegeArtillery
    )
}

fn hex_distance(a: i32, b: i32) -> i32 {
    let row_a = a / TACTICAL_STRIDE;
    let mut col_a = (row_a & 1) + (a % TACTICAL_STRIDE) * 2;
    let mut row_b = b / TACTICAL_STRIDE;
    let mut col_b = (row_b & 1) + (b % TACTICAL_STRIDE) * 2;
    if col_b < col_a {
        col_b = col_a * 2 - col_b;
    }
    if row_b < row_a {
        row_b = row_a * 2 - row_b;
    }
    let row_delta = row_b - row_a;
    col_a = (col_b - row_delta) - col_a;
    if col_a > 0 {
        col_a / 2 + row_delta
    } else {
        row_delta
    }
}

impl TacUnit {
    fn base_action_points(&self) -> i32 {
        BASE_ACTION_POINTS[self.unit_type]
    }

    fn view(&self) -> Option<ArmyUnitView> {
        if matches!(
            self.state,
            TacticalUnitState::Destroyed | TacticalUnitState::Retreated
        ) {
            return None;
        }
        Some(ArmyUnitView {
            id: ArmyUnitId(self.source),
            side: self.side,
            unit_type: self.unit_type,
            hex: TacticalHex::from_index(self.tile),
            strength: self.strength,
            morale: self.morale,
            action_points: self.action_points,
            quality: self.quality,
            can_fire: self.can_fire,
        })
    }

    fn projection(&self) -> ActionClassScores {
        let quality_factor = 1.0 - f64::from(self.quality) * -0.1;
        let strength_term = self.strength as f32 * 0.002;
        let scale = strength_term * quality_factor as f32;
        let weights = self.unit_type.class_weights();
        ActionClassScores {
            infantry: f32::from(weights.infantry) * scale * strength_term,
            cavalry: f32::from(weights.cavalry) * scale,
            artillery: f32::from(weights.artillery) * scale,
            armor: f32::from(weights.armor) * scale,
            support: f32::from(weights.support) * scale,
        }
    }
}
/// Retail's second flanking lookup is asymmetric: every direction except north-west
/// checks the east slot. This is confirmed compiled behavior, not normal hex rotation.
const fn retail_second_flank_direction(direction: HexDirection) -> HexDirection {
    match direction {
        HexDirection::NorthWest => HexDirection::NorthEast,
        _ => HexDirection::East,
    }
}

fn neighbor_list(tile: i32) -> HexDirectionTable<i32> {
    let mut out = HexDirectionTable::from_array(if (tile / TACTICAL_STRIDE) & 1 != 0 {
        [
            tile - TACTICAL_STRIDE + 1,
            tile + 1,
            tile + TACTICAL_STRIDE + 1,
            tile + TACTICAL_STRIDE,
            tile - 1,
            tile - TACTICAL_STRIDE,
        ]
    } else {
        [
            tile - TACTICAL_STRIDE,
            tile + 1,
            tile + TACTICAL_STRIDE,
            tile + TACTICAL_STRIDE - 1,
            tile - 1,
            tile - TACTICAL_STRIDE - 1,
        ]
    });
    if (tile + 1) % TACTICAL_STRIDE == 0 {
        out[HexDirection::East] = -1;
        if (tile / TACTICAL_STRIDE) & 1 != 0 {
            out[HexDirection::NorthEast] = -1;
            out[HexDirection::SouthEast] = -1;
        }
    } else if tile % TACTICAL_STRIDE == 0 {
        out[HexDirection::West] = -1;
        if (tile / TACTICAL_STRIDE) & 1 == 0 {
            out[HexDirection::SouthWest] = -1;
            out[HexDirection::NorthWest] = -1;
        }
    }
    if tile >= TACTICAL_TILE_COUNT as i32 - TACTICAL_STRIDE {
        out[HexDirection::SouthEast] = -1;
        out[HexDirection::SouthWest] = -1;
    } else if tile < TACTICAL_STRIDE {
        out[HexDirection::NorthEast] = -1;
        out[HexDirection::NorthWest] = -1;
    }
    out
}
