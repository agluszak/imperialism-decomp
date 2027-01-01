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

use crate::army::{disband, units_by_id};
use crate::combat_moves::{
    resolve_land_battle, resume_after_land_battle, take_land_battle_continuation,
};
use crate::components::{Experience, Strength};
use crate::military::{ActionClassScores, TACTICAL_COMPOSITION};
use crate::tactical_movement::{MoveMap, fixed_grid};
use crate::tactical_tables::*;
use crate::turn_flow::{TurnContinuation, advance_turn};
use crate::*;
use bevy_ecs::prelude::*;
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

    pub fn all() -> impl Iterator<Item = Self> + Clone {
        (0..TACTICAL_TILE_COUNT as i32).map(|index| Self { index })
    }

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
    /// Retail readiness marker. The current unit comes from GameSnapshot::selected_army_unit.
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
    pub trench_mask: u8,
    /// Absent off the wall, false for a breached section.
    pub fort_wall_intact: Option<bool>,
    /// Absent outside a gun slot, false for a vacant slot.
    pub fort_gun_occupied: Option<bool>,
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ArmyBattleControl {
    Done,
    Auto,
    Skip,
    Retreat,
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

    pub fn tile(&self, hex: TacticalHex) -> ArmyTileView {
        let index = hex.index as usize;
        let tile = &self.inner.tiles[index];
        ArmyTileView {
            trench_mask: tile.trench_mask,
            fort_wall_intact: tile
                .deploy_mark
                .is_fort_wall()
                .then(|| self.inner.intact_wall(hex.index)),
            fort_gun_occupied: self
                .inner
                .fort_gun_slot(hex.index)
                .then_some(tile.occupant.is_some()),
            unit_cover: tile.deploy_mark == DeployMark::UnitCover,
            threatened: self.inner.threat[index] != 0,
        }
    }

    /// Cover links follow the same stagger and map edges as movement.
    pub fn adjacent_cover(&self, hex: TacticalHex) -> HexDirectionTable<bool> {
        LandMovement::neighbors(hex.index).map(|_, neighbor| {
            neighbor >= 0
                && self.inner.tiles[neighbor as usize].deploy_mark == DeployMark::UnitCover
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

/// What a unit brings to a battle.
pub type DeployedUnits<'w, 's> = Query<
    'w,
    's,
    (
        &'static MilitaryUnitId,
        &'static MilitaryUnitKind,
        &'static Strength,
        &'static Experience,
        &'static MilitaryOrder,
    ),
>;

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
    at_home_capital: bool,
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
    #[serde(with = "fixed_grid")]
    tiles: [Tile; TACTICAL_TILE_COUNT],
    #[serde(skip)]
    movement: LandMovement,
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

type LandMovement = MoveMap<TACTICAL_STRIDE, TACTICAL_TILE_COUNT>;

const fn empty_threat() -> [i8; TACTICAL_TILE_COUNT] {
    [0; TACTICAL_TILE_COUNT]
}

const fn empty_i32_grid() -> [i32; TACTICAL_TILE_COUNT] {
    [0; TACTICAL_TILE_COUNT]
}

#[cfg(feature = "oracle")]
pub(crate) fn army_battle_differential_snapshot(
    rng: &RngState,
    continuation: &TurnContinuation,
) -> Option<crate::differential::ArmyBattleSnapshot> {
    use crate::differential::{ArmyBattleSnapshot, ArmyBattleUnitSnapshot};

    let battle = &army_battle(continuation)?.inner;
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
        crt_rand: rng.crt_rand.state(),
    })
}

/// Retail's tactical-battle preference and participant watch flags decide
/// before a battle starts.
pub(crate) fn next_land_battle_is_unwatched(
    tactical_battles: bool,
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    continuation_state: &TurnContinuation,
) -> bool {
    let TurnContinuation::LandBattle(continuation) = continuation_state else {
        return false;
    };
    let battle = &continuation.battle;
    continuation.army_battle.is_none()
        && !(tactical_battles
            && [battle.attacker_nation, battle.defender_nation]
                .into_iter()
                .filter_map(MajorNationId::from_nation)
                .any(|nation| nations.read(nation, eligible).0))
}

pub(crate) fn start_army_battle(
    interactive: bool,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    rng: &mut RngState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    units: &DeployedUnits,
    continuation_state: &mut TurnContinuation,
) {
    let mut inner = Battle::init(
        turn,
        map,
        provinces,
        forts,
        rng,
        nations,
        homes,
        units,
        continuation_state,
    );
    if !interactive {
        for side in inner.sides.values_mut() {
            side.auto_play = true;
        }
    }
    inner.start(&mut rng.crt_rand);
    let TurnContinuation::LandBattle(continuation) = continuation_state else {
        unreachable!("battle initialization requires a pending land battle");
    };
    continuation.army_battle = Some(Box::new(ArmyBattle { inner }));
}

/// Fight out the pending or current battle and run the turn until its next stop.
pub fn auto_resolve_land_battle(options: TurnOptions, world: &mut World) -> TurnStop {
    fight_land_battle(world);
    advance_turn(options, world)
}

/// Headless Auto completes any pending deployment or action before taking
/// over the initiative order for both sides.
pub(crate) fn fight_land_battle(world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng_state: ResMut<RngState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         units: DeployedUnits,
         mut continuation: ResMut<TurnContinuation>| {
            if let Some((battle, rng)) = army_battle_mut(&mut rng_state, &mut continuation) {
                if !battle.live {
                    battle.sides[battle.current_side].auto_play = true;
                    battle.auto_deploy_current(rng);
                } else if battle.outcome == BattleOutcome::InProgress {
                    battle.advance_auto_pulse(rng);
                }
            } else {
                start_army_battle(
                    false,
                    &turn,
                    &map,
                    &provinces,
                    &forts,
                    &mut rng_state,
                    &nations,
                    &homes,
                    &units,
                    &mut continuation,
                );
            }
            let (battle, rng) =
                army_battle_mut(&mut rng_state, &mut continuation).expect("started army battle");
            battle.pump(None, rng);
        },
    );
    complete_army_battle(world);
}

fn complete_army_battle(world: &mut World) {
    let mut continuation =
        take_land_battle_continuation(&mut world.resource_mut::<TurnContinuation>());
    let battle = continuation
        .army_battle
        .as_deref()
        .expect("finished battle");
    let attacker_won = battle.inner.outcome == BattleOutcome::AttackerWon;
    let ids = world.access(|units: Query<(Entity, &MilitaryUnitId)>| units_by_id(&units));
    let mut destroyed = Vec::new();
    for (id, strength) in battle.inner.survivors() {
        let unit = ids[&id];
        world.entity_mut(unit).insert(Strength(strength));
        if strength == 0 {
            destroyed.push(unit);
        }
    }
    // The report includes casualties. The next stack must not encounter them.
    resolve_land_battle(&mut continuation, attacker_won, world);
    world.access(
        |mut missions: Query<&mut ArmyAssignment>, mut commands: Commands| {
            disband(&destroyed, &mut missions, &mut commands);
        },
    );
    resume_after_land_battle(continuation, world);
}

pub fn army_battle(continuation_state: &TurnContinuation) -> Option<&ArmyBattle> {
    match continuation_state {
        TurnContinuation::LandBattle(continuation) => continuation.army_battle.as_deref(),
        _ => None,
    }
}

fn army_battle_mut<'a>(
    rng: &'a mut RngState,
    continuation_state: &'a mut TurnContinuation,
) -> Option<(&'a mut Battle, &'a mut RetailCrtRng)> {
    let TurnContinuation::LandBattle(continuation) = continuation_state else {
        return None;
    };
    Some((
        &mut continuation.army_battle.as_mut()?.inner,
        &mut rng.crt_rand,
    ))
}

/// Opens the pending land battle and pumps to local deployment or live input.
pub fn ensure_army_battle(options: TurnOptions, world: &mut World) {
    let stop = synchronize_army_battle(options, world).and_then(|progress| progress.completion);
    assert!(
        stop.is_none(),
        "interactive army battle ended before reaching local input"
    );
}

/// Creates the live battle for the current combat-moves continuation, if needed.
///
/// Returns a turn stop only if forced/opponent actions finish the battle before
/// the active nation receives input.
pub fn synchronize_army_battle(
    options: TurnOptions,
    world: &mut World,
) -> Option<ArmyBattleProgress> {
    if army_battle(world.resource::<TurnContinuation>()).is_some() {
        return None;
    }
    let TurnContinuation::LandBattle(_) = world.resource::<TurnContinuation>() else {
        return None;
    };
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng: ResMut<RngState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         units: DeployedUnits,
         mut continuation: ResMut<TurnContinuation>| {
            start_army_battle(
                true,
                &turn,
                &map,
                &provinces,
                &forts,
                &mut rng,
                &nations,
                &homes,
                &units,
                &mut continuation,
            )
        },
    );
    Some(finish_army_action(options, world))
}

pub fn selected_army_unit(continuation: &TurnContinuation) -> Option<ArmyUnitView> {
    let battle = &army_battle(continuation)?.inner;
    battle.units[battle.selected?].view()
}

pub fn selected_army_unit_reachable_hexes<'a>(
    turn: &'a TurnState,
    continuation: &'a TurnContinuation,
) -> impl Iterator<Item = TacticalHex> + Clone + 'a {
    let battle = army_battle(continuation)
        .map(|battle| &battle.inner)
        .filter(|battle| {
            battle
                .selected_unit_for_action(turn.active_nation)
                .is_ok_and(|idx| !battle.live || battle.units[idx].tile >= 0)
        });
    battle.into_iter().flat_map(|battle| {
        TacticalHex::all().filter(move |hex| {
            if battle.live {
                battle.movement.cost(hex.index) > 0
            } else {
                battle.can_deploy(hex.index)
            }
        })
    })
}

pub fn army_action_at(
    target: TacticalHex,
    options: TurnOptions,
    world: &mut World,
) -> Result<(ArmyAction, ArmyBattleProgress), ArmyActionRejection> {
    world
        .access(
            |turn: Res<TurnState>,
             mut rng: ResMut<RngState>,
             mut continuation: ResMut<TurnContinuation>| {
                dispatch_army_action(target, &turn, &mut rng, &mut continuation)
            },
        )
        .map(|action| (action, finish_army_action(options, world)))
}

#[cfg(feature = "oracle")]
pub(crate) fn army_action_before_commit(
    target: TacticalHex,
    turn: &TurnState,
    rng_state: &mut RngState,
    continuation: &mut TurnContinuation,
) -> Result<ArmyAction, ArmyActionRejection> {
    let action = dispatch_army_action(target, turn, rng_state, continuation)?;
    let active = turn.active_nation;
    let (battle, rng) = army_battle_mut(rng_state, continuation).expect("action requires battle");
    assert!(battle.live);
    battle.pump(Some(active), rng);
    Ok(action)
}

fn controlled_army_unit<'a>(
    turn: &TurnState,
    rng_state: &'a mut RngState,
    continuation: &'a mut TurnContinuation,
) -> Result<(&'a mut Battle, usize, &'a mut RetailCrtRng), ArmyActionRejection> {
    let active = turn.active_nation;
    let (battle, rng) =
        army_battle_mut(rng_state, continuation).ok_or(ArmyActionRejection::NoLiveBattle)?;
    let selected = battle.selected_unit_for_action(active)?;
    Ok((battle, selected, rng))
}

fn dispatch_army_action(
    target: TacticalHex,
    turn: &TurnState,
    rng_state: &mut RngState,
    continuation: &mut TurnContinuation,
) -> Result<ArmyAction, ArmyActionRejection> {
    let (battle, selected, rng) = controlled_army_unit(turn, rng_state, continuation)?;
    let action = battle.action_at(target, selected, rng)?;
    if !battle.live && battle.sides[battle.current_side].ready {
        battle.handover_deployment(rng);
    }
    Ok(action)
}

pub fn cycle_selected_army_target(
    turn: &TurnState,
    rng: &mut RngState,
    continuation: &mut TurnContinuation,
) -> Result<ArmyTargetCycle, ArmyActionRejection> {
    let (battle, selected, _) = controlled_army_unit(turn, rng, continuation)?;
    battle.cycle_target(selected)
}

pub fn apply_army_control(
    control: ArmyBattleControl,
    options: TurnOptions,
    world: &mut World,
) -> Result<ArmyBattleProgress, ArmyActionRejection> {
    use ArmyBattleControl::*;
    let suspended = world.access(
        |turn: Res<TurnState>,
         mut rng_state: ResMut<RngState>,
         mut continuation: ResMut<TurnContinuation>| {
            let (battle, selected, rng) =
                controlled_army_unit(&turn, &mut rng_state, &mut continuation)?;
            let side = battle.current_side;
            match control {
                Done if !battle.live => battle.select_next_deployment(),
                Done => battle.finish_action(),
                Skip => {
                    if battle.units[selected].unit_type.tactical_category()
                        == ArmyUnitCategory::Engineers
                    {
                        return Ok(Some(battle.suspend()));
                    }
                    battle.sides[side].skip_to_engineers = true;
                    battle.finish_action();
                }
                // TArmyPlayer::ProceedAfterBattleIntroAccepted assigns positions.
                // Only Auto during live play hands command to the AI.
                Auto if !battle.live => battle.auto_deploy_current(rng),
                Retreat if !battle.live => battle.handover_deployment(rng),
                Auto | Retreat => {
                    let army = &mut battle.sides[side];
                    if control == Retreat {
                        army.retreat_ordered = true;
                        army.last_stance = None;
                    }
                    army.auto_play = true;
                    battle.update_stance(side);
                    battle.advance_auto_pulse(rng);
                }
            }
            Ok(None)
        },
    )?;
    Ok(match suspended {
        Some(progress) => progress,
        None if control == Skip => pump_army_battle(options, world),
        None => finish_army_action(options, world),
    })
}

fn finish_army_action(options: TurnOptions, world: &mut World) -> ArmyBattleProgress {
    let suspended = world.access(
        |mut rng: ResMut<RngState>, mut continuation: ResMut<TurnContinuation>| {
            let (battle, _) = army_battle_mut(&mut rng, &mut continuation).expect("army battle");
            (!battle.live).then(|| battle.suspend())
        },
    );
    suspended.unwrap_or_else(|| pump_army_battle(options, world))
}

fn pump_army_battle(options: TurnOptions, world: &mut World) -> ArmyBattleProgress {
    let finished = world.access(
        |turn: Res<TurnState>,
         mut rng_state: ResMut<RngState>,
         mut continuation: ResMut<TurnContinuation>| {
            let (battle, rng) =
                army_battle_mut(&mut rng_state, &mut continuation).expect("army battle");
            if !battle.pump(Some(turn.active_nation), rng) {
                return Err(battle.suspend());
            }
            let summary = battle.summary();
            battle.events.push(ArmyBattleEvent::Result(summary));
            Ok((summary, std::mem::take(&mut battle.events)))
        },
    );
    let (summary, events) = match finished {
        Ok(finished) => finished,
        Err(suspended) => return suspended,
    };
    complete_army_battle(world);
    ArmyBattleProgress {
        events,
        completion: Some(TacticalResult {
            winner: Some(summary.winner),
            stop: advance_turn(options, world),
        }),
    }
}

impl Battle {
    fn selected_unit_is_controlled(&self, active_nation: NationId) -> bool {
        self.selected_unit_for_action(active_nation)
            .is_ok_and(|idx| self.units[idx].state == TacticalUnitState::Ready)
    }

    fn auto_deploy_current(&mut self, rng: &mut RetailCrtRng) {
        self.auto_deploy(rng, self.current_side);
        self.handover_deployment(rng);
    }

    fn suspend(&mut self) -> ArmyBattleProgress {
        ArmyBattleProgress {
            completion: None,
            events: std::mem::take(&mut self.events),
        }
    }

    /// Drive initiative up to local input or a terminal outcome. Headless Auto
    /// always advances to the next record, even if an action was left open.
    fn pump(&mut self, active: Option<NationId>, rng: &mut RetailCrtRng) -> bool {
        for _ in 0..20_000 {
            if self.outcome != BattleOutcome::InProgress {
                return true;
            }
            if self.action_in_progress
                && let Some(nation) = active
            {
                if self.selected_unit_is_controlled(nation) {
                    return false;
                }
                self.advance_auto_pulse(rng);
            } else {
                self.action_in_progress = true;
                self.advance_turn_step(active, rng);
            }
        }
        panic!("tactical battle did not reach an input boundary or finish")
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

    fn finish_action(&mut self) {
        self.action_in_progress = false;
    }

    fn advance_turn_step(&mut self, active: Option<NationId>, rng: &mut RetailCrtRng) {
        let Some(candidate) = self.select_next_record_unit() else {
            return;
        };
        self.set_current_selection(candidate);
        if self.units[candidate].state == TacticalUnitState::MoraleBroken {
            self.process_morale_broken(rng, candidate);
            return;
        }
        if self.units[candidate].unit_type.tactical_category() == ArmyUnitCategory::Engineers
            && self.units[candidate].sap_target != -1
        {
            self.advance_mine_run(candidate);
            return;
        }
        if !active.is_some_and(|nation| self.selected_unit_is_controlled(nation)) {
            self.advance_auto_pulse(rng);
        }
    }

    fn set_current_selection(&mut self, unit: usize) {
        self.current_side = self.units[unit].side;
        self.units[unit].action_points = self.units[unit].base_action_points();
        self.units[unit].can_fire = true;
        self.selected = Some(unit);
        self.compute_reachable(unit);
    }

    /// What is left of each unit that fought.
    fn survivors(&self) -> impl Iterator<Item = (MilitaryUnitId, i16)> + '_ {
        [BattleSide::Attacker, BattleSide::Defender]
            .into_iter()
            .flat_map(|side| {
                let army = &self.sides[side];
                army.units.iter().chain(&army.reserves)
            })
            .map(|&unit| (self.units[unit].source, self.units[unit].strength as i16))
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

/// Both army and navy firing ranges use the 29-column tactical grid.
pub(crate) fn hex_distance(a: i32, b: i32) -> i32 {
    let row_a = a / TACTICAL_STRIDE;
    let row_b = b / TACTICAL_STRIDE;
    let x_a = 2 * (a % TACTICAL_STRIDE) + (row_a & 1);
    let x_b = 2 * (b % TACTICAL_STRIDE) + (row_b & 1);
    let rows = (row_b - row_a).abs();
    // Each diagonal step covers one unit of doubled horizontal distance.
    rows + ((x_b - x_a).abs() - rows).max(0) / 2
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
