use crate::city_site::{keep_home_city, name_capitals, place_capital};
use crate::city_transport_phase::do_city_and_transport;
use crate::civilian_work::{
    activate_civilian_selection, begin_town_naming, do_civilians, name_town,
};
use crate::combat_moves::{do_combat_moves, enter_land_battle};
use crate::diplomacy_phase::{do_diplomacy, event_eligible, resolve_diplomacy_prompt};
use crate::military_cleanup::do_military_cleanup;
use crate::military_phase::do_military;
use crate::news::construct_newspaper_pages;
use crate::order_cycle::first_idle_civilian;
use crate::pending::{dispatch_pending_status_prompts, mark_all_pending_status_flags_handled};
use crate::recruitment::finalize_home_city_setup;
use crate::tactical_battle::{fight_land_battle, next_land_battle_is_unwatched};
use crate::technology::{apply_technology_advances_phase, consume_interactive_technology_unlock};
use crate::trade_phase::prepare::{prepare_capital_trade_bids, reset_capital_trade_ledger};
use crate::trade_phase::{begin_trade_phase, reply_to_trade_offer};
use crate::turn_advice::choose_newspaper_advice;
use crate::turn_tail::{
    advance_season_phase, diplomacy_offer_gate, do_elimination_phase,
    do_great_power_pressure_phase, quarter_gate, return_to_map, show_turn_alerts,
};
use crate::{
    AidAllocation, AutoGreatPowerState, BattleReports, BudgetPool, CampaignProgress, CityCondition,
    CivilianPlaces, CountryStatus, Credit, CurrentWork, DealBook, DebtNotice, Development,
    Difficulty, DiplomacyEligible, DiplomacyState, DiplomacyWarJoinPrompt, EliminationOutcome,
    FightingShips, ForeignTradeState, GameData, MajorNationId, MapMgr, Ministers, MinorTradeState,
    NationCapacities, NationEntities, NationId, NewsState, Ocean, OutputCounts, PendingActions,
    PendingShip, PendingWorkState, ProvinceEntities, ProvinceOwners, QuarterGateResult, RngState,
    Stockpile, Technology, TechnologyState, TownState, TownTile, Towns, TradeLedger,
    TradeMarketState, TradePolicies, TransportNeeds, Treasury, TurnAdvice, WorldAccess,
};
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CinematicKind {
    Vote,
    Win,
    Lose,
}

/// The vote and the subsequent result screen have different exit actions.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum CouncilStage {
    Vote,
    Decided,
    VictoryDecision,
    Victory,
    Defeat,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CouncilDecision {
    AcceptVictory,
    ContinuePlaying,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum CouncilKind {
    Regular,
    Final,
}

#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, PartialEq, Serialize)]
pub enum Decade {
    First,
    Second,
    Third,
    Fourth,
    Fifth,
    Sixth,
    Seventh,
    Eighth,
    Ninth,
    Tenth,
    Eleventh,
    Twelfth,
}

pub type DecadeTable<T> = EnumMap<Decade, T>;

impl Decade {
    pub const fn for_economic_turn(turn: i32) -> Option<Self> {
        match turn / 40 {
            0 => Some(Self::First),
            1 => Some(Self::Second),
            2 => Some(Self::Third),
            3 => Some(Self::Fourth),
            4 => Some(Self::Fifth),
            5 => Some(Self::Sixth),
            6 => Some(Self::Seventh),
            7 => Some(Self::Eighth),
            8 => Some(Self::Ninth),
            9 => Some(Self::Tenth),
            10 => Some(Self::Eleventh),
            11 => Some(Self::Twelfth),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct TurnState {
    pub scenario_map: Option<ScenarioMapId>,
    pub economic_turn: i32,
    /// Raw persisted `TSimMgr` term consumed by diplomacy scaling.
    ///
    /// This is not the 1815-based display calendar.
    pub diplomacy_year_term_raw: i16,
    /// Retail `TSimMgr::field6a`, selecting the scenario flag/language asset set.
    pub selected_asset_set: i16,
    pub(crate) phase: PhaseCode,
    /// Persisted turn-flow status bits consumed by the alert and technology phases.
    pub turn_flow_status_flags: u32,
    /// Retail's twelve persisted decade/council state bytes.
    /// Zero skips the council gate; scenario scripts also use the distinct state 2.
    pub phase_state_by_decade: [u8; 12],
    pub difficulty: Difficulty,
    pub active_nation: NationId,
    /// Process-local last tick that showed turn alerts. Not stored in `.imp`.
    #[serde(default)]
    pub last_turn_alert_tick: i32,
    /// Retail `g_nTurnCooldownDeferCounter006A43C4`. Not stored in `.imp`.
    #[serde(default)]
    pub turn_cooldown_defer_counter: i16,
    /// Session-local TSoundPlayer state. Retail omits both fields from .imp.
    pub music_poll_count: u8,
    pub music_muted: bool,
}

impl TurnState {
    /// The human player's great power.
    pub fn active_major_nation(&self) -> MajorNationId {
        MajorNationId::from_nation(self.active_nation)
            .expect("interactive screens require an active major nation")
    }

    /// The news phase saves after constructing the page and handling status awards.
    /// Optional newspaper views must never replace a player's last automatic save.
    pub fn newspaper_autosave_due(&self) -> bool {
        self.phase == PhaseCode::RETURN_TO_MAP
            && (self.turn_cooldown_defer_counter < 1 || self.economic_turn & 0xf == 10)
    }

    /// `ResetTurnFlowStateAndRandomSeed` schedules a binding vote on turn 400.
    pub(crate) const DEFAULT_COUNCILS: [u8; 12] = [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1];

    pub(crate) fn council_this_turn(&self) -> Option<CouncilKind> {
        if self.economic_turn % 40 != 0 {
            return None;
        }
        let decade = Decade::for_economic_turn(self.economic_turn)?;
        match self.phase_state_by_decade[decade as usize] {
            0 => None,
            2 => Some(CouncilKind::Final),
            _ => Some(CouncilKind::Regular),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub const fn new(
        scenario_map: Option<ScenarioMapId>,
        economic_turn: i32,
        diplomacy_year_term_raw: i16,
        selected_asset_set: i16,
        phase: PhaseCode,
        turn_flow_status_flags: u32,
        phase_state_by_decade: [u8; 12],
        difficulty: Difficulty,
        active_nation: NationId,
    ) -> Self {
        Self {
            scenario_map,
            economic_turn,
            diplomacy_year_term_raw,
            selected_asset_set,
            phase,
            turn_flow_status_flags,
            phase_state_by_decade,
            difficulty,
            active_nation,
            last_turn_alert_tick: 0,
            turn_cooldown_defer_counter: 0,
            music_poll_count: 0,
            music_muted: false,
        }
    }

    pub const fn phase(self) -> PhaseCode {
        self.phase
    }

    /// `abs(economicTurn) % 4`, the quarter index used to stagger AI diplomacy planning.
    pub(crate) const fn planning_quarter(self) -> u32 {
        self.economic_turn.unsigned_abs() % 4
    }

    /// `economicTurn / 4`, the year-quarter count diplomacy scoring reads.
    pub(crate) const fn year_quarters(self) -> i32 {
        self.economic_turn / 4
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ScenarioMapId(u16);
impl ScenarioMapId {
    pub const fn new(index: u16) -> Self {
        Self(index)
    }

    pub const fn index(self) -> u16 {
        self.0
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct PhaseCode(i32);
impl PhaseCode {
    pub const CAPITAL_SELECTION: Self = Self(2);
    pub const PRE_MAP: Self = Self(3);
    pub const HOME_PLACEMENT: Self = Self(4);
    pub const STRATEGIC_MAP: Self = Self(5);
    pub const DIPLOMACY: Self = Self(6);
    pub const TRADE: Self = Self(7);
    pub const CITY_AND_TRANSPORT: Self = Self(8);
    pub const CIVILIANS: Self = Self(9);
    pub const MILITARY: Self = Self(10);
    pub const GREAT_POWER_PRESSURE: Self = Self(0x0b);
    pub const DEAL_BOOK: Self = Self(0x0c);
    pub const DIPLOMACY_OFFER: Self = Self(0x0d);
    pub const QUARTER_GATE: Self = Self(0x0e);
    pub const NEWSPAPER: Self = Self(0x0f);
    pub const SEASON_ADVANCE: Self = Self(0x10);
    pub const TECHNOLOGY_ADVANCES: Self = Self(0x11);
    pub const RETURN_TO_MAP: Self = Self(0x12);
    pub const COMBAT_MOVES: Self = Self(0x14);
    pub const MILITARY_CLEANUP: Self = Self(0x15);
    pub const COUNCIL_VICTORY: Self = Self(0x16);
    pub const COUNCIL_DEFEAT: Self = Self(0x17);
    pub const ELIMINATION: Self = Self(0x19);
    pub const fn from_retail(value: i32) -> Self {
        Self(value)
    }
    pub const fn retail(self) -> i32 {
        self.0
    }
}

/// The preferences that affect how a turn runs. Retail reads them while it does.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TurnOptions {
    /// Warn before ending orders, and let the ministers comment on the news.
    pub alerts: bool,
    /// Stop at the land battles that involve a human player.
    pub tactical_battles: bool,
    /// Choosing a music track draws from the simulation's random stream.
    pub music: bool,
}

/// What the player can answer to a [`TurnStop`].
///
/// [`TurnStop::LandBattle`] and [`TurnStop::NavalBattle`] have no answer here.
/// They are played with the battle orders, and finishing one resumes the turn.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TurnAnswer {
    /// To [`TurnStop::PlayerOrders`], and again after [`TurnStop::TurnAlerts`].
    EndOrders,
    CapitalSite(crate::CapitalSite),
    TownName(String),
    /// To a [`TurnStop::DiplomacyOffer`] or [`TurnStop::DiplomacyWarJoin`].
    Diplomacy {
        accept: bool,
    },
    Trade {
        quantity: i16,
        stop_buying: bool,
    },
    AcknowledgeDebt,
    AcknowledgeTechnology,
    CloseDealBook,
    CloseNewspaper,
    CloseBattleReports,
    /// To a [`TurnStop::DecadeCinematic`], [`TurnStop::Victory`],
    /// [`TurnStop::PlayerEliminated`] or [`TurnStop::GreatPowerLoss`].
    CloseCinematic,
    /// To a [`TurnStop::CouncilOfGovernors`] in [`CouncilStage::VictoryDecision`].
    CouncilVictory(CouncilDecision),
    /// To a [`TurnStop::CouncilOfGovernors`] in any other stage.
    CloseCouncil,
    CloseGameScore,
    CloseHighScores,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the turn is not waiting for this answer")]
pub struct InvalidTurnAnswer;

/// External interaction required before the core turn driver can continue.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TurnStop {
    /// A new game waits for the player's capital.
    CapitalSite,
    PlayerOrders,
    TownNaming,
    DiplomacyOffer,
    DiplomacyWarJoin,
    TradeOffer,
    LandBattle,
    NavalBattle,
    DebtNotice,
    DealBook,
    TechnologyAdvance,
    Newspaper,
    TurnAlerts(Vec<crate::TurnAlert>),
    /// Turn-machine case `0x0b` after `SorryYouLose`. Distinct from elimination loss.
    GreatPowerLoss,
    /// Turn-machine case `0x0d` / `kTurnEventDiplomacyOffer` (0x0547) battle-report overview.
    PostCombatReports,
    /// Turn-machine case `0x0e` decade gate; movie is `"vote"` because `mode` is still `0x0e`.
    DecadeCinematic,
    /// Follow-up after the vote/win/lose movies (`kTurnEventCouncilOfGovernors` 0x07e0).
    CouncilOfGovernors,
    /// The player lost their last province, became a protectorate, or lost the council vote.
    PlayerEliminated,
    /// The player is the last great power or has won the council vote.
    Victory,
    /// `kTurnEventGameScore` (0x05eb), after elimination or council victory.
    GameScore,
    /// Game Score `done` → `kTurnEventHighScores` (0x05e0).
    HighScores,
    /// After a lose movie, retail reinitializes to the main menu.
    SessionEnded,
}

/// A new town that waits for the player to name it.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TownNaming {
    pub nation: MajorNationId,
    pub tile: crate::TileId,
    /// One of eight STR# 7250 entries.
    pub suggestion: u8,
}

/// Authoritative runtime resume state for an interruptible phase.
///
/// Included in semantic `GameSnapshot` serialization. The `.imp` writer omits it
/// because retail cannot save at these transient boundaries.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Resource, Serialize)]
pub enum TurnContinuation {
    #[default]
    None,
    TownNaming(TownNaming),
    DiplomacyOffer {
        nation: MajorNationId,
        index: usize,
    },
    DiplomacyWarJoin(DiplomacyWarJoinPrompt),
    Trade(crate::TradeSession),
    LandBattle(crate::CombatMovesContinuation),
    NavalBattle(crate::NavyOrdersContinuation),
    DebtNotices(VecDeque<DebtNotice>),
    DealBook,
    TechnologyReport(Technology),
    /// The minister messages are chosen once, when the edition appears.
    Newspaper {
        advice: Vec<TurnAdvice>,
    },
    GreatPowerLoss,
    PostCombatReports,
    DecadeCinematic,
    CouncilOfGovernors(CouncilStage),
    PlayerEliminated,
    Victory,
    GameScore,
    HighScores,
    SessionEnded,
}

impl TurnContinuation {
    /// The saved phase identifies where execution resumes. Only the continuation
    /// identifies a dialog still awaiting input.
    fn stop(&self) -> Option<TurnStop> {
        match self {
            Self::None => None,
            Self::TownNaming(_) => Some(TurnStop::TownNaming),
            Self::DiplomacyOffer { .. } => Some(TurnStop::DiplomacyOffer),
            Self::DiplomacyWarJoin(_) => Some(TurnStop::DiplomacyWarJoin),
            Self::Trade(_) => Some(TurnStop::TradeOffer),
            Self::LandBattle(_) => Some(TurnStop::LandBattle),
            Self::NavalBattle(_) => Some(TurnStop::NavalBattle),
            Self::DebtNotices(_) => Some(TurnStop::DebtNotice),
            Self::TechnologyReport(_) => Some(TurnStop::TechnologyAdvance),
            Self::GreatPowerLoss => Some(TurnStop::GreatPowerLoss),
            Self::PostCombatReports => Some(TurnStop::PostCombatReports),
            Self::DecadeCinematic => Some(TurnStop::DecadeCinematic),
            Self::CouncilOfGovernors(_) => Some(TurnStop::CouncilOfGovernors),
            Self::PlayerEliminated => Some(TurnStop::PlayerEliminated),
            Self::Victory => Some(TurnStop::Victory),
            Self::GameScore => Some(TurnStop::GameScore),
            Self::HighScores => Some(TurnStop::HighScores),
            Self::SessionEnded => Some(TurnStop::SessionEnded),
            Self::DealBook => Some(TurnStop::DealBook),
            Self::Newspaper { .. } => Some(TurnStop::Newspaper),
        }
    }
}

impl TurnState {
    /// Mirrors `TSimMgr::AdvanceSeason`.
    pub fn advance_season(&mut self) {
        self.economic_turn += 1;
    }

    /// Mirrors `TSimMgr::InLinearPhase` exactly, including unknown phase codes.
    pub const fn in_linear_phase(self) -> bool {
        self.phase.retail() <= crate::PhaseCode::PRE_MAP.retail()
            || self.phase.retail() >= crate::PhaseCode::DIPLOMACY.retail()
    }
}

fn select_turn_music_track(turn: &TurnState, rng: &mut RngState) {
    if !turn.music_muted && turn.turn_cooldown_defer_counter < 1 {
        rng.next_crt_rand();
    }
}

/// TSoundPlayer::SetActiveAudioCueAndResetQueue (0x593a10). During
/// uninterrupted turn resolution the previous track is still fading.
/// Every fifth request polls the CD and, with no disc playing, selects
/// from the old playlist before replacing it, even for a single track.
pub(crate) fn request_diplomacy_music(turn: &mut TurnState, rng: &mut RngState) {
    turn.music_poll_count += 1;
    if turn.music_poll_count > 4 {
        turn.music_poll_count = 0;
        select_turn_music_track(turn, rng);
    }
}

/// Retail `TSimMgr::ReadFrom` discards the serialized turn phase, enters phase 4,
/// and immediately advances to the strategic map.
pub fn resume_retail_save_on_strategic_map(turn: &mut TurnState) {
    turn.phase = PhaseCode::STRATEGIC_MAP;
}

/// Start a new game. It stops for the player to place their capital, or
/// runs the opening turn around the one that setup placed.
pub fn begin_campaign(options: TurnOptions, world: &mut World) -> TurnStop {
    if world.access(|turn: Res<TurnState>| {
        turn.scenario_map.is_none() && crate::requires_capital_site_selection(turn.difficulty)
    }) {
        return TurnStop::CapitalSite;
    }
    let player = MajorNationId::from_nation(world.resource::<TurnState>().active_nation)
        .expect("a new game starts with the human major nation");
    keep_home_city(player, world);
    advance_turn(options, world)
}

/// Give the player's answer to the current stop and run the turn until the
/// next one. An answer to anything else changes nothing.
pub fn answer(
    answer: TurnAnswer,
    options: TurnOptions,
    world: &mut World,
) -> Result<TurnStop, InvalidTurnAnswer> {
    use TurnAnswer as Answer;
    use TurnContinuation as Pending;
    let phase = world.resource::<TurnState>().phase();
    match (answer, world.resource::<TurnContinuation>()) {
        (Answer::EndOrders, Pending::None) if phase == PhaseCode::STRATEGIC_MAP => {
            let alerts = show_turn_alerts(options.alerts, world);
            if !alerts.is_empty() {
                return Ok(TurnStop::TurnAlerts(alerts));
            }
            world.resource_mut::<TurnState>().phase = PhaseCode::DIPLOMACY;
        }
        (Answer::CapitalSite(site), Pending::None)
            if phase == PhaseCode::CAPITAL_SELECTION
                && site.nation().nation() == world.resource::<TurnState>().active_nation =>
        {
            place_capital(site, world);
        }
        (Answer::TownName(name), &Pending::TownNaming(naming)) => {
            world.access(
                |nations: Res<NationEntities>,
                 towns: Query<&Towns>,
                 town_tiles: Query<&TownTile>,
                 mut town_states: Query<&mut TownState>,
                 mut continuation: ResMut<TurnContinuation>| {
                    name_town(
                        naming,
                        name,
                        &nations,
                        &towns,
                        &town_tiles,
                        &mut town_states,
                    );
                    *continuation = Pending::None;
                },
            );
        }
        (
            Answer::Diplomacy { accept },
            Pending::DiplomacyOffer { .. } | Pending::DiplomacyWarJoin(_),
        ) => resolve_diplomacy_prompt(accept, world),
        (
            Answer::Trade {
                quantity,
                stop_buying,
            },
            Pending::Trade(_),
        ) => {
            world.access(
                |mut rng: ResMut<RngState>,
                 mut market: ResMut<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 nations: Res<NationEntities>,
                 mut treasuries: Query<&mut Treasury>,
                 mut aid: Query<&mut AidAllocation>,
                 mut budgets: Query<&mut BudgetPool>,
                 (statuses, eligible, ministers, mut foreign_trade): (
                    Query<&CountryStatus>,
                    Query<&DiplomacyEligible>,
                    Query<&Ministers>,
                    Query<&mut ForeignTradeState>,
                ),
                 (mut capacities, mut ledgers, mut deal_books, mut autos): (
                    Query<&mut NationCapacities>,
                    Query<&mut TradeLedger>,
                    Query<&mut DealBook>,
                    Query<&mut AutoGreatPowerState>,
                ),
                 (mut minor_trade, mut stockpiles): (
                    Query<&mut MinorTradeState>,
                    Query<&mut Stockpile>,
                ),
                 mut continuation: ResMut<TurnContinuation>| {
                    reply_to_trade_offer(
                        quantity,
                        stop_buying,
                        &mut rng,
                        &mut market,
                        &technology,
                        &mut diplomacy,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &ministers,
                        &mut foreign_trade,
                        &mut capacities,
                        &mut ledgers,
                        &mut deal_books,
                        &mut aid,
                        &mut budgets,
                        &mut autos,
                        &mut minor_trade,
                        &mut stockpiles,
                        &mut continuation,
                    )
                },
            );
        }
        // The interrupted case has already applied the sales and interest.
        // Dismiss one report at a time before resuming the saved phase or
        // the loss movie.
        (Answer::AcknowledgeDebt, Pending::DebtNotices(_)) => {
            world.access(|mut continuation: ResMut<TurnContinuation>| {
                let Pending::DebtNotices(notices) = &mut *continuation else {
                    unreachable!("matched above");
                };
                if notices.pop_front() == Some(DebtNotice::Bankruptcy) {
                    *continuation = Pending::GreatPowerLoss;
                } else if notices.is_empty() {
                    *continuation = Pending::None;
                }
            })
        }
        (Answer::AcknowledgeTechnology, Pending::TechnologyReport(_)) => {
            queue_next_technology_report(world);
        }
        // The battle reports stay until the next military phase's `CleanUpStacks`.
        (Answer::CloseDealBook, Pending::DealBook)
        | (Answer::CloseBattleReports, Pending::PostCombatReports) => {
            *world.resource_mut::<TurnContinuation>() = Pending::None;
        }
        (Answer::CloseNewspaper, Pending::Newspaper { .. }) => {
            *world.resource_mut::<TurnContinuation>() = Pending::None;
            world
                .run_system_cached(return_to_map)
                .expect("the world runs a game");
            world.access(
                |mut turn: ResMut<TurnState>,
                 mut rng: ResMut<RngState>,
                 mut civilians: CivilianPlaces,
                 work: CurrentWork| {
                    if let Some(unit) =
                        first_idle_civilian(turn.active_nation, &civilians.as_readonly(), &work)
                    {
                        activate_civilian_selection(unit, &mut civilians);
                    }
                    // Retail's map-entry music selection consumes the process-global
                    // CRT stream when music is enabled.
                    turn.music_muted = !options.music;
                    select_turn_music_track(&turn, &mut rng);
                },
            );
        }
        (
            Answer::CloseCinematic,
            Pending::DecadeCinematic
            | Pending::Victory
            | Pending::PlayerEliminated
            | Pending::GreatPowerLoss,
        ) => world.access(
            |turn: Res<TurnState>,
             diplomacy: Res<DiplomacyState>,
             mut continuation: ResMut<TurnContinuation>| {
                close_opening_cinematic(&turn, &diplomacy, &mut continuation)
            },
        ),
        (
            Answer::CouncilVictory(decision),
            Pending::CouncilOfGovernors(CouncilStage::VictoryDecision),
        ) => world.access(
            |mut turn: ResMut<TurnState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut continuation: ResMut<TurnContinuation>| {
                decide_council_victory(decision, &mut turn, &mut diplomacy, &mut continuation)
            },
        ),
        // `TCouncilView::StartVoting` replaces End with Score or Restart after
        // the result movie. Only the original vote advances the turn machine.
        (Answer::CloseCouncil, &Pending::CouncilOfGovernors(stage)) => {
            *world.resource_mut::<TurnContinuation>() = match stage {
                CouncilStage::Vote | CouncilStage::Decided => Pending::None,
                CouncilStage::Victory => Pending::GameScore,
                CouncilStage::Defeat => Pending::SessionEnded,
                CouncilStage::VictoryDecision => return Err(InvalidTurnAnswer),
            };
        }
        // Game Score `done` posts `kTurnEventHighScores` after reinitialize.
        (Answer::CloseGameScore, Pending::GameScore) => {
            *world.resource_mut::<TurnContinuation>() = Pending::HighScores;
        }
        // Retail reinitializes to the main menu.
        (Answer::CloseHighScores, Pending::HighScores) => {
            *world.resource_mut::<TurnContinuation>() = Pending::SessionEnded;
        }
        _ => return Err(InvalidTurnAnswer),
    }
    Ok(advance_turn(options, world))
}

/// Movie clip for `kTurnEventOpeningCinematic`. Switches on the entered mode, not
/// the already-updated `turnStateCode` (`HandleTurnEventDialogFactorySlotF4`).
pub fn opening_cinematic_movie(continuation: &TurnContinuation) -> CinematicKind {
    match *continuation {
        TurnContinuation::DecadeCinematic => CinematicKind::Vote,
        TurnContinuation::Victory => CinematicKind::Win,
        TurnContinuation::PlayerEliminated | TurnContinuation::GreatPowerLoss => {
            CinematicKind::Lose
        }
        _ => CinematicKind::Lose,
    }
}

/// After the opening cinematic: vote/win/lose from 0x0e/0x16/0x17 go to council;
/// elimination win goes to Game Score; elimination/pressure loss ends the session.
fn close_opening_cinematic(
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    continuation: &mut TurnContinuation,
) {
    *continuation = match continuation {
        TurnContinuation::DecadeCinematic => {
            let stage = if turn.phase() == PhaseCode::COUNCIL_VICTORY
                && turn.council_this_turn() == Some(CouncilKind::Regular)
            {
                CouncilStage::VictoryDecision
            } else if diplomacy.last_processed_nation.is_some() {
                CouncilStage::Decided
            } else {
                CouncilStage::Vote
            };
            TurnContinuation::CouncilOfGovernors(stage)
        }
        TurnContinuation::Victory if turn.phase() == PhaseCode::COUNCIL_VICTORY => {
            TurnContinuation::CouncilOfGovernors(CouncilStage::Victory)
        }
        TurnContinuation::Victory => TurnContinuation::GameScore,
        TurnContinuation::PlayerEliminated if turn.phase() == PhaseCode::COUNCIL_DEFEAT => {
            TurnContinuation::CouncilOfGovernors(CouncilStage::Defeat)
        }
        TurnContinuation::PlayerEliminated | TurnContinuation::GreatPowerLoss => {
            TurnContinuation::SessionEnded
        }
        other => {
            panic!("opening cinematic resume requires a cinematic continuation, got {other:?}")
        }
    };
}

pub fn council_stage(continuation: &TurnContinuation) -> Option<CouncilStage> {
    match *continuation {
        TurnContinuation::CouncilOfGovernors(stage) => Some(stage),
        _ => None,
    }
}

/// `TCouncilView::NextTick` lets the player decline a non-final victory.
/// Declining keeps the vote statistics visible until the council closes.
fn decide_council_victory(
    decision: CouncilDecision,
    turn: &mut TurnState,
    diplomacy: &mut DiplomacyState,
    continuation: &mut TurnContinuation,
) {
    *continuation = match decision {
        CouncilDecision::AcceptVictory => TurnContinuation::None,
        CouncilDecision::ContinuePlaying => {
            diplomacy.last_processed_nation = None;
            turn.phase = PhaseCode::SEASON_ADVANCE;
            TurnContinuation::CouncilOfGovernors(CouncilStage::Vote)
        }
    };
}

pub fn current_town_naming(continuation: &TurnContinuation) -> Option<TownNaming> {
    match *continuation {
        TurnContinuation::TownNaming(naming) => Some(naming),
        _ => None,
    }
}

pub fn current_debt_notice(continuation: &TurnContinuation) -> Option<&DebtNotice> {
    let TurnContinuation::DebtNotices(notices) = continuation else {
        return None;
    };
    notices.front()
}

pub fn current_technology_report(continuation: &TurnContinuation) -> Option<Technology> {
    match *continuation {
        TurnContinuation::TechnologyReport(tech_id) => Some(tech_id),
        _ => None,
    }
}

/// Writes the pages about the last turn and the prompts that go with them.
fn print_newspaper(world: &mut World) {
    world.access(
        |mut turn: ResMut<TurnState>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         eligible: Query<&DiplomacyEligible>,
         mut pending_actions: Query<&mut PendingActions>,
         mut stockpiles: Query<&mut Stockpile>,
         mut news: ResMut<NewsState>,
         mut pending: ResMut<PendingWorkState>,
         battle_reports: Res<BattleReports>,
         data: Res<GameData>| {
            construct_newspaper_pages(
                &turn,
                &mut rng,
                &nations,
                &eligible,
                &mut news,
                &mut pending,
                &battle_reports,
                &data,
            );
            dispatch_pending_status_prompts(
                &mut turn,
                &technology,
                &nations,
                &pending_actions.as_readonly(),
                &mut stockpiles,
                &mut news,
            );
            mark_all_pending_status_flags_handled(
                &technology,
                &nations,
                &statuses,
                &mut pending_actions,
            );
        },
    );
}

/// Run until the next player decision. Polling while a dialog is open
/// returns the same stop without consuming RNG or advancing the phase.
///
/// Land battles that the player does not watch are fought on the way.
pub fn advance_turn(options: TurnOptions, world: &mut World) -> TurnStop {
    world.resource_mut::<TurnState>().music_muted = !options.music;
    loop {
        if world.access(
            |nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             continuation_state: Res<TurnContinuation>| {
                next_land_battle_is_unwatched(
                    options.tactical_battles,
                    &nations,
                    &eligible,
                    &continuation_state,
                )
            },
        ) {
            fight_land_battle(world);
            continue;
        }
        if let Some(stop) = world.resource::<TurnContinuation>().stop() {
            return stop;
        }
        if let Some(naming) = world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             mut rng: ResMut<RngState>,
             nations: Res<NationEntities>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>| {
                begin_town_naming(
                    &map,
                    &provinces,
                    &development,
                    &mut rng,
                    &nations,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                )
            },
        ) {
            *world.resource_mut::<TurnContinuation>() = TurnContinuation::TownNaming(naming);
            continue;
        }
        match world.resource::<TurnState>().phase() {
            PhaseCode::STRATEGIC_MAP => return TurnStop::PlayerOrders,
            PhaseCode::CAPITAL_SELECTION => {
                for nation in MajorNationId::all() {
                    finalize_home_city_setup(nation, world);
                }
                if world.resource::<TurnState>().scenario_map.is_none() {
                    world.access(name_capitals);
                }
                world.access(
                    |mut turn: ResMut<TurnState>,
                     mut rng: ResMut<RngState>,
                     market: Res<TradeMarketState>,
                     technology: Res<TechnologyState>,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     (treasuries, ministers, mut foreign_trade, mut capacities): (
                        Query<&Treasury>,
                        Query<&Ministers>,
                        Query<&mut ForeignTradeState>,
                        Query<&mut NationCapacities>,
                    ),
                     (mut ledgers, mut aid, mut budgets, mut pending_ships): (
                        Query<&mut TradeLedger>,
                        Query<&mut AidAllocation>,
                        Query<&mut BudgetPool>,
                        Query<&mut PendingShip>,
                    ),
                     (autos, stockpiles, output_counts): (
                        Query<&AutoGreatPowerState>,
                        Query<&Stockpile>,
                        Query<&OutputCounts>,
                    )| {
                        if let Some(active) = MajorNationId::from_nation(turn.active_nation) {
                            reset_capital_trade_ledger(
                                active,
                                &nations,
                                &mut capacities,
                                &mut ledgers,
                                &mut aid,
                                &mut budgets,
                                &autos,
                                &stockpiles,
                                &output_counts,
                            );
                            prepare_capital_trade_bids(
                                active,
                                &turn,
                                &mut rng,
                                &market,
                                &technology,
                                &diplomacy,
                                &nations,
                                &treasuries,
                                &ministers,
                                &mut foreign_trade,
                                &capacities.as_readonly(),
                                &mut ledgers,
                                &mut pending_ships,
                                &autos,
                                &stockpiles,
                            );
                        }
                        turn.phase = PhaseCode::SEASON_ADVANCE;
                    },
                );
            }
            PhaseCode::DIPLOMACY => {
                world.resource_mut::<TurnState>().phase = PhaseCode::TRADE;
                do_diplomacy(world);
            }
            PhaseCode::TRADE => {
                world.resource_mut::<TurnState>().phase = PhaseCode::CIVILIANS;
                begin_trade_phase(world);
            }
            PhaseCode::CIVILIANS => {
                world.resource_mut::<TurnState>().phase = PhaseCode::MILITARY;
                do_civilians(world);
            }
            PhaseCode::MILITARY => {
                world.resource_mut::<TurnState>().phase = PhaseCode::COMBAT_MOVES;
                if let Some(continuation) = do_military(world) {
                    *world.resource_mut::<TurnContinuation>() =
                        TurnContinuation::NavalBattle(continuation);
                }
            }
            PhaseCode::COMBAT_MOVES => {
                world.resource_mut::<TurnState>().phase = PhaseCode::MILITARY_CLEANUP;
                if let Some(continuation) = do_combat_moves(world) {
                    enter_land_battle(continuation, &mut world.resource_mut::<TurnContinuation>());
                }
            }
            PhaseCode::MILITARY_CLEANUP => {
                world.resource_mut::<TurnState>().phase = PhaseCode::DIPLOMACY_OFFER;
                do_military_cleanup(world);
            }
            PhaseCode::CITY_AND_TRANSPORT => apply_city_and_transport_case(world),
            PhaseCode::GREAT_POWER_PRESSURE => {
                world.resource_mut::<TurnState>().phase = PhaseCode::DEAL_BOOK;
                let notices = world.access(
                    |turn: Res<TurnState>,
                     market: Res<TradeMarketState>,
                     nations: Res<NationEntities>,
                     mut treasuries: Query<&mut Treasury>,
                     needs: Query<&TransportNeeds>,
                     aid: Query<&AidAllocation>,
                     mut credits: Query<&mut Credit>,
                     budgets: Query<&BudgetPool>,
                     autos: Query<&AutoGreatPowerState>,
                     mut stockpiles: Query<&mut Stockpile>| {
                        do_great_power_pressure_phase(
                            &turn,
                            &market,
                            &nations,
                            &mut treasuries,
                            &needs,
                            &aid,
                            &mut credits,
                            &budgets,
                            &autos,
                            &mut stockpiles,
                        )
                    },
                );
                if !notices.is_empty() {
                    *world.resource_mut::<TurnContinuation>() =
                        TurnContinuation::DebtNotices(notices);
                }
            }
            PhaseCode::DEAL_BOOK => {
                world.resource_mut::<TurnState>().phase = PhaseCode::QUARTER_GATE;
                world.access(
                    |mut turn: ResMut<TurnState>,
                     mut rng: ResMut<RngState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     mut continuation_state: ResMut<TurnContinuation>| {
                        if event_eligible(turn.active_nation, &nations, &statuses) {
                            request_diplomacy_music(&mut turn, &mut rng);
                            *continuation_state = TurnContinuation::DealBook;
                        }
                    },
                )
            }
            PhaseCode::DIPLOMACY_OFFER => {
                world.resource_mut::<TurnState>().phase = PhaseCode::ELIMINATION;
                world.access(
                    |turn: Res<TurnState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     battle_reports: Res<BattleReports>,
                     mut continuation_state: ResMut<TurnContinuation>| {
                        if diplomacy_offer_gate(&turn, &nations, &statuses, &battle_reports) {
                            *continuation_state = TurnContinuation::PostCombatReports;
                        }
                    },
                )
            }
            PhaseCode::ELIMINATION => match do_elimination_phase(world) {
                EliminationOutcome::Continue => {}
                EliminationOutcome::PlayerEliminated => {
                    *world.resource_mut::<TurnContinuation>() = TurnContinuation::PlayerEliminated;
                }
                EliminationOutcome::Victory => {
                    *world.resource_mut::<TurnContinuation>() = TurnContinuation::Victory;
                }
            },
            PhaseCode::QUARTER_GATE => world.access(
                |mut turn: ResMut<TurnState>,
                 diplomacy: Res<DiplomacyState>,
                 mut continuation_state: ResMut<TurnContinuation>| {
                    if quarter_gate(&mut turn, &diplomacy) == QuarterGateResult::DecadeCinematic {
                        *continuation_state = TurnContinuation::DecadeCinematic;
                    }
                },
            ),
            PhaseCode::COUNCIL_VICTORY => {
                // Case `0x16`: scores then `"win"` movie; follow-up is council.
                *world.resource_mut::<TurnContinuation>() = TurnContinuation::Victory;
            }
            PhaseCode::COUNCIL_DEFEAT => {
                // Case `0x17`: `"lose"` movie; follow-up is council.
                *world.resource_mut::<TurnContinuation>() = TurnContinuation::PlayerEliminated;
            }
            PhaseCode::SEASON_ADVANCE => {
                advance_season_phase(&mut world.resource_mut::<TurnState>());
            }
            PhaseCode::TECHNOLOGY_ADVANCES => {
                world.resource_mut::<TurnState>().phase = PhaseCode::NEWSPAPER;
                apply_technology_advances_phase(world);
                queue_next_technology_report(world);
            }
            PhaseCode::NEWSPAPER => {
                world.resource_mut::<TurnState>().phase = PhaseCode::RETURN_TO_MAP;
                print_newspaper(world);
                let advice = world.access(
                    |turn: Res<TurnState>,
                     map: Res<MapMgr>,
                     (provinces, owners): (Res<ProvinceEntities>, ProvinceOwners),
                     ocean: Res<Ocean>,
                     mut rng: ResMut<RngState>,
                     technology: Res<TechnologyState>,
                     diplomacy: Res<DiplomacyState>,
                     nations: Res<NationEntities>,
                     statuses: Query<&CountryStatus>,
                     trade_policies: Query<&TradePolicies>,
                     (towns, town_tiles, town_states): (
                        Query<&Towns>,
                        Query<&TownTile>,
                        Query<&TownState>,
                    ),
                     conditions: Query<&CityCondition>,
                     navy: FightingShips,
                     pending: Res<PendingWorkState>| {
                        choose_newspaper_advice(
                            options.alerts,
                            &turn,
                            &map,
                            &provinces,
                            &owners,
                            &ocean,
                            &mut rng,
                            &technology,
                            &diplomacy,
                            &nations,
                            &statuses,
                            &trade_policies,
                            &towns,
                            &town_tiles,
                            &town_states,
                            &conditions,
                            &navy,
                            &pending,
                        )
                    },
                );
                *world.resource_mut::<TurnContinuation>() = TurnContinuation::Newspaper { advice };
            }
            PhaseCode::RETURN_TO_MAP => {
                world
                    .run_system_cached(return_to_map)
                    .expect("the world runs a game");
            }
            phase => panic!("unsupported internal turn phase {phase:?}"),
        }
    }
}

fn queue_next_technology_report(world: &mut World) {
    *world.resource_mut::<TurnContinuation>() = consume_interactive_technology_unlock(world)
        .map(TurnContinuation::TechnologyReport)
        .unwrap_or_default();
}

/// Retail case 8 body: write the resume phase, then `DoCityAndTransport`.
pub fn apply_city_and_transport_case(world: &mut World) {
    world.resource_mut::<TurnState>().phase = PhaseCode::GREAT_POWER_PRESSURE;
    let notices = do_city_and_transport(world);
    if !notices.is_empty() {
        *world.resource_mut::<TurnContinuation>() = TurnContinuation::DebtNotices(notices);
    }
}

/// Mirrors `TSimMgr::ResetTurnFlags`: only diplomacy-eligible live major nations
/// have their completion flag cleared.
pub fn reset_turn_flags(
    nations: &NationEntities,
    eligible: &Query<&DiplomacyEligible>,
    progress: &mut Query<&mut CampaignProgress>,
) {
    for nation in MajorNationId::all() {
        if !nations.contains(nation) {
            continue;
        }

        reset_finished_flag(
            nations.read(nation, eligible).0,
            &mut nations.write(nation, progress).turn_finished,
        );
    }
}

fn reset_finished_flag(eligible: bool, finished: &mut bool) {
    if eligible {
        *finished = false;
    }
}

#[cfg(test)]
mod tests {
    use crate::battle_report::{ReportedUnits, append_land_battle_report, battle_reports_pending};
    use crate::combat_moves::pending_land_battle;
    use crate::diplomacy_phase::diplomacy_phase_result;
    use crate::nations::NationAccess;
    use crate::test_support::{OPTIONS, WITH_ALERTS, WITHOUT_MUSIC, game_state};
    use crate::trade_phase::{begin_trade_phase, pending_trade_offer, pending_trade_offer_cursor};
    use crate::turn_flow::{
        advance_turn, answer, council_stage, current_debt_notice, opening_cinematic_movie,
        request_diplomacy_music,
    };
    use crate::{
        AidAllocation, AutoGreatPowerState, BattleReports, BudgetPool, CampaignProgress,
        CinematicKind, CouncilDecision, CouncilStage, CountryStatus, Credit, DealBook, DebtNotice,
        DiplomacyEligible, DiplomacyPhaseResult, DiplomacyPolicy, DiplomacyState,
        DiplomaticRelationship, ForeignTradeState, GameSnapshot, InvalidTurnAnswer,
        LandBattleOutcome, MajorNationId, Ministers, MinorTradeState, NationCapacities,
        NationEntities, NationId, NewsState, PendingActions, PendingWorkState, PhaseCode,
        ProvinceId, ResourceKind, RngState, ShipType, Stockpile, TechnologyState, TileId,
        TileOwnerTag, TradeCommodity, TradeLedger, TradeMarketState, TradeProgress, Treasury,
        TurnAnswer, TurnContinuation, TurnState, TurnStop, WorldAccess,
    };
    use bevy_ecs::prelude::ResMut;
    use bevy_ecs::prelude::*;

    fn reply_to_trade_offer(amount: i16, stop_buying: bool, world: &mut World) -> TradeProgress {
        world.access(
            |mut rng: ResMut<RngState>,
             mut market: ResMut<TradeMarketState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             nations: Res<NationEntities>,
             (statuses, mut treasuries, eligible, ministers): (
                Query<&CountryStatus>,
                Query<&mut Treasury>,
                Query<&DiplomacyEligible>,
                Query<&Ministers>,
            ),
             (mut foreign_trade, mut capacities, mut ledgers, mut deal_books): (
                Query<&mut ForeignTradeState>,
                Query<&mut NationCapacities>,
                Query<&mut TradeLedger>,
                Query<&mut DealBook>,
            ),
             (mut aid, mut budgets, mut autos, mut minor_trade): (
                Query<&mut AidAllocation>,
                Query<&mut BudgetPool>,
                Query<&mut AutoGreatPowerState>,
                Query<&mut MinorTradeState>,
            ),
             mut stockpiles: Query<&mut Stockpile>,
             mut continuation: ResMut<TurnContinuation>| {
                crate::trade_phase::reply_to_trade_offer(
                    amount,
                    stop_buying,
                    &mut rng,
                    &mut market,
                    &technology,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &ministers,
                    &mut foreign_trade,
                    &mut capacities,
                    &mut ledgers,
                    &mut deal_books,
                    &mut aid,
                    &mut budgets,
                    &mut autos,
                    &mut minor_trade,
                    &mut stockpiles,
                    &mut continuation,
                )
            },
        )
    }

    fn reset_turn_flags(world: &mut World) {
        world.access(
            |nations: Res<NationEntities>,
             eligible: Query<&DiplomacyEligible>,
             mut progress: Query<&mut CampaignProgress>| {
                crate::turn_flow::reset_turn_flags(&nations, &eligible, &mut progress)
            },
        )
    }

    fn seed_town_tiles(state: &mut crate::GameSnapshot) {
        for major_id in MajorNationId::all() {
            let tile = TileId::new(u16::from(major_id.get()) + 1);
            let nation = major_id.nation();
            let major = &mut state.nations.majors[&major_id];
            let old_tile = major
                .towns
                .keys()
                .next()
                .copied()
                .expect("test major has its FrogCity marker");
            let (_, town) = major
                .towns
                .shift_remove_entry(&old_tile)
                .expect("test major has its FrogCity marker");
            major.towns.insert(tile, town);
            major.common.home_tile.0 = Some(tile);
            state
                .nations
                .common_mut(nation)
                .unwrap()
                .owned_regions
                .0
                .push(crate::ProvinceId::new(u16::from(major_id.get())));
            state.map.provinces[crate::ProvinceId::new(u16::from(major_id.get()))].region_class =
                Some(0);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        }
    }

    fn pose_alliance_offer(state: &mut crate::GameSnapshot) {
        state.nations.majors[&MajorNationId::new(1)].auto = Some(AutoGreatPowerState::default());
        state.nations.majors[&MajorNationId::new(1)]
            .economy
            .foreign_policies
            .diplomacy_policy_by_nation[NationId::new(0)] = Some(DiplomacyPolicy::Alliance);
    }

    #[test]
    fn reset_turn_flags_follows_diplomacy_eligibility_not_controller() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        {
            let economy = &mut state.nations.majors[&nation].economy;
            economy.diplomacy_eligible.0 = false;
            economy.progress.turn_finished = true;
        }
        let world = &mut state.start();
        reset_turn_flags(world);
        assert!(
            world.nation::<CampaignProgress>(nation).turn_finished,
            "ineligible nations keep their finished flag"
        );

        world.nation_mut::<DiplomacyEligible>(nation).0 = true;
        reset_turn_flags(world);
        assert!(!world.nation::<CampaignProgress>(nation).turn_finished);
    }

    #[test]
    fn city_and_transport_stops_at_deal_book_when_pressure_does_not_alert() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::QUARTER_GATE
        );
    }

    #[test]
    fn deal_book_polls_music_once_per_opening_and_draws_every_fifth_request() {
        let state = game_state();
        let mut expected = state.rng;
        let world = &mut state.start();
        for request in 1..=10 {
            world.resource_mut::<TurnState>().phase = PhaseCode::DEAL_BOOK;
            *world.resource_mut::<TurnContinuation>() = TurnContinuation::None;
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::DealBook);
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::DealBook);
            if request % 5 == 0 {
                expected.next_crt_rand();
            }
            assert_eq!(
                world.resource::<RngState>().crt_rand,
                expected.crt_rand,
                "request {request}"
            );
        }
    }

    #[test]
    fn blocked_track_selection_still_resets_the_playlist_poll_counter() {
        for (enabled, cooldown) in [(false, 0), (true, 1)] {
            let mut state = game_state();
            let mut expected = state.rng;
            state.turn.music_muted = !enabled;
            state.turn.turn_cooldown_defer_counter = cooldown;
            for _ in 0..5 {
                request_diplomacy_music(&mut state.turn, &mut state.rng);
            }
            state.turn.music_muted = false;
            state.turn.turn_cooldown_defer_counter = 0;
            for _ in 0..4 {
                request_diplomacy_music(&mut state.turn, &mut state.rng);
            }
            assert_eq!(state.rng.crt_rand, expected.crt_rand);
            request_diplomacy_music(&mut state.turn, &mut state.rng);
            expected.next_crt_rand();
            assert_eq!(state.rng.crt_rand, expected.crt_rand);
        }
    }

    #[test]
    fn forced_sale_pauses_twice_without_reapplying_the_pressure_phase() {
        let mut state = game_state();
        let player = MajorNationId::new(0);
        state.turn.phase = PhaseCode::GREAT_POWER_PRESSURE;
        let major = state.nations.major_mut(player);
        major.common.treasury.0 = -100;
        major.economy.credit.pressure_counter = 4;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(world.resource::<TurnState>().phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::ForcedSale)
        );
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::Sale {
                proceeds: 100,
                sold: vec![(ResourceKind::Hardware, 4)],
            })
        );
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DealBook
        );
        assert_eq!(current_debt_notice(world.resource()), None);
        assert_eq!(world.nation::<Treasury>(player).0, 0);
        assert_eq!(world.nation::<Credit>(player).pressure_counter, 5);
    }

    #[test]
    fn an_answer_to_another_stop_changes_nothing() {
        let mut state = game_state();
        state.turn.phase = PhaseCode::STRATEGIC_MAP;
        let world = &mut state.start();
        for answer in [
            TurnAnswer::Diplomacy { accept: true },
            TurnAnswer::Trade {
                quantity: 1,
                stop_buying: false,
            },
            TurnAnswer::CloseNewspaper,
            TurnAnswer::CloseCouncil,
        ] {
            let before = GameSnapshot::capture(world);
            assert_eq!(
                crate::turn_flow::answer(answer, WITHOUT_MUSIC, world),
                Err(InvalidTurnAnswer)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }

        // The council first needs a decision about the victory.
        *world.resource_mut::<TurnContinuation>() =
            TurnContinuation::CouncilOfGovernors(CouncilStage::VictoryDecision);
        let before = GameSnapshot::capture(world);
        for answer in [TurnAnswer::CloseCouncil, TurnAnswer::EndOrders] {
            assert_eq!(
                crate::turn_flow::answer(answer, OPTIONS, world),
                Err(InvalidTurnAnswer)
            );
            assert_eq!(GameSnapshot::capture(world), before);
        }
    }

    #[test]
    fn city_liquidation_precedes_bankruptcy_and_loss_movie() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let player = MajorNationId::new(0);
        state.turn.phase = PhaseCode::CITY_AND_TRANSPORT;
        let major = state.nations.major_mut(player);
        major.common.treasury.0 = -100_000;
        major.economy.credit.pressure_counter = 5;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DebtNotice);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::GREAT_POWER_PRESSURE
        );
        assert!(matches!(
            current_debt_notice(world.resource()),
            Some(DebtNotice::Sale { .. })
        ));
        let treasury = world.nation::<Treasury>(player).0;
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(
            current_debt_notice(world.resource()),
            Some(&DebtNotice::Bankruptcy)
        );
        assert_eq!(world.resource::<TurnState>().phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(world.nation::<Treasury>(player).0, treasury);
        assert_eq!(
            answer(TurnAnswer::AcknowledgeDebt, OPTIONS, world).unwrap(),
            TurnStop::GreatPowerLoss
        );
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Lose
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::SessionEnded
        );
    }

    #[test]
    fn closing_the_turn_deal_book_enters_the_quarter_gate() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::DealBook);
        let stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        assert!(
            matches!(
                stop,
                crate::TurnStop::TechnologyAdvance | crate::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert!(matches!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::NEWSPAPER | crate::PhaseCode::RETURN_TO_MAP
        ));
    }

    #[test]
    fn closing_the_deal_book_returns_to_player_orders_through_newspaper() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::DealBook);
        let start_turn = world.resource::<TurnState>().economic_turn;
        let mut stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        while let crate::TurnStop::TechnologyAdvance = stop {
            stop = answer(TurnAnswer::AcknowledgeTechnology, OPTIONS, world).unwrap();
        }
        assert_eq!(stop, crate::TurnStop::Newspaper);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::RETURN_TO_MAP
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, start_turn + 1);
        assert_eq!(
            answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world).unwrap(),
            crate::TurnStop::PlayerOrders
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::STRATEGIC_MAP
        );
    }

    #[test]
    fn answering_a_diplomacy_offer_uses_core_continuation_not_the_prompt() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let world = &mut state.start();
        let crate::TurnStop::DiplomacyOffer =
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        assert_eq!(world.resource::<TurnState>().music_poll_count, 1);
        let DiplomacyPhaseResult::Offer(prompt) =
            diplomacy_phase_result(world.resource(), world.resource())
        else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::TRADE
        );
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Offer(prompt)
        );
        let stop = answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS, world).unwrap();
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Resolved
        );
        assert!(
            matches!(
                stop,
                crate::TurnStop::TradeOffer | crate::TurnStop::DealBook
            ),
            "unexpected stop {stop:?}"
        );
        assert_eq!(
            world.resource::<DiplomacyState>().relationships[NationId::new(0)][NationId::new(1)],
            DiplomaticRelationship::Alliance
        );
    }

    #[test]
    fn player_orders_resume_chain_reaches_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let world = &mut state.start();
        let crate::TurnStop::DiplomacyOffer =
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        let DiplomacyPhaseResult::Offer(prompt) =
            diplomacy_phase_result(world.resource(), world.resource())
        else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::TRADE
        );
        assert_eq!(
            diplomacy_phase_result(world.resource(), world.resource()),
            DiplomacyPhaseResult::Offer(prompt)
        );

        let mut stop = answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS, world).unwrap();
        if let crate::TurnStop::TradeOffer = stop {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                crate::PhaseCode::CIVILIANS
            );
            while let crate::TurnStop::TradeOffer = stop {
                stop = answer(
                    TurnAnswer::Trade {
                        quantity: 0,
                        stop_buying: false,
                    },
                    OPTIONS,
                    world,
                )
                .unwrap();
            }
        }
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::QUARTER_GATE
        );
        assert!(pending_trade_offer(world.resource()).is_none());
        assert!(pending_land_battle(world.resource()).is_none());
    }

    #[test]
    fn completing_trade_continues_through_civilians_to_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::TRADE;
        let world = &mut state.start();
        let mut stop = advance_turn(OPTIONS, world);
        while let crate::TurnStop::TradeOffer = stop {
            stop = answer(
                TurnAnswer::Trade {
                    quantity: 0,
                    stop_buying: false,
                },
                OPTIONS,
                world,
            )
            .unwrap();
        }
        assert!(pending_trade_offer(world.resource()).is_none());
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::QUARTER_GATE
        );
    }

    #[test]
    fn semantic_state_round_trips_a_trade_continuation() {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        for nation in MajorNationId::all() {
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Trader] = 2;
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Paddlewheeler] = 1;
            state.nations.majors[&nation]
                .city
                .output_counts
                .ship_order_count_by_type[ShipType::Freighter] = 1;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Clothing] = 10;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Timber] = 12;
            state.nations.majors[&nation].common.treasury.0 = 20_000;
        }
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        state.nations.majors[&buyer]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
        state.nations.majors[&seller]
            .economy
            .ledger
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
        let world = &mut state.start();
        let TradeProgress::Offer(_) = begin_trade_phase(world) else {
            panic!("game_state clothing-offer fixture must produce a pending trade offer");
        };
        let encoded = serde_json::to_vec(&GameSnapshot::capture(world)).expect("serialize");
        let restored: crate::GameSnapshot = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(
            pending_trade_offer(&restored.continuation),
            pending_trade_offer(world.resource())
        );
        assert_eq!(
            pending_trade_offer_cursor(&restored.continuation),
            pending_trade_offer_cursor(world.resource())
        );
        let restored = &mut restored.start();
        assert_eq!(
            reply_to_trade_offer(1, false, restored),
            reply_to_trade_offer(1, false, world)
        );
        assert_eq!(
            GameSnapshot::capture(restored),
            GameSnapshot::capture(world)
        );
    }

    #[test]
    fn capital_selection_advances_season_and_builds_newspaper_before_stopping() {
        let mut state = game_state();
        state.turn.phase = crate::PhaseCode::CAPITAL_SELECTION;
        state.turn.economic_turn = 0;
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert!(
            matches!(
                stop,
                crate::TurnStop::TechnologyAdvance | crate::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 1);
        if stop == crate::TurnStop::Newspaper {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                crate::PhaseCode::RETURN_TO_MAP
            );
            assert!(
                world
                    .resource::<PendingWorkState>()
                    .newspaper_events
                    .is_empty()
            );
        } else {
            assert_eq!(
                world.resource::<TurnState>().phase(),
                crate::PhaseCode::NEWSPAPER
            );
        }
    }

    #[test]
    fn only_a_new_edition_autosaves_and_deferred_turns_use_the_retail_schedule() {
        let mut state = game_state();
        state.turn.phase = PhaseCode::RETURN_TO_MAP;
        for (counter, turn, due) in [
            (-1, 1, true),
            (0, 9, true),
            (1, 9, false),
            (1, 10, true),
            (2, 11, false),
            (2, 26, true),
            (2, 42, true),
            (2, 43, false),
        ] {
            state.turn.turn_cooldown_defer_counter = counter;
            state.turn.economic_turn = turn;
            assert_eq!(
                state.turn.newspaper_autosave_due(),
                due,
                "counter={counter} turn={turn}"
            );
        }
        state.turn.turn_cooldown_defer_counter = 0;
        state.turn.phase = PhaseCode::STRATEGIC_MAP;
        assert!(!state.turn.newspaper_autosave_due());
    }

    #[test]
    fn newspaper_stop_constructs_pages_before_returning() {
        let mut state = game_state();
        state.turn.phase = crate::PhaseCode::NEWSPAPER;
        state
            .pending
            .queue_newspaper_event(crate::PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: 3,
            });
        let mut story_ids = vec![1; crate::NEWS_TEMPLATE_COUNT];
        story_ids[0] = -1003;
        state.data = crate::GameData::from_news_story_ids(story_ids);
        let world = &mut state.start();
        let stop = advance_turn(OPTIONS, world);
        assert_eq!(stop, crate::TurnStop::Newspaper);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::RETURN_TO_MAP
        );
        assert!(
            world
                .resource::<PendingWorkState>()
                .newspaper_events
                .is_empty()
        );
        assert!(world.resource::<NewsState>().pages[MajorNationId::new(0)].is_some());
    }

    #[test]
    fn newspaper_marks_queued_navy_growth_as_handled_reward_level() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].economy.pending_actions.0
            [crate::PendingActionKind::NavyGrowthReward] =
            crate::PendingActionState::new(crate::PendingActionStatus::QUEUED, Some(1));
        state.turn.phase = crate::PhaseCode::NEWSPAPER;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::Newspaper);
        assert_eq!(
            world.nation::<PendingActions>(nation).0[crate::PendingActionKind::NavyGrowthReward]
                .status(),
            crate::PendingActionStatus::from_retail(0x34)
        );
    }

    #[test]
    fn post_combat_diplomacy_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let world = &mut state.start();
        world.access(
            |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    ProvinceId::new(0),
                    NationId::new(0),
                    NationId::new(1),
                    &[],
                    &[],
                    true,
                    &units,
                    &mut battle_reports,
                )
            },
        );
        world.resource_mut::<TurnState>().phase = crate::PhaseCode::DIPLOMACY_OFFER;
        assert_eq!(
            advance_turn(OPTIONS, world),
            crate::TurnStop::PostCombatReports
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::ELIMINATION
        );
    }

    #[test]
    fn elimination_outcomes_are_explicit_turn_stops() {
        let mut eliminated = game_state();
        seed_town_tiles(&mut eliminated);
        eliminated
            .nations
            .common_mut(eliminated.turn.active_nation)
            .unwrap()
            .status = crate::CountryStatus::ProtectorateOf(NationId::new(1));
        eliminated.turn.phase = crate::PhaseCode::ELIMINATION;
        let eliminated = &mut eliminated.start();
        assert_eq!(
            advance_turn(OPTIONS, eliminated),
            crate::TurnStop::PlayerEliminated
        );
        assert_eq!(
            eliminated.resource::<TurnState>().phase(),
            crate::PhaseCode::CITY_AND_TRANSPORT
        );

        let mut victory = game_state();
        let survivor = MajorNationId::new(0);
        victory.turn.active_nation = survivor.nation();
        victory
            .nations
            .common_mut(survivor.nation())
            .unwrap()
            .owned_regions
            .0
            .push(crate::ProvinceId::new(0));
        victory.turn.phase = crate::PhaseCode::ELIMINATION;
        let world = &mut victory.start();
        assert_eq!(advance_turn(OPTIONS, world), crate::TurnStop::Victory);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::CITY_AND_TRANSPORT
        );
    }

    #[test]
    fn decade_cinematic_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 40;
        state.turn.phase_state_by_decade[crate::Decade::Second as usize] = 1;
        state.turn.phase = crate::PhaseCode::QUARTER_GATE;
        let world = &mut state.start();
        assert_eq!(
            advance_turn(OPTIONS, world),
            crate::TurnStop::DecadeCinematic
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::SEASON_ADVANCE
        );
    }

    #[test]
    fn quiet_full_turn_stops_at_deal_book_then_returns_to_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let world = &mut state.start();
        let stop = answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap();
        assert_eq!(stop, crate::TurnStop::DealBook);
        let paused = GameSnapshot::capture(world);
        assert_eq!(advance_turn(OPTIONS, world), stop);
        assert_eq!(GameSnapshot::capture(world), paused);
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::QUARTER_GATE
        );
        let start_turn = world.resource::<TurnState>().economic_turn;
        let mut stop = answer(TurnAnswer::CloseDealBook, OPTIONS, world).unwrap();
        while let crate::TurnStop::TechnologyAdvance = stop {
            stop = answer(TurnAnswer::AcknowledgeTechnology, OPTIONS, world).unwrap();
        }
        assert_eq!(stop, crate::TurnStop::Newspaper);
        let paused = GameSnapshot::capture(world);
        assert_eq!(advance_turn(OPTIONS, world), stop);
        assert_eq!(GameSnapshot::capture(world), paused);
        assert_eq!(
            answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC, world).unwrap(),
            crate::TurnStop::PlayerOrders
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::STRATEGIC_MAP
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, start_turn + 1);
    }

    #[test]
    fn turn_alert_outcome_requires_a_fresh_finish_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 3;
        state.turn.turn_flow_status_flags = 0x1010;
        state.diplomacy.last_diplomatic_effort_turn = 0;

        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap(),
            crate::TurnStop::TurnAlerts(vec![
                crate::TurnAlert::Treasury { prompt_code: 0x25 },
                crate::TurnAlert::Starvation,
            ])
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::STRATEGIC_MAP
        );

        assert!(!matches!(
            answer(TurnAnswer::EndOrders, WITH_ALERTS, world).unwrap(),
            crate::TurnStop::TurnAlerts(_)
        ));
        assert_ne!(
            world.resource::<TurnState>().phase(),
            crate::PhaseCode::STRATEGIC_MAP
        );
    }

    #[test]
    fn opening_cinematic_movie_follows_entered_mode() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::DecadeCinematic;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Vote
        );
        state.continuation = crate::TurnContinuation::Victory;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Win
        );
        state.continuation = crate::TurnContinuation::PlayerEliminated;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Lose
        );
        state.continuation = crate::TurnContinuation::GreatPowerLoss;
        assert_eq!(
            opening_cinematic_movie(&state.continuation),
            crate::CinematicKind::Lose
        );
    }

    #[test]
    fn decade_cinematic_close_enters_council() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::DecadeCinematic;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            crate::TurnStop::CouncilOfGovernors
        );
        assert!(matches!(
            *world.resource::<TurnContinuation>(),
            crate::TurnContinuation::CouncilOfGovernors(crate::CouncilStage::Vote)
        ));
    }

    fn open_council_vote(turn: i32, winner: u8) -> GameSnapshot {
        let mut state = game_state();
        state.turn.economic_turn = turn;
        state.turn.phase = PhaseCode::QUARTER_GATE;
        state.diplomacy.last_processed_nation = Some(MajorNationId::new(winner));
        let rng = state.rng;
        let world = &mut state.start();
        assert_eq!(advance_turn(OPTIONS, world), TurnStop::DecadeCinematic);
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Vote
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(*world.resource::<RngState>(), rng);
        GameSnapshot::capture(world)
    }

    #[test]
    fn player_can_decline_a_regular_council_win_and_continue_next_season() {
        let state = open_council_vote(40, 0);
        let rng = state.rng;
        assert_eq!(
            council_stage(&state.continuation),
            Some(CouncilStage::VictoryDecision)
        );
        let world = &mut state.start();
        assert_eq!(
            answer(
                TurnAnswer::CouncilVictory(CouncilDecision::ContinuePlaying),
                OPTIONS,
                world
            )
            .unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(council_stage(world.resource()), Some(CouncilStage::Vote));
        assert_eq!(
            world.resource::<DiplomacyState>().last_processed_nation,
            None
        );
        assert_eq!(
            world.resource::<TurnState>().phase(),
            PhaseCode::SEASON_ADVANCE
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 40);
        assert_eq!(*world.resource::<RngState>(), rng);
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::Newspaper
        );
        assert_eq!(world.resource::<TurnState>().economic_turn, 41);
    }

    #[test]
    fn council_win_reaches_scores_once_whether_accepted_or_mandatory() {
        for turn in [40, 400] {
            let state = open_council_vote(turn, 0);
            let rng = state.rng;
            let world = &mut state.start();
            let outcome = if turn == 40 {
                assert_eq!(
                    council_stage(world.resource()),
                    Some(CouncilStage::VictoryDecision)
                );
                answer(
                    TurnAnswer::CouncilVictory(CouncilDecision::AcceptVictory),
                    OPTIONS,
                    world,
                )
                .unwrap()
            } else {
                assert_eq!(council_stage(world.resource()), Some(CouncilStage::Decided));
                answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap()
            };
            assert_eq!(outcome, TurnStop::Victory);
            assert_eq!(
                opening_cinematic_movie(world.resource()),
                CinematicKind::Win
            );
            assert_eq!(
                answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
                TurnStop::CouncilOfGovernors
            );
            assert_eq!(council_stage(world.resource()), Some(CouncilStage::Victory));
            assert_eq!(
                answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
                TurnStop::GameScore
            );
            assert_eq!(
                answer(TurnAnswer::CloseGameScore, OPTIONS, world).unwrap(),
                TurnStop::HighScores
            );
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::HighScores);
            assert_eq!(
                answer(TurnAnswer::CloseHighScores, OPTIONS, world).unwrap(),
                TurnStop::SessionEnded
            );
            assert_eq!(advance_turn(OPTIONS, world), TurnStop::SessionEnded);
            assert_eq!(
                world.resource::<DiplomacyState>().last_processed_nation,
                Some(MajorNationId::new(0))
            );
            assert_eq!(world.resource::<TurnState>().economic_turn, turn);
            assert_eq!(*world.resource::<RngState>(), rng);
        }
    }

    #[test]
    fn council_defeat_ends_the_session_instead_of_replaying_the_movie() {
        let state = open_council_vote(40, 1);
        let rng = state.rng;
        assert_eq!(
            council_stage(&state.continuation),
            Some(CouncilStage::Decided)
        );
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::PlayerEliminated
        );
        assert_eq!(
            opening_cinematic_movie(world.resource()),
            CinematicKind::Lose
        );
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(council_stage(world.resource()), Some(CouncilStage::Defeat));
        assert_eq!(
            answer(TurnAnswer::CloseCouncil, OPTIONS, world).unwrap(),
            TurnStop::SessionEnded
        );
        assert_eq!(council_stage(world.resource()), None);
        assert_eq!(*world.resource::<RngState>(), rng);
    }

    #[test]
    fn elimination_win_close_enters_game_score() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::Victory;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            crate::TurnStop::GameScore
        );
        assert_eq!(
            answer(TurnAnswer::CloseGameScore, OPTIONS, world).unwrap(),
            crate::TurnStop::HighScores
        );
        assert_eq!(
            answer(TurnAnswer::CloseHighScores, OPTIONS, world).unwrap(),
            crate::TurnStop::SessionEnded
        );
    }

    #[test]
    fn pressure_loss_close_ends_the_session() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::GreatPowerLoss;
        let world = &mut state.start();
        assert_eq!(
            answer(TurnAnswer::CloseCinematic, OPTIONS, world).unwrap(),
            crate::TurnStop::SessionEnded
        );
    }

    #[test]
    fn reports_pending_follows_the_battle_report_collection() {
        let state = game_state();
        assert!(!battle_reports_pending(&state.battle_reports));
        let world = &mut state.start();
        world.access(
            |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    ProvinceId::new(0),
                    NationId::new(0),
                    NationId::new(1),
                    &[],
                    &[],
                    true,
                    &units,
                    &mut battle_reports,
                )
            },
        );
        assert!(battle_reports_pending(world.resource()));
    }
}
