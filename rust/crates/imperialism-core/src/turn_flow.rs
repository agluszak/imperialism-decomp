use crate::{
    DebtNotice, Difficulty, DiplomacyWarJoinPrompt, EliminationOutcome, GameState, MajorNationId,
    NationId, QuarterGateResult, Technology, TurnAdvice,
};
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

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
/// They are played with [`crate::PlayerActions`], and finishing one resumes the turn.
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
/// Included in semantic `GameState` serialization. The `.imp` writer omits it
/// because retail cannot save at these transient boundaries.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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

impl GameState {
    fn select_turn_music_track(&mut self) {
        if !self.turn.music_muted && self.turn.turn_cooldown_defer_counter < 1 {
            self.rng.next_crt_rand();
        }
    }

    /// TSoundPlayer::SetActiveAudioCueAndResetQueue (0x593a10). During
    /// uninterrupted turn resolution the previous track is still fading.
    /// Every fifth request polls the CD and, with no disc playing, selects
    /// from the old playlist before replacing it, even for a single track.
    pub(crate) fn request_diplomacy_music(&mut self) {
        self.turn.music_poll_count += 1;
        if self.turn.music_poll_count > 4 {
            self.turn.music_poll_count = 0;
            self.select_turn_music_track();
        }
    }

    /// Retail `TSimMgr::ReadFrom` discards the serialized turn phase, enters phase 4,
    /// and immediately advances to the strategic map.
    pub fn resume_retail_save_on_strategic_map(&mut self) {
        self.turn.phase = PhaseCode::STRATEGIC_MAP;
    }

    /// Start a new game. It stops for the player to place their capital, or
    /// runs the opening turn around the one that setup placed.
    pub fn begin_campaign(&mut self, options: TurnOptions) -> TurnStop {
        if self.turn.scenario_map.is_none()
            && crate::requires_capital_site_selection(self.turn.difficulty)
        {
            return TurnStop::CapitalSite;
        }
        let player = MajorNationId::from_nation(self.turn.active_nation)
            .expect("a new game starts with the human major nation");
        self.keep_home_city(player);
        self.advance_turn(options)
    }

    /// Give the player's answer to the current stop and run the turn until the
    /// next one. An answer to anything else changes nothing.
    pub fn answer(
        &mut self,
        answer: TurnAnswer,
        options: TurnOptions,
    ) -> Result<TurnStop, InvalidTurnAnswer> {
        use TurnAnswer as Answer;
        use TurnContinuation as Pending;
        let phase = self.turn.phase();
        match (answer, &mut self.continuation) {
            (Answer::EndOrders, Pending::None) if phase == PhaseCode::STRATEGIC_MAP => {
                let alerts = self.show_turn_alerts(options.alerts);
                if !alerts.is_empty() {
                    return Ok(TurnStop::TurnAlerts(alerts));
                }
                self.turn.phase = PhaseCode::DIPLOMACY;
            }
            (Answer::CapitalSite(site), Pending::None)
                if phase == PhaseCode::CAPITAL_SELECTION
                    && site.nation().nation() == self.turn.active_nation =>
            {
                self.place_capital(site);
            }
            (Answer::TownName(name), &mut Pending::TownNaming(naming)) => {
                self.name_town(naming, name);
                self.continuation = Pending::None;
            }
            (
                Answer::Diplomacy { accept },
                Pending::DiplomacyOffer { .. } | Pending::DiplomacyWarJoin(_),
            ) => self.resolve_diplomacy_prompt(accept),
            (
                Answer::Trade {
                    quantity,
                    stop_buying,
                },
                Pending::Trade(_),
            ) => {
                self.reply_to_trade_offer(quantity, stop_buying);
            }
            // The interrupted case has already applied the sales and interest.
            // Dismiss one report at a time before resuming the saved phase or
            // the loss movie.
            (Answer::AcknowledgeDebt, Pending::DebtNotices(notices)) => {
                if notices.pop_front() == Some(DebtNotice::Bankruptcy) {
                    self.continuation = Pending::GreatPowerLoss;
                } else if notices.is_empty() {
                    self.continuation = Pending::None;
                }
            }
            (Answer::AcknowledgeTechnology, Pending::TechnologyReport(_)) => {
                self.queue_next_technology_report();
            }
            // The battle reports stay until the next military phase's `CleanUpStacks`.
            (Answer::CloseDealBook, Pending::DealBook)
            | (Answer::CloseBattleReports, Pending::PostCombatReports) => {
                self.continuation = Pending::None;
            }
            (Answer::CloseNewspaper, Pending::Newspaper { .. }) => {
                self.continuation = Pending::None;
                self.return_to_map();
                if let Some((unit, _)) = self.first_idle_civilian(self.turn.active_nation) {
                    self.activate_civilian_selection(unit);
                }
                // Retail's map-entry music selection consumes the process-global
                // CRT stream when music is enabled.
                self.turn.music_muted = !options.music;
                self.select_turn_music_track();
            }
            (
                Answer::CloseCinematic,
                Pending::DecadeCinematic
                | Pending::Victory
                | Pending::PlayerEliminated
                | Pending::GreatPowerLoss,
            ) => self.close_opening_cinematic(),
            (
                Answer::CouncilVictory(decision),
                Pending::CouncilOfGovernors(CouncilStage::VictoryDecision),
            ) => self.decide_council_victory(decision),
            // `TCouncilView::StartVoting` replaces End with Score or Restart after
            // the result movie. Only the original vote advances the turn machine.
            (Answer::CloseCouncil, Pending::CouncilOfGovernors(stage)) => {
                self.continuation = match stage {
                    CouncilStage::Vote | CouncilStage::Decided => Pending::None,
                    CouncilStage::Victory => Pending::GameScore,
                    CouncilStage::Defeat => Pending::SessionEnded,
                    CouncilStage::VictoryDecision => return Err(InvalidTurnAnswer),
                };
            }
            // Game Score `done` posts `kTurnEventHighScores` after reinitialize.
            (Answer::CloseGameScore, Pending::GameScore) => {
                self.continuation = Pending::HighScores;
            }
            // Retail reinitializes to the main menu.
            (Answer::CloseHighScores, Pending::HighScores) => {
                self.continuation = Pending::SessionEnded;
            }
            _ => return Err(InvalidTurnAnswer),
        }
        Ok(self.advance_turn(options))
    }

    /// Movie clip for `kTurnEventOpeningCinematic`. Switches on the entered mode, not
    /// the already-updated `turnStateCode` (`HandleTurnEventDialogFactorySlotF4`).
    pub fn opening_cinematic_movie(&self) -> CinematicKind {
        match self.continuation {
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
    fn close_opening_cinematic(&mut self) {
        self.continuation = match &self.continuation {
            TurnContinuation::DecadeCinematic => {
                let stage = if self.turn.phase() == PhaseCode::COUNCIL_VICTORY
                    && self.turn.council_this_turn() == Some(CouncilKind::Regular)
                {
                    CouncilStage::VictoryDecision
                } else if self.diplomacy.last_processed_nation.is_some() {
                    CouncilStage::Decided
                } else {
                    CouncilStage::Vote
                };
                TurnContinuation::CouncilOfGovernors(stage)
            }
            TurnContinuation::Victory if self.turn.phase() == PhaseCode::COUNCIL_VICTORY => {
                TurnContinuation::CouncilOfGovernors(CouncilStage::Victory)
            }
            TurnContinuation::Victory => TurnContinuation::GameScore,
            TurnContinuation::PlayerEliminated
                if self.turn.phase() == PhaseCode::COUNCIL_DEFEAT =>
            {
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

    pub fn council_stage(&self) -> Option<CouncilStage> {
        match self.continuation {
            TurnContinuation::CouncilOfGovernors(stage) => Some(stage),
            _ => None,
        }
    }

    /// `TCouncilView::NextTick` lets the player decline a non-final victory.
    /// Declining keeps the vote statistics visible until the council closes.
    fn decide_council_victory(&mut self, decision: CouncilDecision) {
        self.continuation = match decision {
            CouncilDecision::AcceptVictory => TurnContinuation::None,
            CouncilDecision::ContinuePlaying => {
                self.diplomacy.last_processed_nation = None;
                self.turn.phase = PhaseCode::SEASON_ADVANCE;
                TurnContinuation::CouncilOfGovernors(CouncilStage::Vote)
            }
        };
    }

    pub fn current_town_naming(&self) -> Option<TownNaming> {
        match self.continuation {
            TurnContinuation::TownNaming(naming) => Some(naming),
            _ => None,
        }
    }

    pub fn current_debt_notice(&self) -> Option<&DebtNotice> {
        let TurnContinuation::DebtNotices(notices) = &self.continuation else {
            return None;
        };
        notices.front()
    }

    pub fn current_technology_report(&self) -> Option<Technology> {
        match self.continuation {
            TurnContinuation::TechnologyReport(tech_id) => Some(tech_id),
            _ => None,
        }
    }

    /// Run until the next player decision. Polling while a dialog is open
    /// returns the same stop without consuming RNG or advancing the phase.
    ///
    /// Land battles that the player does not watch are fought on the way.
    pub fn advance_turn(&mut self, options: TurnOptions) -> TurnStop {
        self.turn.music_muted = !options.music;
        loop {
            if self.next_land_battle_is_unwatched(options.tactical_battles) {
                self.fight_land_battle();
                continue;
            }
            if let Some(stop) = self.continuation.stop() {
                return stop;
            }
            if let Some(naming) = self.begin_town_naming() {
                self.continuation = TurnContinuation::TownNaming(naming);
                continue;
            }
            match self.turn.phase() {
                PhaseCode::STRATEGIC_MAP => return TurnStop::PlayerOrders,
                PhaseCode::CAPITAL_SELECTION => {
                    for nation in MajorNationId::all() {
                        self.finalize_home_city_setup(nation);
                    }
                    if self.turn.scenario_map.is_none() {
                        self.name_capitals();
                    }
                    if let Some(active) = MajorNationId::from_nation(self.turn.active_nation) {
                        self.reset_capital_trade_ledger(active);
                        self.prepare_capital_trade_bids(active);
                    }
                    self.turn.phase = PhaseCode::SEASON_ADVANCE;
                }
                PhaseCode::DIPLOMACY => {
                    self.turn.phase = PhaseCode::TRADE;
                    self.do_diplomacy();
                }
                PhaseCode::TRADE => {
                    self.turn.phase = PhaseCode::CIVILIANS;
                    self.begin_trade_phase();
                }
                PhaseCode::CIVILIANS => {
                    self.turn.phase = PhaseCode::MILITARY;
                    self.do_civilians();
                }
                PhaseCode::MILITARY => {
                    self.turn.phase = PhaseCode::COMBAT_MOVES;
                    if let Some(continuation) = self.do_military() {
                        self.continuation = TurnContinuation::NavalBattle(continuation);
                    }
                }
                PhaseCode::COMBAT_MOVES => {
                    self.turn.phase = PhaseCode::MILITARY_CLEANUP;
                    if let Some(continuation) = self.do_combat_moves() {
                        self.enter_land_battle(continuation);
                    }
                }
                PhaseCode::MILITARY_CLEANUP => {
                    self.turn.phase = PhaseCode::DIPLOMACY_OFFER;
                    self.do_military_cleanup();
                }
                PhaseCode::CITY_AND_TRANSPORT => self.apply_city_and_transport_case(),
                PhaseCode::GREAT_POWER_PRESSURE => {
                    self.turn.phase = PhaseCode::DEAL_BOOK;
                    let notices = self.do_great_power_pressure_phase();
                    if !notices.is_empty() {
                        self.continuation = TurnContinuation::DebtNotices(notices);
                    }
                }
                PhaseCode::DEAL_BOOK => {
                    self.turn.phase = PhaseCode::QUARTER_GATE;
                    if self.event_eligible(self.turn.active_nation) {
                        self.request_diplomacy_music();
                        self.continuation = TurnContinuation::DealBook;
                    }
                }
                PhaseCode::DIPLOMACY_OFFER => {
                    self.turn.phase = PhaseCode::ELIMINATION;
                    if self.diplomacy_offer_gate() {
                        self.continuation = TurnContinuation::PostCombatReports;
                    }
                }
                PhaseCode::ELIMINATION => match self.do_elimination_phase() {
                    EliminationOutcome::Continue => {}
                    EliminationOutcome::PlayerEliminated => {
                        self.continuation = TurnContinuation::PlayerEliminated;
                    }
                    EliminationOutcome::Victory => {
                        self.continuation = TurnContinuation::Victory;
                    }
                },
                PhaseCode::QUARTER_GATE => {
                    if self.quarter_gate() == QuarterGateResult::DecadeCinematic {
                        self.continuation = TurnContinuation::DecadeCinematic;
                    }
                }
                PhaseCode::COUNCIL_VICTORY => {
                    // Case `0x16`: scores then `"win"` movie; follow-up is council.
                    self.continuation = TurnContinuation::Victory;
                }
                PhaseCode::COUNCIL_DEFEAT => {
                    // Case `0x17`: `"lose"` movie; follow-up is council.
                    self.continuation = TurnContinuation::PlayerEliminated;
                }
                PhaseCode::SEASON_ADVANCE => {
                    self.advance_season_phase();
                }
                PhaseCode::TECHNOLOGY_ADVANCES => {
                    self.turn.phase = PhaseCode::NEWSPAPER;
                    self.apply_technology_advances_phase();
                    self.queue_next_technology_report();
                }
                PhaseCode::NEWSPAPER => {
                    self.turn.phase = PhaseCode::RETURN_TO_MAP;
                    self.construct_newspaper_pages();
                    self.dispatch_pending_status_prompts();
                    self.mark_all_pending_status_flags_handled();
                    self.continuation = TurnContinuation::Newspaper {
                        advice: self.choose_newspaper_advice(options.alerts),
                    };
                }
                PhaseCode::RETURN_TO_MAP => {
                    self.return_to_map();
                }
                phase => panic!("unsupported internal turn phase {phase:?}"),
            }
        }
    }

    fn queue_next_technology_report(&mut self) {
        self.continuation = self
            .consume_interactive_technology_unlock()
            .map(TurnContinuation::TechnologyReport)
            .unwrap_or_default();
    }

    /// Retail case 8 body: write the resume phase, then `DoCityAndTransport`.
    pub fn apply_city_and_transport_case(&mut self) {
        self.turn.phase = PhaseCode::GREAT_POWER_PRESSURE;
        let notices = self.do_city_and_transport();
        if !notices.is_empty() {
            self.continuation = TurnContinuation::DebtNotices(notices);
        }
    }

    /// Mirrors `TSimMgr::AllHumansFinished` across all live major nations.
    pub fn all_humans_finished(&self) -> bool {
        MajorNationId::all()
            .filter(|&nation| self.nations.major_is_present(nation))
            .all(|nation| self.nations.majors[&nation].economy.turn_finished)
    }

    /// Mirrors `TSimMgr::ResetTurnFlags`: only diplomacy-eligible live major nations
    /// have their completion flag cleared.
    pub fn reset_turn_flags(&mut self) {
        for nation in MajorNationId::all() {
            if !self.nations.major_is_present(nation) {
                continue;
            }
            let major = &mut self.nations.majors[&nation];
            reset_finished_flag(
                major.economy.diplomacy_eligible,
                &mut major.economy.turn_finished,
            );
        }
    }
}

fn reset_finished_flag(eligible: bool, finished: &mut bool) {
    if eligible {
        *finished = false;
    }
}

#[cfg(test)]
mod tests {
    use crate::test_support::game_state;
    use crate::test_support::{OPTIONS, WITH_ALERTS, WITHOUT_MUSIC};
    use crate::{
        AutoGreatPowerState, CinematicKind, CouncilDecision, CouncilStage, DebtNotice,
        DiplomacyPhaseResult, DiplomacyPolicy, DiplomaticRelationship, GameState,
        InvalidTurnAnswer, LandBattleOutcome, MajorNationId, NationId, PhaseCode, ProvinceId,
        ResourceKind, ShipType, TileId, TileOwnerTag, TradeCommodity, TradeProgress, TurnAnswer,
        TurnContinuation, TurnStop,
    };

    fn seed_town_tiles(state: &mut crate::GameState) {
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
            major.common.home_tile = Some(tile);
            state.nations.append_owned_region_during_construction(
                nation,
                crate::ProvinceId::new(u16::from(major_id.get())),
            );
            state.map.provinces[crate::ProvinceId::new(u16::from(major_id.get()))].region_class =
                Some(0);
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation));
        }
    }

    fn pose_alliance_offer(state: &mut crate::GameState) {
        state.nations.majors[&MajorNationId::new(1)].auto = Some(AutoGreatPowerState::default());
        state.nations.majors[&MajorNationId::new(1)]
            .economy
            .diplomacy_policy_by_nation[NationId::new(0)] = Some(DiplomacyPolicy::Alliance);
    }

    #[test]
    fn reset_turn_flags_follows_diplomacy_eligibility_not_controller() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        {
            let economy = &mut state.nations.majors[&nation].economy;
            economy.diplomacy_eligible = false;
            economy.turn_finished = true;
        }
        state.reset_turn_flags();
        assert!(
            state.nations.majors[&nation].economy.turn_finished,
            "ineligible nations keep their finished flag"
        );

        state.nations.majors[&nation].economy.diplomacy_eligible = true;
        state.reset_turn_flags();
        assert!(!state.nations.majors[&nation].economy.turn_finished);
    }

    #[test]
    fn city_and_transport_stops_at_deal_book_when_pressure_does_not_alert() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        let stop = state.advance_turn(OPTIONS);
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(state.turn.phase(), crate::PhaseCode::QUARTER_GATE);
    }

    #[test]
    fn deal_book_polls_music_once_per_opening_and_draws_every_fifth_request() {
        let mut state = game_state();
        let mut expected = state.rng;
        for request in 1..=10 {
            state.turn.phase = PhaseCode::DEAL_BOOK;
            state.continuation = TurnContinuation::None;
            assert_eq!(state.advance_turn(OPTIONS), TurnStop::DealBook);
            assert_eq!(state.advance_turn(OPTIONS), TurnStop::DealBook);
            if request % 5 == 0 {
                expected.next_crt_rand();
            }
            assert_eq!(state.rng.crt_rand, expected.crt_rand, "request {request}");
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
                state.request_diplomacy_music();
            }
            state.turn.music_muted = false;
            state.turn.turn_cooldown_defer_counter = 0;
            for _ in 0..4 {
                state.request_diplomacy_music();
            }
            assert_eq!(state.rng.crt_rand, expected.crt_rand);
            state.request_diplomacy_music();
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
        major.common.treasury = -100;
        major.economy.pressure_counter = 4;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        assert_eq!(state.advance_turn(OPTIONS), TurnStop::DebtNotice);
        assert_eq!(state.turn.phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(state.current_debt_notice(), Some(&DebtNotice::ForcedSale));
        assert_eq!(state.advance_turn(OPTIONS), TurnStop::DebtNotice);
        assert_eq!(
            state.answer(TurnAnswer::AcknowledgeDebt, OPTIONS).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(
            state.current_debt_notice(),
            Some(&DebtNotice::Sale {
                proceeds: 100,
                sold: vec![(ResourceKind::Hardware, 4)],
            })
        );
        assert_eq!(
            state.answer(TurnAnswer::AcknowledgeDebt, OPTIONS).unwrap(),
            TurnStop::DealBook
        );
        assert_eq!(state.current_debt_notice(), None);
        assert_eq!(state.nations.major(player).common.treasury, 0);
        assert_eq!(state.nations.major(player).economy.pressure_counter, 5);
    }

    #[test]
    fn an_answer_to_another_stop_changes_nothing() {
        let mut state = game_state();
        state.turn.phase = PhaseCode::STRATEGIC_MAP;
        for answer in [
            TurnAnswer::Diplomacy { accept: true },
            TurnAnswer::Trade {
                quantity: 1,
                stop_buying: false,
            },
            TurnAnswer::CloseNewspaper,
            TurnAnswer::CloseCouncil,
        ] {
            let before = state.clone();
            assert_eq!(state.answer(answer, WITHOUT_MUSIC), Err(InvalidTurnAnswer));
            assert_eq!(state, before);
        }

        // The council first needs a decision about the victory.
        state.continuation = TurnContinuation::CouncilOfGovernors(CouncilStage::VictoryDecision);
        let before = state.clone();
        for answer in [TurnAnswer::CloseCouncil, TurnAnswer::EndOrders] {
            assert_eq!(state.answer(answer, OPTIONS), Err(InvalidTurnAnswer));
            assert_eq!(state, before);
        }
    }

    #[test]
    fn city_liquidation_precedes_bankruptcy_and_loss_movie() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let player = MajorNationId::new(0);
        state.turn.phase = PhaseCode::CITY_AND_TRANSPORT;
        let major = state.nations.major_mut(player);
        major.common.treasury = -100_000;
        major.economy.pressure_counter = 5;
        major.city.stockpile[ResourceKind::Hardware] = 4;
        state.market.rows[TradeCommodity::Hardware].price = 100;

        assert_eq!(state.advance_turn(OPTIONS), TurnStop::DebtNotice);
        assert_eq!(state.turn.phase(), PhaseCode::GREAT_POWER_PRESSURE);
        assert!(matches!(
            state.current_debt_notice(),
            Some(DebtNotice::Sale { .. })
        ));
        let treasury = state.nations.major(player).common.treasury;
        assert_eq!(
            state.answer(TurnAnswer::AcknowledgeDebt, OPTIONS).unwrap(),
            TurnStop::DebtNotice
        );
        assert_eq!(state.current_debt_notice(), Some(&DebtNotice::Bankruptcy));
        assert_eq!(state.turn.phase(), PhaseCode::DEAL_BOOK);
        assert_eq!(state.nations.major(player).common.treasury, treasury);
        assert_eq!(
            state.answer(TurnAnswer::AcknowledgeDebt, OPTIONS).unwrap(),
            TurnStop::GreatPowerLoss
        );
        assert_eq!(state.opening_cinematic_movie(), CinematicKind::Lose);
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            TurnStop::SessionEnded
        );
    }

    #[test]
    fn closing_the_turn_deal_book_enters_the_quarter_gate() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        assert_eq!(state.advance_turn(OPTIONS), crate::TurnStop::DealBook);
        let stop = state.answer(TurnAnswer::CloseDealBook, OPTIONS).unwrap();
        assert!(
            matches!(
                stop,
                crate::TurnStop::TechnologyAdvance | crate::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert!(matches!(
            state.turn.phase(),
            crate::PhaseCode::NEWSPAPER | crate::PhaseCode::RETURN_TO_MAP
        ));
    }

    #[test]
    fn closing_the_deal_book_returns_to_player_orders_through_newspaper() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::CITY_AND_TRANSPORT;
        assert_eq!(state.advance_turn(OPTIONS), crate::TurnStop::DealBook);
        let start_turn = state.turn.economic_turn;
        let mut stop = state.answer(TurnAnswer::CloseDealBook, OPTIONS).unwrap();
        while let crate::TurnStop::TechnologyAdvance = stop {
            stop = state
                .answer(TurnAnswer::AcknowledgeTechnology, OPTIONS)
                .unwrap();
        }
        assert_eq!(stop, crate::TurnStop::Newspaper);
        assert_eq!(state.turn.phase(), crate::PhaseCode::RETURN_TO_MAP);
        assert_eq!(state.turn.economic_turn, start_turn + 1);
        assert_eq!(
            state
                .answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC)
                .unwrap(),
            crate::TurnStop::PlayerOrders
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::STRATEGIC_MAP);
    }

    #[test]
    fn answering_a_diplomacy_offer_uses_core_continuation_not_the_prompt() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let crate::TurnStop::DiplomacyOffer =
            state.answer(TurnAnswer::EndOrders, WITH_ALERTS).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        assert_eq!(state.turn.music_poll_count, 1);
        let DiplomacyPhaseResult::Offer(prompt) = state.diplomacy_phase_result() else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(state.turn.phase(), crate::PhaseCode::TRADE);
        assert_eq!(
            state.diplomacy_phase_result(),
            DiplomacyPhaseResult::Offer(prompt)
        );
        let stop = state
            .answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS)
            .unwrap();
        assert_eq!(
            state.diplomacy_phase_result(),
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
            state.diplomacy.relationships[NationId::new(0)][NationId::new(1)],
            DiplomaticRelationship::Alliance
        );
    }

    #[test]
    fn player_orders_resume_chain_reaches_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        pose_alliance_offer(&mut state);

        let crate::TurnStop::DiplomacyOffer =
            state.answer(TurnAnswer::EndOrders, WITH_ALERTS).unwrap()
        else {
            panic!("expected a diplomacy offer stop");
        };
        let DiplomacyPhaseResult::Offer(prompt) = state.diplomacy_phase_result() else {
            panic!("expected a diplomacy offer continuation");
        };
        assert_eq!(state.turn.phase(), crate::PhaseCode::TRADE);
        assert_eq!(
            state.diplomacy_phase_result(),
            DiplomacyPhaseResult::Offer(prompt)
        );

        let mut stop = state
            .answer(TurnAnswer::Diplomacy { accept: true }, OPTIONS)
            .unwrap();
        if let crate::TurnStop::TradeOffer = stop {
            assert_eq!(state.turn.phase(), crate::PhaseCode::CIVILIANS);
            while let crate::TurnStop::TradeOffer = stop {
                stop = state
                    .answer(
                        TurnAnswer::Trade {
                            quantity: 0,
                            stop_buying: false,
                        },
                        OPTIONS,
                    )
                    .unwrap();
            }
        }
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(state.turn.phase(), crate::PhaseCode::QUARTER_GATE);
        assert!(state.pending_trade_offer().is_none());
        assert!(state.pending_land_battle().is_none());
    }

    #[test]
    fn completing_trade_continues_through_civilians_to_deal_book() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.phase = crate::PhaseCode::TRADE;
        let mut stop = state.advance_turn(OPTIONS);
        while let crate::TurnStop::TradeOffer = stop {
            stop = state
                .answer(
                    TurnAnswer::Trade {
                        quantity: 0,
                        stop_buying: false,
                    },
                    OPTIONS,
                )
                .unwrap();
        }
        assert!(state.pending_trade_offer().is_none());
        assert_eq!(stop, crate::TurnStop::DealBook);
        assert_eq!(state.turn.phase(), crate::PhaseCode::QUARTER_GATE);
    }

    #[test]
    fn semantic_state_round_trips_a_trade_continuation() {
        let mut state = game_state();
        let buyer = MajorNationId::new(0);
        let seller = MajorNationId::new(1);
        for nation in MajorNationId::all() {
            state.nations.majors[&nation].city.ship_order_count_by_type[ShipType::Trader] = 2;
            state.nations.majors[&nation].city.ship_order_count_by_type[ShipType::Paddlewheeler] =
                1;
            state.nations.majors[&nation].city.ship_order_count_by_type[ShipType::Freighter] = 1;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Clothing] = 10;
            state.nations.majors[&nation].city.stockpile[ResourceKind::Timber] = 12;
            state.nations.majors[&nation].common.treasury = 20_000;
        }
        state.nations.majors[&buyer]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = -1;
        state.nations.majors[&buyer]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Timber] = 5;
        state.nations.majors[&seller]
            .economy
            .remembered_trade_offers_by_resource[ResourceKind::Clothing] = 4;
        let TradeProgress::Offer(_) = state.begin_trade_phase() else {
            panic!("game_state clothing-offer fixture must produce a pending trade offer");
        };
        let encoded = serde_json::to_vec(&state).expect("serialize");
        let mut restored: crate::GameState = serde_json::from_slice(&encoded).expect("deserialize");
        assert_eq!(restored.pending_trade_offer(), state.pending_trade_offer());
        assert_eq!(
            restored.pending_trade_offer_cursor(),
            state.pending_trade_offer_cursor()
        );
        assert_eq!(
            restored.reply_to_trade_offer(1, false),
            state.reply_to_trade_offer(1, false)
        );
        assert_eq!(restored, state);
    }

    #[test]
    fn capital_selection_advances_season_and_builds_newspaper_before_stopping() {
        let mut state = game_state();
        state.turn.phase = crate::PhaseCode::CAPITAL_SELECTION;
        state.turn.economic_turn = 0;
        let stop = state.advance_turn(OPTIONS);
        assert!(
            matches!(
                stop,
                crate::TurnStop::TechnologyAdvance | crate::TurnStop::Newspaper
            ),
            "unexpected stop {stop:?}"
        );
        assert_eq!(state.turn.economic_turn, 1);
        if stop == crate::TurnStop::Newspaper {
            assert_eq!(state.turn.phase(), crate::PhaseCode::RETURN_TO_MAP);
            assert!(state.pending.newspaper_events.is_empty());
        } else {
            assert_eq!(state.turn.phase(), crate::PhaseCode::NEWSPAPER);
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
        state.set_game_data(crate::GameData::from_news_story_ids(story_ids));
        let stop = state.advance_turn(OPTIONS);
        assert_eq!(stop, crate::TurnStop::Newspaper);
        assert_eq!(state.turn.phase(), crate::PhaseCode::RETURN_TO_MAP);
        assert!(state.pending.newspaper_events.is_empty());
        assert!(state.news.pages[MajorNationId::new(0)].is_some());
    }

    #[test]
    fn newspaper_marks_queued_navy_growth_as_handled_reward_level() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].economy.pending_actions
            [crate::PendingActionKind::NavyGrowthReward] =
            crate::PendingActionState::new(crate::PendingActionStatus::QUEUED, Some(1));
        state.turn.phase = crate::PhaseCode::NEWSPAPER;
        assert_eq!(state.advance_turn(OPTIONS), crate::TurnStop::Newspaper);
        assert_eq!(
            state.nations.majors[&nation].economy.pending_actions
                [crate::PendingActionKind::NavyGrowthReward]
                .status(),
            crate::PendingActionStatus::from_retail(0x34)
        );
    }

    #[test]
    fn post_combat_diplomacy_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.append_land_battle_report(
            LandBattleOutcome::Fought,
            ProvinceId::new(0),
            NationId::new(0),
            NationId::new(1),
            &[],
            &[],
            true,
        );
        state.turn.phase = crate::PhaseCode::DIPLOMACY_OFFER;
        assert_eq!(
            state.advance_turn(OPTIONS),
            crate::TurnStop::PostCombatReports
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::ELIMINATION);
    }

    #[test]
    fn elimination_outcomes_are_explicit_turn_stops() {
        let mut eliminated = game_state();
        seed_town_tiles(&mut eliminated);
        eliminated.nations.set_country_status(
            eliminated.turn.active_nation,
            crate::CountryStatus::ProtectorateOf(NationId::new(1)),
        );
        eliminated.turn.phase = crate::PhaseCode::ELIMINATION;
        assert_eq!(
            eliminated.advance_turn(OPTIONS),
            crate::TurnStop::PlayerEliminated
        );
        assert_eq!(
            eliminated.turn.phase(),
            crate::PhaseCode::CITY_AND_TRANSPORT
        );

        let mut victory = game_state();
        let survivor = MajorNationId::new(0);
        victory.turn.active_nation = survivor.nation();
        victory
            .nations
            .append_owned_region_during_construction(survivor.nation(), crate::ProvinceId::new(0));
        victory.turn.phase = crate::PhaseCode::ELIMINATION;
        assert_eq!(victory.advance_turn(OPTIONS), crate::TurnStop::Victory);
        assert_eq!(victory.turn.phase(), crate::PhaseCode::CITY_AND_TRANSPORT);
    }

    #[test]
    fn decade_cinematic_is_an_explicit_turn_stop() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 40;
        state.turn.phase_state_by_decade[crate::Decade::Second as usize] = 1;
        state.turn.phase = crate::PhaseCode::QUARTER_GATE;
        assert_eq!(
            state.advance_turn(OPTIONS),
            crate::TurnStop::DecadeCinematic
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::SEASON_ADVANCE);
    }

    #[test]
    fn quiet_full_turn_stops_at_deal_book_then_returns_to_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        let stop = state.answer(TurnAnswer::EndOrders, WITH_ALERTS).unwrap();
        assert_eq!(stop, crate::TurnStop::DealBook);
        let paused = state.clone();
        assert_eq!(state.advance_turn(OPTIONS), stop);
        assert_eq!(state, paused);
        assert_eq!(state.turn.phase(), crate::PhaseCode::QUARTER_GATE);
        let start_turn = state.turn.economic_turn;
        let mut stop = state.answer(TurnAnswer::CloseDealBook, OPTIONS).unwrap();
        while let crate::TurnStop::TechnologyAdvance = stop {
            stop = state
                .answer(TurnAnswer::AcknowledgeTechnology, OPTIONS)
                .unwrap();
        }
        assert_eq!(stop, crate::TurnStop::Newspaper);
        let paused = state.clone();
        assert_eq!(state.advance_turn(OPTIONS), stop);
        assert_eq!(state, paused);
        assert_eq!(
            state
                .answer(TurnAnswer::CloseNewspaper, WITHOUT_MUSIC)
                .unwrap(),
            crate::TurnStop::PlayerOrders
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::STRATEGIC_MAP);
        assert_eq!(state.turn.economic_turn, start_turn + 1);
    }

    #[test]
    fn turn_alert_outcome_requires_a_fresh_finish_player_orders() {
        let mut state = game_state();
        seed_town_tiles(&mut state);
        state.turn.economic_turn = 3;
        state.turn.turn_flow_status_flags = 0x1010;
        state.diplomacy.last_diplomatic_effort_turn = 0;

        assert_eq!(
            state.answer(TurnAnswer::EndOrders, WITH_ALERTS).unwrap(),
            crate::TurnStop::TurnAlerts(vec![
                crate::TurnAlert::Treasury { prompt_code: 0x25 },
                crate::TurnAlert::Starvation,
            ])
        );
        assert_eq!(state.turn.phase(), crate::PhaseCode::STRATEGIC_MAP);

        assert!(!matches!(
            state.answer(TurnAnswer::EndOrders, WITH_ALERTS).unwrap(),
            crate::TurnStop::TurnAlerts(_)
        ));
        assert_ne!(state.turn.phase(), crate::PhaseCode::STRATEGIC_MAP);
    }

    #[test]
    fn opening_cinematic_movie_follows_entered_mode() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::DecadeCinematic;
        assert_eq!(state.opening_cinematic_movie(), crate::CinematicKind::Vote);
        state.continuation = crate::TurnContinuation::Victory;
        assert_eq!(state.opening_cinematic_movie(), crate::CinematicKind::Win);
        state.continuation = crate::TurnContinuation::PlayerEliminated;
        assert_eq!(state.opening_cinematic_movie(), crate::CinematicKind::Lose);
        state.continuation = crate::TurnContinuation::GreatPowerLoss;
        assert_eq!(state.opening_cinematic_movie(), crate::CinematicKind::Lose);
    }

    #[test]
    fn decade_cinematic_close_enters_council() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::DecadeCinematic;
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            crate::TurnStop::CouncilOfGovernors
        );
        assert!(matches!(
            state.continuation,
            crate::TurnContinuation::CouncilOfGovernors(crate::CouncilStage::Vote)
        ));
    }

    fn open_council_vote(turn: i32, winner: u8) -> GameState {
        let mut state = game_state();
        state.turn.economic_turn = turn;
        state.turn.phase = PhaseCode::QUARTER_GATE;
        state.diplomacy.last_processed_nation = Some(MajorNationId::new(winner));
        let rng = state.rng;
        assert_eq!(state.advance_turn(OPTIONS), TurnStop::DecadeCinematic);
        assert_eq!(state.opening_cinematic_movie(), CinematicKind::Vote);
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(state.rng, rng);
        state
    }

    #[test]
    fn player_can_decline_a_regular_council_win_and_continue_next_season() {
        let mut state = open_council_vote(40, 0);
        let rng = state.rng;
        assert_eq!(state.council_stage(), Some(CouncilStage::VictoryDecision));
        assert_eq!(
            state
                .answer(
                    TurnAnswer::CouncilVictory(CouncilDecision::ContinuePlaying),
                    OPTIONS
                )
                .unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(state.council_stage(), Some(CouncilStage::Vote));
        assert_eq!(state.diplomacy.last_processed_nation, None);
        assert_eq!(state.turn.phase(), PhaseCode::SEASON_ADVANCE);
        assert_eq!(state.turn.economic_turn, 40);
        assert_eq!(state.rng, rng);
        assert_eq!(
            state.answer(TurnAnswer::CloseCouncil, OPTIONS).unwrap(),
            TurnStop::Newspaper
        );
        assert_eq!(state.turn.economic_turn, 41);
    }

    #[test]
    fn council_win_reaches_scores_once_whether_accepted_or_mandatory() {
        for turn in [40, 400] {
            let mut state = open_council_vote(turn, 0);
            let rng = state.rng;
            let outcome = if turn == 40 {
                assert_eq!(state.council_stage(), Some(CouncilStage::VictoryDecision));
                state
                    .answer(
                        TurnAnswer::CouncilVictory(CouncilDecision::AcceptVictory),
                        OPTIONS,
                    )
                    .unwrap()
            } else {
                assert_eq!(state.council_stage(), Some(CouncilStage::Decided));
                state.answer(TurnAnswer::CloseCouncil, OPTIONS).unwrap()
            };
            assert_eq!(outcome, TurnStop::Victory);
            assert_eq!(state.opening_cinematic_movie(), CinematicKind::Win);
            assert_eq!(
                state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
                TurnStop::CouncilOfGovernors
            );
            assert_eq!(state.council_stage(), Some(CouncilStage::Victory));
            assert_eq!(
                state.answer(TurnAnswer::CloseCouncil, OPTIONS).unwrap(),
                TurnStop::GameScore
            );
            assert_eq!(
                state.answer(TurnAnswer::CloseGameScore, OPTIONS).unwrap(),
                TurnStop::HighScores
            );
            assert_eq!(state.advance_turn(OPTIONS), TurnStop::HighScores);
            assert_eq!(
                state.answer(TurnAnswer::CloseHighScores, OPTIONS).unwrap(),
                TurnStop::SessionEnded
            );
            assert_eq!(state.advance_turn(OPTIONS), TurnStop::SessionEnded);
            assert_eq!(
                state.diplomacy.last_processed_nation,
                Some(MajorNationId::new(0))
            );
            assert_eq!(state.turn.economic_turn, turn);
            assert_eq!(state.rng, rng);
        }
    }

    #[test]
    fn council_defeat_ends_the_session_instead_of_replaying_the_movie() {
        let mut state = open_council_vote(40, 1);
        let rng = state.rng;
        assert_eq!(state.council_stage(), Some(CouncilStage::Decided));
        assert_eq!(
            state.answer(TurnAnswer::CloseCouncil, OPTIONS).unwrap(),
            TurnStop::PlayerEliminated
        );
        assert_eq!(state.opening_cinematic_movie(), CinematicKind::Lose);
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            TurnStop::CouncilOfGovernors
        );
        assert_eq!(state.council_stage(), Some(CouncilStage::Defeat));
        assert_eq!(
            state.answer(TurnAnswer::CloseCouncil, OPTIONS).unwrap(),
            TurnStop::SessionEnded
        );
        assert_eq!(state.council_stage(), None);
        assert_eq!(state.rng, rng);
    }

    #[test]
    fn elimination_win_close_enters_game_score() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::Victory;
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            crate::TurnStop::GameScore
        );
        assert_eq!(
            state.answer(TurnAnswer::CloseGameScore, OPTIONS).unwrap(),
            crate::TurnStop::HighScores
        );
        assert_eq!(
            state.answer(TurnAnswer::CloseHighScores, OPTIONS).unwrap(),
            crate::TurnStop::SessionEnded
        );
    }

    #[test]
    fn pressure_loss_close_ends_the_session() {
        let mut state = game_state();
        state.continuation = crate::TurnContinuation::GreatPowerLoss;
        assert_eq!(
            state.answer(TurnAnswer::CloseCinematic, OPTIONS).unwrap(),
            crate::TurnStop::SessionEnded
        );
    }

    #[test]
    fn reports_pending_follows_the_battle_report_collection() {
        let mut state = game_state();
        assert!(!state.battle_reports_pending());
        state.append_land_battle_report(
            LandBattleOutcome::Fought,
            ProvinceId::new(0),
            NationId::new(0),
            NationId::new(1),
            &[],
            &[],
            true,
        );
        assert!(state.battle_reports_pending());
    }
}
