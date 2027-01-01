use crate::{
    DebtNotice, Difficulty, DiplomacyWarJoinPrompt, MajorNationId, NationId, Technology, TurnAdvice,
};
use bevy_ecs::prelude::*;
use enum_map::Enum;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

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
pub enum CouncilKind {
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
    pub phase: PhaseCode,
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
    pub const DEFAULT_COUNCILS: [u8; 12] = [0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1];

    pub fn council_this_turn(&self) -> Option<CouncilKind> {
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
    pub const fn planning_quarter(self) -> u32 {
        self.economic_turn.unsigned_abs() % 4
    }

    /// `economicTurn / 4`, the year-quarter count diplomacy scoring reads.
    pub const fn year_quarters(self) -> i32 {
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
    pub fn stop(&self) -> Option<TurnStop> {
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
}

/// Retail `TSimMgr::ReadFrom` discards the serialized turn phase, enters phase 4,
/// and immediately advances to the strategic map.
pub fn resume_retail_save_on_strategic_map(turn: &mut TurnState) {
    turn.phase = PhaseCode::STRATEGIC_MAP;
}
