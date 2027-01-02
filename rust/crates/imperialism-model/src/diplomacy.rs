use crate::diplomacy_phase::at_war;
use crate::*;
use bevy_ecs::prelude::*;
use enum_map::Enum;
use serde::{Deserialize, Serialize};

/// The authoritative bilateral relationship stored by retail diplomacy state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiplomaticRelationship {
    Alliance,
    NonAggressionPact,
    Peace,
    JoinedEmpire,
    War,
}

impl DiplomaticRelationship {
    pub const fn try_from_retail(value: i16) -> Option<Self> {
        match value {
            2 => Some(Self::Alliance),
            3 => Some(Self::NonAggressionPact),
            4 => Some(Self::Peace),
            5 => Some(Self::JoinedEmpire),
            6 => Some(Self::War),
            _ => None,
        }
    }

    pub const fn retail(self) -> i16 {
        match self {
            Self::Alliance => 2,
            Self::NonAggressionPact => 3,
            Self::Peace => 4,
            Self::JoinedEmpire => 5,
            Self::War => 6,
        }
    }
}

/// The bilateral diplomatic mission level stored by retail diplomacy state.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiplomaticMissionLevel {
    None,
    TradeConsulate,
    Embassy,
}

impl DiplomaticMissionLevel {
    pub const fn try_from_retail(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::TradeConsulate),
            2 => Some(Self::Embassy),
            _ => None,
        }
    }

    pub const fn retail(self) -> i16 {
        match self {
            Self::None => 0,
            Self::TradeConsulate => 1,
            Self::Embassy => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomaticCongressState {
    pub chairman: Option<MajorNationId>,
    pub counterpart: Option<MajorNationId>,
    pub chairman_support: i16,
    pub counterpart_support: i16,
    pub neutral_support: i16,
}

/// Diplomacy state. Retail regenerates the vote tiers for every ballot and
/// does not store them in v62 saves.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct DiplomacyState {
    pub standings: NationTable<NationTable<i16>>,
    pub relationships: NationTable<NationTable<DiplomaticRelationship>>,
    pub relationship_turns: NationTable<NationTable<Option<i16>>>,
    pub influence_thresholds: ProvinceTable<i16>,
    pub influence_sides: ProvinceTable<Option<MajorNationId>>,
    pub council_vote_tiers: ProvinceTable<Option<i16>>,
    pub last_diplomatic_effort_turn: i16,
    pub mission_levels: NationTable<NationTable<DiplomaticMissionLevel>>,
    pub congress: DiplomaticCongressState,
    pub special_relation_sources: MinorNationTable<Option<MajorNationId>>,
    pub special_relation_targets: MinorNationTable<Option<MajorNationId>>,
    pub last_processed_nation: Option<MajorNationId>,
}

impl DiplomacyState {
    /// `InitializeTDiplomacyTurnStateManagerDefaults` followed by
    /// `RebuildCivilianOrderCompatibilityMatrices` for a complete random-game nation table.
    pub fn for_random_start(
        human_nation: MajorNationId,
        difficulty: Difficulty,
        rng: &mut RetailCrtRng,
    ) -> Self {
        let human = human_nation.nation();
        let mut standings = NationTable::from_fn(|source| {
            NationTable::from_fn(|target| {
                if source == target {
                    0xff
                } else if source.get() >= MinorNationId::FIRST
                    && target.get() >= MinorNationId::FIRST
                {
                    if (source.get() - MinorNationId::FIRST) / 4
                        == (target.get() - MinorNationId::FIRST) / 4
                    {
                        0x96
                    } else {
                        0x6e
                    }
                } else if MajorNationId::from_nation(source).is_some()
                    && source != human
                    && difficulty > Difficulty::Normal
                {
                    if difficulty == Difficulty::NighOnImpossible {
                        0x69
                    } else {
                        0x64
                    }
                } else {
                    0x5a
                }
            })
        });
        let mut mission_levels = NationTable::from_fn(|source| {
            NationTable::from_fn(|target| {
                if MajorNationId::from_nation(source).is_some()
                    && MajorNationId::from_nation(target).is_some()
                    && source != target
                {
                    DiplomaticMissionLevel::Embassy
                } else {
                    DiplomaticMissionLevel::None
                }
            })
        });

        if difficulty == Difficulty::Introductory {
            let first_minor = (rng.next_rand() as u8 % 4) * 4 + MinorNationId::FIRST;
            for target in first_minor..first_minor + 4 {
                let target = NationId::new(target);
                let human = human_nation.nation();
                mission_levels[human][target] = DiplomaticMissionLevel::TradeConsulate;
                mission_levels[target][human] = DiplomaticMissionLevel::TradeConsulate;
                standings[human][target] = 0x6e;
                standings[target][human] = 0x6e;
            }
        }

        if difficulty > Difficulty::Normal {
            for source in MajorNationId::all() {
                if source == human_nation {
                    continue;
                }
                let target = NationId::new(
                    rng.next_rand() as u8 % MinorNationId::COUNT + MinorNationId::FIRST,
                );
                let source = source.nation();
                mission_levels[source][target] = DiplomaticMissionLevel::TradeConsulate;
                mission_levels[target][source] = DiplomaticMissionLevel::TradeConsulate;
                standings[source][target] = 0x6e;
                standings[target][source] = 0x6e;
            }
        }

        if difficulty == Difficulty::NighOnImpossible {
            for source in MajorNationId::all() {
                if source == human_nation {
                    continue;
                }
                for target in MajorNationId::all() {
                    if target == human_nation {
                        continue;
                    }
                    let source = source.nation();
                    let target = target.nation();
                    standings[source][target] = 0x6e;
                    standings[target][source] = 0x6e;
                }
            }
        }

        Self {
            standings,
            relationships: NationTable::from_fn(|_| {
                NationTable::from_fn(|_| DiplomaticRelationship::Peace)
            }),
            relationship_turns: NationTable::default(),
            influence_thresholds: ProvinceTable::default(),
            influence_sides: ProvinceTable::default(),
            council_vote_tiers: ProvinceTable::default(),
            last_diplomatic_effort_turn: 0,
            mission_levels,
            congress: DiplomaticCongressState {
                chairman: None,
                counterpart: None,
                chairman_support: 0,
                counterpart_support: 0,
                neutral_support: 0,
            },
            special_relation_sources: MinorNationTable::default(),
            special_relation_targets: MinorNationTable::default(),
            last_processed_nation: None,
        }
    }
}

/// A bilateral trade-preference score.
///
/// Retail recognizes several named steps, but save data can carry other
/// scores, so this is deliberately not a closed enum.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct TradePolicyScore(i32);

impl TradePolicyScore {
    pub const NEUTRAL: Self = Self(100);
    pub const BOYCOTT: Self = Self(300);

    /// Player-selectable trade policies in diplomacy panel order.
    pub const PLAYER_CHOICES: [Self; 7] = [
        Self(95),
        Self(90),
        Self(75),
        Self(50),
        Self(25),
        Self(0),
        Self::BOYCOTT,
    ];

    pub const fn new(score: i32) -> Self {
        Self(score)
    }

    pub const fn get(self) -> i32 {
        self.0
    }

    pub const fn retail(self) -> i32 {
        self.0
    }

    pub const fn decrement_step(self, treasury: i32) -> Self {
        match self.0 {
            100 => Self(95),
            95 => Self(90),
            90 => Self(75),
            75 if treasury > 10_000 => Self(50),
            _ => self,
        }
    }
}

impl Default for TradePolicyScore {
    fn default() -> Self {
        Self::NEUTRAL
    }
}

/// A current diplomatic grant to one nation.
///
/// `None` in the owning table means no grant. A present zero-valued grant is
/// retained because it still participates in retail diplomacy processing.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyGrant {
    pub amount: i32,
    pub recurring: bool,
}

impl DiplomacyGrant {
    /// Player-selectable amounts for both one-time and recurring grants.
    pub const PLAYER_AMOUNTS: [i32; 4] = [1_000, 3_000, 5_000, 10_000];
}

/// A proposed diplomatic relationship with one nation.
///
/// The retail save stores these as numeric proposal codes. The core keeps the
/// relationship meaning; absent entries have no current policy.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiplomacyPolicy {
    JoinEmpire,
    Alliance,
    NonAggressionPact,
    PeaceTreaty,
    DeclareWar,
    JoinEmpireWithWarEntanglements,
    BuildConsulate,
    BuildEmbassy,
}

impl DiplomacyPolicy {
    pub const fn try_from_retail(value: i16) -> Option<Self> {
        match value {
            0x12d => Some(Self::JoinEmpire),
            0x12e => Some(Self::Alliance),
            0x12f => Some(Self::NonAggressionPact),
            0x130 => Some(Self::PeaceTreaty),
            0x131 => Some(Self::DeclareWar),
            0x132 => Some(Self::JoinEmpireWithWarEntanglements),
            0x133 => Some(Self::BuildConsulate),
            0x134 => Some(Self::BuildEmbassy),
            _ => None,
        }
    }

    pub const fn retail(self) -> i16 {
        match self {
            Self::JoinEmpire => 0x12d,
            Self::Alliance => 0x12e,
            Self::NonAggressionPact => 0x12f,
            Self::PeaceTreaty => 0x130,
            Self::DeclareWar => 0x131,
            Self::JoinEmpireWithWarEntanglements => 0x132,
            Self::BuildConsulate => 0x133,
            Self::BuildEmbassy => 0x134,
        }
    }
}

/// One human war-join dialog from `ProcessQueuedWarTransitions`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyWarJoinPrompt {
    pub nation: MajorNationId,
    pub target: NationId,
    pub source: NationId,
    pub kind: DiplomacyWarJoinKind,
    pub cursor: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiplomacyWarJoinKind {
    DefendMinor,
    AnnexMinor,
    JoinTargetAlly,
    JoinSourceAlly,
}

impl DiplomacyWarJoinPrompt {
    /// TOffersPanelView::PoseWarOffer excludes existing enemies from the warning.
    pub fn warns_of_entanglements(self, diplomacy: &DiplomacyState) -> bool {
        let player = self.nation.nation();
        MajorNationId::all().any(|major| {
            let other = major.nation();
            !at_war(other, player, diplomacy)
                && match self.kind {
                    DiplomacyWarJoinKind::DefendMinor | DiplomacyWarJoinKind::AnnexMinor => {
                        other != self.source && at_war(other, self.target, diplomacy)
                    }
                    DiplomacyWarJoinKind::JoinTargetAlly => {
                        diplomacy.relationships[self.source][other]
                            == DiplomaticRelationship::Alliance
                    }
                    // Retail always uses the ordinary letter for the aggressor's ally.
                    DiplomacyWarJoinKind::JoinSourceAlly => false,
                }
        })
    }
}

/// Retail `proposalArrayMode` values written by
/// `ValidateDiplomacyActionTypeAgainstTargetAndSetRejectCode` and the grant-funds
/// failure path.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlayerDiplomacyRejection {
    EmbassyRequired,
    AlreadyAtWar,
    AllianceRequiresGreatPower,
    PeaceRequiresOngoingWar,
    AlreadyDeclaringWar,
    TradeConsulateRequired,
    AlliedNationCannotBeBoycotted,
    ConsulateAlreadyPresent,
    EmbassyRequiresConsulate,
    EmbassyAlreadyPresent,
    TargetIsColony,
    TargetIsNotIndependent,
    NonAggressionPactRequiresMinor,
    AlreadyHaveNonAggressionPact,
    AlreadyAllied,
    JoinEmpireRequiresMinor,
    InsufficientEmbassyFunds,
    InsufficientConsulateFunds,
    InsufficientGrantFunds,
}

impl PlayerDiplomacyRejection {
    pub const fn proposal_mode(self) -> i16 {
        match self {
            Self::EmbassyRequired => 1,
            Self::AlreadyAtWar => 2,
            Self::AllianceRequiresGreatPower => 3,
            Self::PeaceRequiresOngoingWar => 5,
            Self::AlreadyDeclaringWar => 6,
            Self::TradeConsulateRequired => 7,
            Self::AlliedNationCannotBeBoycotted => 8,
            Self::ConsulateAlreadyPresent => 9,
            Self::EmbassyRequiresConsulate => 0xa,
            Self::EmbassyAlreadyPresent => 0xb,
            Self::TargetIsColony => 0xc,
            Self::TargetIsNotIndependent => 0xd,
            Self::NonAggressionPactRequiresMinor => 0xf,
            Self::AlreadyHaveNonAggressionPact => 0x10,
            Self::AlreadyAllied => 0x11,
            Self::JoinEmpireRequiresMinor => 0x12,
            Self::InsufficientEmbassyFunds => 0x15,
            Self::InsufficientConsulateFunds => 0x16,
            Self::InsufficientGrantFunds => 0x17,
        }
    }
}

/// Retail `eDipAction` used by the diplomacy map click and cursor paths.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
#[repr(u8)]
pub enum DiplomacyMapAction {
    None = 0,
    SelectedNation = 1,
    JoinEmpire = 2,
    Alliance = 3,
    NonAggressionPact = 4,
    PeaceTreaty = 5,
    DeclareWar = 6,
    OneTimeGrant = 7,
    RecurringGrant = 8,
    TradeSubsidy = 9,
    TradePolicy = 10,
    Boycott = 11,
    LinkTradePolicy = 12,
    InspectNation = 13,
    BuildConsulate = 14,
    BuildEmbassy = 15,
}

impl DiplomacyMapAction {
    pub const fn policy(self) -> Option<DiplomacyPolicy> {
        match self {
            Self::JoinEmpire => Some(DiplomacyPolicy::JoinEmpire),
            Self::Alliance => Some(DiplomacyPolicy::Alliance),
            Self::NonAggressionPact => Some(DiplomacyPolicy::NonAggressionPact),
            Self::PeaceTreaty => Some(DiplomacyPolicy::PeaceTreaty),
            Self::DeclareWar => Some(DiplomacyPolicy::DeclareWar),
            Self::BuildConsulate => Some(DiplomacyPolicy::BuildConsulate),
            Self::BuildEmbassy => Some(DiplomacyPolicy::BuildEmbassy),
            _ => None,
        }
    }
}

impl DiplomacyPolicy {
    pub const fn map_action(self) -> Option<DiplomacyMapAction> {
        match self {
            Self::JoinEmpire => Some(DiplomacyMapAction::JoinEmpire),
            Self::Alliance => Some(DiplomacyMapAction::Alliance),
            Self::NonAggressionPact => Some(DiplomacyMapAction::NonAggressionPact),
            Self::PeaceTreaty => Some(DiplomacyMapAction::PeaceTreaty),
            Self::DeclareWar => Some(DiplomacyMapAction::DeclareWar),
            Self::BuildConsulate => Some(DiplomacyMapAction::BuildConsulate),
            Self::BuildEmbassy => Some(DiplomacyMapAction::BuildEmbassy),
            Self::JoinEmpireWithWarEntanglements => None,
        }
    }

    pub const fn construction_cost(self) -> Option<(i32, PlayerDiplomacyRejection)> {
        match self {
            Self::BuildConsulate => {
                Some((500, PlayerDiplomacyRejection::InsufficientConsulateFunds))
            }
            Self::BuildEmbassy => Some((5_000, PlayerDiplomacyRejection::InsufficientEmbassyFunds)),
            _ => None,
        }
    }

    pub const fn requires_entanglement_check(self) -> bool {
        matches!(self, Self::JoinEmpire | Self::Alliance)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_start_diplomacy_preserves_retail_matrix_order_and_consortiums() {
        let mut rng = RetailCrtRng::from_state(1);
        let state =
            DiplomacyState::for_random_start(MajorNationId::new(6), Difficulty::Normal, &mut rng);

        assert_eq!(state.standings[NationId::new(0)][NationId::new(0)], 0xff);
        assert_eq!(state.standings[NationId::new(0)][NationId::new(1)], 0x5a);
        assert_eq!(state.standings[NationId::new(7)][NationId::new(10)], 0x96);
        assert_eq!(state.standings[NationId::new(7)][NationId::new(11)], 0x6e);
        assert_eq!(
            state.mission_levels[NationId::new(0)][NationId::new(1)],
            DiplomaticMissionLevel::Embassy
        );
        assert_eq!(
            state.mission_levels[NationId::new(0)][NationId::new(7)],
            DiplomaticMissionLevel::None
        );
        assert_eq!(rng.state(), 1, "Normal initialization consumes no CRT draw");
    }

    #[test]
    fn introductory_and_hard_diplomacy_consume_only_the_recovered_consulate_draws() {
        let mut introductory_rng = RetailCrtRng::from_state(1);
        let introductory = DiplomacyState::for_random_start(
            MajorNationId::new(6),
            Difficulty::Introductory,
            &mut introductory_rng,
        );
        assert_eq!(introductory_rng.state(), 2_745_024);
        for target in 11..15 {
            assert_eq!(
                introductory.mission_levels[NationId::new(6)][NationId::new(target)],
                DiplomaticMissionLevel::TradeConsulate
            );
        }

        let mut hard_rng = RetailCrtRng::from_state(1);
        let hard = DiplomacyState::for_random_start(
            MajorNationId::new(6),
            Difficulty::Hard,
            &mut hard_rng,
        );
        let mut expected_rng = RetailCrtRng::from_state(1);
        for _ in 0..MajorNationId::COUNT - 1 {
            expected_rng.next_rand();
        }
        assert_eq!(hard_rng, expected_rng);
        assert_eq!(
            hard.mission_levels[NationId::new(0)][NationId::new(16)],
            DiplomaticMissionLevel::TradeConsulate
        );
    }

    #[test]
    fn nigh_on_impossible_overwrites_ai_diagonal_standings_like_retail() {
        let mut rng = RetailCrtRng::from_state(1);
        let state = DiplomacyState::for_random_start(
            MajorNationId::new(6),
            Difficulty::NighOnImpossible,
            &mut rng,
        );

        assert_eq!(state.standings[NationId::new(0)][NationId::new(0)], 0x6e);
        assert_eq!(state.standings[NationId::new(6)][NationId::new(6)], 0xff);
    }
}
