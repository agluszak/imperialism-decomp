use crate::diplomacy_phase::relationships::apply_peace_relationship;
use crate::diplomacy_phase::{
    at_war, has_alliance_guard, owner_slot, set_colony_boycott, war_stamp_stale,
};
use crate::military::military_power_score;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::trade::{set_diplomacy_grant, set_trade_policy};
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
    pub(crate) fn for_random_start(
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

    pub(crate) const fn decrement_step(self, treasury: i32) -> Self {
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

/// Outcome of one diplomacy-resolution pass.
///
/// Retail stops for a human offer dialog during replies, then later for a
/// war-join dialog while processing the first queued war transition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "prompt", rename_all = "snake_case")]
pub enum DiplomacyPhaseResult {
    Resolved,
    Offer(DiplomacyOfferPrompt),
    WarJoin(DiplomacyWarJoinPrompt),
}

/// One human offer that retail would pose as a diplomacy-offer dialog.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyOfferPrompt {
    pub nation: MajorNationId,
    pub source: NationId,
    pub policy: DiplomacyPolicy,
}

/// One human war-join dialog from `ProcessQueuedWarTransitions`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DiplomacyWarJoinPrompt {
    pub nation: MajorNationId,
    pub target: NationId,
    pub source: NationId,
    pub kind: DiplomacyWarJoinKind,
    pub(crate) cursor: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DiplomacyWarJoinKind {
    DefendMinor,
    AnnexMinor,
    JoinTargetAlly,
    JoinSourceAlly,
}

impl DiplomacyOfferPrompt {
    /// Whether the incoming proposal warns about a third major power.
    /// Peace can cost an alliance, whereas an alliance can start a war.
    pub fn warns_of_entanglements(self, diplomacy: &DiplomacyState) -> bool {
        let player = self.nation.nation();
        match self.policy {
            DiplomacyPolicy::Alliance | DiplomacyPolicy::PeaceTreaty => {
                MajorNationId::all().any(|major| {
                    let other = major.nation();
                    other != player
                        && other != self.source
                        && at_war(other, self.source, diplomacy)
                        && if self.policy == DiplomacyPolicy::Alliance {
                            !at_war(player, other, diplomacy)
                        } else {
                            diplomacy.relationships[player][other]
                                == DiplomaticRelationship::Alliance
                        }
                })
            }
            DiplomacyPolicy::JoinEmpireWithWarEntanglements => true,
            _ => false,
        }
    }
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

/// Why a click on the diplomacy map posted nothing. The game is unchanged.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlayerDiplomacyRefusal {
    /// The player clicked their own nation.
    SelectedNation,
    Rejected(PlayerDiplomacyRejection),
    /// The map accepted the action, but the power could not post it.
    /// Keep retail's distinct outcome while explaining the failure to the player.
    NotApplied(PlayerDiplomacyRejection),
    /// Repeat the order with the entanglements confirmed to post it.
    NeedsEntanglementConfirmation,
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
    const fn policy(self) -> Option<DiplomacyPolicy> {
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

    const fn construction_cost(self) -> Option<(i32, PlayerDiplomacyRejection)> {
        match self {
            Self::BuildConsulate => {
                Some((500, PlayerDiplomacyRejection::InsufficientConsulateFunds))
            }
            Self::BuildEmbassy => Some((5_000, PlayerDiplomacyRejection::InsufficientEmbassyFunds)),
            _ => None,
        }
    }

    const fn requires_entanglement_check(self) -> bool {
        matches!(self, Self::JoinEmpire | Self::Alliance)
    }
}

/// Toggles one grant selected on the player diplomacy map.
///
/// Retail lets an existing matching grant be withdrawn directly. Posting or
/// replacing a grant requires an independent foreign nation and an embassy.
pub fn toggle_player_diplomacy_grant(
    source: MajorNationId,
    target: NationId,
    grant: DiplomacyGrant,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) -> Result<(), PlayerDiplomacyRefusal> {
    assert!(
        nations.read(source, eligible).0,
        "player diplomacy orders require a diplomacy-eligible major nation"
    );
    assert!(
        DiplomacyGrant::PLAYER_AMOUNTS.contains(&grant.amount),
        "player diplomacy grants use one of the four recovered amounts"
    );
    if source.nation() == target {
        return Err(PlayerDiplomacyRefusal::SelectedNation);
    }

    if nations
        .read(source, foreign_policies)
        .diplomacy_grants_by_nation[target]
        == Some(grant)
    {
        let removed = set_diplomacy_grant(
            source,
            target,
            None,
            nations,
            treasuries,
            foreign_policies,
            credits,
        );
        debug_assert!(removed, "removing a grant cannot fail");
        return Ok(());
    }

    let action = if grant.recurring {
        DiplomacyMapAction::RecurringGrant
    } else {
        DiplomacyMapAction::OneTimeGrant
    };
    if let Err(rejection) = validate_player_diplomacy_action(
        source,
        target,
        action,
        turn,
        diplomacy,
        nations,
        statuses,
        &treasuries.as_readonly(),
    ) {
        return Err(PlayerDiplomacyRefusal::Rejected(rejection));
    }

    if set_diplomacy_grant(
        source,
        target,
        Some(grant),
        nations,
        treasuries,
        foreign_policies,
        credits,
    ) {
        Ok(())
    } else {
        Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::InsufficientGrantFunds,
        ))
    }
}

/// TDiplomacyMapView::DoMouseCommand validates the selected row even
/// when the player asks for the least subsidy that wins a minor's trade.
pub fn apply_player_trade_policy(
    source: MajorNationId,
    target: NationId,
    policy: TradePolicyScore,
    seek_favorite: bool,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    trade_policies: &mut Query<&mut TradePolicies>,
    eligible: &Query<&DiplomacyEligible>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) -> Result<(), PlayerDiplomacyRefusal> {
    assert!(
        nations.read(source, eligible).0,
        "player diplomacy orders require a diplomacy-eligible major nation"
    );
    assert!(
        TradePolicyScore::PLAYER_CHOICES.contains(&policy),
        "player trade policy uses one of the seven recovered scores"
    );
    if source.nation() == target {
        return Err(PlayerDiplomacyRefusal::SelectedNation);
    }
    let action = if policy == TradePolicyScore::BOYCOTT {
        DiplomacyMapAction::Boycott
    } else {
        DiplomacyMapAction::TradeSubsidy
    };
    if let Err(rejection) = validate_player_diplomacy_action(
        source,
        target,
        action,
        turn,
        diplomacy,
        nations,
        statuses,
        &treasuries.as_readonly(),
    ) {
        return Err(PlayerDiplomacyRefusal::Rejected(rejection));
    }

    if seek_favorite && let Some(minor) = MinorNationId::try_new(target.get()) {
        set_trade_policy(
            source,
            target,
            TradePolicyScore::NEUTRAL,
            nations,
            treasuries,
            trade_policies,
            foreign_policies,
            credits,
        );
        for subsidy in TradePolicyScore::PLAYER_CHOICES {
            if subsidy == TradePolicyScore::BOYCOTT
                || favorite_trade_partner(
                    minor,
                    turn,
                    diplomacy,
                    nations,
                    statuses,
                    &trade_policies.as_readonly(),
                ) == Some(source)
            {
                break;
            }
            set_trade_policy(
                source,
                target,
                subsidy,
                nations,
                treasuries,
                trade_policies,
                foreign_policies,
                credits,
            );
        }
        return Ok(());
    }

    let current = nations.read(source, trade_policies).0[target];
    let next = if current == policy {
        TradePolicyScore::NEUTRAL
    } else {
        policy
    };
    set_trade_policy(
        source,
        target,
        next,
        nations,
        treasuries,
        trade_policies,
        foreign_policies,
        credits,
    );
    Ok(())
}

/// Toggles one treaty selected on the player diplomacy map.
///
/// Matching a posted policy retracts it, including the consulate/embassy
/// treasury refund. Alliance and join-empire inherit the target's wars only
/// after `confirm_entanglements`.
pub fn toggle_player_diplomacy_policy(
    source: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    confirm_entanglements: bool,
    world: &mut World,
) -> Result<(), PlayerDiplomacyRefusal> {
    world.access(
        |nations: Res<NationEntities>, eligible: Query<&DiplomacyEligible>| {
            assert!(
                nations.read(source, &eligible).0,
                "player diplomacy orders require a diplomacy-eligible major nation"
            )
        },
    );
    let action = policy
        .map_action()
        .expect("player diplomacy map posts one of the seven treaty actions");
    if source.nation() == target {
        return Err(PlayerDiplomacyRefusal::SelectedNation);
    }

    if world.access(
        |nations: Res<NationEntities>, foreign_policies: Query<&ForeignPolicies>| {
            nations
                .read(source, &foreign_policies)
                .diplomacy_policy_by_nation[target]
                == Some(policy)
        },
    ) {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>| {
                nations
                    .write(source, &mut foreign_policies)
                    .diplomacy_policy_by_nation[target] = None;
                if let Some((cost, _)) = policy.construction_cost() {
                    nations.write(source, &mut treasuries).0 += cost;
                }
            },
        );
        return Ok(());
    }

    if let Err(rejection) = world.access(
        |turn: Res<TurnState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         treasuries: Query<&Treasury>| {
            validate_player_diplomacy_action(
                source,
                target,
                action,
                &turn,
                &diplomacy,
                &nations,
                &statuses,
                &treasuries,
            )
        },
    ) {
        return Err(PlayerDiplomacyRefusal::Rejected(rejection));
    }
    if policy.requires_entanglement_check()
        && !confirm_entanglements
        && has_alliance_guard(target, source.nation(), world.resource())
    {
        return Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation);
    }

    // The map records the declaration now. Diplomacy resolution queues the war.
    if policy == DiplomacyPolicy::DeclareWar {
        if world.resource::<DiplomacyState>().relationships[target][source.nation()]
            == DiplomaticRelationship::Alliance
        {
            apply_peace_relationship(source.nation(), target, true, world);
        }
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>| {
                set_diplomacy_grant(
                    source,
                    target,
                    None,
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                );
            },
        );
    }
    world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            match apply_diplomacy_policy(
                source,
                target,
                policy,
                &diplomacy,
                &nations,
                &mut treasuries,
                &mut foreign_policies,
                &credits,
            ) {
                Ok(()) => Ok(()),
                Err(reason) => Err(PlayerDiplomacyRefusal::NotApplied(reason)),
            }
        },
    )
}

/// Toggles the colony-boycott flag for a foreign nation that the player does
/// not itself control.
pub fn toggle_player_colony_boycott(
    source: MajorNationId,
    target: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &mut Query<&mut TradePolicies>,
    eligible: &Query<&DiplomacyEligible>,
    boycotts: &mut Query<&mut ColonyBoycotts>,
) -> Result<(), PlayerDiplomacyRefusal> {
    assert!(
        nations.read(source, eligible).0,
        "player diplomacy orders require a diplomacy-eligible major nation"
    );
    if source.nation() == target {
        return Err(PlayerDiplomacyRefusal::SelectedNation);
    }
    if !nations.contains(target) {
        return Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::TargetIsNotIndependent,
        ));
    }
    if owner_slot(target, nations, statuses) == source.nation() {
        return Ok(());
    }
    let enabled = nations.read(source, boycotts).0[target] == 0;
    set_colony_boycott(
        source,
        target,
        enabled,
        nations,
        statuses,
        trade_policies,
        boycotts,
    );
    Ok(())
}

pub fn diplomacy_standing(source: NationId, target: NationId, diplomacy: &DiplomacyState) -> i16 {
    diplomacy.standings[source][target]
}

/// Retail previews only `IsActionAllowed`. Include the later posting check
/// so the cursor reflects grants already committed, and allow retraction
/// even if the player could no longer pay for a new mission.
pub fn player_diplomacy_map_action_is_valid(
    source: MajorNationId,
    target: NationId,
    action: DiplomacyMapAction,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &Query<&Treasury>,
    foreign_policies: &Query<&ForeignPolicies>,
    credits: &Query<&Credit>,
) -> bool {
    if source.nation() == target {
        return false;
    }
    if let Some(policy) = action.policy() {
        if nations
            .read(source, foreign_policies)
            .diplomacy_policy_by_nation[target]
            == Some(policy)
        {
            return true;
        }
        if diplomacy_policy_charge(
            source,
            target,
            policy,
            diplomacy,
            nations,
            treasuries,
            foreign_policies,
            credits,
        )
        .is_err()
        {
            return false;
        }
    }
    validate_player_diplomacy_action(
        source, target, action, turn, diplomacy, nations, statuses, treasuries,
    )
    .is_ok()
}

fn validate_player_diplomacy_action(
    source: MajorNationId,
    target: NationId,
    action: DiplomacyMapAction,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &Query<&Treasury>,
) -> Result<(), PlayerDiplomacyRejection> {
    let source_nation = source.nation();
    match nations.get(target, statuses).copied() {
        Some(CountryStatus::ColonyOf(_)) => {
            return Err(PlayerDiplomacyRejection::TargetIsColony);
        }
        Some(CountryStatus::ProtectorateOf(_)) | None => {
            return Err(PlayerDiplomacyRejection::TargetIsNotIndependent);
        }
        Some(CountryStatus::Independent) => {}
    }

    let mission = diplomacy.mission_levels[source_nation][target];
    let relationship = diplomacy.relationships[source_nation][target];
    let at_war = relationship == DiplomaticRelationship::War;
    match action {
        DiplomacyMapAction::JoinEmpire => {
            if mission != DiplomaticMissionLevel::Embassy {
                return Err(PlayerDiplomacyRejection::EmbassyRequired);
            }
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyAtWar);
            }
            if MajorNationId::from_nation(target).is_some() {
                return Err(PlayerDiplomacyRejection::JoinEmpireRequiresMinor);
            }
        }
        DiplomacyMapAction::Alliance => {
            if MajorNationId::from_nation(target).is_none() {
                return Err(PlayerDiplomacyRejection::AllianceRequiresGreatPower);
            }
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyAtWar);
            }
            if relationship == DiplomaticRelationship::Alliance {
                return Err(PlayerDiplomacyRejection::AlreadyAllied);
            }
        }
        DiplomacyMapAction::NonAggressionPact => {
            if mission != DiplomaticMissionLevel::Embassy {
                return Err(PlayerDiplomacyRejection::EmbassyRequired);
            }
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyAtWar);
            }
            if relationship == DiplomaticRelationship::NonAggressionPact {
                return Err(PlayerDiplomacyRejection::AlreadyHaveNonAggressionPact);
            }
            if MajorNationId::from_nation(target).is_some() {
                return Err(PlayerDiplomacyRejection::NonAggressionPactRequiresMinor);
            }
        }
        DiplomacyMapAction::PeaceTreaty => {
            if !war_stamp_stale(source_nation, target, turn, diplomacy) {
                return Err(PlayerDiplomacyRejection::PeaceRequiresOngoingWar);
            }
        }
        DiplomacyMapAction::DeclareWar => {
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyDeclaringWar);
            }
        }
        DiplomacyMapAction::OneTimeGrant | DiplomacyMapAction::RecurringGrant => {
            if mission != DiplomaticMissionLevel::Embassy {
                return Err(PlayerDiplomacyRejection::EmbassyRequired);
            }
        }
        DiplomacyMapAction::TradeSubsidy => {
            if mission == DiplomaticMissionLevel::None {
                return Err(PlayerDiplomacyRejection::TradeConsulateRequired);
            }
        }
        DiplomacyMapAction::Boycott => {
            if relationship == DiplomaticRelationship::Alliance {
                return Err(PlayerDiplomacyRejection::AlliedNationCannotBeBoycotted);
            }
        }
        DiplomacyMapAction::BuildConsulate => {
            if mission != DiplomaticMissionLevel::None {
                return Err(PlayerDiplomacyRejection::ConsulateAlreadyPresent);
            }
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyAtWar);
            }
        }
        DiplomacyMapAction::BuildEmbassy => {
            if mission == DiplomaticMissionLevel::None {
                return Err(PlayerDiplomacyRejection::EmbassyRequiresConsulate);
            }
            if mission == DiplomaticMissionLevel::Embassy {
                return Err(PlayerDiplomacyRejection::EmbassyAlreadyPresent);
            }
            if at_war {
                return Err(PlayerDiplomacyRejection::AlreadyAtWar);
            }
        }
        DiplomacyMapAction::None
        | DiplomacyMapAction::SelectedNation
        | DiplomacyMapAction::TradePolicy
        | DiplomacyMapAction::LinkTradePolicy
        | DiplomacyMapAction::InspectNation => {}
    }
    // IsActionAllowed requires cash on hand for player construction even
    // when the additional diplomacy budget would cover the difference.
    if let Some((cost, reason)) = action.policy().and_then(DiplomacyPolicy::construction_cost)
        && nations.read(source, treasuries).0 < cost
    {
        return Err(reason);
    }
    Ok(())
}

/// The posting rules from `TGreatPower::SetDiplomacyPolicyTo` apply both
/// to the player and to the foreign minister.
fn diplomacy_policy_charge(
    source: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &Query<&Treasury>,
    foreign_policies: &Query<&ForeignPolicies>,
    credits: &Query<&Credit>,
) -> Result<i32, PlayerDiplomacyRejection> {
    if matches!(
        policy,
        DiplomacyPolicy::JoinEmpire
            | DiplomacyPolicy::Alliance
            | DiplomacyPolicy::NonAggressionPact
    ) && diplomacy.mission_levels[source.nation()][target] != DiplomaticMissionLevel::Embassy
    {
        return Err(PlayerDiplomacyRejection::EmbassyRequired);
    }
    let Some((cost, reason)) = policy.construction_cost() else {
        return Ok(0);
    };

    let available = nations
        .read(source, credits)
        .available_diplomacy_budget(nations.read(source, treasuries).0)
        - nations.read(source, foreign_policies).grant_total_cost;
    if available < cost {
        return Err(reason);
    }
    Ok(cost)
}

pub(crate) fn apply_diplomacy_policy(
    source: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    foreign_policies: &mut Query<&mut ForeignPolicies>,
    credits: &Query<&Credit>,
) -> Result<(), PlayerDiplomacyRejection> {
    let cost = diplomacy_policy_charge(
        source,
        target,
        policy,
        diplomacy,
        nations,
        &treasuries.as_readonly(),
        &foreign_policies.as_readonly(),
        credits,
    )?;

    nations.write(source, treasuries).0 -= cost;
    nations
        .write(source, foreign_policies)
        .diplomacy_policy_by_nation[target] = Some(policy);
    Ok(())
}

/// Exports shown on the diplomacy map's trade key. TInfoPanelView::SetInfoCountry
/// uses the third market offer table for major nations and resource abundance
/// for minors. TMapKey suppresses the icons for nations in anarchy.
pub fn diplomacy_exports(
    nation: NationId,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    minor_trade: &Query<&MinorTradeState>,
) -> [Option<ResourceKind>; 4] {
    let mut exports = [None; 4];
    if matches!(
        nations.get(nation, statuses).copied(),
        None | Some(CountryStatus::ProtectorateOf(_))
    ) {
        return exports;
    }
    if MajorNationId::from_nation(nation).is_some() {
        use TradeCommodity::{Arms, Clothing, Furniture, Hardware};
        let goods = [Clothing, Furniture, Hardware, Arms]
            .into_iter()
            .filter(|&good| market.rows[good].maximum_offer_by_nation[nation] != 0);
        for (slot, good) in exports.iter_mut().zip(goods) {
            *slot = Some(good.resource());
        }
    } else {
        use ResourceKind::{Coal, Cotton, Horses, Iron, Oil, Timber, Wool};

        let mut counts = nations
            .read(MinorNationId::new(nation.get()), minor_trade)
            .independent_resource_counts;
        if !technology.advanced_production_unlocked() {
            counts[Oil] = 0;
        }
        // Retail swaps on each strictly larger count. A stable sort would
        // produce different results for tied resources after a swap.
        let mut goods = [Cotton, Wool, Timber, Coal, Iron, Horses, Oil];
        for (i, slot) in exports.iter_mut().enumerate() {
            for j in i + 1..goods.len() {
                if counts[goods[j]] > counts[goods[i]] {
                    goods.swap(i, j);
                }
            }
            *slot = (counts[goods[i]] > 0).then_some(goods[i]);
        }
    }
    exports
}

/// Retail nation information panel military classification.
pub fn diplomacy_military_power_band(
    nation: MajorNationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> u8 {
    let scores = MajorNationId::all()
        .filter(|&candidate| {
            nation_is_eligible_for_optional_phase(candidate.nation(), nations, statuses)
        })
        .map(|candidate| military_power_score(candidate, units, navy) as f32)
        .collect::<Vec<_>>();
    classify_diplomacy_information_band(military_power_score(nation, units, navy) as f32, &scores)
}

/// Retail nation information panel industry classification.
pub fn diplomacy_industry_band(
    nation: MajorNationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    production: &Query<&Production>,
) -> u8 {
    let scores = MajorNationId::all()
        .filter(|&candidate| {
            nation_is_eligible_for_optional_phase(candidate.nation(), nations, statuses)
        })
        .map(|candidate| diplomacy_industry_score(candidate, nations, production) as f32)
        .collect::<Vec<_>>();
    classify_diplomacy_information_band(
        diplomacy_industry_score(nation, nations, production) as f32,
        &scores,
    )
}

/// Retail `TDiplomacyMgr::GetFavoriteTradePartner` read model.
pub fn favorite_trade_partner(
    minor: MinorNationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    trade_policies: &Query<&TradePolicies>,
) -> Option<MajorNationId> {
    let minor_nation = minor.nation();
    let mut best_score = 0;
    let mut selected = None;
    for major in MajorNationId::all()
        .filter(|&major| nation_is_eligible_for_optional_phase(major.nation(), nations, statuses))
    {
        let policy = nations.read(major, trade_policies).0[minor_nation];
        let score =
            (200 - policy.retail()) * i32::from(diplomacy.standings[minor_nation][major.nation()]);
        let select = if score > best_score {
            true
        } else if score == best_score {
            if nations.contains(minor) && {
                *nations.read(minor, statuses) == CountryStatus::ColonyOf(major.nation())
            } {
                true
            } else {
                let mut tie_seed = i32::from(minor.get()) * 7
                    + i32::from(major.get())
                    + turn.economic_turn
                    + score;
                if tie_seed == 0 {
                    tie_seed = i32::from(minor.get());
                }
                let draw = (tie_seed as u32).wrapping_mul(0x015a_4e35).wrapping_add(1);
                (draw >> 12) & 1 != 0
            }
        } else {
            false
        };
        if select {
            best_score = score;
            selected = Some(major);
        }
    }
    selected
}

fn diplomacy_industry_score(
    nation: MajorNationId,
    nations: &NationEntities,
    production: &Query<&Production>,
) -> i32 {
    4 + [
        CityFacilitySlot::TextileMill,
        CityFacilitySlot::ClothingFactory,
        CityFacilitySlot::SteelMill,
        CityFacilitySlot::Metalworks,
        CityFacilitySlot::LumberMill,
        CityFacilitySlot::FurnitureFactory,
        CityFacilitySlot::OilRefinery,
    ]
    .into_iter()
    .map(|slot| i32::from(nations.city(nation, production).production_orders[slot]))
    .sum::<i32>()
}

fn classify_diplomacy_information_band(own_score: f32, scores: &[f32]) -> u8 {
    if scores.len() < 2 {
        return 2;
    }
    let count = scores.len() as f32;
    let sum = scores.iter().sum::<f32>();
    let mean = sum / count;
    let sum_of_squares = scores.iter().map(|score| score * score).sum::<f32>();
    let deviation =
        ((sum_of_squares - 2.0 * mean * sum + mean * mean * count) / (count - 1.0)).sqrt();
    if own_score > mean + 2.0 * deviation {
        4
    } else if own_score > mean + deviation {
        3
    } else if own_score >= mean - deviation {
        2
    } else if own_score >= mean - 2.0 * deviation {
        1
    } else {
        0
    }
}

/// `ComputeRepresentativeTileIndexForNation` used by the strategic `X` key and mode-3 `C`.
pub fn representative_tile_for_nation(
    nation: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
) -> Option<TileId> {
    map.representative_tile_index_for_nation(
        nation,
        nations.get(nation, homes).and_then(|home| home.0),
        false,
    )
}

/// `TCountry::GetOrComputeOverlayAnchorTileIndex`: the country's diplomacy-map
/// overlay anchor. Computed once (from the wrapped-world representative tile)
/// and cached in `NationCommonState`, matching retail's lazy, serialized cache.
/// The original fills this serialized cache once, on the first screen that
/// labels countries. Later changes of territory keep the old anchors.
pub fn remember_overlay_anchors(
    map: &MapMgr,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    anchors: &mut Query<&mut OverlayAnchor>,
) {
    for nation in NationId::all() {
        overlay_anchor_for_nation(nation, map, nations, homes, anchors);
    }
}

pub fn overlay_anchor_for_nation(
    nation: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    anchors: &mut Query<&mut OverlayAnchor>,
) -> Option<TileId> {
    if let Some(anchor) = nations.get(nation, anchors)?.0 {
        return Some(anchor);
    }
    let home = nations.get(nation, homes).and_then(|home| home.0);
    let computed = map.representative_tile_index_for_nation(nation, home, true);
    if nations.contains(nation) {
        nations.write(nation, anchors).0 = computed;
    }
    computed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proposals_distinguish_new_enemies_from_allies_lost_by_making_peace() {
        let mut state = crate::test_support::game_state();
        let player = MajorNationId::new(0);
        let source = NationId::new(1);
        let other = NationId::new(2);
        let alliance = DiplomacyOfferPrompt {
            nation: player,
            source,
            policy: DiplomacyPolicy::Alliance,
        };
        let peace = DiplomacyOfferPrompt {
            policy: DiplomacyPolicy::PeaceTreaty,
            ..alliance
        };
        assert!(!alliance.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[other][source] = DiplomaticRelationship::War;
        assert!(alliance.warns_of_entanglements(&state.diplomacy));
        assert!(!peace.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[player.nation()][other] = DiplomaticRelationship::Alliance;
        assert!(peace.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[player.nation()][other] = DiplomaticRelationship::War;
        assert!(!alliance.warns_of_entanglements(&state.diplomacy));
        assert!(!peace.warns_of_entanglements(&state.diplomacy));
    }

    #[test]
    fn war_join_warning_depends_on_the_side_and_excludes_existing_enemies() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let source = NationId::new(1);
        let other = NationId::new(2);
        let target = NationId::new(7);
        let mut prompt = DiplomacyWarJoinPrompt {
            nation,
            source,
            target,
            kind: DiplomacyWarJoinKind::DefendMinor,
            cursor: 0,
        };
        state.diplomacy.relationships[source][target] = DiplomaticRelationship::War;
        assert!(!prompt.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[other][target] = DiplomaticRelationship::War;
        assert!(prompt.warns_of_entanglements(&state.diplomacy));
        prompt.kind = DiplomacyWarJoinKind::AnnexMinor;
        assert!(prompt.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[other][nation.nation()] = DiplomaticRelationship::War;
        assert!(!prompt.warns_of_entanglements(&state.diplomacy));
        prompt.kind = DiplomacyWarJoinKind::JoinTargetAlly;
        prompt.target = NationId::new(3);
        state.diplomacy.relationships[source][other] = DiplomaticRelationship::Alliance;
        assert!(!prompt.warns_of_entanglements(&state.diplomacy));
        state.diplomacy.relationships[other][nation.nation()] = DiplomaticRelationship::Peace;
        assert!(prompt.warns_of_entanglements(&state.diplomacy));
        prompt.kind = DiplomacyWarJoinKind::JoinSourceAlly;
        state.diplomacy.relationships[prompt.target][other] = DiplomaticRelationship::Alliance;
        assert!(!prompt.warns_of_entanglements(&state.diplomacy));
    }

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
