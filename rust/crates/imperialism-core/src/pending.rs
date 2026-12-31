use crate::diplomacy_phase::event_eligible;
use crate::{
    ArmyUnitCategory, MajorNationId, MilitaryUnitKind, NationId, Nations, NewsState,
    PendingActionKind, PendingActionTable, ProvinceId, ResourceKind, ShipType, Technology,
    TechnologyResearchStatus, TechnologyState, TurnState,
};
use serde::{Deserialize, Serialize};

/// One status prompt captured before the turn consumes the pending flags.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TurnReward {
    NavyGrowthReward(ShipType),
    ArmyGrowthReward(MilitaryUnitKind),
    OverseasDeveloperReward,
    VillageDevelopment(ProvinceId),
    TownDevelopment(ProvinceId),
    ShipyardIronworkingUpgrade,
    ConqueredCapitalArmoryUpgrade(NationId),
    UniversityExpansion { second: bool },
    RailyardExpansion,
    AnnexedGreatPowerCapitalExpansion,
    ColonyMonumentMerchantCapacity(NationId),
    CouncilLeadMonument,
    ConquestMonumentArmory,
}

impl TurnReward {
    pub const fn kind(self) -> PendingActionKind {
        use PendingActionKind::*;

        match self {
            Self::NavyGrowthReward(_) => NavyGrowthReward,
            Self::ArmyGrowthReward(_) => ArmyGrowthReward,
            Self::OverseasDeveloperReward => OverseasDeveloperReward,
            Self::VillageDevelopment(_) => VillageDevelopment,
            Self::TownDevelopment(_) => TownDevelopment,
            Self::ShipyardIronworkingUpgrade => ShipyardIronworkingUpgrade,
            Self::ConqueredCapitalArmoryUpgrade(_) => ConqueredCapitalArmoryUpgrade,
            Self::UniversityExpansion { .. } => UniversityExpansion,
            Self::RailyardExpansion => RailyardExpansion,
            Self::AnnexedGreatPowerCapitalExpansion => AnnexedGreatPowerCapitalExpansion,
            Self::ColonyMonumentMerchantCapacity(_) => ColonyMonumentMerchantCapacity,
            Self::CouncilLeadMonument => CouncilLeadMonument,
            Self::ConquestMonumentArmory => ConquestMonumentArmory,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingActionState {
    status: PendingActionStatus,
    payload: Option<i16>,
}

impl PendingActionState {
    pub const fn new(status: PendingActionStatus, payload: Option<i16>) -> Self {
        Self { status, payload }
    }
    pub const fn status(self) -> PendingActionStatus {
        self.status
    }
    pub const fn payload(self) -> Option<i16> {
        self.payload
    }
    pub(crate) fn queue(&mut self) {
        self.status = PendingActionStatus::QUEUED;
        self.payload = None;
    }
    pub(crate) fn queue_with_payload(&mut self, payload: i16) {
        self.status = PendingActionStatus::QUEUED;
        self.payload = Some(payload);
    }
    pub(crate) fn set_status(&mut self, status: PendingActionStatus) {
        self.status = status;
    }
    pub(crate) fn set_payload(&mut self, payload: Option<i16>) {
        self.payload = payload;
    }
    /// Army/navy growth reward level recovered from the status byte.
    ///
    /// Queued has no completed level, `0` is level zero, and handled growth
    /// statuses `0x33..=0x39` are `status - 0x33`. Other action kinds assign
    /// different meaning to the same values.
    pub const fn growth_reward_level(self) -> Option<i16> {
        self.status.growth_reward_level()
    }
}

/// Raw retail pending-action status byte.
///
/// Different action kinds assign different meaning to the same values. Common
/// sentinels are [`NONE`](Self::NONE) (`0`), [`QUEUED`](Self::QUEUED) (`0x32`),
/// and [`HANDLED`](Self::HANDLED) (`0x33`). Army/navy growth then store
/// `0x33 + payload` through `0x39`.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(transparent)]
pub struct PendingActionStatus(i8);

impl PendingActionStatus {
    pub const NONE: Self = Self(0);
    pub const QUEUED: Self = Self(0x32);
    pub const HANDLED: Self = Self(0x33);

    pub const fn from_retail(value: i8) -> Self {
        Self(value)
    }

    pub const fn retail(self) -> i8 {
        self.0
    }

    pub const fn is_queued(self) -> bool {
        self.0 == 0x32
    }

    pub const fn is_none(self) -> bool {
        self.0 == 0
    }

    pub const fn growth_reward_level(self) -> Option<i16> {
        match self.0 {
            0 => Some(0),
            0x32 => None,
            0x33..=0x39 => Some(self.0 as i16 - 0x33),
            _ => None,
        }
    }

    pub fn has_reached(self, other: Self) -> bool {
        self >= other
    }
}

/// The newspaper's status prompts run for the player before all nations'
/// flags are marked handled. Only the university prompt changes stocks.
pub(crate) fn dispatch_pending_status_prompts(
    turn: &mut TurnState,
    technology: &TechnologyState,
    nations: &mut Nations,
    news: &mut NewsState,
) {
    use PendingActionKind::*;

    news.rewards.clear();
    if turn.turn_cooldown_defer_counter > 0 {
        return;
    }
    turn.turn_cooldown_defer_counter = 0;
    let Some(id) = MajorNationId::from_nation(turn.active_nation) else {
        return;
    };
    let Some(player) = nations.majors.get_mut(&id) else {
        return;
    };
    let actions = &player.economy.pending_actions;
    let queued = |kind: PendingActionKind| actions[kind].status().is_queued();
    let payload = |kind: PendingActionKind| actions[kind].payload().filter(|_| queued(kind));
    let nation = |kind| NationId::try_new(u8::try_from(payload(kind)?).ok()?);
    let province = |kind| ProvinceId::try_new(u16::try_from(payload(kind)?).ok()?);
    let shipyard = actions[ShipyardIronworkingUpgrade].status() < PendingActionStatus::HANDLED
        && technology.research_status_by_nation[id][Technology::AdvancedIronWorking]
            == TechnologyResearchStatus::Researched;
    let university = match payload(UniversityExpansion) {
        Some(level @ (2 | 3)) => {
            player
                .city
                .stockpile
                .wrapping_add_and_verify(ResourceKind::Paper, 10);
            Some(TurnReward::UniversityExpansion { second: level == 3 })
        }
        _ => None,
    };

    // TGreatPower::DispatchPendingStatusPrompts starts at shipyard and
    // wraps to the growth awards. The actual hull and general come from
    // technology, while their pending payloads encode the growth level.
    news.rewards.extend(
        [
            shipyard.then_some(TurnReward::ShipyardIronworkingUpgrade),
            nation(ConqueredCapitalArmoryUpgrade).map(TurnReward::ConqueredCapitalArmoryUpgrade),
            university,
            queued(RailyardExpansion).then_some(TurnReward::RailyardExpansion),
            queued(AnnexedGreatPowerCapitalExpansion)
                .then_some(TurnReward::AnnexedGreatPowerCapitalExpansion),
            nation(ColonyMonumentMerchantCapacity).map(TurnReward::ColonyMonumentMerchantCapacity),
            queued(CouncilLeadMonument).then_some(TurnReward::CouncilLeadMonument),
            queued(ConquestMonumentArmory).then_some(TurnReward::ConquestMonumentArmory),
            queued(NavyGrowthReward).then_some(TurnReward::NavyGrowthReward(
                technology.navy_growth_ship_type,
            )),
            queued(ArmyGrowthReward).then_some(TurnReward::ArmyGrowthReward(
                technology.selected_capability_slots[id][ArmyUnitCategory::Generals],
            )),
            queued(OverseasDeveloperReward).then_some(TurnReward::OverseasDeveloperReward),
            province(VillageDevelopment).map(TurnReward::VillageDevelopment),
            province(TownDevelopment).map(TurnReward::TownDevelopment),
        ]
        .into_iter()
        .flatten(),
    );
}

/// Retail `TGreatPower::MarkAllPendingStatusFlagsHandled` for every event-eligible major.
pub fn mark_all_pending_status_flags_handled(technology: &TechnologyState, nations: &mut Nations) {
    for nation in MajorNationId::all() {
        if !event_eligible(nation.nation(), nations) {
            continue;
        }
        let ironworking_researched = technology.research_status_by_nation[nation]
            [Technology::AdvancedIronWorking]
            == TechnologyResearchStatus::Researched;
        let actions = &mut nations.majors[&nation].economy.pending_actions;
        mark_pending_status_flags_handled(actions, ironworking_researched);
    }
}

fn mark_pending_status_flags_handled(
    actions: &mut PendingActionTable<PendingActionState>,
    ironworking_researched: bool,
) {
    let shipyard = &mut actions[PendingActionKind::ShipyardIronworkingUpgrade];
    if !shipyard.status().has_reached(PendingActionStatus::HANDLED) && ironworking_researched {
        shipyard.set_status(PendingActionStatus::HANDLED);
    }

    mark_queued_handled(
        &mut actions[PendingActionKind::ConqueredCapitalArmoryUpgrade],
        PendingActionStatus::HANDLED,
    );

    let university = &mut actions[PendingActionKind::UniversityExpansion];
    if university.status().is_queued() {
        match university.payload() {
            Some(2) => university.set_status(PendingActionStatus::HANDLED),
            Some(3) => {
                university.set_status(PendingActionStatus::from_retail(0x34));
                university.set_payload(None);
            }
            _ => {}
        }
    }

    for kind in [
        PendingActionKind::RailyardExpansion,
        PendingActionKind::AnnexedGreatPowerCapitalExpansion,
        PendingActionKind::ColonyMonumentMerchantCapacity,
        PendingActionKind::CouncilLeadMonument,
        PendingActionKind::ConquestMonumentArmory,
    ] {
        mark_queued_handled(&mut actions[kind], PendingActionStatus::HANDLED);
    }

    mark_queued_as_payload_plus_handled(&mut actions[PendingActionKind::NavyGrowthReward]);
    mark_queued_as_payload_plus_handled(&mut actions[PendingActionKind::ArmyGrowthReward]);
    mark_queued_handled(
        &mut actions[PendingActionKind::OverseasDeveloperReward],
        PendingActionStatus::HANDLED,
    );
    mark_queued_handled(
        &mut actions[PendingActionKind::VillageDevelopment],
        PendingActionStatus::NONE,
    );
    mark_queued_handled(
        &mut actions[PendingActionKind::TownDevelopment],
        PendingActionStatus::NONE,
    );
}

fn mark_queued_handled(action: &mut PendingActionState, status: PendingActionStatus) {
    if action.status().is_queued() {
        action.set_status(status);
    }
}

fn mark_queued_as_payload_plus_handled(action: &mut PendingActionState) {
    if action.status().is_queued() {
        let status = match action.payload() {
            Some(payload) => PendingActionStatus::from_retail((payload + 0x33) as i8),
            None => PendingActionStatus::QUEUED,
        };
        action.set_status(status);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::news::can_reopen_newspaper;
    use crate::test_support::{OPTIONS, game_state};
    use crate::turn_flow::advance_turn;
    use crate::turn_tail::return_to_map;
    use crate::{MapMgr, Navy, Ocean, PendingWorkState, PhaseCode, Provinces, TurnStop};
    use bevy_ecs::prelude::{Res, ResMut};

    #[test]
    fn fresh_issue_captures_rewards_in_retail_order_before_consuming_the_flags() {
        use PendingActionKind::*;

        let player = MajorNationId::new(4);
        let mut state = game_state();
        state.turn.active_nation = player.nation();
        state.turn.phase = PhaseCode::NEWSPAPER;
        state.data = crate::GameData::from_news_story_ids(vec![1]);
        state.technology.navy_growth_ship_type = ShipType::Dreadnought;
        state.technology.selected_capability_slots[player][ArmyUnitCategory::Generals] =
            MilitaryUnitKind::GeneralEra2;
        state.technology.research_status_by_nation[player][Technology::AdvancedIronWorking] =
            TechnologyResearchStatus::Researched;
        let actions = &mut state.nations.major_mut(player).economy.pending_actions;
        for (kind, action) in actions.iter_mut() {
            if kind != ShipyardIronworkingUpgrade {
                action.queue();
            }
        }
        actions[ConqueredCapitalArmoryUpgrade].set_payload(Some(6));
        actions[UniversityExpansion].set_payload(Some(3));
        actions[ColonyMonumentMerchantCapacity].set_payload(Some(16));
        actions[NavyGrowthReward].set_payload(Some(1));
        actions[ArmyGrowthReward].set_payload(Some(4));
        actions[VillageDevelopment].set_payload(Some(276));
        actions[TownDevelopment].set_payload(Some(82));

        assert_eq!(
            state.run(|world| advance_turn(OPTIONS, world)),
            TurnStop::Newspaper
        );
        assert_eq!(
            state.news.rewards,
            [
                TurnReward::ShipyardIronworkingUpgrade,
                TurnReward::ConqueredCapitalArmoryUpgrade(NationId::new(6)),
                TurnReward::UniversityExpansion { second: true },
                TurnReward::RailyardExpansion,
                TurnReward::AnnexedGreatPowerCapitalExpansion,
                TurnReward::ColonyMonumentMerchantCapacity(NationId::new(16)),
                TurnReward::CouncilLeadMonument,
                TurnReward::ConquestMonumentArmory,
                TurnReward::NavyGrowthReward(ShipType::Dreadnought),
                TurnReward::ArmyGrowthReward(MilitaryUnitKind::GeneralEra2),
                TurnReward::OverseasDeveloperReward,
                TurnReward::VillageDevelopment(ProvinceId::new(276)),
                TurnReward::TownDevelopment(ProvinceId::new(82)),
            ]
        );
        let actions = &state.nations.major(player).economy.pending_actions;
        for reward in &state.news.rewards {
            assert!(!actions[reward.kind()].status().is_queued());
        }
        assert_eq!(
            actions[ShipyardIronworkingUpgrade].status(),
            PendingActionStatus::HANDLED
        );
        assert_eq!(actions[UniversityExpansion].payload(), None);
        let snapshot = serde_json::to_value(&state.news).unwrap();
        assert!(snapshot.get("rewards").is_none());
        assert!(
            serde_json::from_value::<crate::NewsState>(snapshot)
                .unwrap()
                .rewards
                .is_empty()
        );
        state.access(
            |mut turn: ResMut<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             nations: Res<Nations>,
             navy: Navy,
             mut news: ResMut<NewsState>,
             mut pending: ResMut<PendingWorkState>| {
                return_to_map(
                    &mut turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &nations,
                    &navy,
                    &mut news,
                    &mut pending,
                )
            },
        );
        assert!(state.news.rewards.is_empty());
        assert!(can_reopen_newspaper(&state.turn, &state.news));
    }

    #[test]
    fn newspaper_awards_paper_once_to_the_active_university_before_handling_flags() {
        let player = MajorNationId::new(4);
        let other = MajorNationId::new(0);
        let university = PendingActionKind::UniversityExpansion;
        for (level, status, payload) in [(2, 0x33, Some(2)), (3, 0x34, None)] {
            let mut state = game_state();
            state.turn.active_nation = player.nation();
            state.turn.phase = PhaseCode::NEWSPAPER;
            for nation in [player, other] {
                state.nations.major_mut(nation).economy.pending_actions[university]
                    .queue_with_payload(level);
                state.nations.city_mut(nation).stockpile[ResourceKind::Paper] = 4;
            }
            assert_eq!(
                state.run(|world| advance_turn(OPTIONS, world)),
                TurnStop::Newspaper
            );
            assert_eq!(
                state.news.rewards,
                [TurnReward::UniversityExpansion { second: level == 3 }]
            );
            assert_eq!(
                state.nations.city(player).stockpile[ResourceKind::Paper],
                14
            );
            assert_eq!(state.nations.city(other).stockpile[ResourceKind::Paper], 4);
            for nation in [player, other] {
                assert_eq!(
                    state.nations.major(nation).economy.pending_actions[university],
                    PendingActionState::new(PendingActionStatus::from_retail(status), payload)
                );
            }
            dispatch_pending_status_prompts(
                &mut state.turn,
                &state.technology,
                &mut state.nations,
                &mut state.news,
            );
            assert!(state.news.rewards.is_empty());
            assert_eq!(
                state.nations.city(player).stockpile[ResourceKind::Paper],
                14
            );
        }
    }

    #[test]
    fn university_grant_checks_cooldown_and_payload_then_verifies_stocks_without_rng() {
        let mut state = game_state();
        let rng = state.rng;
        let player = MajorNationId::new(0);
        let university = PendingActionKind::UniversityExpansion;
        state.nations.city_mut(player).stockpile[ResourceKind::Paper] = i16::MAX;
        state.nations.major_mut(player).economy.pending_actions[university].queue_with_payload(2);
        state.turn.turn_cooldown_defer_counter = 1;
        dispatch_pending_status_prompts(
            &mut state.turn,
            &state.technology,
            &mut state.nations,
            &mut state.news,
        );
        assert_eq!(state.turn.turn_cooldown_defer_counter, 1);
        assert!(state.news.rewards.is_empty());
        assert_eq!(
            state.nations.city(player).stockpile[ResourceKind::Paper],
            i16::MAX
        );

        state.turn.turn_cooldown_defer_counter = -1;
        state.nations.major_mut(player).economy.pending_actions[university].queue_with_payload(1);
        dispatch_pending_status_prompts(
            &mut state.turn,
            &state.technology,
            &mut state.nations,
            &mut state.news,
        );
        assert_eq!(state.turn.turn_cooldown_defer_counter, 0);
        assert!(state.news.rewards.is_empty());
        assert_eq!(
            state.nations.city(player).stockpile[ResourceKind::Paper],
            i16::MAX
        );

        state.nations.major_mut(player).economy.pending_actions[university].queue_with_payload(3);
        dispatch_pending_status_prompts(
            &mut state.turn,
            &state.technology,
            &mut state.nations,
            &mut state.news,
        );
        assert_eq!(state.nations.city(player).stockpile[ResourceKind::Paper], 0);
        assert_eq!(state.rng, rng);
    }

    #[test]
    fn pending_action_growth_reward_level_is_derived_from_the_raw_status_byte() {
        assert_eq!(
            PendingActionState::new(PendingActionStatus::NONE, None).growth_reward_level(),
            Some(0)
        );
        assert_eq!(
            PendingActionState::new(PendingActionStatus::QUEUED, Some(6)).growth_reward_level(),
            None
        );
        assert_eq!(
            PendingActionState::new(PendingActionStatus::HANDLED, Some(6)).growth_reward_level(),
            Some(0)
        );
        assert_eq!(
            PendingActionState::new(PendingActionStatus::from_retail(0x34), Some(6))
                .growth_reward_level(),
            Some(1)
        );
        assert_eq!(
            PendingActionState::new(PendingActionStatus::from_retail(0x39), Some(6))
                .growth_reward_level(),
            Some(6)
        );
        assert_eq!(
            PendingActionState::new(PendingActionStatus::from_retail(0x3a), None)
                .growth_reward_level(),
            None
        );

        let mut actions = PendingActionTable::default();
        actions[PendingActionKind::NavyGrowthReward] =
            PendingActionState::new(PendingActionStatus::QUEUED, Some(1));
        mark_pending_status_flags_handled(&mut actions, false);
        assert_eq!(
            actions[PendingActionKind::NavyGrowthReward].status(),
            PendingActionStatus::from_retail(0x34)
        );

        actions[PendingActionKind::NavyGrowthReward] =
            PendingActionState::new(PendingActionStatus::QUEUED, Some(3));
        mark_pending_status_flags_handled(&mut actions, false);
        assert_eq!(
            actions[PendingActionKind::NavyGrowthReward].status(),
            PendingActionStatus::from_retail(0x36)
        );
    }
}
