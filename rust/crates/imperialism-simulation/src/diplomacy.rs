use crate::diplomacy_phase::relationships::apply_peace_relationship;
use crate::diplomacy_phase::{has_alliance_guard, owner_slot, set_colony_boycott, war_stamp_stale};
use crate::military::military_power_score;
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::trade::{set_diplomacy_grant, set_trade_policy};
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use serde::{Deserialize, Serialize};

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
    market: &TradeMarket,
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
    let orders = &nations.read(nation, production).production_orders;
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
    .map(|slot| i32::from(orders[slot]))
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

    fn overlay_anchor(nation: NationId, world: &mut World) -> Option<TileId> {
        world.access(
            |map: Res<MapMgr>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut anchors: Query<&mut OverlayAnchor>| {
                overlay_anchor_for_nation(nation, &map, &nations, &homes, &mut anchors)
            },
        )
    }

    /// `TCountry::GetOrComputeOverlayAnchorTileIndex` caches the anchor after the
    /// first lookup: later territorial changes must not move it, because retail
    /// serializes the cached tile rather than recomputing it every frame.
    #[test]
    fn overlay_anchor_is_cached_after_first_lookup() {
        let mut state = crate::test_support::game_state();
        let nation = NationId::new(0);
        let owner = TileOwnerTag::from_nation(nation);
        state
            .nations
            .major_mut(MajorNationId::new(0))
            .common
            .home_tile
            .0 = Some(TileId::new(1));
        let home = TileId::new(1);
        state.map[home].province = Some(ProvinceId::new(0));
        state.map.provinces[ProvinceId::new(0)].region_class = Some(1);
        for tile in [TileId::new(1), TileId::new(2), TileId::new(3)] {
            state.map[tile].owner_nation = Some(owner);
            state.map[tile].province = Some(ProvinceId::new(0));
        }
        let world = &mut state.start();
        let cached = overlay_anchor(nation, world).expect("nation 0 has an overlay anchor");

        // A second, far-away owned tile in the same home region would shift a
        // fresh representative-tile average; the cached anchor must stay put.
        let far = TileId::new(400);
        world.resource_mut::<MapMgr>()[far].owner_nation = Some(owner);
        world.resource_mut::<MapMgr>()[far].province = Some(ProvinceId::new(0));
        assert_eq!(overlay_anchor(nation, world), Some(cached));
        assert_ne!(cached, far);
    }
}
