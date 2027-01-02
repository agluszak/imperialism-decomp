use crate::diplomacy_phase::{Treaties, TreatyParty, has_alliance_guard, war_stamp_stale};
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

/// A declaration on the map cancels the alliance before the result is
/// displayed. Only the next diplomacy phase queues hostilities.
#[derive(Event)]
pub(crate) struct BreakAlliance {
    player: NationId,
    target: NationId,
}

pub(crate) fn break_alliance(
    order: On<BreakAlliance>,
    turn: Res<TurnState>,
    mut countries: Query<TreatyParty>,
    mut diplomacy: ResMut<DiplomacyState>,
    mut pending: ResMut<PendingWorkState>,
    mut rng: ResMut<SimulationRng>,
) {
    let mut treaties = Treaties::new(
        turn.economic_turn,
        &mut diplomacy,
        &mut pending,
        countries.iter_mut(),
    );
    treaties.peace(order.player, order.target, true, &mut rng);
}

pub(crate) fn order_diplomacy(
    order: On<OrderDiplomacy>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    diplomacy: Res<DiplomacyState>,
    mut players: Query<(&DiplomacyEligible, DiplomacyAccount, &mut ColonyBoycotts)>,
    mut countries: Query<(&NationId, &CountryStatus, &mut TradePolicies)>,
    mut commands: Commands,
) {
    use DiplomacyRequest::*;
    use PlayerDiplomacyRefusal::*;

    let source = turn.active_major_nation();
    let player = nations.nation(source).expect("active player");
    let (eligible, mut account, mut boycotts) = players.get_mut(player).unwrap();
    assert!(eligible.0, "only a player posts diplomacy map orders");
    let target = order.target;
    let status = nations
        .nation(target)
        .and_then(|entity| countries.get(entity).ok())
        .map(|(_, &status, _)| status);
    let cash = *account.treasury;
    let validate = |action| {
        validate_player_diplomacy_action(source, target, action, &turn, &diplomacy, status, &cash)
            .map_err(Rejected)
    };
    let result = match order.request {
        _ if source.nation() == target => Err(SelectedNation),
        // A retraction remains legal even if the player could no longer
        // afford to post the order.
        Policy { policy, .. }
            if account.policies.diplomacy_policy_by_nation[target] == Some(policy) =>
        {
            account.policies.diplomacy_policy_by_nation[target] = None;
            if let Some((cost, _)) = policy.construction_cost() {
                account.treasury.0 += cost;
            }
            Ok(())
        }
        Policy { policy, confirmed } => validate(policy.map_action().expect("player treaty"))
            .and_then(|()| {
                if policy.requires_entanglement_check()
                    && !confirmed
                    && has_alliance_guard(target, source.nation(), &diplomacy)
                {
                    return Err(NeedsEntanglementConfirmation);
                }
                if policy == DiplomacyPolicy::DeclareWar {
                    if diplomacy.relationships[target][source.nation()]
                        == DiplomaticRelationship::Alliance
                    {
                        commands.trigger(BreakAlliance {
                            player: source.nation(),
                            target,
                        });
                    }
                    account.set_grant(target, None);
                }
                account
                    .post_policy(source, target, policy, &diplomacy)
                    .map_err(NotApplied)
            }),
        Grant(grant) => {
            assert!(DiplomacyGrant::PLAYER_AMOUNTS.contains(&grant.amount));
            if account.policies.diplomacy_grants_by_nation[target] == Some(grant) {
                account.set_grant(target, None);
                Ok(())
            } else {
                let action = if grant.recurring {
                    DiplomacyMapAction::RecurringGrant
                } else {
                    DiplomacyMapAction::OneTimeGrant
                };
                validate(action).and_then(|()| {
                    account
                        .set_grant(target, Some(grant))
                        .then_some(())
                        .ok_or(Rejected(PlayerDiplomacyRejection::InsufficientGrantFunds))
                })
            }
        }
        ColonyBoycott => match status {
            None => Err(Rejected(PlayerDiplomacyRejection::TargetIsNotIndependent)),
            Some(CountryStatus::ColonyOf(owner) | CountryStatus::ProtectorateOf(owner))
                if owner == source.nation() =>
            {
                Ok(())
            }
            _ => {
                let enabled = boycotts.0[target] == 0;
                boycotts.0[target] = u8::from(enabled);
                for (&id, status, mut trade) in &mut countries {
                    if MinorNationId::try_new(id.get()).is_some()
                        && status.is_colony_of(source.nation())
                    {
                        trade.0[target] = if enabled {
                            TradePolicyScore::BOYCOTT
                        } else {
                            TradePolicyScore::NEUTRAL
                        };
                    }
                }
                Ok(())
            }
        },
        Trade {
            score,
            seek_favorite,
        } => {
            assert!(TradePolicyScore::PLAYER_CHOICES.contains(&score));
            // TDiplomacyMapView validates the selected row even if it then
            // searches for the lowest winning subsidy.
            let action = if score == TradePolicyScore::BOYCOTT {
                DiplomacyMapAction::Boycott
            } else {
                DiplomacyMapAction::TradeSubsidy
            };
            validate(action).map(|()| {
                let subsidy =
                    if seek_favorite && let Some(minor) = MinorNationId::try_new(target.get()) {
                        Some(winning_subsidy(
                            minor,
                            &turn,
                            &diplomacy,
                            trade_rates(minor, countries.iter()),
                        ))
                    } else {
                        None
                    };
                let (_, _, mut trade) = countries.get_mut(player).unwrap();
                let next = match subsidy {
                    Some(bid) => bid,
                    None if trade.0[target] == score => TradePolicyScore::NEUTRAL,
                    None => score,
                };
                account.set_trade_policy(source, target, next, &mut trade);
            })
        }
    };
    commands.trigger(DiplomacyOrdered {
        order: *order,
        result,
    });
}

impl Treaties<'_, '_> {
    pub(crate) fn favorite_trade_partner(
        &self,
        minor: MinorNationId,
        turn: &TurnState,
    ) -> Option<MajorNationId> {
        let target = minor.nation();
        let powers = MajorNationId::all()
            .map(MajorNationId::nation)
            .filter(|&id| self.present(id))
            .map(|id| (self[id].id, &*self[id].status, &*self[id].trade));
        favorite_trade_partner(minor, turn, self.state, Some(*self[target].status), powers)
    }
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
    status: Option<CountryStatus>,
    treasury: &Treasury,
    policies: &ForeignPolicies,
    credit: &Credit,
) -> bool {
    if source.nation() == target {
        return false;
    }
    if let Some(policy) = action.policy() {
        if policies.diplomacy_policy_by_nation[target] == Some(policy) {
            return true;
        }
        if diplomacy_policy_charge(
            source, target, policy, diplomacy, treasury, policies, credit,
        )
        .is_err()
        {
            return false;
        }
    }
    validate_player_diplomacy_action(source, target, action, turn, diplomacy, status, treasury)
        .is_ok()
}

fn validate_player_diplomacy_action(
    source: MajorNationId,
    target: NationId,
    action: DiplomacyMapAction,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    status: Option<CountryStatus>,
    treasury: &Treasury,
) -> Result<(), PlayerDiplomacyRejection> {
    let source_nation = source.nation();
    match status {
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
        && treasury.0 < cost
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
    treasury: &Treasury,
    policies: &ForeignPolicies,
    credit: &Credit,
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
    let available = credit.available_diplomacy_budget(treasury.0) - policies.grant_total_cost;
    if available < cost {
        return Err(reason);
    }
    Ok(cost)
}

impl crate::trade::DiplomacyAccountItem<'_, '_> {
    pub(crate) fn post_policy(
        &mut self,
        source: MajorNationId,
        target: NationId,
        policy: DiplomacyPolicy,
        diplomacy: &DiplomacyState,
    ) -> Result<(), PlayerDiplomacyRejection> {
        let cost = diplomacy_policy_charge(
            source,
            target,
            policy,
            diplomacy,
            &self.treasury,
            &self.policies,
            self.credit,
        )?;
        self.treasury.0 -= cost;
        self.policies.diplomacy_policy_by_nation[target] = Some(policy);
        Ok(())
    }
}

/// Exports shown on the diplomacy map's trade key. TInfoPanelView::SetInfoCountry
/// uses the third market offer table for major nations and resource abundance
/// for minors. TMapKey suppresses the icons for nations in anarchy.
pub fn diplomacy_exports(
    nation: NationId,
    market: &TradeMarket,
    technology: &TechnologyState,
    status: Option<CountryStatus>,
    minor_trade: Option<&MinorTradeState>,
) -> [Option<ResourceKind>; 4] {
    let mut exports = [None; 4];
    if matches!(status, None | Some(CountryStatus::ProtectorateOf(_))) {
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

        let mut counts = minor_trade
            .expect("minor nation trade")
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

/// Compare the selected country with the eligible powers in retail slot
/// order. A protectorate still has a visible military score of its own.
pub fn diplomacy_power_bands<'a>(
    selected: MajorNationId,
    arms: &NationTable<i32>,
    powers: impl IntoIterator<Item = (&'a NationId, &'a CountryStatus, &'a Production)>,
) -> (u8, u8) {
    let mut military = [0.0; MAJOR_NATION_COUNT];
    let mut industry = [0.0; MAJOR_NATION_COUNT];
    let mut count = 0;
    let mut selected_industry = 0.0;
    for (&id, status, production) in powers {
        if crate::military_phase::eligible_great_power(status) {
            military[count] = (arms[id] + 4) as f32;
            industry[count] = diplomacy_industry_score(production) as f32;
            if id == selected.nation() {
                selected_industry = industry[count];
            }
            count += 1;
        }
    }
    (
        classify_diplomacy_information_band(
            (arms[selected.nation()] + 4) as f32,
            &military[..count],
        ),
        classify_diplomacy_information_band(selected_industry, &industry[..count]),
    )
}

/// Retail `TDiplomacyMgr::GetFavoriteTradePartner` read model.
pub fn favorite_trade_partner<'a>(
    minor: MinorNationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    status: Option<CountryStatus>,
    countries: impl IntoIterator<Item = (&'a NationId, &'a CountryStatus, &'a TradePolicies)>,
) -> Option<MajorNationId> {
    preferred_partner(
        minor,
        turn,
        diplomacy,
        status,
        &trade_rates(minor, countries),
    )
}

fn trade_rates<'a>(
    minor: MinorNationId,
    countries: impl IntoIterator<Item = (&'a NationId, &'a CountryStatus, &'a TradePolicies)>,
) -> MajorNationTable<Option<TradePolicyScore>> {
    let mut rates = MajorNationTable::default();
    for (&id, status, trade) in countries {
        if let Some(major) = MajorNationId::from_nation(id)
            && crate::military_phase::eligible_great_power(status)
        {
            rates[major] = Some(trade.0[minor.nation()]);
        }
    }
    rates
}

/// The player tries rates against a single set of competing offers.
/// Only the final choice is posted, even when no rate suffices.
fn winning_subsidy(
    minor: MinorNationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    mut rates: MajorNationTable<Option<TradePolicyScore>>,
) -> TradePolicyScore {
    let source = turn.active_major_nation();
    let mut bid = TradePolicyScore::NEUTRAL;
    for next in TradePolicyScore::PLAYER_CHOICES {
        if next == TradePolicyScore::BOYCOTT {
            break;
        }
        if let Some(rate) = &mut rates[source] {
            *rate = bid;
        }
        // Only an independent minor passes the player's trade validation.
        if preferred_partner(
            minor,
            turn,
            diplomacy,
            Some(CountryStatus::Independent),
            &rates,
        ) == Some(source)
        {
            break;
        }
        bid = next;
    }
    bid
}

/// Ties depend on slot order even when the nations spawned in another order.
fn preferred_partner(
    minor: MinorNationId,
    turn: &TurnState,
    diplomacy: &DiplomacyState,
    status: Option<CountryStatus>,
    rates: &MajorNationTable<Option<TradePolicyScore>>,
) -> Option<MajorNationId> {
    let minor_nation = minor.nation();
    let mut best_score = 0;
    let mut selected = None;
    for major in MajorNationId::all() {
        let Some(policy) = rates[major] else { continue };
        let score =
            (200 - policy.retail()) * i32::from(diplomacy.standings[minor_nation][major.nation()]);
        let select = if score > best_score {
            true
        } else if score == best_score {
            if status == Some(CountryStatus::ColonyOf(major.nation())) {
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

fn diplomacy_industry_score(production: &Production) -> i32 {
    let orders = &production.production_orders;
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

/// `TCountry::GetOrComputeOverlayAnchorTileIndex` caches the positions
/// when the first map opens. Saves preserve them across territorial changes.
pub fn remember_overlay_anchors(
    map: Res<MapMgr>,
    mut countries: Query<(&NationId, &HomeTile, &mut OverlayAnchor)>,
) {
    for (&nation, home, mut anchor) in &mut countries {
        if anchor.0.is_none() {
            anchor.0 = map.representative_tile_index_for_nation(nation, home.0, true);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy_ecs::system::RunSystemOnce;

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
        world.run_system_once(remember_overlay_anchors).unwrap();
        let cached = world
            .nation::<OverlayAnchor>(nation)
            .0
            .expect("nation 0 has an overlay anchor");

        // A second, far-away owned tile in the same home region would shift a
        // fresh representative-tile average; the cached anchor must stay put.
        let far = TileId::new(400);
        world.resource_mut::<MapMgr>()[far].owner_nation = Some(owner);
        world.resource_mut::<MapMgr>()[far].province = Some(ProvinceId::new(0));
        world.run_system_once(remember_overlay_anchors).unwrap();
        assert_eq!(world.nation::<OverlayAnchor>(nation).0, Some(cached));
        assert_ne!(cached, far);
    }
}
