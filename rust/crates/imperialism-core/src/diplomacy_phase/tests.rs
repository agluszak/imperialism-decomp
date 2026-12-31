use super::*;
use crate::civilian_work::{civilian_chain_head_on_tile, civilians_on_tile, insert_civilian_unit};
use crate::diplomacy::{
    apply_player_trade_policy, diplomacy_exports, favorite_trade_partner,
    player_diplomacy_map_action_is_valid, toggle_player_diplomacy_policy,
};
use crate::diplomacy_phase::change_master::declare_war_for_colonies;
use crate::diplomacy_phase::council::council_vote_counts;
use crate::diplomacy_phase::planner::{do_development_grants, post_policy};
use crate::diplomacy_phase::scores::{
    army_ratio_with_secondary, navy_ratio_with_secondary, peace_threat,
};
use crate::territory::set_country_status;
use crate::test_support::{game_state, major_nation};
use crate::trade::{set_diplomacy_grant, set_trade_policy};
use bevy_ecs::prelude::{Res, ResMut};

fn major(id: u8) -> MajorNationId {
    MajorNationId::new(id)
}

fn nation(id: u8) -> NationId {
    NationId::new(id)
}

fn independent_minor(id: u8) -> MinorNation {
    MinorNation {
        common: NationCommonState::from_parts(
            format!("M{id}"),
            CountryStatus::Independent,
            Vec::new(),
            5_000,
            None,
            NationTable::default(),
        ),
        consortium_members: [MinorNationId::new(id); 4],
        trade: MinorTradeState::default(),
    }
}

fn computer_major() -> MajorNation {
    let mut nation = major_nation();
    nation.auto = Some(AutoGreatPowerState::default());
    nation
}

#[test]
fn secondary_army_contributes_to_both_ratios_even_without_opposing_forces() {
    use crate::test_support::push_unit;
    let mut state = game_state();
    push_unit(&mut state, 0, 0, MilitaryUnitKind::Regulars, None);
    push_unit(&mut state, 7, 7, MilitaryUnitKind::Artillery, None);
    assert_eq!(
        state.read(
            |provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| army_ratio_with_secondary(
                major(0),
                nation(1),
                nation(7),
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy
            )
        ),
        3.0
    );
    assert_eq!(
        state.read(
            |provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| navy_ratio_with_secondary(
                major(0),
                nation(1),
                nation(7),
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy
            )
        ),
        2.0
    );
}

#[test]
fn diplomacy_key_uses_manufactured_export_history_for_great_powers() {
    let mut state = game_state();
    let power = nation(1);
    state.market.rows[TradeCommodity::Fabric].maximum_offer_by_nation[power] = 20;
    state.market.rows[TradeCommodity::Clothing].current_offer_by_nation[power] = 1;
    state.market.rows[TradeCommodity::Furniture].maximum_offer_by_nation[power] = 2;
    state.market.rows[TradeCommodity::Arms].maximum_offer_by_nation[power] = 6;
    assert_eq!(
        diplomacy_exports(power, &state.market, &state.technology, &state.nations),
        [
            Some(ResourceKind::Furniture),
            Some(ResourceKind::Arms),
            None,
            None
        ],
    );
}

#[test]
fn peace_threat_counts_other_enemies_on_the_opposing_side() {
    use crate::test_support::{push_unit, seed_province};
    let mut state = game_state();
    assert_eq!(
        state.read(
            |provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| peace_threat(
                major(0),
                major(1),
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy
            )
        ),
        0.0
    );
    seed_province(&mut state, 0, 0, &[1]);
    seed_province(&mut state, 1, 1, &[]);
    state
        .nations
        .major_mut(major(0))
        .add_province(ProvinceId::new(0));
    for (owner, units) in [(0, 1), (1, 2), (2, 4), (3, 2)] {
        for _ in 0..units {
            push_unit(&mut state, owner, 0, MilitaryUnitKind::Regulars, None);
        }
    }
    for (source, target) in [(0, 1), (1, 0), (0, 2), (1, 3)] {
        state.diplomacy.relationships[nation(source)][nation(target)] = DiplomaticRelationship::War;
    }
    // (2 + 4/2) / (1 + 2/2). The reverse border lookup has no link.
    assert_eq!(
        state.read(
            |provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| peace_threat(
                major(0),
                major(1),
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy
            )
        ),
        2.0
    );
    assert_eq!(
        state.read(
            |provinces: Provinces,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy| peace_threat(
                major(1),
                major(0),
                &provinces,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy
            )
        ),
        0.0
    );
}

#[test]
fn minor_exports_follow_retail_ties_oil_discovery_and_political_status() {
    use ResourceKind::{Cotton, Food, Horses, Iron, Oil, Timber, Wool};
    let mut state = game_state();
    let mut minor = independent_minor(7);
    for (good, count) in [
        (Cotton, 3),
        (Wool, 3),
        (Timber, 7),
        (Iron, 2),
        (Horses, 1),
        (Oil, 8),
        (Food, 20),
    ] {
        minor.trade.independent_resource_counts[good] = count;
    }
    state.nations.minors.insert(MinorNationId::new(7), minor);
    state.technology.global_unlocks_by_technology[Technology::OilDrilling] = false;
    assert_eq!(
        diplomacy_exports(nation(7), &state.market, &state.technology, &state.nations),
        [Timber, Wool, Cotton, Iron].map(Some)
    );
    state.technology.global_unlocks_by_technology[Technology::OilDrilling] = true;
    set_country_status(
        nation(7),
        CountryStatus::ColonyOf(nation(1)),
        &mut state.nations,
    );
    assert_eq!(
        diplomacy_exports(nation(7), &state.market, &state.technology, &state.nations),
        [Oil, Timber, Cotton, Wool].map(Some)
    );
    set_country_status(
        nation(7),
        CountryStatus::ProtectorateOf(nation(1)),
        &mut state.nations,
    );
    assert_eq!(
        diplomacy_exports(nation(7), &state.market, &state.technology, &state.nations),
        [None; 4]
    );
}

#[test]
fn automatic_subsidy_starts_at_neutral_and_stops_at_the_first_winning_rate_or_the_cap() {
    let source = major(0);
    let minor = MinorNationId::new(7);
    let target = minor.nation();
    for (standing, expected) in [(130, 100), (106, 95), (80, 50), (40, 0)] {
        let mut state = game_state();
        state.nations.minors.insert(minor, independent_minor(7));
        state.diplomacy.mission_levels[source.nation()][target] =
            DiplomaticMissionLevel::TradeConsulate;
        state.diplomacy.standings[target][nation(1)] = 110;
        state.diplomacy.standings[target][source.nation()] = standing;
        set_trade_policy(
            source,
            target,
            TradePolicyScore::new(25),
            &mut state.nations,
        );
        let mut after = state.clone();
        set_trade_policy(
            source,
            target,
            TradePolicyScore::new(expected),
            &mut after.nations,
        );
        assert_eq!(
            apply_player_trade_policy(
                source,
                target,
                TradePolicyScore::new(95),
                true,
                &state.turn,
                &state.diplomacy,
                &mut state.nations
            ),
            Ok(())
        );
        assert!(
            state == after,
            "unexpected policy or side effect at standing {standing}"
        );
    }
}

#[test]
fn automatic_subsidy_checks_the_selected_row_and_does_not_override_a_major_order() {
    let source = major(0);
    let target = nation(7);
    let mut state = game_state();
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    set_trade_policy(
        source,
        target,
        TradePolicyScore::new(25),
        &mut state.nations,
    );
    let before = state.clone();
    assert_eq!(
        apply_player_trade_policy(
            source,
            target,
            TradePolicyScore::new(90),
            true,
            &state.turn,
            &state.diplomacy,
            &mut state.nations
        ),
        Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::TradeConsulateRequired
        ))
    );
    assert!(state == before);
    let mut expected = state.clone();
    set_trade_policy(
        source,
        nation(1),
        TradePolicyScore::new(90),
        &mut expected.nations,
    );
    assert_eq!(
        apply_player_trade_policy(
            source,
            nation(1),
            TradePolicyScore::new(90),
            true,
            &state.turn,
            &state.diplomacy,
            &mut state.nations
        ),
        Ok(())
    );
    assert!(state == expected);
}

#[test]
fn mission_preview_and_posting_respect_grants_and_allow_retraction_without_cash() {
    let source = major(0);
    let target = nation(7);
    for (policy, level, cost, reason) in [
        (
            DiplomacyPolicy::BuildConsulate,
            DiplomaticMissionLevel::None,
            500,
            PlayerDiplomacyRejection::InsufficientConsulateFunds,
        ),
        (
            DiplomacyPolicy::BuildEmbassy,
            DiplomaticMissionLevel::TradeConsulate,
            5_000,
            PlayerDiplomacyRejection::InsufficientEmbassyFunds,
        ),
    ] {
        let mut state = game_state();
        state
            .nations
            .minors
            .insert(MinorNationId::new(7), independent_minor(7));
        state.diplomacy.mission_levels[source.nation()][target] = level;
        state.nations.major_mut(source).common.treasury = cost + 1_000;
        assert!(set_diplomacy_grant(
            source,
            nation(1),
            Some(DiplomacyGrant {
                amount: 1_000,
                recurring: true,
            }),
            &mut state.nations
        ));
        let action = policy.map_action().unwrap();
        let before = state.nations.major(source).clone();
        assert!(!player_diplomacy_map_action_is_valid(
            source,
            target,
            action,
            &state.turn,
            &state.diplomacy,
            &state.nations
        ));
        assert_eq!(
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut military_units: MilitaryUnitsMut,
                 mut civilian_units: ResMut<CivilianUnits>,
                 mut pending: ResMut<PendingWorkState>| {
                    toggle_player_diplomacy_policy(
                        source,
                        target,
                        policy,
                        false,
                        &turn,
                        &mut map,
                        &provinces,
                        &ocean,
                        &mut rng,
                        &mut diplomacy,
                        &mut nations,
                        &mut military_units,
                        &mut civilian_units,
                        &mut pending,
                    )
                }
            ),
            Err(PlayerDiplomacyRefusal::NotApplied(reason))
        );
        assert_eq!(state.nations.major(source), &before);

        // The budget supplement now covers exactly the outstanding grant.
        state
            .nations
            .major_mut(source)
            .economy
            .diplomacy_budget_base = 100_000;
        assert!(player_diplomacy_map_action_is_valid(
            source,
            target,
            action,
            &state.turn,
            &state.diplomacy,
            &state.nations
        ));
        assert_eq!(
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut military_units: MilitaryUnitsMut,
                 mut civilian_units: ResMut<CivilianUnits>,
                 mut pending: ResMut<PendingWorkState>| {
                    toggle_player_diplomacy_policy(
                        source,
                        target,
                        policy,
                        false,
                        &turn,
                        &mut map,
                        &provinces,
                        &ocean,
                        &mut rng,
                        &mut diplomacy,
                        &mut nations,
                        &mut military_units,
                        &mut civilian_units,
                        &mut pending,
                    )
                }
            ),
            Ok(())
        );
        assert_eq!(state.nations.major(source).common.treasury, 0);
        assert!(player_diplomacy_map_action_is_valid(
            source,
            target,
            action,
            &state.turn,
            &state.diplomacy,
            &state.nations
        ));
        assert_eq!(
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 mut rng: ResMut<RngState>,
                 mut diplomacy: ResMut<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 mut military_units: MilitaryUnitsMut,
                 mut civilian_units: ResMut<CivilianUnits>,
                 mut pending: ResMut<PendingWorkState>| {
                    toggle_player_diplomacy_policy(
                        source,
                        target,
                        policy,
                        false,
                        &turn,
                        &mut map,
                        &provinces,
                        &ocean,
                        &mut rng,
                        &mut diplomacy,
                        &mut nations,
                        &mut military_units,
                        &mut civilian_units,
                        &mut pending,
                    )
                }
            ),
            Ok(())
        );
        let player = state.nations.major(source);
        assert_eq!(player.common.treasury, cost);
        assert_eq!(player.economy.diplomacy_policy_by_nation[target], None);
        assert_eq!(player.economy.grant_total_cost, 1_000);
    }
}

#[test]
fn player_requires_cash_while_the_minister_can_spend_the_diplomacy_budget() {
    let mut state = game_state();
    let player = major(0);
    let minister = major(1);
    let target = nation(7);
    for id in [7, 8] {
        state
            .nations
            .minors
            .insert(MinorNationId::new(id), independent_minor(id));
    }
    state.nations.majors[&minister] = computer_major();
    state.nations.major_mut(minister).economy.diplomacy_eligible = false;
    for source in [player, minister] {
        let major = state.nations.major_mut(source);
        major.common.treasury = 499;
        major.economy.diplomacy_budget_base = 100;
    }
    let policy = DiplomacyPolicy::BuildConsulate;
    assert!(!player_diplomacy_map_action_is_valid(
        player,
        target,
        policy.map_action().unwrap(),
        &state.turn,
        &state.diplomacy,
        &state.nations
    ));
    assert_eq!(
        state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>| toggle_player_diplomacy_policy(
                player,
                target,
                policy,
                false,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut pending
            )
        ),
        Err(PlayerDiplomacyRefusal::Rejected(
            PlayerDiplomacyRejection::InsufficientConsulateFunds
        ))
    );
    state.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         mut pending: ResMut<PendingWorkState>| {
            post_policy(
                minister,
                target,
                policy,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut pending,
            )
        },
    );
    let major = state.nations.major(minister);
    assert_eq!(major.common.treasury, -1);
    assert_eq!(
        major.economy.diplomacy_policy_by_nation[target],
        Some(policy)
    );
    state.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         mut pending: ResMut<PendingWorkState>| {
            post_policy(
                minister,
                nation(8),
                policy,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut pending,
            )
        },
    );
    let major = state.nations.major(minister);
    assert_eq!(major.common.treasury, -1);
    assert_eq!(major.economy.diplomacy_policy_by_nation[nation(8)], None);
}

#[test]
fn council_counts_votes_by_province_owner_and_candidate_affiliation() {
    let mut state = game_state();
    state.diplomacy.congress.chairman = Some(major(2));
    state.diplomacy.congress.counterpart = Some(major(4));
    for id in 7..=9 {
        state
            .nations
            .minors
            .insert(MinorNationId::new(id), independent_minor(id));
    }
    state
        .nations
        .set_country_status(nation(7), CountryStatus::ColonyOf(nation(2)));
    state
        .nations
        .set_country_status(nation(8), CountryStatus::ColonyOf(nation(4)));
    state
        .nations
        .set_country_status(nation(9), CountryStatus::ColonyOf(nation(0)));
    for (id, (owner, vote)) in [
        (2, Some(2)),
        (4, Some(4)),
        (4, Some(4)),
        (7, Some(2)),
        (7, Some(2)),
        (8, Some(4)),
        (0, Some(2)),
        (1, None),
        (6, Some(2)),
        (3, Some(4)),
        (9, Some(4)),
        (9, None),
    ]
    .into_iter()
    .enumerate()
    {
        let province = ProvinceId::new(id as u16);
        state.provinces[province].owner = Some(nation(owner));
        state.diplomacy.influence_sides[province] = vote.map(major);
    }
    assert_eq!(
        state.read(
            |provinces: Provinces, diplomacy: Res<DiplomacyState>, nations: Res<Nations>| {
                council_vote_counts(&provinces, &diplomacy, &nations)
            }
        ),
        [[1, 2, 2, 0], [2, 1, 1, 1]]
    );
}

#[test]
fn optional_phase_skips_absent_nations_and_protectorates_only_among_great_powers() {
    let mut state = game_state();
    assert!(nation_is_eligible_for_optional_phase(
        nation(1),
        &state.nations
    ));
    assert!(!nation_is_eligible_for_optional_phase(
        nation(7),
        &state.nations
    ));
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    for id in [1, 7] {
        state
            .nations
            .set_country_status(nation(id), CountryStatus::ProtectorateOf(nation(0)));
    }
    assert!(!nation_is_eligible_for_optional_phase(
        nation(1),
        &state.nations
    ));
    assert!(nation_is_eligible_for_optional_phase(
        nation(7),
        &state.nations
    ));
    state.nations.remove_major(major(2));
    assert!(!nation_is_eligible_for_optional_phase(
        nation(2),
        &state.nations
    ));
    assert!(
        favorite_trade_partner(
            MinorNationId::new(7),
            &state.turn,
            &state.diplomacy,
            &state.nations
        )
        .is_some()
    );
}

#[test]
fn grant_to_a_peer_transfers_treasury_and_raises_embassy_standing() {
    let mut state = game_state();
    let source = major(2);
    let target = nation(1);
    state.nations.majors[&source].common.treasury = 20_000;
    assert!(set_diplomacy_grant(
        source,
        target,
        Some(DiplomacyGrant {
            amount: 1_000,
            recurring: false,
        }),
        &mut state.nations
    ));
    let source_treasury = state.nations.majors[&source].common.treasury;
    let target_treasury = state.nations.majors[&major(1)].common.treasury;
    let standing = state.diplomacy.standings[source.nation()][target];

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(
        state.nations.majors[&source].common.treasury,
        source_treasury
    );
    assert_eq!(
        state.nations.majors[&major(1)].common.treasury,
        target_treasury + 1_000
    );
    assert_eq!(
        state.diplomacy.standings[source.nation()][target],
        standing + 2
    );
    assert_eq!(
        state.nations.majors[&source]
            .economy
            .diplomacy_grants_by_nation[target],
        None
    );
    assert_eq!(state.nations.majors[&source].economy.grant_total_cost, 0);
    assert_eq!(
        state.pending.nations[major(1)].turn_events,
        [DiplomacyNotice {
            source: source.nation(),
            code: 1_000,
        }]
    );
}

#[test]
fn consulate_policy_sets_symmetric_mission_level_and_news() {
    let mut state = game_state();
    let source = major(0);
    let target = nation(7);
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    state.nations.majors[&source]
        .economy
        .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::BuildConsulate);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(
        state.diplomacy.mission_levels[source.nation()][target],
        DiplomaticMissionLevel::TradeConsulate
    );
    assert_eq!(
        state.diplomacy.mission_levels[target][source.nation()],
        DiplomaticMissionLevel::TradeConsulate
    );
    assert_eq!(
        state.nations.majors[&source]
            .economy
            .diplomacy_policy_by_nation[target],
        None
    );
    assert!(
        matches!(
            &state.pending.newspaper_events[..],
            [PendingNewspaperEvent::InterNation {
                event: InterNationNewsKind::TradeConsulateEstablished,
                subject,
                related_nations,
            }] if *subject == source && related_nations[target]
        ),
        "{:?}",
        state.pending.newspaper_events
    );
}

#[test]
fn minor_non_aggression_pact_is_accepted_immediately() {
    let mut state = game_state();
    let source = major(0);
    let target = nation(7);
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    state.nations.majors[&source]
        .economy
        .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::NonAggressionPact);
    let standing = state.diplomacy.standings[source.nation()][target];

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(
        state.diplomacy.relationships[source.nation()][target],
        DiplomaticRelationship::NonAggressionPact
    );
    assert_eq!(
        state.diplomacy.standings[source.nation()][target],
        standing + 10
    );
    assert_eq!(
        state.pending.nations[source].turn_events,
        [DiplomacyNotice {
            source: target,
            code: DiplomacyPolicy::NonAggressionPact.retail(),
        }]
    );
}

#[test]
fn loaded_proposal_queue_keeps_its_full_cursor_until_the_next_letter() {
    let mut state = game_state();
    let player = major(0);
    let source = nation(1);
    let proposal = DiplomacyProposal {
        source,
        policy: DiplomacyPolicy::NonAggressionPact,
    };
    state.pending.nations[player].proposals = vec![proposal; 257];
    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    for index in 0..257 {
        assert_eq!(
            state.continuation,
            TurnContinuation::DiplomacyOffer {
                nation: player,
                index
            }
        );
        state.access(
            |mut turn: ResMut<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             technology: Res<TechnologyState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             navy: Navy,
             mut pending: ResMut<PendingWorkState>,
             mut continuation: ResMut<TurnContinuation>| {
                resolve_diplomacy_prompt(
                    false,
                    &mut turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &technology,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &navy,
                    &mut pending,
                    &mut continuation,
                )
            },
        );
    }
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
}

#[test]
fn cooldown_rejects_human_letters_before_policy_matching_but_ai_still_replies() {
    let mut state = game_state();
    let human = major(0);
    let computer = major(1);
    state.nations.majors[&computer] = computer_major();
    state.turn.turn_cooldown_defer_counter = 1;
    let pact = DiplomacyPolicy::NonAggressionPact;
    state.nations.majors[&human]
        .economy
        .diplomacy_policy_by_nation[nation(2)] = Some(pact);
    for (recipient, source) in [
        (human, nation(2)),
        (human, nation(3)),
        (computer, nation(4)),
    ] {
        state.pending.nations[recipient]
            .proposals
            .push(DiplomacyProposal {
                source,
                policy: pact,
            });
    }

    state.continuation = state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>| {
            reply_to_diplomacy_offers_from(
                0,
                0,
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
            )
        },
    );

    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    for source in [major(2), major(3)] {
        assert_eq!(
            state.pending.nations[source].turn_events,
            [DiplomacyNotice {
                source: human.nation(),
                code: -pact.retail(),
            }]
        );
    }
    assert_eq!(
        state.diplomacy.relationships[computer.nation()][nation(4)],
        DiplomaticRelationship::NonAggressionPact
    );
    assert_eq!(state.turn.turn_cooldown_defer_counter, 1);
}

#[test]
fn human_offer_stops_for_a_reply_and_accepting_forms_the_alliance() {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state.nations.majors[&major(1)]
        .economy
        .diplomacy_policy_by_nation[nation(0)] = Some(DiplomacyPolicy::Alliance);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    let prompt = match diplomacy_phase_result(&state.pending, &state.continuation) {
        DiplomacyPhaseResult::Offer(prompt) => prompt,
        other => panic!("expected an offer prompt, got {other:?}"),
    };
    assert_eq!(
        prompt,
        DiplomacyOfferPrompt {
            nation: major(0),
            source: nation(1),
            policy: DiplomacyPolicy::Alliance,
        }
    );

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            resolve_diplomacy_prompt(
                true,
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.diplomacy.relationships[nation(0)][nation(1)],
        DiplomaticRelationship::Alliance
    );
}

#[test]
fn declare_war_processes_one_transition_and_posts_declare_war_news() {
    let mut state = game_state();
    let source = major(0);
    let target = nation(1);
    state.nations.majors[&source]
        .economy
        .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::DeclareWar);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(
        state.diplomacy.relationships[source.nation()][target],
        DiplomaticRelationship::War
    );
    assert!(state.pending.war_transitions.is_empty());
    assert_eq!(
        state.nations.majors[&source].common.trade_policy_by_nation[target],
        TradePolicyScore::BOYCOTT
    );
    assert_eq!(
        state.diplomacy.mission_levels[source.nation()][target],
        DiplomaticMissionLevel::None
    );
    assert!(
        state.pending.newspaper_events.iter().any(|event| matches!(
            event,
            PendingNewspaperEvent::InterNation {
                event: InterNationNewsKind::WarDeclaredBySubject,
                subject,
                ..
            } if *subject == source
        )),
        "{:?}",
        state.pending.newspaper_events
    );
    assert!(
        state.pending.newspaper_events.iter().any(|event| matches!(
            event,
            PendingNewspaperEvent::InterNation {
                event: InterNationNewsKind::WarDeclaredAgainstSubject,
                subject,
                ..
            } if *subject == major(1)
        )),
        "{:?}",
        state.pending.newspaper_events
    );
}

#[test]
fn accepted_join_empire_makes_the_subject_a_colony() {
    let mut state = game_state();
    let source = major(0);
    let target = nation(7);
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    state.diplomacy.standings[target][source.nation()] = 0xff;
    state.diplomacy.standings[source.nation()][target] = 0xff;
    state.nations.majors[&source]
        .economy
        .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::JoinEmpire);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(
        state.nations.minors[&MinorNationId::new(7)].common.status(),
        CountryStatus::ColonyOf(source.nation())
    );
    assert_eq!(
        state.diplomacy.relationships[target][source.nation()],
        DiplomaticRelationship::JoinedEmpire
    );
    assert_eq!(
        state.nations.majors[&source].economy.pending_actions
            [PendingActionKind::ColonyMonumentMerchantCapacity]
            .status(),
        PendingActionStatus::QUEUED
    );
    assert!(
        state.pending.newspaper_events.iter().any(|event| matches!(
            event,
            PendingNewspaperEvent::InterNation {
                event: InterNationNewsKind::NationJoinedEmpire,
                subject,
                ..
            } if *subject == source
        )),
        "{:?}",
        state.pending.newspaper_events
    );
}

#[test]
fn accepted_great_power_join_empire_is_a_colony_not_a_protectorate() {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state.nations.majors[&major(1)]
        .economy
        .diplomacy_policy_by_nation[nation(0)] = Some(DiplomacyPolicy::JoinEmpire);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    let prompt = match diplomacy_phase_result(&state.pending, &state.continuation) {
        DiplomacyPhaseResult::Offer(prompt) => prompt,
        other => panic!("expected an offer prompt, got {other:?}"),
    };
    assert_eq!(prompt.policy, DiplomacyPolicy::JoinEmpire);
    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            resolve_diplomacy_prompt(
                true,
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.nations.majors[&major(0)].common.status(),
        CountryStatus::ColonyOf(nation(1))
    );
    assert_eq!(
        state.diplomacy.relationships[nation(0)][nation(1)],
        DiplomaticRelationship::JoinedEmpire
    );
    assert_eq!(
        state.nations.majors[&major(1)].economy.pending_actions
            [PendingActionKind::AnnexedGreatPowerCapitalExpansion]
            .status(),
        PendingActionStatus::QUEUED
    );
    assert_eq!(
        state
            .nations
            .majors()
            .filter(|major| major.common.status() == CountryStatus::Independent)
            .count(),
        6
    );
}

#[test]
fn war_penalty_adjusts_independent_third_parties() {
    let mut state = game_state();
    state.diplomacy.standings[nation(0)][nation(1)] = 0x5a;
    state.diplomacy.standings[nation(1)][nation(0)] = 0x5a;
    state.diplomacy.standings[nation(1)][nation(2)] = 0x20;
    state.diplomacy.standings[nation(2)][nation(1)] = 0x20;
    let before = state.diplomacy.standings[nation(0)][nation(2)];
    state.nations.majors[&major(0)]
        .economy
        .diplomacy_policy_by_nation[nation(1)] = Some(DiplomacyPolicy::DeclareWar);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_ne!(state.diplomacy.standings[nation(0)][nation(2)], before);
}

#[test]
fn declaring_war_on_an_independent_minor_stops_for_the_favorite_human() {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    state.diplomacy.mission_levels[nation(0)][nation(7)] = DiplomaticMissionLevel::Embassy;
    state.diplomacy.mission_levels[nation(7)][nation(0)] = DiplomaticMissionLevel::Embassy;
    state.diplomacy.standings[nation(7)][nation(0)] = 0xff;
    state.diplomacy.standings[nation(0)][nation(7)] = 0xff;
    state.nations.majors[&major(1)]
        .economy
        .diplomacy_policy_by_nation[nation(7)] = Some(DiplomacyPolicy::DeclareWar);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    let prompt = match diplomacy_phase_result(&state.pending, &state.continuation) {
        DiplomacyPhaseResult::WarJoin(prompt) => prompt,
        other => panic!("expected a war-join prompt, got {other:?}"),
    };
    let encoded =
        serde_json::to_string(&diplomacy_phase_result(&state.pending, &state.continuation))
            .unwrap();
    assert_eq!(
        serde_json::from_str::<DiplomacyPhaseResult>(&encoded).unwrap(),
        DiplomacyPhaseResult::WarJoin(prompt)
    );
    assert_eq!(prompt.kind, DiplomacyWarJoinKind::DefendMinor);
    assert_eq!(prompt.nation, major(0));
    assert_eq!(prompt.target, nation(7));
    assert_eq!(prompt.source, nation(1));

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            resolve_diplomacy_prompt(
                true,
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.nations.minors[&MinorNationId::new(7)].common.status(),
        CountryStatus::ColonyOf(nation(0))
    );
    assert_eq!(
        state.diplomacy.relationships[nation(0)][nation(1)],
        DiplomaticRelationship::War
    );
}

#[test]
fn ai_development_grants_wrap_before_checking_for_an_embassy() {
    for level in [
        DiplomaticMissionLevel::Embassy,
        DiplomaticMissionLevel::TradeConsulate,
    ] {
        let mut state = game_state();
        let source = major(1);
        let target = nation(7);
        state.nations.majors[&source] = computer_major();
        state
            .nations
            .minors
            .insert(MinorNationId::new(7), independent_minor(7));
        let power = state.nations.major_mut(source);
        power.common.treasury = 30_000;
        power.economy.development_grant_by_nation[target] = 30_000;
        state.diplomacy.mission_levels[source.nation()][target] = level;
        state.diplomacy.standings[source.nation()][target] = 100;

        state.access(
            |turn: Res<TurnState>,
             mut map: ResMut<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             mut rng: ResMut<RngState>,
             mut diplomacy: ResMut<DiplomacyState>,
             mut nations: ResMut<Nations>,
             mut military_units: MilitaryUnitsMut,
             mut civilian_units: ResMut<CivilianUnits>,
             mut pending: ResMut<PendingWorkState>| {
                do_development_grants(
                    source,
                    &turn,
                    &mut map,
                    &provinces,
                    &ocean,
                    &mut rng,
                    &mut diplomacy,
                    &mut nations,
                    &mut military_units,
                    &mut civilian_units,
                    &mut pending,
                )
            },
        );

        let economy = &state.nations.major(source).economy;
        assert_eq!(economy.development_grant_by_nation[target], -25_536);
        assert_eq!(
            state.diplomacy.mission_levels[source.nation()][target],
            level
        );
    }
}

#[test]
fn ai_posts_a_non_aggression_pact_to_a_peaceful_embassy_minor() {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state
        .nations
        .minors
        .insert(MinorNationId::new(7), independent_minor(7));
    state.diplomacy.mission_levels[nation(1)][nation(7)] = DiplomaticMissionLevel::Embassy;
    state.diplomacy.mission_levels[nation(7)][nation(1)] = DiplomaticMissionLevel::Embassy;
    state.diplomacy.relationships[nation(1)][nation(7)] = DiplomaticRelationship::Peace;

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.diplomacy.relationships[nation(1)][nation(7)],
        DiplomaticRelationship::NonAggressionPact
    );
}

fn empty_zone(neighbors: Vec<OceanZoneId>) -> Zone {
    Zone {
        display_name: String::new(),
        status_code: None,
        target_tile: None,
        seed_owner: None,
        active_tile: None,
        primary_neighbors: neighbors,
        secondary_neighbors: Vec::new(),
    }
}

fn province(owner: NationId, adjacency: &[u16], linked: &[u16]) -> ProvinceRecord {
    ProvinceRecord {
        owner: Some(owner),
        former_owner: Some(owner),
        adjacency: adjacency.iter().copied().map(ProvinceId::new).collect(),
        adjacency_anchor_tiles: vec![TileId::new(0); adjacency.len()],
        last_turn_tick: 0,
        linked_tiles: linked.iter().copied().map(TileId::new).collect(),
        ..Default::default()
    }
}

#[test]
fn colony_war_removes_enemy_civilians_only_in_the_colony_and_preserves_survivor_order() {
    let mut state = game_state();
    let master = nation(0);
    let enemy = nation(1);
    let colony = nation(7);
    let mut minor = independent_minor(7);
    minor.add_province(ProvinceId::new(0));
    state.nations.minors.insert(MinorNationId::new(7), minor);
    state
        .nations
        .set_country_status(colony, CountryStatus::ColonyOf(master));
    state.provinces[ProvinceId::new(0)] = province(colony, &[], &[20]);
    state.diplomacy.relationships[master][enemy] = DiplomaticRelationship::War;
    for (id, owner, tile) in [
        (1, master, 20),
        (2, enemy, 20),
        (3, master, 20),
        (4, enemy, 20),
        (5, enemy, 21),
    ] {
        state.run(|world| {
            insert_civilian_unit(
                CivilianUnitId::new(id),
                CivilianUnitState::new(
                    owner,
                    CivilianUnitKind::Miner,
                    CivilianLocation::OnMap(TileId::new(tile)),
                    CivilianWorkOrder::Idle,
                    owner,
                    0,
                    false,
                )
                .unwrap(),
                world,
            )
        });
    }

    state.access(
        |turn: Res<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         mut pending: ResMut<PendingWorkState>| {
            declare_war_for_colonies(
                master,
                enemy,
                &turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &mut pending,
            )
        },
    );

    assert!(at_war(colony, enemy, &state.diplomacy));
    assert!(
        state
            .civilian_units
            .keys()
            .copied()
            .eq([1, 3, 5].map(CivilianUnitId::new))
    );
    assert_eq!(
        civilians_on_tile(TileId::new(20), &state.civilian_units)
            .map(|(_, unit)| unit.stack_depth)
            .collect::<Vec<_>>(),
        [1, 0]
    );
    assert_eq!(
        civilian_chain_head_on_tile(TileId::new(20), &state.civilian_units),
        Some(CivilianUnitId::new(3))
    );
    assert_eq!(
        civilian_chain_head_on_tile(TileId::new(21), &state.civilian_units),
        Some(CivilianUnitId::new(5))
    );
}

#[test]
fn colony_annex_clears_boycotted_companies_and_deports_civilians() {
    let mut state = game_state();
    let source = major(0);
    let target = nation(7);
    let mut minor = independent_minor(7);
    minor.add_province(ProvinceId::new(0));
    state.nations.minors.insert(MinorNationId::new(7), minor);
    state.provinces[ProvinceId::new(0)] = province(target, &[], &[20]);
    state.map[TileId::new(20)].secondary_owner_nation = Some(major(1));
    state.nations.majors[&source].economy.colony_boycott_flags[nation(1)] = 1;
    state.run(|world| {
        insert_civilian_unit(
            CivilianUnitId::new(1),
            CivilianUnitState::new(
                nation(1),
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(TileId::new(20)),
                CivilianWorkOrder::Idle,
                nation(1),
                0,
                false,
            )
            .unwrap(),
            world,
        )
    });
    state.diplomacy.standings[target][source.nation()] = 0xff;
    state.diplomacy.standings[source.nation()][target] = 0xff;
    state.nations.majors[&source]
        .economy
        .diplomacy_policy_by_nation[target] = Some(DiplomacyPolicy::JoinEmpire);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );

    assert_eq!(state.map[TileId::new(20)].secondary_owner_nation, None);
    assert_eq!(state.civilian_units.len(), 1);
    assert_eq!(
        state.civilian_units[0].location.tile(),
        state.nations.majors[&major(1)].common.home_tile
    );
    assert!(
        state.pending.nations[major(1)]
            .turn_events
            .iter()
            .any(|notice| notice.source == target && notice.code == 0x137),
        "{:?}",
        state.pending.nations[major(1)].turn_events
    );
    assert!(
        state.pending.newspaper_events.iter().any(|event| matches!(
            event,
            PendingNewspaperEvent::InterNation {
                event: InterNationNewsKind::MinorTerritoryRelationshipAffected,
                subject,
                ..
            } if *subject == major(1)
        )),
        "{:?}",
        state.pending.newspaper_events
    );
}

#[test]
fn declaring_war_marks_the_target_first_port_zone_as_a_candidate() {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state.nations.majors[&major(1)]
        .auto
        .as_mut()
        .unwrap()
        .zone_targets = vec![AiTargetState::Unmarked; 2];
    let mut minor = independent_minor(7);
    minor.add_province(ProvinceId::new(0));
    state.nations.minors.insert(MinorNationId::new(7), minor);
    state.map[TileId::new(30)].former_owner_nation = Some(TileOwnerTag::from_nation(nation(7)));
    state.ocean.zones = vec![
        ZoneKind::Zone(empty_zone(Vec::new())),
        ZoneKind::PortZone(PortZone {
            zone: empty_zone(vec![OceanZoneId::new(0)]),
            port_tile: TileId::new(30),
        }),
    ];
    state.nations.majors[&major(1)]
        .economy
        .diplomacy_policy_by_nation[nation(7)] = Some(DiplomacyPolicy::DeclareWar);

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.nations.majors[&major(1)]
            .auto
            .as_ref()
            .map(|auto| &auto.zone_targets),
        Some(&vec![AiTargetState::Unmarked, AiTargetState::Candidate])
    );
    assert_eq!(
        state.nations.majors[&major(1)]
            .economy
            .candidate_nation_flags[nation(7)],
        1
    );
}

fn peace_offer_from_human_to_ai(fleet_owner: NationId) -> GameSnapshot {
    let mut state = game_state();
    state.nations.majors[&major(1)] = computer_major();
    state.diplomacy.relationships[nation(0)][nation(1)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[nation(1)][nation(0)] = DiplomaticRelationship::War;
    for index in 0..10 {
        state.navy.insert_ship(
            ShipId::new(index),
            ShipRecord {
                ship_type: ShipType::Frigate,
                location: OceanZoneId::new(0),
                aggression: NavalAggression::Cautious,
                nation: fleet_owner,
                name: String::new(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
    }
    state.nations.majors[&major(0)]
        .economy
        .diplomacy_policy_by_nation[nation(1)] = Some(DiplomacyPolicy::PeaceTreaty);
    state
}

#[test]
fn ai_accepts_peace_when_the_enemy_capitol_is_safe() {
    let mut state = peace_offer_from_human_to_ai(nation(0));
    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.diplomacy.relationships[nation(1)][nation(0)],
        DiplomaticRelationship::Peace
    );
}

#[test]
fn ai_rejects_peace_when_its_own_fleet_dominates() {
    let mut state = peace_offer_from_human_to_ai(nation(1));
    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        state.diplomacy.relationships[nation(1)][nation(0)],
        DiplomaticRelationship::War
    );
}

#[test]
fn ai_rejects_peace_when_the_enemy_capitol_is_threatened() {
    let mut state = peace_offer_from_human_to_ai(nation(0));
    state.nations.majors[&major(0)].common.home_tile = Some(TileId::new(1));
    state.map[TileId::new(1)].province = Some(ProvinceId::new(0));
    state.provinces[ProvinceId::new(0)] = province(nation(0), &[1], &[]);
    state.provinces[ProvinceId::new(1)] = province(nation(2), &[0], &[]);
    state.diplomacy.relationships[nation(0)][nation(2)] = DiplomaticRelationship::War;
    state.diplomacy.relationships[nation(2)][nation(0)] = DiplomaticRelationship::War;
    state.military_units.insert(
        MilitaryUnitId::new(1),
        MilitaryUnitRecord {
            nation: nation(2),
            unit_type: MilitaryUnitKind::Regulars,
            stationed_province: Some(ProvinceId::new(1)),
            order: MilitaryOrder::default(),
            owner_nation: nation(2),
            roster_id: 0,
            registered: false,
            name: String::new(),
            strength: 500,
            era: MilitaryEra::First,
            experience: 0,
            battle_flags: 0,
        },
    );

    state.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut military_units: MilitaryUnitsMut,
         mut civilian_units: ResMut<CivilianUnits>,
         navy: Navy,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut military_units,
                &mut civilian_units,
                &navy,
                &mut pending,
                &mut continuation,
            )
        },
    );
    assert_eq!(
        diplomacy_phase_result(&state.pending, &state.continuation),
        DiplomacyPhaseResult::Resolved
    );
    assert_eq!(
        state.diplomacy.relationships[nation(1)][nation(0)],
        DiplomaticRelationship::War
    );
}
