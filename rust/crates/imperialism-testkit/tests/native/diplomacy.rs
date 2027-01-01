//! Native transition differentials for diplomacy grants and aid.

use super::NationCase;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use imperialism_simulation::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct AllyScoreCase {
    nation: MajorNationId,
    target: MajorNationId,
    secondary: NationId,
}

#[derive(Debug, Deserialize, PartialEq, serde::Serialize)]
#[serde(deny_unknown_fields)]
struct AllyScores {
    army: f32,
    navy: f32,
    peace: f32,
}

native!(diplomacy_ally_scores, |world, case: AllyScoreCase| {
    let (army, navy, peace) =
        differential::diplomacy_ally_scores(world, case.nation, case.target, case.secondary);
    AllyScores { army, navy, peace }
});

#[derive(Debug, Deserialize)]
struct DiplomacyGrantCase {
    nation: MajorNationId,
    target: NationId,
    amount: i32,
}

#[derive(Debug, Deserialize)]
struct AidAllocationCase {
    nation: MajorNationId,
    minor_nation: MinorNationId,
    resource: ResourceKind,
    amount: i32,
}

native!(
    diplomacy_grant_entry_updates_treasury,
    |world, case: DiplomacyGrantCase| {
        let player = world
            .resource::<NationEntities>()
            .nation(case.nation)
            .unwrap();
        world
            .query::<DiplomacyAccount>()
            .get_mut(world, player)
            .unwrap()
            .set_grant(
                case.target,
                Some(DiplomacyGrant {
                    amount: case.amount,
                    recurring: false,
                }),
            )
    }
);

native!(
    diplomacy_reset_preserves_recurring_grants,
    |world, case: NationCase| {
        let player = world
            .resource::<NationEntities>()
            .nation(case.nation)
            .unwrap();
        world
            .query::<DiplomacyAccount>()
            .get_mut(world, player)
            .unwrap()
            .reset_commitments();
    }
);

native!(aid_allocation, |world, case: AidAllocationCase| {
    if let Some(entity) = world.resource::<NationEntities>().nation(case.nation) {
        let (mut treasury, mut aid) = world
            .query::<(&mut Treasury, &mut AidAllocation)>()
            .get_mut(world, entity)
            .unwrap();
        add_aid_allocation(
            case.minor_nation,
            case.resource,
            case.amount,
            &mut treasury,
            &mut aid,
        );
    }
});

native!(
    [
        diplomacy_phase_applies_grant_and_consulate,
        second_turn_diplomacy_phase
    ],
    |world, (): ()| {
        world.run_schedule(RetailStep::Diplomacy);
        diplomacy_phase_result(world.resource(), world.resource())
    }
);

#[derive(Debug, Deserialize)]
struct PlayerDiplomacyPolicyCase {
    source: MajorNationId,
    target: NationId,
    policy: DiplomacyPolicy,
    confirm_entanglements: bool,
}

#[derive(Debug, Deserialize)]
struct PlayerTradePolicyCase {
    source: MajorNationId,
    target: NationId,
    policy: TradePolicyScore,
}

#[derive(Debug, Deserialize)]
struct PlayerColonyBoycottCase {
    source: MajorNationId,
    target: NationId,
}

fn player_order_result(
    world: &mut World,
    source: MajorNationId,
    target: NationId,
    request: DiplomacyRequest,
) -> i32 {
    #[derive(Resource)]
    struct Reply(Result<(), PlayerDiplomacyRefusal>);

    assert_eq!(world.resource::<TurnState>().active_major_nation(), source);
    world.add_observer(|answer: On<DiplomacyOrdered>, mut commands: Commands| {
        commands.insert_resource(Reply(answer.result));
    });
    world.trigger(OrderDiplomacy { target, request });
    world.flush();
    let Reply(result) = world
        .remove_resource::<Reply>()
        .expect("diplomacy order resolved");
    match result {
        Ok(()) => 1,
        Err(PlayerDiplomacyRefusal::NotApplied(_)) => 0,
        Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation) => 2,
        Err(PlayerDiplomacyRefusal::SelectedNation) => 3,
        Err(PlayerDiplomacyRefusal::Rejected(rejection)) => -i32::from(rejection.proposal_mode()),
    }
}

fn player_policy_result(world: &mut World, case: PlayerDiplomacyPolicyCase) -> i32 {
    player_order_result(
        world,
        case.source,
        case.target,
        DiplomacyRequest::Policy {
            policy: case.policy,
            confirmed: case.confirm_entanglements,
        },
    )
}

native!(
    [
        player_diplomacy_policy_posts_join_empire,
        player_diplomacy_policy_posts_alliance,
        player_diplomacy_policy_needs_alliance_entanglement,
        player_diplomacy_policy_confirms_alliance_entanglement,
        player_diplomacy_policy_posts_non_aggression_pact,
        player_diplomacy_policy_posts_peace_treaty,
        player_diplomacy_policy_posts_declare_war,
        player_diplomacy_policy_posts_embassy,
        player_diplomacy_policy_retracts_embassy,
        player_diplomacy_policy_cannot_afford_committed_consulate,
        player_diplomacy_policy_rejects_colony,
        player_diplomacy_policy_selects_self
    ],
    player_policy_result
);

fn player_trade_policy_result(world: &mut World, case: PlayerTradePolicyCase) -> i32 {
    player_order_result(
        world,
        case.source,
        case.target,
        DiplomacyRequest::Trade {
            score: case.policy,
            seek_favorite: false,
        },
    )
}

native!(
    [
        player_trade_policy_posts_subsidy,
        player_trade_policy_retracts_subsidy,
        player_trade_policy_boycott_clears_grant,
        player_trade_policy_rejects_allied_boycott
    ],
    player_trade_policy_result
);

fn player_colony_boycott_result(world: &mut World, case: PlayerColonyBoycottCase) -> i32 {
    player_order_result(
        world,
        case.source,
        case.target,
        DiplomacyRequest::ColonyBoycott,
    )
}

native!(
    [
        player_colony_boycott_posts_and_propagates,
        player_colony_boycott_retracts_and_propagates,
        player_colony_boycott_own_colony_no_op
    ],
    player_colony_boycott_result
);

native!(
    [
        player_diplomacy_policy_posts_consulate,
        player_diplomacy_policy_rejects_consulate_on_major
    ],
    |world, case: PlayerDiplomacyPolicyCase| { player_policy_result(world, case) == 1 }
);
