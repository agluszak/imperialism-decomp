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
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>| {
                set_diplomacy_grant(
                    case.nation,
                    case.target,
                    Some(DiplomacyGrant {
                        amount: case.amount,
                        recurring: false,
                    }),
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                )
            },
        )
    }
);

native!(
    diplomacy_reset_preserves_recurring_grants,
    |world, case: NationCase| {
        world.access(
            |nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut foreign_policies: Query<&mut ForeignPolicies>,
             credits: Query<&Credit>| {
                reset_diplomacy_commitments(
                    case.nation,
                    &nations,
                    &mut treasuries,
                    &mut foreign_policies,
                    &credits,
                )
            },
        );
    }
);

native!(aid_allocation, |world, case: AidAllocationCase| {
    world.access(
        |nations: Res<NationEntities>,
         mut treasuries: Query<&mut Treasury>,
         mut aid: Query<&mut AidAllocation>| {
            add_aid_allocation(
                case.nation,
                case.minor_nation,
                case.resource,
                case.amount,
                &nations,
                &mut treasuries,
                &mut aid,
            )
        },
    );
});

native!(
    [
        diplomacy_phase_applies_grant_and_consulate,
        second_turn_diplomacy_phase
    ],
    |world, (): ()| {
        do_diplomacy(world);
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

fn player_order_result(result: Result<(), PlayerDiplomacyRefusal>) -> i32 {
    match result {
        Ok(()) => 1,
        Err(PlayerDiplomacyRefusal::NotApplied(_)) => 0,
        Err(PlayerDiplomacyRefusal::NeedsEntanglementConfirmation) => 2,
        Err(PlayerDiplomacyRefusal::SelectedNation) => 3,
        Err(PlayerDiplomacyRefusal::Rejected(rejection)) => -i32::from(rejection.proposal_mode()),
    }
}

fn player_policy_result(world: &mut World, case: PlayerDiplomacyPolicyCase) -> i32 {
    player_order_result(toggle_player_diplomacy_policy(
        case.source,
        case.target,
        case.policy,
        case.confirm_entanglements,
        world,
    ))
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
    player_order_result(world.access(
        |turn: Res<TurnState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut treasuries: Query<&mut Treasury>,
         mut trade_policies: Query<&mut TradePolicies>,
         eligible: Query<&DiplomacyEligible>,
         mut foreign_policies: Query<&mut ForeignPolicies>,
         credits: Query<&Credit>| {
            apply_player_trade_policy(
                case.source,
                case.target,
                case.policy,
                false,
                &turn,
                &diplomacy,
                &nations,
                &statuses,
                &mut treasuries,
                &mut trade_policies,
                &eligible,
                &mut foreign_policies,
                &credits,
            )
        },
    ))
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
    player_order_result(world.access(
        |nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut trade_policies: Query<&mut TradePolicies>,
         eligible: Query<&DiplomacyEligible>,
         mut boycotts: Query<&mut ColonyBoycotts>| {
            toggle_player_colony_boycott(
                case.source,
                case.target,
                &nations,
                &statuses,
                &mut trade_policies,
                &eligible,
                &mut boycotts,
            )
        },
    ))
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
    |world, case: PlayerDiplomacyPolicyCase| {
        toggle_player_diplomacy_policy(
            case.source,
            case.target,
            case.policy,
            case.confirm_entanglements,
            world,
        )
        .is_ok()
    }
);
