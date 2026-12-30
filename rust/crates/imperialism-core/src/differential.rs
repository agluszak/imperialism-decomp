//! Retail-substep entry points and map-generation traces for C++ integration tests.
//!
//! These are not the gameplay API. Call `GameState::do_military`,
//! `do_military_cleanup`, `do_combat_moves`, `auto_resolve_land_battle`,
//! `pay_for_military`, and `finish_player_orders` from production code.

use crate::military_cleanup::NationOrderPriorityMetrics as Metrics;
use crate::{
    ArmyAction, ArmyActionRejection, CombatMovesContinuation, GameState, MajorNationId,
    MilitaryUnitId, TacticalHex, TaskForceId,
};
use serde::{Deserialize, Serialize};

pub use crate::random_map::{
    CoarseMap, CoarseMapAttempt, CoarseMapGrid, CoarseMapTrace, trace_coarse_random_map,
};
pub use crate::random_map_terrain::{
    RandomMapTerrainAttemptTrace, RandomMapTerrainStageTrace, RandomMapTerrainTrace,
    trace_random_map_terrain,
};

pub use crate::trade_phase::{RankedDeal, take_first_category_deals};

/// The exact suspended phase, including any input needed to resume it.
pub fn continuation(state: &GameState) -> &crate::TurnContinuation {
    &state.continuation
}

pub fn diplomacy_ally_scores(
    state: &GameState,
    nation: MajorNationId,
    target: MajorNationId,
    secondary: crate::NationId,
) -> (f32, f32, f32) {
    (
        state.army_ratio_with_secondary(nation, target.nation(), secondary),
        state.navy_ratio_with_secondary(nation, target.nation(), secondary),
        state.peace_threat(nation, target),
    )
}

pub fn navy_coastal_score(
    state: &GameState,
    tile: crate::TileId,
    zone: crate::OceanZoneId,
    province: crate::ProvinceId,
) -> i32 {
    state.coastal_tile_score(tile, zone, province)
}

/// The distance used for naval target checks, before comparing it to the slowest ship.
pub fn zone_distance(
    state: &GameState,
    origin: crate::OceanZoneId,
    destination: crate::OceanZoneId,
) -> i16 {
    state.zone_hop_distances_from(origin)[usize::from(destination.get())]
}

/// Ordered unit and ship memberships retained by a saved mission.
pub fn mission_rosters(
    data: &crate::MissionData,
) -> (
    Option<&crate::ArmyMissionState>,
    Option<&crate::NavyMissionState>,
) {
    (data.army(), data.navy())
}

pub fn select_and_queue_advisory_map_missions(state: &mut GameState) {
    state.select_and_queue_advisory_map_missions();
}

pub fn do_army_movement(state: &mut GameState, nation: MajorNationId) {
    state.do_army_movement(nation);
}

/// Native `ResolveNextMove` captures the stacks after `StartBattle` has
/// already deployed both unwatched sides, before the first tactical move.
pub fn combat_moves(
    state: &mut GameState,
    continuation: Option<CombatMovesContinuation>,
) -> Option<CombatMovesContinuation> {
    let next = match continuation {
        Some(previous) => state.resume_combat_moves(previous),
        None => state.do_combat_moves(),
    }?;
    state.enter_land_battle(next);
    state.start_army_battle(false);
    Some(state.take_land_battle_continuation())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArmyBattleUnitSnapshot {
    pub source: MilitaryUnitId,
    pub side: u8,
    pub tile: i32,
    pub action_points: i32,
    pub strength: i32,
    pub morale: i32,
    pub state: i32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArmyBattleSnapshot {
    pub selected: Option<MilitaryUnitId>,
    pub current_side: u8,
    pub round: i32,
    pub outcome: i32,
    pub units: Vec<ArmyBattleUnitSnapshot>,
    pub fort_strength: [i32; 8],
    pub crt_rand: u32,
}

pub fn army_battle_snapshot(state: &GameState) -> Option<ArmyBattleSnapshot> {
    state.army_battle_differential_snapshot()
}

/// The native attack capture observes the terminal tactical grid before
/// the next `NextMove` commits its outcome and releases the battle.
pub fn army_action_before_commit(
    state: &mut GameState,
    target: TacticalHex,
) -> Result<ArmyAction, ArmyActionRejection> {
    state.army_action_before_commit(target)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyTacticalInitSnapshot {
    pub column_count: i32,
    pub current_side: i32,
    pub side0_nation: i32,
    pub side1_nation: i32,
    pub side0_selected: i32,
    pub side1_selected: i32,
    pub side0_tiles: Vec<i32>,
    pub side1_tiles: Vec<i32>,
}

pub fn navy_tactical_init_snapshot(
    state: &mut GameState,
    our: TaskForceId,
    enemy: TaskForceId,
) -> NavyTacticalInitSnapshot {
    state.navy_tactical_init_snapshot(our, enemy)
}

pub fn auto_deploy_army_battle(state: &mut GameState) {
    state.auto_deploy_army_battle_for_differential();
}

pub fn reassess_control_sea_missions(state: &mut GameState) {
    state.reassess_control_sea_missions();
}

/// IEEE-754 bits of `RecomputeNationOrderPriorityMetrics` for native comparison.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct NationOrderPriorityMetrics {
    pub queue_divergence: [u32; 7],
    pub mobile_score: [u32; 7],
    pub mobile_divergence: [u32; 7],
    pub combined_divergence: [u32; 7],
    pub weighted_military: [u32; 7],
    pub expansion_pressure: [u32; 7],
    pub unit_divergence: [u32; 7],
    pub mission_pressure: [u32; 7],
}

impl From<&Metrics> for NationOrderPriorityMetrics {
    fn from(metrics: &Metrics) -> Self {
        Self {
            queue_divergence: metrics.queue_divergence.map(f32::to_bits),
            mobile_score: metrics.mobile_score.map(f32::to_bits),
            mobile_divergence: metrics.mobile_divergence.map(f32::to_bits),
            combined_divergence: metrics.combined_divergence.map(f32::to_bits),
            weighted_military: metrics.weighted_military.map(f32::to_bits),
            expansion_pressure: metrics.expansion_pressure.map(f32::to_bits),
            unit_divergence: metrics.unit_divergence.map(f32::to_bits),
            mission_pressure: metrics.mission_pressure.map(f32::to_bits),
        }
    }
}

pub fn recompute_nation_order_priority_metrics(state: &GameState) -> NationOrderPriorityMetrics {
    NationOrderPriorityMetrics::from(&state.recompute_nation_order_priority_metrics())
}

pub fn plan_ai_military_development(
    state: &mut GameState,
    nation: MajorNationId,
    average_allocation: i32,
) {
    let previous = state.nations.majors[&nation]
        .economy
        .interior_civilian
        .average_development_order_allocation;
    state.nations.majors[&nation]
        .economy
        .interior_civilian
        .average_development_order_allocation = average_allocation;
    state.plan_ai_military_development(nation);
    state.nations.majors[&nation]
        .economy
        .interior_civilian
        .average_development_order_allocation = previous;
}
