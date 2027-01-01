//! Retail-substep entry points and map-generation traces for C++ integration tests.
//!
//! These are not the gameplay API. Call `do_military`,
//! `do_military_cleanup`, `do_combat_moves`, `auto_resolve_land_battle`,
//! `pay_for_military`, and `finish_player_orders` from production code.

use crate::combat_moves::{
    do_combat_moves, enter_land_battle, resume_combat_moves, take_land_battle_continuation,
};
use crate::components::{Experience, Owner, Strength};
use crate::diplomacy_phase::scores::{
    army_ratio_with_secondary, navy_ratio_with_secondary, peace_threat,
};
use crate::military_cleanup::{NationOrderPriorityMetrics as Metrics, StaffedMission};
use crate::missions::ReviewedMissions;
use crate::navy_orders::player::coastal_tile_score;
use crate::navy_orders::zone_hop_distances_from;
use crate::tactical_battle::{DeployedUnits, army_battle_differential_snapshot, start_army_battle};
use crate::{
    ArmyAction, ArmyActionRejection, CombatMovesContinuation, DiplomacyState, FightingShips,
    FightingUnits, FleetMembers, FleetRoster, GameSnapshot, JoinsOrder, MajorNationId, MapMgr,
    MilitaryUnitId, MissionObjective, MissionRoster, Nations, Ocean, OceanZoneId, ProvinceId,
    RngState, SeaZone, ShipId, ShipType, TacticalHex, TaskForceId, TechnologyState,
    TradeMarketState, TurnState,
};
use crate::{CityScore, Fortification, ProvinceEntities, ProvinceOwners, TurnContinuation};
use bevy_ecs::prelude::{Query, Res, ResMut};
use serde::{Deserialize, Serialize};

pub use crate::random_map::{
    CoarseMapAttempt, CoarseMapGrid, CoarseMapTrace, trace_coarse_random_map,
};
pub use crate::random_map_terrain::{
    RandomMapTerrainAttemptTrace, RandomMapTerrainStageTrace, RandomMapTerrainTrace,
    trace_random_map_terrain,
};

pub use crate::trade_phase::{RankedDeal, take_first_category_deals};

/// The exact suspended phase, including any input needed to resume it.
pub fn continuation(state: &GameSnapshot) -> &crate::TurnContinuation {
    &state.continuation
}

pub fn diplomacy_ally_scores(
    state: &GameSnapshot,
    nation: MajorNationId,
    target: MajorNationId,
    secondary: crate::NationId,
) -> (f32, f32, f32) {
    (
        state.read(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: FightingShips| {
                army_ratio_with_secondary(
                    nation,
                    target.nation(),
                    secondary,
                    &map,
                    &provinces,
                    &owners,
                    &technology,
                    &diplomacy,
                    &nations,
                    &units,
                    &navy,
                )
            },
        ),
        state.read(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: FightingShips| {
                navy_ratio_with_secondary(
                    nation,
                    target.nation(),
                    secondary,
                    &map,
                    &provinces,
                    &owners,
                    &technology,
                    &diplomacy,
                    &nations,
                    &units,
                    &navy,
                )
            },
        ),
        state.read(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             units: FightingUnits,
             navy: FightingShips| {
                peace_threat(
                    nation,
                    target,
                    &map,
                    &provinces,
                    &owners,
                    &technology,
                    &diplomacy,
                    &nations,
                    &units,
                    &navy,
                )
            },
        ),
    )
}

pub fn navy_coastal_score(
    state: &GameSnapshot,
    tile: crate::TileId,
    zone: crate::OceanZoneId,
    province: crate::ProvinceId,
) -> i32 {
    coastal_tile_score(tile, zone, province, &state.map, &state.ocean)
}

/// The distance used for naval target checks, before comparing it to the slowest ship.
pub fn zone_distance(
    state: &GameSnapshot,
    origin: crate::OceanZoneId,
    destination: crate::OceanZoneId,
) -> i16 {
    zone_hop_distances_from(origin, &state.ocean)[usize::from(destination.get())]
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

pub fn select_and_queue_advisory_map_missions(state: &mut GameSnapshot) {
    state.run(crate::advisory_missions::select_and_queue_advisory_map_missions);
}

pub fn do_army_movement(state: &mut GameSnapshot, nation: MajorNationId) {
    state.run(|world| crate::military_phase::do_army_movement(nation, world));
}

/// Native `ResolveNextMove` captures the stacks after `StartBattle` has
/// already deployed both unwatched sides, before the first tactical move.
pub fn combat_moves(
    state: &mut GameSnapshot,
    continuation: Option<CombatMovesContinuation>,
) -> Option<CombatMovesContinuation> {
    let next = match continuation {
        Some(previous) => state.run(|world| resume_combat_moves(previous, world)),
        None => state.run(do_combat_moves),
    }?;
    enter_land_battle(next, &mut state.continuation);
    state.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng: ResMut<RngState>,
         nations: Res<Nations>,
         units: DeployedUnits,
         mut continuation: ResMut<TurnContinuation>| {
            start_army_battle(
                false,
                &turn,
                &map,
                &provinces,
                &forts,
                &mut rng,
                &nations,
                &units,
                &mut continuation,
            );
        },
    );
    Some(take_land_battle_continuation(&mut state.continuation))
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

pub fn army_battle_snapshot(state: &GameSnapshot) -> Option<ArmyBattleSnapshot> {
    army_battle_differential_snapshot(&state.rng, &state.continuation)
}

/// The native attack capture observes the terminal tactical grid before
/// the next `NextMove` commits its outcome and releases the battle.
pub fn army_action_before_commit(
    state: &mut GameSnapshot,
    target: TacticalHex,
) -> Result<ArmyAction, ArmyActionRejection> {
    crate::tactical_battle::army_action_before_commit(
        target,
        &state.turn,
        &mut state.rng,
        &mut state.continuation,
    )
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

/// Where the force can go with the ships that join its next order.
fn sailing_range(state: &GameSnapshot, force: TaskForceId) -> (OceanZoneId, Option<i32>) {
    state.read(
        |roster: Res<FleetRoster>,
         forces: Query<(&SeaZone, &FleetMembers)>,
         ships: Query<(&ShipType, &JoinsOrder)>| {
            let force = roster.task_force(force).expect("the force exists");
            let (zone, members) = forces.get(force).expect("the force has ships");
            (
                zone.0,
                crate::navy_orders::slowest_selected_speed(members, &ships),
            )
        },
    )
}

pub fn navy_zone_is_valid_target(
    state: &GameSnapshot,
    force: TaskForceId,
    zone: OceanZoneId,
) -> bool {
    let (from, range) = sailing_range(state, force);
    crate::navy_orders::player::navy_zone_is_valid_target(from, range, zone, &state.ocean)
}

pub fn navy_province_is_valid_target(
    state: &GameSnapshot,
    force: TaskForceId,
    province: ProvinceId,
) -> bool {
    let (_, range) = sailing_range(state, force);
    crate::navy_orders::player::navy_province_is_valid_target(range, province, &state.map)
}

pub fn navy_tactical_init_snapshot(
    state: &mut GameSnapshot,
    our: TaskForceId,
    enemy: TaskForceId,
) -> NavyTacticalInitSnapshot {
    state.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<RngState>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>| {
            crate::navy_orders::naval_battle::navy_tactical_init_snapshot(
                our, enemy, &turn, &mut rng, &roster, &forces, &ships,
            )
        },
    )
}

pub fn reassess_control_sea_missions(state: &mut GameSnapshot) {
    state.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         forts: Query<&Fortification>,
         scores: Query<&CityScore>,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         units: FightingUnits,
         navy: FightingShips,
         roster: Res<MissionRoster>,
         mut missions: ReviewedMissions| {
            crate::military_cleanup::reassess_control_sea_missions(
                &turn,
                &map,
                &provinces,
                &owners,
                &forts,
                &scores,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &units,
                &navy,
                &roster,
                &mut missions,
            )
        },
    );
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

pub fn recompute_nation_order_priority_metrics(state: &GameSnapshot) -> NationOrderPriorityMetrics {
    NationOrderPriorityMetrics::from(&state.read(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         units: FightingUnits,
         navy: FightingShips,
         missions: Query<(&Owner, &MissionObjective)>| {
            crate::military_cleanup::recompute_nation_order_priority_metrics(
                &map,
                &provinces,
                &owners,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &units,
                &navy,
                &missions,
            )
        },
    ))
}

pub fn plan_ai_military_development(
    state: &mut GameSnapshot,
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
    state.access(
        |provinces: Res<ProvinceEntities>,
         ocean: Res<Ocean>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut nations: ResMut<Nations>,
         units: FightingUnits,
         navy: FightingShips,
         roster: Res<MissionRoster>,
         missions: Query<StaffedMission>| {
            crate::military_cleanup::plan_ai_military_development(
                nation,
                &provinces,
                &ocean,
                &market,
                &technology,
                &mut nations,
                &units,
                &navy,
                &roster,
                &missions,
            )
        },
    );
    state.nations.majors[&nation]
        .economy
        .interior_civilian
        .average_development_order_allocation = previous;
}
