//! Retail-substep entry points and map-generation traces for C++ integration tests.
//!
//! Production runs the turn through `advance_turn` and `answer`.

use crate::combat_moves::{
    do_combat_moves, enter_land_battle, resume_combat_moves, take_land_battle_continuation,
};
use crate::diplomacy_phase::scores::{
    army_ratio_with_secondary, navy_ratio_with_secondary, peace_threat,
};
use crate::military_cleanup::{NationOrderPriorityMetrics as Metrics, StaffedMission};
use crate::missions::ReviewedMissions;
use crate::navy_orders::player::coastal_tile_score;
use crate::navy_orders::zone_hop_distances_from;
use crate::tactical_battle::{army_battle_differential_snapshot, start_army_battle};
use crate::{FightingShips, FightingUnits, NationAccess, ProvinceOwners, WorldAccess};
use bevy_ecs::prelude::{Query, Res, ResMut, World};
use imperialism_model::{
    ArmyAction, ArmyActionRejection, AutoGreatPowerState, CityScore, CombatMovesContinuation,
    CountryStatus, DeployedUnits, DiplomacyState, Experience, FleetMembers, FleetRoster,
    Fortification, Holdings, HomeTile, InteriorCivilianState, JoinsOrder, MajorNationId, MapMgr,
    MilitaryUnitId, MissionObjective, MissionRoster, NationCapacities, NationEntities, Ocean,
    OceanZoneId, Owner, PhaseCode, Production, ProvinceEntities, ProvinceId, SeaZone, ShipId,
    ShipType, SimulationRng, Stockpile, Strength, TacticalHex, TaskForceId, TechnologyState,
    TradeMarket, TransportNeeds, TurnContinuation, TurnState, Workforce,
};
use serde::{Deserialize, Serialize};

pub use crate::random_map::{
    CoarseMapAttempt, CoarseMapGrid, CoarseMapTrace, trace_coarse_random_map,
};
pub use crate::random_map_terrain::{
    RandomMapTerrainAttemptTrace, RandomMapTerrainStageTrace, RandomMapTerrainTrace,
    trace_random_map_terrain,
};

pub use crate::trade_phase::take_first_category_deals;

pub use crate::civilian_work::{advance_selected_workers, run_civilian_phase};
pub use crate::military_phase::run_military_phase;

/// The native case calls `PayForMilitary` for exactly one power.
pub fn pay_for_military(world: &mut World, nation: MajorNationId) {
    use imperialism_model::{MilitaryBudget, Treasury};

    let arms = world
        .run_system_cached(crate::military::military_arms)
        .unwrap();
    let entity = world.resource::<NationEntities>().nation(nation).unwrap();
    let mut power = world.entity_mut(entity);
    let (mut treasury, mut budget) = power
        .get_components_mut::<(&mut Treasury, &mut MilitaryBudget)>()
        .unwrap();
    crate::military::charge_maintenance(arms[nation.nation()], &mut treasury, &mut budget);
}

pub fn diplomacy_ally_scores(
    world: &mut World,
    nation: MajorNationId,
    target: MajorNationId,
    secondary: imperialism_model::NationId,
) -> (f32, f32, f32) {
    (
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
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
                    &holdings,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units,
                    &navy,
                )
            },
        ),
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             holdings: Query<&Holdings>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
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
                    &holdings,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units,
                    &navy,
                )
            },
        ),
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             holdings: Query<&Holdings>,
             production: Query<&Production>,
             stockpiles: Query<&Stockpile>,
             workforces: Query<&Workforce>,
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
                    &statuses,
                    &holdings,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units,
                    &navy,
                )
            },
        ),
    )
}

pub fn navy_coastal_score(
    world: &World,
    tile: imperialism_model::TileId,
    zone: imperialism_model::OceanZoneId,
    province: imperialism_model::ProvinceId,
) -> i32 {
    coastal_tile_score(tile, zone, province, world.resource(), world.resource())
}

/// The distance used for naval target checks, before comparing it to the slowest ship.
pub fn zone_distance(
    world: &World,
    origin: imperialism_model::OceanZoneId,
    destination: imperialism_model::OceanZoneId,
) -> i16 {
    zone_hop_distances_from(origin, world.resource())[usize::from(destination.get())]
}

/// Ordered unit and ship memberships retained by a saved mission.
pub fn mission_rosters(
    data: &imperialism_model::MissionData,
) -> (
    Option<&imperialism_model::ArmyMissionState>,
    Option<&imperialism_model::NavyMissionState>,
) {
    (data.army(), data.navy())
}

pub fn select_and_queue_advisory_map_missions(world: &mut World) {
    crate::advisory_missions::select_and_queue_advisory_map_missions(world);
}

pub fn do_army_movement(world: &mut World, nation: MajorNationId) {
    crate::military_phase::do_army_movement(nation, world);
}

/// Native `ResolveNextMove` captures the stacks after `StartBattle` has
/// already deployed both unwatched sides, before the first tactical move.
pub fn combat_moves(
    world: &mut World,
    continuation: Option<CombatMovesContinuation>,
) -> Option<CombatMovesContinuation> {
    let next = match continuation {
        Some(previous) => resume_combat_moves(previous, world),
        None => do_combat_moves(world),
    }?;
    enter_land_battle(next, &mut world.resource_mut());
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         forts: Query<&Fortification>,
         mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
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
                &homes,
                &units,
                &mut continuation,
            );
        },
    );
    Some(take_land_battle_continuation(&mut world.resource_mut()))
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

pub fn army_battle_snapshot(world: &World) -> Option<ArmyBattleSnapshot> {
    army_battle_differential_snapshot(world.resource(), world.resource())
}

/// The native attack capture observes the terminal tactical grid before
/// the next `NextMove` commits its outcome and releases the battle.
pub fn army_action_before_commit(
    world: &mut World,
    target: TacticalHex,
) -> Result<ArmyAction, ArmyActionRejection> {
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         mut continuation: ResMut<TurnContinuation>| {
            crate::tactical_battle::army_action_before_commit(
                target,
                &turn,
                &mut rng,
                &mut continuation,
            )
        },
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
fn sailing_range(world: &mut World, force: TaskForceId) -> (OceanZoneId, Option<i32>) {
    world.access(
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

pub fn navy_zone_is_valid_target(world: &mut World, force: TaskForceId, zone: OceanZoneId) -> bool {
    let (from, range) = sailing_range(world, force);
    crate::navy_orders::player::navy_zone_is_valid_target(from, range, zone, world.resource())
}

pub fn navy_province_is_valid_target(
    world: &mut World,
    force: TaskForceId,
    province: ProvinceId,
) -> bool {
    let (_, range) = sailing_range(world, force);
    crate::navy_orders::player::navy_province_is_valid_target(range, province, world.resource())
}

pub fn navy_tactical_init_snapshot(
    world: &mut World,
    our: TaskForceId,
    enemy: TaskForceId,
) -> NavyTacticalInitSnapshot {
    world.access(
        |turn: Res<TurnState>,
         mut rng: ResMut<SimulationRng>,
         roster: Res<FleetRoster>,
         forces: Query<(&Owner, Option<&FleetMembers>)>,
         ships: Query<(&ShipId, &ShipType, &Strength, &Experience)>| {
            crate::navy_orders::naval_battle::navy_tactical_init_snapshot(
                our, enemy, &turn, &mut rng, &roster, &forces, &ships,
            )
        },
    )
}

pub fn reassess_control_sea_missions(world: &mut World) {
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         forts: Query<&Fortification>,
         scores: Query<&CityScore>,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         (statuses, homes, capacities, autos): (
            Query<&CountryStatus>,
            Query<&HomeTile>,
            Query<&NationCapacities>,
            Query<&AutoGreatPowerState>,
        ),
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
                &statuses,
                &homes,
                &capacities,
                &autos,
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

pub fn recompute_nation_order_priority_metrics(world: &mut World) -> NationOrderPriorityMetrics {
    NationOrderPriorityMetrics::from(&world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         homes: Query<&HomeTile>,
         autos: Query<&AutoGreatPowerState>,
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
                &statuses,
                &holdings,
                &homes,
                &autos,
                &units,
                &navy,
                &missions,
            )
        },
    ))
}

pub fn plan_ai_military_development(
    world: &mut World,
    nation: MajorNationId,
    average_allocation: i32,
) {
    let previous = world
        .nation::<InteriorCivilianState>(nation)
        .average_development_order_allocation;
    world
        .nation_mut::<InteriorCivilianState>(nation)
        .average_development_order_allocation = average_allocation;
    world.access(
        |provinces: Res<ProvinceEntities>,
         ocean: Res<Ocean>,
         market: Res<TradeMarket>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         needs: Query<&TransportNeeds>,
         mut interior: Query<&mut InteriorCivilianState>,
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
                &nations,
                &needs,
                &mut interior,
                &units,
                &navy,
                &roster,
                &missions,
            )
        },
    );
    world
        .nation_mut::<InteriorCivilianState>(nation)
        .average_development_order_allocation = previous;
}

/// Retail case 8 alone: posts the next phase, then `DoCityAndTransport`.
pub fn city_and_transport_case(world: &mut World) {
    world.resource_mut::<TurnState>().phase = PhaseCode::GREAT_POWER_PRESSURE;
    run_city_phase(world);
}

pub use crate::city_transport_phase::advance_owned_regions;

pub fn run_city_phase(world: &mut World) {
    bevy_ecs::schedule::Schedule::default()
        .add_systems(crate::city_transport_phase::city_phase())
        .run(world);
}
