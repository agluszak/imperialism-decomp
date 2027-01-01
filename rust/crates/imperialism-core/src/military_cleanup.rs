//! Military cleanup phase (`TSimMgr` turn-state 0x15).

use crate::advisory_missions::zone_nation_key_mask;
use crate::combat_moves::normalized_province_owner;
use crate::components::Owner;
use crate::diplomacy_phase::council::rebuild_council_ballot;
use crate::diplomacy_phase::{at_war, is_auto, status_of};
use crate::military::{
    ActionClassScores, PROVINCE_UNIT_ORDER_WEIGHT, TACTICAL_COMPOSITION, accumulate_unit_priority,
    army_unit_power, capitol_province, cross_nation_support_score, navy_arms,
    province_mission_importance, stationed_unit_scores,
};
use crate::military_phase::{
    militia_kind, nation_is_eligible_for_optional_phase, recompute_tile_strategic_score_heatmap,
};
use crate::missions::{ReviewedMissions, remove_mission};
use crate::navy_orders::assessment::reassess_navy_mission;
use crate::navy_orders::execution::{
    assign_unassigned_ships_to_navy_missions, clear_all_transient_navy_orders,
};
use crate::navy_orders::{
    NAVY_DESCRIPTORS, NavyPriorityComponent, NavyPriorityTable, accumulate_ship_categories,
    navy_category_baselines, ship_turn_distance, zone_hop_distances_from,
};
use crate::technology::upgrade_type;
use crate::territory::do_nation_territories_share_region_class;
use crate::trade::commit_purchased_items;
use crate::*;
use bevy_ecs::prelude::*;
use std::collections::{HashMap, HashSet};

const ATTACK_RESOURCE_SCALE: DifficultyTable<FortLevelTable<f32>> = DifficultyTable::from_array([
    FortLevelTable::from_array([1.9, 2.3, 2.5, 2.7]),
    FortLevelTable::from_array([1.9, 2.3, 2.5, 2.7]),
    FortLevelTable::from_array([2.0, 2.3, 2.5, 2.7]),
    FortLevelTable::from_array([2.1, 2.3, 2.5, 2.7]),
    FortLevelTable::from_array([2.3, 2.5, 2.7, 2.9]),
]);
const NAVY_QUEUE_PROFILE: NavyPriorityTable<i16> = NavyPriorityTable::from_array([40, 40, 20, 0]);
const UNIT_PRIORITY_WEIGHT: f32 = 0.33;
const PRESSURE_UNSET: f32 = -1.0;
const PRESSURE_RATIO_CAP: f32 = 1.0;
const PRESSURE_MIDPOINT: f32 = 0.5;
const PRESSURE_PEER_SCALE: f32 = 1.1;
const MISSION_ORDER_DISTANCE_DECAY: [f32; 6] = [1.0, 0.8, 0.64, 0.512, 0.4096, 0.32768];
const INDUSTRY_CLASS_BY_SHIP_TYPE: ShipTypeTable<i8> =
    ShipTypeTable::from_array([-1, -1, -1, 1, 0, -1, -1, 2, 3, 0, -1, 1, 3, 2]);

#[derive(Clone, Copy)]
struct AiCityActionCostProfile {
    primary: Option<(TradeCommodity, i16)>,
    secondary: Option<(TradeCommodity, i16)>,
    base: i16,
    context: i16,
}

#[derive(Clone, Copy)]
enum AiDevelopmentSelection {
    LandUnit(MilitaryUnitKind),
    Industry(ShipType),
}

const fn city_action_cost(
    primary: Option<(TradeCommodity, i16)>,
    secondary: Option<(TradeCommodity, i16)>,
    base: i16,
    context: i16,
) -> AiCityActionCostProfile {
    AiCityActionCostProfile {
        primary,
        secondary,
        base,
        context,
    }
}

const AI_CITY_ACTION_COSTS: [AiCityActionCostProfile; 30] = [
    city_action_cost(None, None, 0, 1),
    city_action_cost(Some((TradeCommodity::Arms, 1)), None, 200, 1),
    city_action_cost(Some((TradeCommodity::Arms, 1)), None, 500, 1),
    city_action_cost(Some((TradeCommodity::Arms, 1)), None, 1000, 2),
    city_action_cost(
        Some((TradeCommodity::Arms, 1)),
        Some((TradeCommodity::Horses, 1)),
        100,
        1,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 1)),
        Some((TradeCommodity::Horses, 1)),
        500,
        2,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 2)),
        Some((TradeCommodity::Horses, 1)),
        1000,
        2,
    ),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 1000, 2),
    city_action_cost(None, None, 0, 1),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 3000, 1),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 3000, 1),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 4000, 2),
    city_action_cost(
        Some((TradeCommodity::Arms, 2)),
        Some((TradeCommodity::Horses, 1)),
        2000,
        1,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 2)),
        Some((TradeCommodity::Horses, 1)),
        3500,
        2,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 4)),
        Some((TradeCommodity::Horses, 1)),
        5000,
        2,
    ),
    city_action_cost(Some((TradeCommodity::Arms, 4)), None, 5000, 2),
    city_action_cost(None, None, 0, 1),
    city_action_cost(Some((TradeCommodity::Arms, 4)), None, 5000, 2),
    city_action_cost(Some((TradeCommodity::Arms, 4)), None, 5000, 2),
    city_action_cost(Some((TradeCommodity::Arms, 4)), None, 7000, 2),
    city_action_cost(
        Some((TradeCommodity::Arms, 4)),
        Some((TradeCommodity::Fuel, 4)),
        5000,
        2,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 10)),
        Some((TradeCommodity::Fuel, 4)),
        9000,
        2,
    ),
    city_action_cost(
        Some((TradeCommodity::Arms, 6)),
        Some((TradeCommodity::Fuel, 4)),
        5000,
        2,
    ),
    city_action_cost(Some((TradeCommodity::Arms, 8)), None, 9000, 2),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 5000, 4),
    city_action_cost(Some((TradeCommodity::Arms, 2)), None, 7000, 4),
    city_action_cost(Some((TradeCommodity::Arms, 3)), None, 9000, 4),
    city_action_cost(None, None, 0, 4),
    city_action_cost(None, None, 0, 4),
    city_action_cost(None, None, 0, 4),
];

/// AutoGreatPower B64/B68/B6c scores and queue/unit divergence used by
/// mission reassess. Not saved.
#[derive(Clone, Debug, Default, PartialEq)]
pub(crate) struct NationOrderPriorityMetrics {
    pub(crate) queue_divergence: [f32; 7],
    pub(crate) mobile_score: [f32; 7],
    pub(crate) mobile_divergence: [f32; 7],
    pub(crate) combined_divergence: [f32; 7],
    pub(crate) weighted_military: [f32; 7],
    pub(crate) expansion_pressure: [f32; 7],
    pub(crate) unit_divergence: [f32; 7],
    pub(crate) mission_pressure: [f32; 7],
}

/// Retail military-cleanup for a non-client host. Order-priority metrics run
/// before mission reassess so defend needs read B64/B68.
pub fn do_military_cleanup(world: &mut World) {
    clear_all_transient_navy_orders(world);
    world.access(
        |mut map: ResMut<MapMgr>,
         provinces: Res<ProvinceEntities>,
         development: Query<&Development>,
         mut scores: Query<&mut CityScore>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>| {
            recompute_tile_strategic_score_heatmap(
                &mut map,
                &provinces,
                &development,
                &mut scores,
                &market,
                &technology,
                &nations,
                &homes,
            )
        },
    );
    let metrics = world.access(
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
            recompute_nation_order_priority_metrics(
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
    );
    for nation in MajorNationId::all() {
        if world.access(
            |nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
                !nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses)
            },
        ) {
            continue;
        }
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                !is_auto(nation, &nations, &autos)
            },
        ) {
            continue;
        }
        let owner = Owner(nation.nation());
        world.access(
            |units: EnlistedUnits,
             recruits: Query<(&MilitaryUnitKind, &StationedIn)>,
             provinces: Res<ProvinceEntities>,
             mut missions: Query<(&Owner, &MissionObjective, &mut ArmyAssignment)>,
             roster: Res<MissionRoster>| {
                adopt_unassigned_militia_into_defend_missions(
                    owner,
                    &units,
                    &recruits,
                    &provinces,
                    &roster,
                    &mut missions,
                );
            },
        );
        world
            .run_system_cached_with(reassess_missions, (owner, &metrics))
            .expect("the world has a game in progress");
        prune_invalid_missions(nation.nation(), world);
        world.access(
            |mut rng: ResMut<RngState>,
             mut roster: ResMut<MissionRoster>,
             mut missions: Query<RankedMission>| {
                update_mission_eligibility_for_ai_assignment(
                    owner,
                    &mut rng,
                    &mut roster,
                    &mut missions,
                );
            },
        );
        world.access(
            |kinds: Query<&MilitaryUnitKind>,
             mut armies: Query<(&Owner, &mut ArmyAssignment)>,
             mut navies: Query<(&Owner, &mut NavyAssignment)>| {
                release_reassignable_mission_constituents(owner, &kinds, &mut armies, &mut navies);
            },
        );
        world.access(
            |fleet: Res<FleetRoster>,
             ships: Query<&Owner, With<ShipId>>,
             roster: Res<MissionRoster>,
             mut missions: Query<(&Owner, &Held, &mut NavyAssignment)>| {
                assign_unassigned_ships_to_navy_missions(
                    owner,
                    &fleet,
                    &ships,
                    &roster,
                    &mut missions,
                );
            },
        );
        world
            .run_system_cached_with(assign_unassigned_units_to_army_missions, (owner, &metrics))
            .expect("the world has a game in progress");
        world.access(
            |provinces: Res<ProvinceEntities>,
             ocean: Res<Ocean>,
             market: Res<TradeMarketState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             needs: Query<&TransportNeeds>,
             mut interior: Query<&mut InteriorCivilianState>,
             units: FightingUnits,
             navy: FightingShips,
             roster: Res<MissionRoster>,
             missions: Query<StaffedMission>| {
                plan_ai_military_development(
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
                );
            },
        );
    }
    world.access(
        |nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut ledgers: Query<&mut TradeLedger>,
         mut stockpiles: Query<&mut Stockpile>| {
            for nation in MajorNationId::all() {
                if nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses) {
                    commit_purchased_items(nation, &nations, &mut ledgers, &mut stockpiles);
                }
            }
        },
    );
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         homes: Query<&HomeTile>,
         mut pending_actions: Query<&mut PendingActions>,
         city_orders: Query<&CityOrders>,
         workforces: Query<&Workforce>,
         units: FightingUnits,
         navy: FightingShips| {
            if let Some(kind) = turn.council_this_turn() {
                rebuild_council_ballot(
                    kind,
                    &map,
                    &provinces,
                    &owners,
                    &mut rng,
                    &mut diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &homes,
                    &mut pending_actions,
                    &city_orders,
                    &workforces,
                    &units,
                    &navy,
                );
            }
        },
    )
}

/// `RecomputeNationOrderPriorityMetrics` plus AutoGreatPower
/// `RecomputeAiExpansionAndMissionPressureScores`.
pub(crate) fn recompute_nation_order_priority_metrics(
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    autos: &Query<&AutoGreatPowerState>,
    units: &FightingUnits,
    navy: &FightingShips,
    missions: &Query<(&Owner, &MissionObjective)>,
) -> NationOrderPriorityMetrics {
    let mut metrics = NationOrderPriorityMetrics::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses) {
            continue;
        }
        let slot = usize::from(nation.get());
        let mut category = NavyPriorityTable::default();
        for ship in navy {
            if ship.0.0 != nation.nation() {
                continue;
            }
            accumulate_ship_categories(ship, &mut category, &baselines, 1.0);
        }
        metrics.queue_divergence[slot] = queue_divergence(category);

        let mut unit_vector = ActionClassScores::default();
        let (militia, mobile): (Vec<_>, Vec<_>) = units
            .iter()
            .sort::<&Seniority>()
            .filter(|(_, owner, ..)| owner.0 == nation.nation())
            .map(|(_, _, &kind, &strength, &experience, _)| (kind, strength, experience))
            .partition(|(kind, ..)| kind.is_militia_category());
        for unit in mobile {
            accumulate_unit_priority(unit, &mut unit_vector, 1.0, UNIT_PRIORITY_WEIGHT);
        }
        metrics.mobile_score[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.fort_siege);
        metrics.mobile_divergence[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.baseline);
        for unit in militia {
            accumulate_unit_priority(unit, &mut unit_vector, 1.0, UNIT_PRIORITY_WEIGHT);
        }
        metrics.combined_divergence[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.baseline);
        metrics.weighted_military[slot] = weighted_mobile_score(
            metrics.mobile_score[slot],
            army_unit_power(nation.nation(), units),
            navy_arms(nation.nation(), navy),
        );
    }
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses)
            || !is_auto(nation, nations, autos)
        {
            continue;
        }
        write_ai_pressure_scores(
            nation,
            &mut metrics,
            map,
            provinces,
            owners,
            ocean,
            diplomacy,
            nations,
            statuses,
            holdings,
            homes,
            autos,
            navy,
            missions,
        );
    }
    metrics
}

fn write_ai_pressure_scores(
    nation: MajorNationId,
    metrics: &mut NationOrderPriorityMetrics,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    autos: &Query<&AutoGreatPowerState>,
    navy: &FightingShips,
    missions: &Query<(&Owner, &MissionObjective)>,
) {
    let slot = usize::from(nation.get());
    let mut total_regions = 0;
    let mut compatible_regions = 0;
    count_pressure_regions(
        nation.nation(),
        &mut total_regions,
        &mut compatible_regions,
        map,
        provinces,
        owners,
        ocean,
        nations,
        holdings,
        homes,
        navy,
    );
    for minor in MinorNationId::all() {
        if nations
            .get(minor.nation(), statuses)
            .is_some_and(|common| (*common).is_colony_of(nation.nation()))
        {
            count_pressure_regions(
                minor.nation(),
                &mut total_regions,
                &mut compatible_regions,
                map,
                provinces,
                owners,
                ocean,
                nations,
                holdings,
                homes,
                navy,
            );
        }
    }
    let active_missions = missions
        .iter()
        .filter(|(owner, objective)| {
            owner.0 == nation.nation() && **objective == MissionObjective::ScatteredShips
        })
        .count();
    let own_unit_divergence = metrics.combined_divergence[slot] - metrics.mobile_divergence[slot];
    // Retail divides even when the nation owns no regions.
    let unit_divergence = own_unit_divergence / total_regions as f32;
    metrics.unit_divergence[slot] = unit_divergence;

    let (military_factor, mission_factor) = nations
        .get(nation, autos)
        .expect("only AI nations assess expansion")
        .defense_minister
        .escalation_multipliers();
    let mut maximum_adjusted_military = 0.0_f32;
    let mut maximum_adjusted_mission = 0.0_f32;
    let mut maximum_raw_military = 0.0_f32;
    let mut minimum_peer_combined = PRESSURE_UNSET;
    for peer in MajorNationId::all() {
        if peer == nation || !nations.contains(peer) {
            continue;
        }
        let peer_slot = usize::from(peer.get());
        let peer_combined = metrics.combined_divergence[peer_slot];
        if peer_combined < minimum_peer_combined || minimum_peer_combined == PRESSURE_UNSET {
            minimum_peer_combined = peer_combined;
        }
        let mut military_score = if do_nation_territories_share_region_class(
            nation.nation(),
            peer.nation(),
            map,
            nations,
            statuses,
            holdings,
        ) {
            metrics.mobile_score[peer_slot]
        } else {
            metrics.weighted_military[peer_slot]
        };
        if military_score > maximum_raw_military {
            maximum_raw_military = military_score;
        }
        let mut mission_score = metrics.queue_divergence[peer_slot];
        if diplomacy.standings[nation.nation()][peer.nation()] >= 100 {
            military_score = (military_factor * f64::from(military_score)) as f32;
            mission_score = (mission_factor * f64::from(mission_score)) as f32;
        }
        if military_score > maximum_adjusted_military {
            maximum_adjusted_military = military_score;
        }
        if mission_score > maximum_adjusted_mission {
            maximum_adjusted_mission = mission_score;
        }
    }
    let mut military_ratio =
        maximum_raw_military / (metrics.mobile_divergence[slot] + unit_divergence);
    if military_ratio > 1.0 {
        military_ratio = PRESSURE_RATIO_CAP;
    }
    let peer_scaled = (military_ratio - PRESSURE_UNSET)
        * PRESSURE_MIDPOINT
        * PRESSURE_PEER_SCALE
        * minimum_peer_combined;
    if peer_scaled > maximum_adjusted_military {
        maximum_adjusted_military = peer_scaled;
    }
    let mut expansion = maximum_adjusted_military - own_unit_divergence;
    if expansion < 0.0 {
        expansion = 0.0;
    }
    if compatible_regions != 0 {
        expansion /= compatible_regions as f32;
    }
    metrics.expansion_pressure[slot] = expansion;
    metrics.mission_pressure[slot] = if active_missions == 0 {
        maximum_adjusted_mission
    } else {
        maximum_adjusted_mission / active_missions as f32
    };
}

fn count_pressure_regions(
    nation: NationId,
    total: &mut i32,
    compatible: &mut i32,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    navy: &FightingShips,
) {
    if !nations.contains(nation) {
        return;
    }
    for &province in &nations.read(nation, holdings).0 {
        *total += 1;
        if province_is_mission_compatible(
            province, map, provinces, owners, ocean, nations, homes, navy,
        ) {
            *compatible += 1;
        }
    }
}

/// ControlSeaZone reassess only. Opening ControlSea needs do not read
/// AutoGreatPower pressure scores.
#[cfg(feature = "oracle")]
pub(crate) fn reassess_control_sea_missions(
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
    capacities: &Query<&NationCapacities>,
    autos: &Query<&AutoGreatPowerState>,
    units: &FightingUnits,
    navy: &FightingShips,
    roster: &MissionRoster,
    missions: &mut ReviewedMissions,
) {
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses)
            || !is_auto(nation, nations, autos)
        {
            continue;
        }
        for mission in roster.iter() {
            if missions.get(mission).is_ok_and(|(owner, objective, ..)| {
                owner.0 == nation.nation()
                    && matches!(
                        objective,
                        MissionObjective::ControlSeaZone
                            | MissionObjective::Escort
                            | MissionObjective::ScatteredShips
                    )
            }) {
                reassess_navy_mission(
                    mission, turn, map, provinces, owners, forts, scores, ocean, technology,
                    diplomacy, nations, statuses, homes, capacities, units, navy, missions,
                );
            }
        }
    }
}

/// Review every mission of one nation in roster order.
pub(crate) fn reassess_missions(
    (In(nation), InRef(metrics)): (In<Owner>, InRef<NationOrderPriorityMetrics>),
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    scores: Query<&CityScore>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (statuses, homes, capacities): (
        Query<&CountryStatus>,
        Query<&HomeTile>,
        Query<&NationCapacities>,
    ),
    units: FightingUnits,
    navy: FightingShips,
    landings: Landings,
    roster: Res<MissionRoster>,
    mut missions: ReviewedMissions,
) {
    for mission in roster.iter() {
        if missions
            .get(mission)
            .is_ok_and(|(&owner, ..)| owner == nation)
        {
            reassess_mission(
                mission,
                metrics,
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
                &units,
                &navy,
                &landings,
                &mut missions,
            );
        }
    }
}

fn reassess_mission(
    mission: Entity,
    metrics: &NationOrderPriorityMetrics,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
    capacities: &Query<&NationCapacities>,
    units: &FightingUnits,
    navy: &FightingShips,
    landings: &Landings,
    missions: &mut ReviewedMissions,
) {
    let (&Owner(nation), &objective, mut stage, mut importance, army, _) =
        missions.get_mut(mission).expect("the mission is planned");
    match objective {
        MissionObjective::DefendProvince(province) => {
            let capitol = capitol_province(nation, map, nations, homes) == Some(province);
            stage.set_if_neq(MissionStage(if capitol { 0 } else { 2 }));
            importance.set_if_neq(Importance(province_mission_importance(
                province, nation, map, provinces, owners, scores, nations, statuses,
            )));
            let required = defend_required_equipage(
                nation, province, metrics, map, provinces, owners, forts, ocean, technology,
                diplomacy, nations, homes, units, navy, landings,
            );
            army.expect("a defense has an army").required = required;
        }
        MissionObjective::AttackProvince(attack) => reassess_attack_mission(
            nation,
            attack.target_province,
            &mut stage,
            &mut importance,
            &mut army.expect("an attack has an army"),
            turn,
            map,
            provinces,
            owners,
            forts,
            scores,
            nations,
            statuses,
            units,
        ),
        MissionObjective::ControlSeaZone
        | MissionObjective::Escort
        | MissionObjective::ScatteredShips
        | MissionObjective::BlockadePort(_)
        | MissionObjective::Beachhead
        | MissionObjective::Invade(_) => reassess_navy_mission(
            mission, turn, map, provinces, owners, forts, scores, ocean, technology, diplomacy,
            nations, statuses, homes, capacities, units, navy, missions,
        ),
    }
}

pub(crate) fn reassess_attack_mission(
    nation: NationId,
    target: ProvinceId,
    stage: &mut Mut<MissionStage>,
    importance: &mut Mut<Importance>,
    army: &mut ArmyAssignment,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    scores: &Query<&CityScore>,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    units: &FightingUnits,
) {
    stage.set_if_neq(MissionStage(2));
    importance.set_if_neq(Importance(province_mission_importance(
        target, nation, map, provinces, owners, scores, nations, statuses,
    )));
    army.required = attack_required_equipage(target, turn, provinces, forts, units);
}

fn defend_required_equipage(
    nation: NationId,
    province: ProvinceId,
    metrics: &NationOrderPriorityMetrics,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    units: &FightingUnits,
    navy: &FightingShips,
    landings: &Landings,
) -> [f32; 5] {
    let compatible = province_is_mission_compatible(
        province, map, provinces, owners, ocean, nations, homes, navy,
    );
    let pressure = defend_pressure_scale(nation, compatible, metrics);
    if !compatible {
        let kind = militia_kind(nation, technology);
        let costs = kind.class_weights().components();
        let sum: i32 = costs.iter().map(|&cost| i32::from(cost)).sum();
        if sum == 0 {
            return [0.0; 5];
        }
        // VC5 evaluates the multiply/divide in x87 precision, then stores float.
        return costs.map(|cost| (f64::from(cost) * f64::from(pressure) / f64::from(sum)) as f32);
    }
    let mut scale = pressure;
    if NationId::all().any(|other| at_war(nation, other, diplomacy)) {
        let cross = cross_nation_support_score(
            province, map, provinces, owners, forts, diplomacy, units, landings,
        ) * 0.8;
        if scale < cross {
            scale = cross;
        }
    }
    let profile = if provinces.read(province, forts).0 == FortLevel::None {
        TACTICAL_COMPOSITION.baseline
    } else {
        TACTICAL_COMPOSITION.fort_garrison
    };
    profile
        .components()
        .map(|weight| (f64::from(weight) * f64::from(scale) * 0.01) as f32)
}

fn attack_required_equipage(
    target: ProvinceId,
    turn: &TurnState,
    provinces: &ProvinceEntities,
    forts: &Query<&Fortification>,
    units: &FightingUnits,
) -> [f32; 5] {
    let scores = stationed_unit_scores(provinces[target], units);
    let fort_level = provinces.read(target, forts).0;
    let fort = fort_level != FortLevel::None;
    let mut similarity = scores.similarity(if fort {
        TACTICAL_COMPOSITION.fort_garrison
    } else {
        TACTICAL_COMPOSITION.baseline
    });
    if similarity == 0.0 {
        similarity = 1.0;
    }
    let scale = ATTACK_RESOURCE_SCALE[turn.difficulty][fort_level] * similarity;
    let profile = if fort {
        TACTICAL_COMPOSITION.open_field
    } else {
        TACTICAL_COMPOSITION.fort_siege
    };
    profile
        .components()
        .map(|weight| f32::from(weight) * scale * 0.01)
}

fn province_is_mission_compatible(
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    navy: &FightingShips,
) -> bool {
    let owner = provinces.read(province, owners).0;
    if owner.is_some_and(|owner| capitol_province(owner, map, nations, homes) == Some(province)) {
        return true;
    }
    if map.provinces[province].adjacency.iter().any(|&neighbor| {
        let neighbor_owner = provinces.read(neighbor, owners).0;
        neighbor_owner.is_none_or(|nation| MajorNationId::from_nation(nation).is_some())
            && neighbor_owner != owner
    }) {
        return true;
    }
    let exclude = owner
        .and_then(MajorNationId::from_nation)
        .map(|major| (1u16 << major.get()) ^ 0x7f)
        .unwrap_or(0x7f);
    ocean.zones.iter().enumerate().any(|(ordinal, kind)| {
        let zone = OceanZoneId::new(ordinal as u16);
        zone_nation_key_mask(zone, navy) & exclude != 0
            && kind.zone().secondary_neighbors.contains(&province)
    })
}

type EnlistedUnits<'w, 's> =
    Query<'w, 's, (Entity, &'static Seniority, &'static Owner), With<MilitaryUnitId>>;

/// Roster order breaks ties when allocating reinforcements.
fn unassigned_army_units<'a>(
    nation: Owner,
    units: &EnlistedUnits,
    armies: impl Iterator<Item = &'a ArmyAssignment>,
) -> Vec<Entity> {
    let assigned: HashSet<_> = armies.flat_map(|army| &army.units).collect();
    units
        .iter()
        .sort::<&Seniority>()
        .filter(|(unit, _, owner)| **owner == nation && !assigned.contains(unit))
        .map(|(unit, ..)| unit)
        .collect()
}

/// `TAutoGreatPower::RefreshTrackedEntriesAndReplanAiDevelopment` militia adoption.
fn adopt_unassigned_militia_into_defend_missions(
    nation: Owner,
    units: &EnlistedUnits,
    recruits: &Query<(&MilitaryUnitKind, &StationedIn)>,
    provinces: &ProvinceEntities,
    roster: &MissionRoster,
    missions: &mut Query<(&Owner, &MissionObjective, &mut ArmyAssignment)>,
) {
    // The first defense of a province takes its militia.
    let mut defenses = HashMap::new();
    for mission in roster.iter() {
        if let Ok((&owner, &MissionObjective::DefendProvince(province), _)) = missions.get(mission)
            && owner == nation
        {
            defenses.entry(provinces[province]).or_insert(mission);
        }
    }
    let armies = missions.iter().map(|(.., army)| army);
    for unit in unassigned_army_units(nation, units, armies) {
        if let Ok((kind, station)) = recruits.get(unit)
            && kind.is_militia_category()
            && let Some(&defense) = defenses.get(&station.0)
            && let Ok((.., mut army)) = missions.get_mut(defense)
        {
            army.units.insert(unit);
        }
    }
}

fn prune_invalid_missions(nation: NationId, world: &mut World) {
    let invalid: Vec<_> = world.access(
        |provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         roster: Res<MissionRoster>,
         missions: Query<(Entity, &Owner, &MissionObjective, Option<&NavyAssignment>)>| {
            let borders_empire = |zone: OceanZoneId| {
                ocean.zones[usize::from(zone.get())]
                    .zone()
                    .secondary_neighbors
                    .iter()
                    .any(|&province| {
                        provinces.read(province, &owners).0.is_some_and(|owner| {
                            owner == nation
                                || status_of(owner, &nations, &statuses).is_colony_of(nation)
                        })
                    })
            };
            missions
                .iter_many(roster.iter())
                .flatten()
                .filter(|(_, owner, objective, navy)| {
                    let has_port = navy.is_some_and(|navy| navy.resolved_port_zone.is_some());
                    let valid = match objective {
                        &&MissionObjective::DefendProvince(province) => {
                            normalized_province_owner(
                                province, &provinces, &owners, &nations, &statuses,
                            ) == Some(nation)
                        }
                        MissionObjective::ControlSeaZone | MissionObjective::Beachhead => {
                            has_port
                                && navy
                                    .and_then(|navy| navy.target_zone)
                                    .is_some_and(borders_empire)
                        }
                        MissionObjective::BlockadePort(_) => has_port,
                        MissionObjective::AttackProvince(_)
                        | MissionObjective::Invade(_)
                        | MissionObjective::Escort
                        | MissionObjective::ScatteredShips => true,
                    };
                    owner.0 == nation && !valid
                })
                .map(|(mission, ..)| mission)
                .collect()
        },
    );
    for mission in invalid {
        remove_mission(mission, world);
    }
}

type RankedMission = (
    Entity,
    &'static Owner,
    &'static MissionObjective,
    &'static MissionStage,
    &'static Importance,
    &'static MissionMarker,
    &'static mut Held,
    Option<&'static ArmyAssignment>,
    Option<&'static NavyAssignment>,
);

fn update_mission_eligibility_for_ai_assignment(
    nation: Owner,
    rng: &mut RngState,
    roster: &mut MissionRoster,
    missions: &mut Query<RankedMission>,
) {
    struct Rank {
        stage: u8,
        marker: u8,
        efficiency: f32,
        has_army: bool,
        held: bool,
    }
    let mut owners = HashMap::new();
    let mut ranks = HashMap::new();
    let mut ranking = Vec::new();
    for facts in missions.iter_many(roster.iter()).flatten() {
        let (mission, &owner, objective, stage, importance, marker, held, army, navy) = facts;
        owners.insert(mission, owner.0);
        if owner == nation {
            let rank = Rank {
                stage: stage.0,
                marker: marker.0,
                efficiency: mission_efficiency(objective, importance, army, navy),
                has_army: army.is_some(),
                held: held.0,
            };
            ranks.insert(mission, rank);
            ranking.push(mission);
        }
    }
    rng.crt_rand.sort_by(&mut ranking, |a, b| {
        let (left, right) = (&ranks[&a], &ranks[&b]);
        left.stage.cmp(&right.stage).then_with(|| {
            right
                .efficiency
                .partial_cmp(&left.efficiency)
                .unwrap_or(std::cmp::Ordering::Equal)
        })
    });
    // Group the nation queues stably, ranking only the nation being reassessed.
    roster.sort_by_cached_key(|mission| {
        (
            owners[mission],
            ranking.iter().position(|other| other == mission),
        )
    });

    let mut next_by_class = [None; 4];
    for &mission in &ranking {
        let rank = &ranks[&mission];
        if !rank.held && rank.marker != 0 {
            next_by_class[usize::from(rank.marker)] = Some(mission);
        }
    }

    let mut available_class_mask = 3_u8;
    for mission in ranking {
        let rank = &ranks[&mission];
        let marker = rank.marker;
        if next_by_class[usize::from(marker)] == Some(mission) {
            next_by_class[usize::from(marker)] = None;
        }

        let mut eligible =
            marker == 0 || marker & available_class_mask == marker || rank.stage == 0;
        if eligible && marker & 1 != 0 && !rank.has_army {
            eligible = false;
        }
        if eligible && marker != 0 {
            if let Some(next) = next_by_class[usize::from(marker)]
                && rank.efficiency < ranks[&next].efficiency * 1.1
            {
                eligible = false;
            } else {
                available_class_mask &= !marker;
            }
        }
        let (.., mut held, _, _) = missions.get_mut(mission).expect("the mission is planned");
        held.set_if_neq(Held(!eligible));
    }
}

fn release_reassignable_mission_constituents(
    nation: Owner,
    kinds: &Query<&MilitaryUnitKind>,
    armies: &mut Query<(&Owner, &mut ArmyAssignment)>,
    navies: &mut Query<(&Owner, &mut NavyAssignment)>,
) {
    for (&owner, mut army) in armies {
        if owner == nation {
            army.units
                .retain(|&unit| kinds.get(unit).is_ok_and(|kind| kind.is_militia_category()));
        }
    }
    for (&owner, mut navy) in navies {
        if owner == nation {
            navy.ships.clear();
        }
    }
}

fn assign_unassigned_units_to_army_missions(
    (In(nation), InRef(metrics)): (In<Owner>, InRef<NationOrderPriorityMetrics>),
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    scores: Query<&CityScore>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    (statuses, homes, capacities): (
        Query<&CountryStatus>,
        Query<&HomeTile>,
        Query<&NationCapacities>,
    ),
    (units, enlisted): (FightingUnits, EnlistedUnits),
    navy: FightingShips,
    landings: Landings,
    (roster, flags): (Res<MissionRoster>, Query<(&Held, &MissionMarker)>),
    mut missions: ReviewedMissions,
) {
    #[derive(Clone, Copy)]
    struct Candidate {
        mission: Entity,
        stage: u8,
        marker: u8,
        priority: f32,
        efficiency: f32,
    }
    let armies = missions.iter().filter_map(|(.., army, _)| army);
    let mut available = unassigned_army_units(nation, &enlisted, armies);
    while !available.is_empty() {
        let candidates = roster.iter().filter_map(|mission| {
            let (&owner, objective, stage, importance, army, navy) = missions.get(mission).ok()?;
            let (held, marker) = flags.get(mission).ok()?;
            if owner != nation || held.0 {
                return None;
            }
            let army = army?;
            Some(Candidate {
                mission,
                stage: stage.0,
                marker: marker.0,
                priority: army_remaining_priority(
                    army,
                    army_target(objective, &provinces),
                    importance.0,
                    &units,
                ),
                efficiency: mission_efficiency(objective, importance, Some(army), navy),
            })
        });
        let mut best: Option<Candidate> = None;
        let mut runner_up: Option<Candidate> = None;
        for candidate in candidates {
            if runner_up.is_none() && candidate.priority > 0.0 && candidate.marker & 1 != 0 {
                runner_up = Some(candidate);
            }
            let better = best.is_none_or(|best| {
                if candidate.priority > 0.0 && best.stage > candidate.stage {
                    true
                } else if best.priority > 0.0 && best.stage < candidate.stage {
                    false
                } else {
                    best.priority < candidate.priority
                }
            });
            if better {
                best = Some(candidate);
            }
        }
        let Some(mut chosen) = best else {
            return;
        };
        if let Some(runner_up) = runner_up
            && runner_up.stage <= chosen.stage
            && chosen.marker & 1 == 0
            && chosen.efficiency < runner_up.efficiency
        {
            chosen = runner_up;
        }
        let (_, objective, _, _, army, _) = missions
            .get_mut(chosen.mission)
            .expect("the mission is planned");
        let mut army = army.expect("the chosen mission has an army");
        let target = army_target(objective, &provinces);
        let reference = army_lack_profile(&army, target, &units);
        let mut best_index = 0;
        let mut best_score = 0.0_f32;
        for (index, &unit) in available.iter().enumerate() {
            let score = army_unit_fitness(unit, target, reference, &units);
            // VC5 compares the returned x87 value with the previous winner
            // stored as a float, rounding only when the winner changes.
            if index == 0 || f64::from(best_score) < score {
                best_index = index;
                best_score = score as f32;
            }
        }
        army.units.insert(available.remove(best_index));
        reassess_mission(
            chosen.mission,
            metrics,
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
            &units,
            &navy,
            &landings,
            &mut missions,
        );
    }
}

pub(crate) type StaffedMission = (
    &'static Owner,
    &'static Held,
    &'static MissionObjective,
    Option<&'static ArmyAssignment>,
    Option<&'static NavyAssignment>,
);

pub(crate) fn plan_ai_military_development(
    nation: MajorNationId,
    provinces: &ProvinceEntities,
    ocean: &Ocean,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &NationEntities,
    needs: &Query<&TransportNeeds>,
    interior: &mut Query<&mut InteriorCivilianState>,
    units: &FightingUnits,
    navy: &FightingShips,
    roster: &MissionRoster,
    missions: &Query<StaffedMission>,
) {
    let mut pools = [0_i32; 9];
    for (owner, held, objective, army, navy_mission) in missions.iter_many(roster.iter()).flatten()
    {
        if owner.0 != nation.nation() || held.0 {
            continue;
        }
        if let Some(army) = army {
            accumulate_army_lack(army, army_target(objective, provinces), &mut pools, units);
        }
        if let Some(assignment) = navy_mission {
            accumulate_navy_lack(assignment, &mut pools, ocean, technology, navy);
        }
    }

    // The most experienced unit of each kind decides what its upgrade is worth.
    let mut qualities = MilitaryUnitTable::<Option<i16>>::default();
    for (_, owner, &kind, _, experience, _) in units {
        if owner.0 == nation.nation() {
            qualities[kind] = qualities[kind].max(Some(experience.0));
        }
    }

    let average = nations
        .read(nation, interior)
        .average_development_order_allocation;
    let city_limit = average + 2;
    let industry_limit = average / 2 + 1;
    let mut city_count = 0;
    let mut industry_count = 0;
    for _ in 0..99 {
        let mut selected = None;
        let mut best_score = 0.0_f32;
        for index in 0..MilitaryUnitKind::LENGTH {
            let kind =
                MilitaryUnitKind::from_index(index as u8).expect("military unit index is in range");
            if !technology.military_unit_ability_active_by_nation[nation][kind]
                || kind.is_militia_category()
                || kind.tactical_category() == ArmyUnitCategory::Generals
            {
                continue;
            }
            let weighted = kind
                .class_weights()
                .components()
                .into_iter()
                .zip(pools)
                .filter(|(_, pool)| *pool > 0)
                .fold(0_i32, |weighted, (cost, pool)| {
                    weighted.wrapping_add(i32::from(cost).wrapping_mul(pool))
                });
            let score =
                weighted as f32 / ai_city_action_cost(nation, kind, false, market, nations, needs);
            if score > best_score {
                best_score = score;
                selected = Some(AiDevelopmentSelection::LandUnit(kind));
            }
        }

        for original_index in 0..MilitaryUnitKind::LENGTH {
            let original = MilitaryUnitKind::from_index(original_index as u8)
                .expect("military unit index is in range");
            if original.is_militia_category()
                || original.tactical_category() == ArmyUnitCategory::Generals
            {
                continue;
            }
            let Some(upgrade) = upgrade_type(nation, original, technology) else {
                continue;
            };
            let Some(quality) = qualities[original] else {
                continue;
            };
            let weighted = upgrade
                .class_weights()
                .components()
                .into_iter()
                .zip(original.class_weights().components())
                .zip(pools)
                .filter(|(_, pool)| *pool > 0)
                .fold(0_i32, |weighted, ((upgrade, original), pool)| {
                    weighted.wrapping_add(i32::from(upgrade - original).wrapping_mul(pool))
                });
            let multiplier = (i32::from(quality / 100) + 10) / 10;
            let score = weighted.wrapping_mul(multiplier) as f32
                / ai_city_action_cost(nation, upgrade, true, market, nations, needs);
            if score > best_score {
                best_score = score;
                selected = Some(AiDevelopmentSelection::LandUnit(upgrade));
            }
        }

        for class in 0..4 {
            let Some(ship_type) = enabled_industry_type_for_class(class, technology) else {
                continue;
            };
            let weighted = NavyPriorityComponent::ALL
                .into_iter()
                .zip(pools[5..].iter().copied())
                .filter(|(_, pool)| *pool > 0)
                .fold(0.0_f32, |weighted, (component, pool)| {
                    weighted
                        + (normalized_industry_action_cost(
                            &technology.industry_enabled_by_slot,
                            component,
                            ship_type,
                        )
                        .wrapping_mul(pool)) as f32
                });
            let score = weighted / ai_industry_action_cost(ship_type, market);
            if score > best_score {
                best_score = score;
                selected = Some(AiDevelopmentSelection::Industry(ship_type));
            }
        }

        let Some(selection) = selected else {
            return;
        };
        subtract_development_costs(&mut pools, selection, &technology.industry_enabled_by_slot);
        let apply = match selection {
            AiDevelopmentSelection::LandUnit(_) => {
                let apply = city_count < city_limit;
                city_count += 1;
                apply
            }
            AiDevelopmentSelection::Industry(_) => {
                let apply = industry_count < industry_limit;
                industry_count += 1;
                apply
            }
        };
        if city_count > city_limit && industry_count > industry_limit {
            return;
        }
        if apply {
            let action = match selection {
                AiDevelopmentSelection::LandUnit(unit_type) => {
                    PendingDevelopmentAction::LandUnit { unit_type }
                }
                AiDevelopmentSelection::Industry(ship_type) => {
                    let slot =
                        IndustryCapabilitySlot::ALL[usize::from(ship_type.retail())].facility();
                    PendingDevelopmentAction::Industry { slot }
                }
            };
            nations
                .write(nation, interior)
                .pending_development_actions
                .push(action);
        }
        subtract_development_costs(&mut pools, selection, &technology.industry_enabled_by_slot);
    }
}

fn enabled_industry_type_for_class(class: i8, technology: &TechnologyState) -> Option<ShipType> {
    (1..ShipType::LENGTH).rev().find_map(|index| {
        let ship_type =
            ShipType::from_index(index as u8).expect("industry ship type index is in range");
        (INDUSTRY_CLASS_BY_SHIP_TYPE[ship_type] == class
            && technology.industry_enabled_by_slot[IndustryCapabilitySlot::ALL[index]])
            .then_some(ship_type)
    })
}

fn ai_industry_action_cost(ship_type: ShipType, market: &TradeMarketState) -> f32 {
    ship_order_costs(ship_type)
        .iter()
        .into_iter()
        .fold(0_i32, |cost, (resource, quantity)| {
            let commodity = TradeCommodity::from_retail(i16::from(resource.retail()))
                .expect("ship material has a market row");
            cost.wrapping_add(
                market.rows[commodity]
                    .price
                    .wrapping_mul(i32::from(quantity)),
            )
        }) as f32
}

fn ai_city_action_cost(
    nation: MajorNationId,
    kind: MilitaryUnitKind,
    skip_context: bool,
    market: &TradeMarketState,
    nations: &NationEntities,
    needs: &Query<&TransportNeeds>,
) -> f32 {
    let profile = AI_CITY_ACTION_COSTS[usize::from(kind.retail())];
    let horses = nations.read(nation, needs).need_current_by_type[ResourceKind::Horses];
    let mut cost = i32::from(profile.base);
    for (commodity, multiplier) in [profile.primary, profile.secondary].into_iter().flatten() {
        if commodity != TradeCommodity::Horses || horses < multiplier {
            cost += market.rows[commodity].price * i32::from(multiplier);
        }
    }
    if !skip_context {
        let base = market.rows[TradeCommodity::Clothing].price
            + market.rows[TradeCommodity::Furniture].price
            + market.rows[TradeCommodity::Food].price;
        let middle = market.rows[TradeCommodity::Paper].price + 100;
        let tail = market.rows[TradeCommodity::Paper].price * 2 + 1000;
        cost += match profile.context {
            1 => base,
            2 => base + middle,
            _ => base + middle + tail,
        };
    }
    cost as f32
}

fn accumulate_army_lack(
    army: &ArmyAssignment,
    target: Option<Entity>,
    pools: &mut [i32; 9],
    units: &FightingUnits,
) {
    let actual = army_vector(army, target, units).components();
    for index in 0..5 {
        // A supplied class cannot cancel demand from earlier missions.
        pools[index] += (army.required[index] - actual[index]).max(0.0) as i32;
    }
}

fn accumulate_navy_lack(
    assignment: &NavyAssignment,
    pools: &mut [i32; 9],
    ocean: &Ocean,
    technology: &TechnologyState,
    navy: &FightingShips,
) {
    let distances = assignment
        .destination()
        .map(|target| zone_hop_distances_from(target, ocean));
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let mut actual: NavyPriorityTable<f32> = NavyPriorityTable::default();
    for ship in navy.iter_many(assignment.ships.keys()).flatten() {
        let (_, zone, &ship_type, ..) = ship;
        let distance = distances.as_ref().map_or(0, |distances| {
            ship_turn_distance(ship_type, zone.0, distances).min(5)
        });
        let weight = MISSION_ORDER_DISTANCE_DECAY[distance as usize];
        accumulate_ship_categories(ship, &mut actual, &baselines, weight);
    }
    let required = NavyPriorityTable::from_array(assignment.required);
    for (index, component) in NavyPriorityComponent::ALL.into_iter().enumerate() {
        pools[5 + index] =
            (required[component] - actual[component] + pools[5 + index] as f32) as i32;
    }
}

fn subtract_unit_costs(pools: &mut [i32; 9], kind: MilitaryUnitKind) {
    for (pool, cost) in pools.iter_mut().zip(kind.class_weights().components()) {
        *pool = pool.wrapping_sub(i32::from(cost));
    }
}

fn subtract_development_costs(
    pools: &mut [i32; 9],
    selection: AiDevelopmentSelection,
    enabled: &IndustryCapabilityTable<bool>,
) {
    match selection {
        AiDevelopmentSelection::LandUnit(kind) => subtract_unit_costs(pools, kind),
        AiDevelopmentSelection::Industry(ship_type) => {
            for (index, component) in NavyPriorityComponent::ALL.into_iter().enumerate() {
                pools[5 + index] = pools[5 + index].wrapping_sub(normalized_industry_action_cost(
                    enabled, component, ship_type,
                ));
            }
        }
    }
}

fn normalized_industry_action_cost(
    enabled: &IndustryCapabilityTable<bool>,
    component: NavyPriorityComponent,
    ship_type: ShipType,
) -> i32 {
    let baseline = navy_category_baselines(enabled)[component];
    let descriptor = NAVY_DESCRIPTORS[ship_type];
    match component {
        NavyPriorityComponent::Resolve => {
            descriptor.resolve_weight
                * descriptor.calculate_weight
                * descriptor.calculate_weight
                * 100
                / baseline
        }
        NavyPriorityComponent::Strength => {
            ((descriptor.calculate_weight * descriptor.stock_cap * 100
                / descriptor.task_force_weight)
                * 100)
                / baseline
        }
        NavyPriorityComponent::Descriptor => descriptor.navy_priority_weight * 100 / baseline,
        NavyPriorityComponent::Industry => {
            i32::from(ship_order_costs(ship_type).arms) * 100 / baseline
        }
    }
}

fn mission_efficiency(
    objective: &MissionObjective,
    importance: &Importance,
    army: Option<&ArmyAssignment>,
    navy: Option<&NavyAssignment>,
) -> f32 {
    let army = army.map(|army| army.required.iter().sum::<f32>());
    let navy = navy.map(|navy| navy.required.iter().sum::<f32>());
    // Retail sums each arm separately, adding zero for an invasion without a beachhead.
    let cost = match objective {
        MissionObjective::Invade(_) => {
            army.expect("invasion has an army") + navy.unwrap_or_default()
        }
        _ => army.or(navy).expect("mission has an army or a navy"),
    };
    importance.0 / cost
}

fn army_target(objective: &MissionObjective, provinces: &ProvinceEntities) -> Option<Entity> {
    match objective {
        MissionObjective::AttackProvince(attack) | MissionObjective::Invade(attack) => {
            attack.present_province.map(|province| provinces[province])
        }
        &MissionObjective::DefendProvince(province) => Some(provinces[province]),
        _ => None,
    }
}

fn army_vector(
    army: &ArmyAssignment,
    target: Option<Entity>,
    units: &FightingUnits,
) -> ActionClassScores {
    let mut scores = ActionClassScores::default();
    for (_, _, &kind, &strength, &experience, station) in
        units.iter_many(army.units.iter().rev()).flatten()
    {
        let scale = if station.map(|station| station.0) == target {
            1.0
        } else {
            0.8
        };
        accumulate_unit_priority(
            (kind, strength, experience),
            &mut scores,
            scale,
            PROVINCE_UNIT_ORDER_WEIGHT,
        );
    }
    scores
}

fn army_satisfaction(army: &ArmyAssignment, target: Option<Entity>, units: &FightingUnits) -> f32 {
    let actual = army_vector(army, target, units).components();
    let mut numerator = 0.0_f64;
    let mut denominator = 0.0_f64;
    for (target, mut value) in army.required.into_iter().zip(actual) {
        if target < value {
            value = (value - target) * 0.25 + target;
        }
        denominator += f64::from(target);
        numerator += (f64::from(value) * f64::from(target)).sqrt();
    }
    (numerator / denominator) as f32
}

fn army_remaining_priority(
    army: &ArmyAssignment,
    target: Option<Entity>,
    importance: f32,
    units: &FightingUnits,
) -> f32 {
    let remaining = 1.0 - army_satisfaction(army, target, units);
    if remaining >= 0.0 {
        remaining * importance
    } else {
        remaining / importance
    }
}

fn army_lack_profile(
    army: &ArmyAssignment,
    target: Option<Entity>,
    units: &FightingUnits,
) -> [f32; 5] {
    let actual = army_vector(army, target, units).components();
    let mut lack = [0.0; 5];
    let mut total = 0.0;
    for index in 0..5 {
        lack[index] = (army.required[index] - actual[index]).max(0.0).trunc();
        total += lack[index];
    }
    if total == 0.0 {
        total = 1.0;
    }
    lack.map(|value| value / total)
}

fn army_unit_fitness(
    unit: Entity,
    target: Option<Entity>,
    reference: [f32; 5],
    units: &FightingUnits,
) -> f64 {
    let (_, _, &kind, &strength, &experience, station) =
        units.get(unit).expect("the unit is available");
    let mut scores = ActionClassScores::default();
    accumulate_unit_priority(
        (kind, strength, experience),
        &mut scores,
        1.0,
        PROVINCE_UNIT_ORDER_WEIGHT,
    );
    let vector = scores.components();
    let total: f64 = vector.into_iter().map(f64::from).sum();
    if total == 0.0 {
        return -1000.0;
    }
    let squared: f64 = vector
        .iter()
        .zip(reference)
        .map(|(&value, target)| {
            let difference = f64::from(value) / total - f64::from(target);
            difference * difference
        })
        .sum();
    let distance_penalty: f32 = if station.map(|station| station.0) == target {
        0.0
    } else {
        0.01
    };
    -(squared + f64::from(distance_penalty))
}

fn queue_divergence(category: NavyPriorityTable<f32>) -> f32 {
    let sum: f32 = category.values().sum();
    if sum == 0.0 {
        return 0.0;
    }
    let accum = NavyPriorityComponent::ALL
        .into_iter()
        .map(|component| {
            (category[component] / sum - f32::from(NAVY_QUEUE_PROFILE[component]) * 0.01).abs()
        })
        .sum::<f32>();
    sum * (1.0 - accum * 0.5)
}

/// For rivals that share no region class, naval capacity limits the army's reach.
fn weighted_mobile_score(mobile: f32, army_arms: i32, navy_arms: i32) -> f32 {
    if navy_arms < army_arms {
        (f64::from(mobile) * (f64::from(navy_arms) / f64::from(army_arms))) as f32
    } else {
        mobile
    }
}

fn defend_pressure_scale(
    nation: NationId,
    compatible: bool,
    metrics: &NationOrderPriorityMetrics,
) -> f32 {
    let Some(major) = MajorNationId::from_nation(nation) else {
        return 1.0;
    };
    let slot = usize::from(major.get());
    let mut b68 = metrics.unit_divergence[slot];
    if b68 <= 0.0 {
        b68 = 1.0;
    }
    if compatible {
        metrics.expansion_pressure[slot] + b68
    } else {
        b68
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::territory::set_country_status;
    use crate::test_support::{
        add_ship, defend_mission, game_state, mission_records, navy_record, province_records,
    };

    fn ship(_id: usize, selection: ShipSelection) -> ShipRecord {
        ShipRecord {
            ship_type: ShipType::Frigate,
            location: OceanZoneId::new(0),
            aggression: NavalAggression::Cautious,
            nation: NationId::new(0),
            name: String::new(),
            strength: 100,
            experience: 0,
            selection,
        }
    }

    fn seed_owned_province(state: &mut GameSnapshot, province: ProvinceId, owner: NationId) {
        state.map.provinces[province] = ProvinceLand {
            former_owner: Some(owner),
            ..ProvinceLand::default()
        };
        state.provinces[province] = ProvinceRecord {
            owner: Some(owner),
            last_turn_tick: 0,
            ..ProvinceRecord::default()
        };
    }

    #[test]
    fn cleanup_resets_transient_selection_rebuilds_the_heatmap_and_commits_purchases() {
        let mut state = game_state();
        state
            .navy
            .insert_ship(ShipId::new(0), ship(0, ShipSelection::Transient));
        state
            .navy
            .insert_ship(ShipId::new(1), ship(1, ShipSelection::Reserved));
        state.map[TileId::new(1)].province = Some(ProvinceId::new(0));
        state.map[TileId::new(1)].edge_resources = [Some(ResourceKind::Cotton), None];
        state.map.provinces[ProvinceId::new(0)].linked_tiles = vec![TileId::new(1)];

        let eligible = MajorNationId::new(0);
        let ineligible = MajorNationId::new(1);
        state.nations.majors[&eligible]
            .economy
            .ledger
            .purchased_items_by_resource[ResourceKind::Food] = 5;
        state.nations.majors[&eligible].city.stockpile[ResourceKind::Food] = 1;
        state.nations.majors[&ineligible]
            .economy
            .ledger
            .purchased_items_by_resource[ResourceKind::Food] = 7;
        state.nations.majors[&ineligible].city.stockpile[ResourceKind::Food] = 2;
        let world = &mut state.start();
        world.access(
            |nations: Res<NationEntities>, mut statuses: Query<&mut CountryStatus>| {
                set_country_status(
                    ineligible.nation(),
                    CountryStatus::ProtectorateOf(NationId::new(0)),
                    &nations,
                    &mut statuses,
                )
            },
        );

        let expected = &mut GameSnapshot::capture(world).start();
        expected.access(
            |provinces: Res<ProvinceEntities>,
             mut scores: Query<&mut CityScore>,
             development: Query<&Development>,
             mut map: ResMut<MapMgr>,
             market: Res<TradeMarketState>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>| {
                recompute_tile_strategic_score_heatmap(
                    &mut map,
                    &provinces,
                    &development,
                    &mut scores,
                    &market,
                    &technology,
                    &nations,
                    &homes,
                )
            },
        );
        world.access(|mut scores: Query<&mut CityScore>| {
            for mut score in &mut scores {
                score.0 = 1;
            }
        });
        world.resource_mut::<MapMgr>().city_score_total = 1;

        do_military_cleanup(world);

        assert_eq!(
            navy_record(world)[ShipId::new(0)].selection,
            ShipSelection::Available
        );
        assert_eq!(
            navy_record(world)[ShipId::new(1)].selection,
            ShipSelection::Reserved
        );
        assert_eq!(
            world.resource::<MapMgr>().city_score_total,
            expected.resource::<MapMgr>().city_score_total,
            "cleanup must rebuild the heatmap, not keep a corrupted total"
        );
        assert_ne!(world.resource::<MapMgr>().city_score_total, 1);
        for province in ProvinceId::all() {
            assert_eq!(
                province_records(world)[province].city_score,
                province_records(expected)[province].city_score
            );
        }
        assert_eq!(world.city::<Stockpile>(eligible)[ResourceKind::Food], 6);
        assert_eq!(
            world
                .nation::<TradeLedger>(eligible)
                .purchased_items_by_resource[ResourceKind::Food],
            0
        );
        assert_eq!(
            world.city::<Stockpile>(ineligible)[ResourceKind::Food],
            2,
            "protectorates skip purchase commit"
        );
        assert_eq!(
            world
                .nation::<TradeLedger>(ineligible)
                .purchased_items_by_resource[ResourceKind::Food],
            7
        );
    }

    #[test]
    fn friendly_peers_are_scaled_before_comparing_with_the_strongest_rival() {
        use DefenseMinisterPersonality as Minister;
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).auto = Some(AutoGreatPowerState::default());
        state.diplomacy.standings[nation.nation()][NationId::new(1)] = 99;
        state.diplomacy.standings[nation.nation()][NationId::new(2)] = 100;
        let mut metrics = NationOrderPriorityMetrics::default();
        metrics.weighted_military[1] = 60.0;
        metrics.weighted_military[2] = 100.0;
        metrics.queue_divergence[2] = 100.0;
        let world = &mut state.start();
        for (defense_minister, military, mission) in [
            (Minister::Napoleon, 60.0, 100.0),
            (Minister::Bismarck, 90.0, 60.0),
            (Minister::Pirate, 60.0, 100.0),
            (Minister::Defender, 75.0, 75.0),
            (Minister::Bully, 70.0, 80.0),
        ] {
            world
                .nation_mut::<AutoGreatPowerState>(nation)
                .defense_minister = defense_minister;
            world.access(
                |map: Res<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 owners: ProvinceOwners,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 holdings: Query<&Holdings>,
                 homes: Query<&HomeTile>,
                 autos: Query<&AutoGreatPowerState>,
                 navy: FightingShips,
                 missions: Query<(&Owner, &MissionObjective)>| {
                    write_ai_pressure_scores(
                        nation,
                        &mut metrics,
                        &map,
                        &provinces,
                        &owners,
                        &ocean,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &holdings,
                        &homes,
                        &autos,
                        &navy,
                        &missions,
                    )
                },
            );
            assert_eq!(metrics.expansion_pressure[0], military);
            assert_eq!(metrics.mission_pressure[0], mission);
        }
    }

    #[test]
    fn overseas_military_score_is_capped_by_naval_capacity() {
        assert_eq!(weighted_mobile_score(200.0, 80, 0), 0.0);
        assert_eq!(weighted_mobile_score(200.0, 80, 20), 50.0);
        assert_eq!(weighted_mobile_score(200.0, 80, 100), 200.0);
        assert_eq!(weighted_mobile_score(200.0, 0, 0), 200.0);
    }

    #[test]
    fn supplied_classes_preserve_other_missions_development_needs() {
        let army = ArmyAssignment {
            required: [0.0, 3.75, 0.0, 2.0, 0.0],
            units: Default::default(),
        };
        let mut pools = [5, 6, 7, 8, 9, 0, 0, 0, 0];
        game_state()
            .start()
            .access(|units: FightingUnits| accumulate_army_lack(&army, None, &mut pools, &units));
        assert_eq!(pools, [5, 9, 7, 10, 9, 0, 0, 0, 0]);
    }

    fn reassess(world: &mut World, nation: MajorNationId) {
        let metrics = NationOrderPriorityMetrics::default();
        world
            .run_system_cached_with(reassess_missions, (Owner(nation.nation()), &metrics))
            .unwrap();
    }

    fn station_unit(
        state: &mut GameSnapshot,
        nation: MajorNationId,
        province: ProvinceId,
        kind: MilitaryUnitKind,
    ) -> MilitaryUnitId {
        let id = state.unit_ids.next_military();
        let unit = MilitaryUnitRecord::spawn(
            nation.nation(),
            kind,
            Some(province),
            MilitaryOrderCode::Idle,
        );
        state.military_units.insert(id, unit);
        id
    }

    #[test]
    fn reinforcement_compares_new_fitness_with_the_stored_winner() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let target = ProvinceId::new(3);
        seed_owned_province(&mut state, target, nation.nation());
        let [first, second] = std::array::from_fn(|_| {
            station_unit(
                &mut state,
                nation,
                ProvinceId::new(4),
                MilitaryUnitKind::Regulars,
            )
        });
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, defend_mission(nation.nation(), target));

        let world = &mut state.start();
        {
            let metrics = NationOrderPriorityMetrics::default();
            let nation = Owner(nation.nation());
            world
                .run_system_cached_with(
                    assign_unassigned_units_to_army_missions,
                    (nation, &metrics),
                )
                .unwrap();
        };

        // Both score -0.45646043999. The first score stored as f32 is slightly lower.
        let missions = mission_records(world);
        let army = missions[&mission].data.army().unwrap();
        assert_eq!(
            army.units.iter().copied().collect::<Vec<_>>(),
            [second, first]
        );
    }

    #[test]
    fn cleanup_adopts_unassigned_militia_into_the_defend_mission() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let province = ProvinceId::new(3);
        seed_owned_province(&mut state, province, nation.nation());
        let id = station_unit(&mut state, nation, province, MilitaryUnitKind::Minutemen);
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, defend_mission(nation.nation(), province));

        let world = &mut state.start();
        do_military_cleanup(world);

        let MissionData::DefendProvince { army, .. } = &mission_records(world)[&mission].data
        else {
            panic!("expected a defend-province mission");
        };
        assert_eq!(army.units.iter().copied().collect::<Vec<_>>(), vec![id]);
    }

    #[test]
    fn cleanup_prunes_a_defend_mission_whose_province_changed_owner() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let province = ProvinceId::new(3);
        seed_owned_province(&mut state, province, NationId::new(1));
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, defend_mission(nation.nation(), province));

        let world = &mut state.start();
        do_military_cleanup(world);

        assert!(mission_records(world).is_empty());
    }

    #[test]
    fn cleanup_removes_sail_and_empty_task_forces_and_keeps_patrol() {
        let mut state = game_state();
        state
            .navy
            .insert_ship(ShipId::new(0), ship(0, ShipSelection::Available));
        state
            .navy
            .insert_ship(ShipId::new(1), ship(1, ShipSelection::Available));
        state
            .navy
            .insert_task_force(
                TaskForceId::new(0),
                TaskForceRecord::from_parts(
                    NavalAggression::Cautious,
                    TaskForceOrder::Patrol,
                    TaskForceTarget::Zone(OceanZoneId::new(0)),
                    OceanZoneId::new(0),
                    NationId::new(0),
                    false,
                    None,
                    [(ShipId::new(0), true)].into_iter().collect(),
                ),
            )
            .unwrap();
        state
            .navy
            .insert_task_force(
                TaskForceId::new(1),
                TaskForceRecord::from_parts(
                    NavalAggression::Cautious,
                    TaskForceOrder::Sail,
                    TaskForceTarget::Zone(OceanZoneId::new(1)),
                    OceanZoneId::new(0),
                    NationId::new(0),
                    false,
                    None,
                    [(ShipId::new(1), true)].into_iter().collect(),
                ),
            )
            .unwrap();

        let world = &mut state.start();
        do_military_cleanup(world);

        assert_eq!(navy_record(world).task_forces().len(), 1);
        assert_eq!(
            navy_record(world)[TaskForceId::new(0)].order,
            TaskForceOrder::Patrol
        );
        assert_eq!(
            navy_record(world).task_force_of_ship(ShipId::new(0)),
            Some(TaskForceId::new(0))
        );
        assert_eq!(navy_record(world).task_force_of_ship(ShipId::new(1)), None);
    }

    fn attack_mission(nation: NationId, target: ProvinceId) -> MissionRecord {
        MissionRecord {
            nation,
            data: MissionData::AttackProvince(AttackMissionState {
                army: ArmyMissionState {
                    required_equipage_bits: [0; 5],
                    units: Default::default(),
                },
                present_province: Some(ProvinceId::new(0)),
                target_province: target,
                amassing_province: None,
            }),
            path_nation: Some(NationId::new(1)),
            state: 2,
            importance_bits: 0,
            held: false,
            marker: 1,
        }
    }

    fn control_sea_mission(nation: NationId) -> MissionRecord {
        MissionRecord {
            nation,
            data: MissionData::ControlSeaZone(NavyMissionState {
                target_zone: Some(OceanZoneId::new(0)),
                resolved_port_zone: None,
                selected_ship: None,
                state: NavyMissionSelection::AssembleAtPort,
                required_equipage_bits: [0; 4],
                task_force: None,
                ships: Default::default(),
            }),
            path_nation: None,
            state: 2,
            importance_bits: 0,
            held: false,
            marker: 0,
        }
    }

    #[test]
    fn damaged_ships_supply_industry_but_have_zero_fighting_strength() {
        let mut state = game_state();
        let mut damaged = ship(0, ShipSelection::Available);
        damaged.ship_type = ShipType::ShipOfTheLine;
        damaged.strength = 1600;
        let id = add_ship(&mut state, damaged);
        let mut mission = control_sea_mission(NationId::new(0));
        mission.data.navy_mut().unwrap().ships.insert(id, true);
        let mission_id = state.object_ids.mission();
        state.missions.insert(mission_id, mission);
        let mut pools = [0; 9];
        let world = &mut state.start();
        world.access(
            |ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             navy: FightingShips,
             missions: Query<&NavyAssignment>| {
                let mission = missions.single().unwrap();
                accumulate_navy_lack(mission, &mut pools, &ocean, &technology, &navy);
            },
        );
        crate::missions::remove_mission(crate::test_support::entity(mission_id, world), world);
        assert_eq!(pools, [0, 0, 0, 0, 0, 0, 0, 0, -125]);
        let metrics = world.access(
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
                recompute_nation_order_priority_metrics(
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
        );
        assert_eq!(metrics.queue_divergence[0], 0.0);
    }

    #[test]
    fn invasion_scores_both_arms_and_releases_all_but_militia() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let target = ProvinceId::new(3);
        let militia = station_unit(&mut state, nation, target, MilitaryUnitKind::Minutemen);
        let mobile = station_unit(&mut state, nation, target, MilitaryUnitKind::Regulars);
        let mut mission = attack_mission(nation.nation(), target);
        let MissionData::AttackProvince(mut attack) = mission.data else {
            unreachable!()
        };
        let MissionData::ControlSeaZone(mut navy) = control_sea_mission(nation.nation()).data
        else {
            unreachable!()
        };
        attack.army.units.extend([militia, mobile]);
        navy.ships.insert(
            add_ship(&mut state, ship(0, ShipSelection::Available)),
            true,
        );
        // Adding the ship costs individually to 2^24 would round each one away.
        attack.army.required_equipage_bits[0] = 16_777_216.0_f32.to_bits();
        navy.required_equipage_bits = [1.0_f32.to_bits(); 4];
        mission.importance_bits = 16_777_220.0_f32.to_bits();
        mission.data = MissionData::Invade {
            attack,
            beachhead: Some(navy),
        };
        let id = state.object_ids.mission();
        state.missions.insert(id, mission);

        let world = &mut state.start();
        world.access(
            |missions: Query<(
                &MissionObjective,
                &Importance,
                &ArmyAssignment,
                &NavyAssignment,
            )>| {
                let (objective, importance, army, navy) = missions.single().unwrap();
                let efficiency = mission_efficiency(objective, importance, Some(army), Some(navy));
                assert_eq!(efficiency, 1.0);
            },
        );
        let owner = Owner(nation.nation());
        world.access(
            |kinds: Query<&MilitaryUnitKind>,
             mut armies: Query<(&Owner, &mut ArmyAssignment)>,
             mut navies: Query<(&Owner, &mut NavyAssignment)>| {
                release_reassignable_mission_constituents(owner, &kinds, &mut armies, &mut navies);
            },
        );
        let data = &mission_records(world)[&id].data;
        assert!(data.navy().unwrap().ships.is_empty());
        assert!(data.army().unwrap().units.iter().copied().eq([militia]));
        world.access(
            |units: EnlistedUnits, ids: Query<&MilitaryUnitId>, armies: Query<&ArmyAssignment>| {
                let unassigned = unassigned_army_units(owner, &units, armies.iter());
                assert!(ids.iter_many(unassigned).flatten().eq([&mobile]));
            },
        );
    }

    #[test]
    fn first_available_navy_mission_gets_loose_ships_in_roster_order() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let [held, first, last] = std::array::from_fn(|_| {
            let id = state.object_ids.mission();
            state.missions.insert(id, control_sea_mission(nation));
            id
        });
        state.missions[&held].held = true;
        let [a, reserved, b] = [9, 4, 1].map(|index| {
            let id = ShipId::new(index);
            state
                .navy
                .insert_ship(id, ship(index, ShipSelection::Available));
            id
        });
        state.missions[&held]
            .data
            .navy_mut()
            .unwrap()
            .ships
            .insert(reserved, true);

        let world = &mut state.start();
        world.access(
            |fleet: Res<FleetRoster>,
             ships: Query<&Owner, With<ShipId>>,
             roster: Res<MissionRoster>,
             mut missions: Query<(&Owner, &Held, &mut NavyAssignment)>| {
                assign_unassigned_ships_to_navy_missions(
                    Owner(nation),
                    &fleet,
                    &ships,
                    &roster,
                    &mut missions,
                );
            },
        );

        let missions = mission_records(world);
        let ships = |id: MissionId| &missions[&id].data.navy().unwrap().ships;
        assert!(ships(held)[&reserved]);
        assert_eq!(ships(first).keys().copied().collect::<Vec<_>>(), [a, b]);
        assert!(ships(last).is_empty());
    }

    #[test]
    fn reassess_writes_defend_needs_from_the_baseline_profile() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let province = ProvinceId::new(3);
        seed_owned_province(&mut state, province, nation.nation());
        state.provinces[province].city_score = 2500;
        state.map[TileId::new(1)].province = Some(province);
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, defend_mission(nation.nation(), province));

        let state = &mut state.start();
        reassess(state, nation);

        assert_eq!(
            mission_records(state)[&mission].state,
            0,
            "capitol province uses state 0"
        );
        assert_eq!(
            mission_records(state)[&mission].importance_bits,
            (2500.0_f32 / 5000.0).to_bits()
        );
        let MissionData::DefendProvince { army, .. } = &mission_records(state)[&mission].data
        else {
            panic!("expected a defend-province mission");
        };
        assert_eq!(
            army.required_equipage_bits,
            [40.0_f32, 27.0, 0.0, 17.0, 16.0]
                .map(|weight| ((f64::from(weight) * 0.01) as f32).to_bits())
        );
    }

    #[test]
    fn reassess_writes_attack_needs_from_the_unfortified_output_profile() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let target = ProvinceId::new(4);
        seed_owned_province(&mut state, target, NationId::new(1));
        state.provinces[target].city_score = 1000;
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, attack_mission(nation.nation(), target));

        let state = &mut state.start();
        reassess(state, nation);

        let MissionData::AttackProvince(attack) = &mission_records(state)[&mission].data else {
            panic!("expected an attack-province mission");
        };
        let scale = 1.9_f32;
        assert_eq!(
            attack.army.required_equipage_bits,
            [27.0, 36.0, 0.0, 17.0, 20.0].map(|weight| (weight * scale * 0.01).to_bits())
        );
        assert_eq!(
            mission_records(state)[&mission].importance_bits,
            (1000.0_f32 / 5000.0).to_bits()
        );
    }

    #[test]
    fn reassess_fills_control_sea_needs_when_the_zone_has_no_hostiles() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        let tile = TileId::new(1);
        state.map[tile].former_owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                display_name: String::new(),
                status_code: None,
                target_tile: None,
                seed_owner: None,
                active_tile: None,
                primary_neighbors: vec![OceanZoneId::new(1)],
                secondary_neighbors: Vec::new(),
            }),
            ZoneKind::PortZone(PortZone {
                zone: Zone {
                    display_name: String::new(),
                    status_code: None,
                    target_tile: None,
                    seed_owner: None,
                    active_tile: None,
                    primary_neighbors: vec![OceanZoneId::new(0)],
                    secondary_neighbors: Vec::new(),
                },
                port_tile: tile,
            }),
        ];
        let mission = state.object_ids.mission();
        state
            .missions
            .insert(mission, control_sea_mission(nation.nation()));

        let state = &mut state.start();
        reassess(state, nation);

        let MissionData::ControlSeaZone(navy) = &mission_records(state)[&mission].data else {
            panic!("expected a control-sea mission");
        };
        assert_eq!(
            navy.required_equipage_bits,
            [40.0_f32, 40.0, 20.0, 0.0].map(|weight| weight.to_bits())
        );
        assert_eq!(navy.state, NavyMissionSelection::AssembleAtPort);
        assert_eq!(mission_records(state)[&mission].state, 2);
    }
}
