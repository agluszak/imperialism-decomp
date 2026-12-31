//! Military cleanup phase (`TSimMgr` turn-state 0x15).

use crate::advisory_missions::zone_nation_key_mask;
use crate::combat_moves::normalized_province_owner;
use crate::diplomacy_phase::council::rebuild_council_ballot;
use crate::diplomacy_phase::{at_war, is_auto, status_of};
use crate::military::{
    ActionClassScores, PROVINCE_UNIT_ORDER_WEIGHT, TACTICAL_COMPOSITION, accumulate_unit_priority,
    army_unit_power, capitol_province, cross_nation_support_score, navy_arms,
    province_mission_importance_bits, stationed_unit_scores,
};
use crate::military_phase::{
    militia_kind, nation_is_eligible_for_optional_phase, recompute_tile_strategic_score_heatmap,
};
use crate::missions::remove_mission;
use crate::navy_orders::assessment::reassess_navy_mission;
use crate::navy_orders::execution::{
    assign_unassigned_ships_to_navy_missions, clear_all_transient_navy_orders,
};
use crate::navy_orders::{
    NAVY_DESCRIPTORS, NavyPriorityComponent, NavyPriorityTable, accumulate_ship_categories,
    navy_category_baselines, ship_turn_distance, zone_hop_distances_from,
};
use crate::roster::sort_objects_by_key;
use crate::technology::upgrade_type;
use crate::territory::do_nation_territories_share_region_class;
use crate::trade::commit_purchased_items;
use crate::*;
use bevy_ecs::prelude::{Res, ResMut, World};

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
         mut provinces: ProvincesMut,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         nations: Res<Nations>| {
            recompute_tile_strategic_score_heatmap(
                &mut map,
                &mut provinces,
                &market,
                &technology,
                &nations,
            )
        },
    );
    let metrics = world.access(
        |map: Res<MapMgr>,
         provinces: Provinces,
         ocean: Res<Ocean>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<Nations>,
         military_units: MilitaryUnits,
         navy: Navy,
         missions: Missions| {
            recompute_nation_order_priority_metrics(
                &map,
                &provinces,
                &ocean,
                &technology,
                &diplomacy,
                &nations,
                &military_units,
                &navy,
                &missions,
            )
        },
    );
    for nation in MajorNationId::all() {
        if world.access(|nations: Res<Nations>| {
            !nation_is_eligible_for_optional_phase(nation.nation(), &nations)
        }) {
            continue;
        }
        if world.access(|nations: Res<Nations>| is_auto(nation, &nations)) {
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 military_units: MilitaryUnits,
                 navy: Navy,
                 mut missions: MissionsMut| {
                    adopt_unassigned_militia_into_defend_missions(
                        nation.nation(),
                        &military_units,
                        &mut missions,
                    );
                    reassess_missions_with_metrics(
                        nation.nation(),
                        Some(&metrics),
                        &turn,
                        &map,
                        &provinces,
                        &ocean,
                        &technology,
                        &diplomacy,
                        &nations,
                        &military_units,
                        &navy,
                        &mut missions,
                    );
                },
            );
            prune_invalid_missions(nation.nation(), world);
            update_mission_eligibility_for_ai_assignment(nation.nation(), world);
            world.access(
                |turn: Res<TurnState>,
                 map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 market: Res<TradeMarketState>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 mut nations: ResMut<Nations>,
                 military_units: MilitaryUnits,
                 navy: Navy,
                 mut missions: MissionsMut| {
                    release_reassignable_mission_constituents(
                        nation.nation(),
                        &military_units,
                        &mut missions,
                    );
                    assign_unassigned_ships_to_navy_missions(nation.nation(), &navy, &mut missions);
                    assign_unassigned_units_to_army_missions(
                        nation.nation(),
                        &metrics,
                        &turn,
                        &map,
                        &provinces,
                        &ocean,
                        &technology,
                        &diplomacy,
                        &nations,
                        &military_units,
                        &navy,
                        &mut missions,
                    );
                    plan_ai_military_development(
                        nation,
                        &ocean,
                        &market,
                        &technology,
                        &mut nations,
                        &military_units,
                        &navy,
                        &missions.as_readonly(),
                    );
                },
            );
        }
    }
    world.access(|mut nations: ResMut<Nations>| {
        for nation in MajorNationId::all() {
            if nation_is_eligible_for_optional_phase(nation.nation(), &nations) {
                commit_purchased_items(nation, &mut nations);
            }
        }
    });
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Provinces,
         mut rng: ResMut<RngState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         military_units: MilitaryUnits,
         navy: Navy| {
            if let Some(kind) = turn.council_this_turn() {
                rebuild_council_ballot(
                    kind,
                    &map,
                    &provinces,
                    &mut rng,
                    &mut diplomacy,
                    &mut nations,
                    &military_units,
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
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions: &Missions,
) -> NationOrderPriorityMetrics {
    let mut metrics = NationOrderPriorityMetrics::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations) {
            continue;
        }
        let slot = usize::from(nation.get());
        let mut category = NavyPriorityTable::default();
        for (_, ship) in navy.ships() {
            if ship.nation != nation.nation() {
                continue;
            }
            accumulate_ship_categories(ship, &mut category, &baselines, 1.0);
        }
        metrics.queue_divergence[slot] = queue_divergence(category);

        let mut unit_vector = ActionClassScores::default();
        for unit in military_units.iter() {
            if unit.nation != nation.nation() || unit.unit_type.is_militia_category() {
                continue;
            }
            accumulate_unit_priority(unit, &mut unit_vector, 1.0, UNIT_PRIORITY_WEIGHT);
        }
        metrics.mobile_score[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.fort_siege);
        metrics.mobile_divergence[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.baseline);
        for unit in military_units.iter() {
            if unit.nation != nation.nation() || !unit.unit_type.is_militia_category() {
                continue;
            }
            accumulate_unit_priority(unit, &mut unit_vector, 1.0, UNIT_PRIORITY_WEIGHT);
        }
        metrics.combined_divergence[slot] = unit_vector.similarity(TACTICAL_COMPOSITION.baseline);
        metrics.weighted_military[slot] = weighted_mobile_score(
            metrics.mobile_score[slot],
            army_unit_power(nation.nation(), military_units),
            navy_arms(nation.nation(), navy),
        );
    }
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations)
            || !is_auto(nation, nations)
        {
            continue;
        }
        write_ai_pressure_scores(
            nation,
            &mut metrics,
            map,
            provinces,
            ocean,
            diplomacy,
            nations,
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
    provinces: &Provinces,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy: &Navy,
    missions: &Missions,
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
        ocean,
        nations,
        navy,
    );
    for minor in MinorNationId::all() {
        if nations
            .common(minor.nation())
            .is_some_and(|common| common.status().is_colony_of(nation.nation()))
        {
            count_pressure_regions(
                minor.nation(),
                &mut total_regions,
                &mut compatible_regions,
                map,
                provinces,
                ocean,
                nations,
                navy,
            );
        }
    }
    let active_missions = missions
        .iter()
        .filter(|mission| {
            mission.nation == nation.nation()
                && matches!(mission.data, MissionData::ScatteredShips(_))
        })
        .count();
    let own_unit_divergence = metrics.combined_divergence[slot] - metrics.mobile_divergence[slot];
    // Retail divides even when the nation owns no regions.
    let unit_divergence = own_unit_divergence / total_regions as f32;
    metrics.unit_divergence[slot] = unit_divergence;

    let (military_factor, mission_factor) = nations
        .major(nation)
        .auto
        .as_ref()
        .expect("only AI nations assess expansion")
        .defense_minister
        .escalation_multipliers();
    let mut maximum_adjusted_military = 0.0_f32;
    let mut maximum_adjusted_mission = 0.0_f32;
    let mut maximum_raw_military = 0.0_f32;
    let mut minimum_peer_combined = PRESSURE_UNSET;
    for peer in MajorNationId::all() {
        if peer == nation || !nations.major_is_present(peer) {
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
            provinces,
            nations,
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
    provinces: &Provinces,
    ocean: &Ocean,
    nations: &Nations,
    navy: &Navy,
) {
    let Some(common) = nations.common(nation) else {
        return;
    };
    for &province in common.owned_regions() {
        *total += 1;
        if province_is_mission_compatible(province, map, provinces, ocean, nations, navy) {
            *compatible += 1;
        }
    }
}

fn reassess_missions_with_metrics(
    nation: NationId,
    metrics: Option<&NationOrderPriorityMetrics>,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions_state: &mut MissionsMut,
) {
    let missions: Vec<_> = missions_state
        .iter()
        .filter_map(|mission| (mission.nation == nation).then_some(mission.id))
        .collect();
    for mission in missions {
        reassess_mission(
            mission,
            metrics,
            turn,
            map,
            provinces,
            ocean,
            technology,
            diplomacy,
            nations,
            military_units,
            navy,
            missions_state,
        );
    }
}

/// ControlSeaZone reassess only. Opening ControlSea needs do not read
/// AutoGreatPower pressure scores.
#[cfg(feature = "oracle")]
pub(crate) fn reassess_control_sea_missions(
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions_state: &mut MissionsMut,
) {
    for nation in MajorNationId::all() {
        if !nation_is_eligible_for_optional_phase(nation.nation(), nations) {
            continue;
        }
        if !is_auto(nation, nations) {
            continue;
        }
        let missions: Vec<_> = missions_state
            .iter()
            .filter_map(|mission| {
                (mission.nation == nation.nation()
                    && matches!(
                        mission.data,
                        MissionData::ControlSeaZone(_)
                            | MissionData::Escort(_)
                            | MissionData::ScatteredShips(_)
                    ))
                .then_some(mission.id)
            })
            .collect();
        for mission in missions {
            reassess_navy_mission(
                mission,
                turn,
                map,
                provinces,
                ocean,
                technology,
                diplomacy,
                nations,
                military_units,
                navy,
                missions_state,
            );
        }
    }
}

fn reassess_mission(
    mission: MissionId,
    metrics: Option<&NationOrderPriorityMetrics>,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions: &mut MissionsMut,
) {
    match missions.mission(mission).data {
        MissionData::DefendProvince { province, .. } => {
            let province = *province;
            reassess_defend_mission(
                mission,
                province,
                metrics,
                map,
                provinces,
                ocean,
                technology,
                diplomacy,
                nations,
                military_units,
                navy,
                missions,
            );
        }
        MissionData::AttackProvince(attack) => reassess_attack_mission(
            mission,
            attack.target_province,
            turn,
            provinces,
            nations,
            military_units,
            missions,
        ),
        MissionData::ControlSeaZone(_)
        | MissionData::Escort(_)
        | MissionData::ScatteredShips(_)
        | MissionData::BlockadePort { .. }
        | MissionData::Beachhead(_)
        | MissionData::Invade { .. } => {
            reassess_navy_mission(
                mission,
                turn,
                map,
                provinces,
                ocean,
                technology,
                diplomacy,
                nations,
                military_units,
                navy,
                missions,
            );
        }
    }
}

fn reassess_defend_mission(
    mission: MissionId,
    province: ProvinceId,
    metrics: Option<&NationOrderPriorityMetrics>,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions: &mut MissionsMut,
) {
    let nation = missions.mission(mission).nation;
    missions.mission_mut(mission).state.0 =
        if capitol_province(nation, map, nations) == Some(province) {
            0
        } else {
            2
        };
    missions.mission_mut(mission).importance_bits.0 =
        province_mission_importance_bits(province, nation, provinces, nations);
    let required = defend_required_equipage(
        nation,
        province,
        metrics,
        map,
        provinces,
        ocean,
        technology,
        diplomacy,
        nations,
        military_units,
        navy,
    );
    if let MissionData::DefendProvince { army, .. } = &mut *missions.mission_mut(mission).data {
        army.required_equipage_bits = required;
    }
}

pub(crate) fn reassess_attack_mission(
    mission: MissionId,
    target: ProvinceId,
    turn: &TurnState,
    provinces: &Provinces,
    nations: &Nations,
    military_units: &MilitaryUnits,
    missions: &mut MissionsMut,
) {
    let nation = missions.mission(mission).nation;
    missions.mission_mut(mission).state.0 = 2;
    missions.mission_mut(mission).importance_bits.0 =
        province_mission_importance_bits(target, nation, provinces, nations);
    let required = attack_required_equipage(target, turn, provinces, military_units);
    let mut mission = missions.mission_mut(mission);
    let army = mission.data.army_mut().expect("attack has an army");
    army.required_equipage_bits = required;
}

fn defend_required_equipage(
    nation: NationId,
    province: ProvinceId,
    metrics: Option<&NationOrderPriorityMetrics>,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
) -> [u32; 5] {
    let compatible = province_is_mission_compatible(province, map, provinces, ocean, nations, navy);
    let pressure = defend_pressure_scale(nation, compatible, metrics);
    if !compatible {
        let kind = militia_kind(nation, technology);
        let costs = kind.class_weights().components();
        let sum: i32 = costs.iter().map(|&cost| i32::from(cost)).sum();
        if sum == 0 {
            return [0; 5];
        }
        // VC5 evaluates the multiply/divide in x87 precision, then stores float.
        return costs.map(|cost| {
            ((f64::from(cost) * f64::from(pressure) / f64::from(sum)) as f32).to_bits()
        });
    }
    let mut scale = pressure;
    if NationId::all().any(|other| at_war(nation, other, diplomacy)) {
        let cross =
            cross_nation_support_score(province, map, provinces, diplomacy, military_units, navy)
                * 0.8;
        if scale < cross {
            scale = cross;
        }
    }
    let profile = if provinces.province(province).fort_level == FortLevel::None {
        TACTICAL_COMPOSITION.baseline
    } else {
        TACTICAL_COMPOSITION.fort_garrison
    };
    profile
        .components()
        .map(|weight| (f64::from(weight) * f64::from(scale) * 0.01) as f32)
        .map(f32::to_bits)
}

fn attack_required_equipage(
    target: ProvinceId,
    turn: &TurnState,
    provinces: &Provinces,
    military_units: &MilitaryUnits,
) -> [u32; 5] {
    let scores = stationed_unit_scores(target, military_units);
    let fort_level = provinces.province(target).fort_level;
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
        .map(|weight| (f32::from(weight) * scale * 0.01).to_bits())
}

fn province_is_mission_compatible(
    province: ProvinceId,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    nations: &Nations,
    navy: &Navy,
) -> bool {
    let owner = provinces.province(province).owner;
    if owner.is_some_and(|owner| capitol_province(owner, map, nations) == Some(province)) {
        return true;
    }
    if provinces
        .province(province)
        .adjacency
        .iter()
        .any(|&neighbor| {
            let neighbor_owner = provinces.province(neighbor).owner;
            neighbor_owner.is_none_or(|nation| MajorNationId::from_nation(nation).is_some())
                && neighbor_owner != owner
        })
    {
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

/// Roster order breaks ties when allocating reinforcements.
fn unassigned_army_units(
    nation: NationId,
    military_units: &MilitaryUnits,
    missions: &Missions,
) -> Vec<MilitaryUnitId> {
    let assigned: std::collections::HashSet<_> = missions
        .iter()
        .filter_map(|mission| mission.data.army())
        .flat_map(|army| army.units.iter().copied())
        .collect();
    military_units
        .iter()
        .filter_map(|unit| {
            (unit.nation == nation && !assigned.contains(&unit.id)).then_some(unit.id)
        })
        .collect()
}

/// `TAutoGreatPower::RefreshTrackedEntriesAndReplanAiDevelopment` militia adoption.
fn adopt_unassigned_militia_into_defend_missions(
    nation: NationId,
    military_units: &MilitaryUnits,
    missions: &mut MissionsMut,
) {
    for id in unassigned_army_units(nation, military_units, &missions.as_readonly()) {
        let unit = military_units.unit(id);
        if !unit.unit_type.is_militia_category() {
            continue;
        }
        for mut mission in missions.iter_mut() {
            if mission.nation.0 == nation
                && matches!(
                    &*mission.data,
                    MissionData::DefendProvince { province, .. }
                        if unit.stationed_province == Some(*province)
                )
                && let Some(army) = mission.data.army_mut()
            {
                army.units.insert(id);
                break;
            }
        }
    }
}

fn prune_invalid_missions(nation: NationId, world: &mut World) {
    let mut remove = Vec::new();
    world.access(
        |provinces: Provinces, ocean: Res<Ocean>, nations: Res<Nations>, missions: Missions| {
            for mission in missions.iter() {
                if mission.nation != nation {
                    continue;
                }
                let valid = match mission.data {
                    MissionData::DefendProvince { province, .. } => {
                        normalized_province_owner(*province, &provinces, &nations) == Some(nation)
                    }
                    MissionData::ControlSeaZone(navy) | MissionData::Beachhead(navy) => {
                        navy.resolved_port_zone.is_some()
                            && navy.target_zone.is_some_and(|zone| {
                                ocean.zones[usize::from(zone.get())]
                                    .zone()
                                    .secondary_neighbors
                                    .iter()
                                    .any(|&province| {
                                        provinces.province(province).owner.is_some_and(|owner| {
                                            owner == nation
                                                || status_of(owner, &nations).is_colony_of(nation)
                                        })
                                    })
                            })
                    }
                    MissionData::BlockadePort { navy, .. } => navy.resolved_port_zone.is_some(),
                    MissionData::AttackProvince(_)
                    | MissionData::Invade { .. }
                    | MissionData::Escort(_)
                    | MissionData::ScatteredShips(_) => true,
                };
                if !valid {
                    remove.push(mission.id);
                }
            }
        },
    );
    for id in remove {
        remove_mission(id, world);
    }
}

fn update_mission_eligibility_for_ai_assignment(nation: NationId, world: &mut World) {
    let sorted_ids = world.access(|mut rng: ResMut<RngState>, missions: Missions| {
        let mut sorted_ids: Vec<_> = missions
            .iter()
            .filter_map(|mission| (mission.nation == nation).then_some(mission.id))
            .collect();
        rng.crt_rand.sort_by(&mut sorted_ids, |a, b| {
            let (left, right) = (missions.mission(a), missions.mission(b));
            left.state.cmp(&right.state).then_with(|| {
                mission_efficiency(right)
                    .partial_cmp(&mission_efficiency(left))
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
        });
        sorted_ids
    });
    // Group the nation queues stably, ranking only the nation being reassessed.
    sort_objects_by_key::<MissionId, _>(world, |mission| {
        let nation = mission.get::<Owner>().expect("a mission has an owner").0;
        let id = mission.get::<MissionId>();
        (
            nation,
            sorted_ids.iter().position(|other| Some(other) == id),
        )
    });
    world.access(|mut missions: MissionsMut| hold_ineligible_missions(sorted_ids, &mut missions));
}

fn hold_ineligible_missions(sorted_ids: Vec<MissionId>, missions: &mut MissionsMut) {
    let mut next_by_class = [None; 4];
    for &id in &sorted_ids {
        let mission = missions.mission(id);
        if !mission.held && mission.marker != 0 {
            next_by_class[usize::from(mission.marker)] = Some(id);
        }
    }

    let mut available_class_mask = 3_u8;
    for id in sorted_ids {
        let marker = missions.mission(id).marker;
        if next_by_class[usize::from(marker)] == Some(id) {
            next_by_class[usize::from(marker)] = None;
        }

        let mission = missions.mission(id);
        let mut eligible =
            marker == 0 || marker & available_class_mask == marker || mission.state == 0;
        if eligible && marker & 1 != 0 && mission.data.army().is_none() {
            eligible = false;
        }
        if eligible && marker != 0 {
            if let Some(next_id) = next_by_class[usize::from(marker)]
                && mission_efficiency(mission) < mission_efficiency(missions.mission(next_id)) * 1.1
            {
                eligible = false;
            } else {
                available_class_mask &= !marker;
            }
        }
        missions.mission_mut(id).held.0 = !eligible;
    }
}

fn release_reassignable_mission_constituents(
    nation: NationId,
    military_units: &MilitaryUnits,
    missions: &mut MissionsMut,
) {
    for mut mission in missions
        .iter_mut()
        .filter(|mission| mission.nation.0 == nation)
    {
        if let Some(army) = mission.data.army_mut() {
            army.units
                .retain(|id| military_units.unit(*id).unit_type.is_militia_category());
        }
        if let Some(navy) = mission.data.navy_mut() {
            navy.ships.clear();
        }
    }
}

fn assign_unassigned_units_to_army_missions(
    nation: NationId,
    metrics: &NationOrderPriorityMetrics,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions: &mut MissionsMut,
) {
    let mut available = unassigned_army_units(nation, military_units, &missions.as_readonly());
    while !available.is_empty() {
        let mut best_mission = None;
        let mut eligible_runner_up = None;
        for candidate in missions.iter() {
            let id = candidate.id;
            if candidate.nation != nation || candidate.held || candidate.data.army().is_none() {
                continue;
            }
            let candidate_score = army_remaining_priority(candidate, military_units);
            if eligible_runner_up.is_none() && candidate_score > 0.0 && candidate.marker & 1 != 0 {
                eligible_runner_up = Some(id);
            }
            let Some(best_id) = best_mission else {
                best_mission = Some(id);
                continue;
            };
            let best = missions.mission(best_id);
            let best_score = army_remaining_priority(best, military_units);
            if candidate_score > 0.0 && best.state > candidate.state {
                best_mission = Some(id);
                continue;
            }
            if best_score > 0.0 && best.state < candidate.state {
                continue;
            }
            if best_score < candidate_score {
                best_mission = Some(id);
            }
        }
        let Some(mut mission_id) = best_mission else {
            return;
        };
        if let Some(runner_up_id) = eligible_runner_up {
            let best = missions.mission(mission_id);
            let runner_up = missions.mission(runner_up_id);
            if runner_up.state <= best.state
                && best.marker & 1 == 0
                && mission_efficiency(best) < mission_efficiency(runner_up)
            {
                mission_id = runner_up_id;
            }
        }
        let reference = army_lack_profile(missions.mission(mission_id), military_units);
        let target = army_target(missions.mission(mission_id).data);
        let mut best_index = 0;
        let mut best_score = 0.0_f32;
        for (index, id) in available.iter().enumerate() {
            let score = army_unit_fitness(military_units.unit(*id), target, reference);
            // VC5 compares the returned x87 value with the previous winner
            // stored as a float, rounding only when the winner changes.
            if index == 0 || f64::from(best_score) < score {
                best_index = index;
                best_score = score as f32;
            }
        }
        let mut mission = missions.mission_mut(mission_id);
        let army = mission.data.army_mut().expect("chosen mission has an army");
        army.units.insert(available.remove(best_index));
        reassess_mission(
            mission_id,
            Some(metrics),
            turn,
            map,
            provinces,
            ocean,
            technology,
            diplomacy,
            nations,
            military_units,
            navy,
            missions,
        );
    }
}

pub(crate) fn plan_ai_military_development(
    nation: MajorNationId,
    ocean: &Ocean,
    market: &TradeMarketState,
    technology: &TechnologyState,
    nations: &mut Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
    missions: &Missions,
) {
    let mut pools = [0_i32; 9];
    for mission in missions
        .iter()
        .filter(|mission| mission.nation == nation.nation() && !mission.held)
    {
        accumulate_development_lack(
            mission.data,
            &mut pools,
            ocean,
            technology,
            military_units,
            navy,
        );
    }

    let average = nations.majors[&nation]
        .economy
        .interior_civilian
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
            let score = weighted as f32 / ai_city_action_cost(nation, kind, false, market, nations);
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
            let Some(quality) = military_units
                .iter()
                .filter(|unit| unit.nation == nation.nation() && unit.unit_type == original)
                .map(|unit| unit.experience)
                .max()
            else {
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
                / ai_city_action_cost(nation, upgrade, true, market, nations);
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
            nations.majors[&nation]
                .economy
                .interior_civilian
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
    nations: &Nations,
) -> f32 {
    let profile = AI_CITY_ACTION_COSTS[usize::from(kind.retail())];
    let horses = nations.majors[&nation].economy.need_current_by_type[ResourceKind::Horses];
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

fn accumulate_development_lack(
    mission: &MissionData,
    pools: &mut [i32; 9],
    ocean: &Ocean,
    technology: &TechnologyState,
    military_units: &MilitaryUnits,
    navy_state: &Navy,
) {
    if let Some(army) = mission.army() {
        let actual = army_vector(mission, military_units).components();
        let required = army.required_equipage_bits.map(f32::from_bits);
        for index in 0..5 {
            // A supplied class cannot cancel demand from earlier missions.
            pools[index] += (required[index] - actual[index]).max(0.0) as i32;
        }
    }

    let Some(navy) = mission.navy() else {
        return;
    };
    let distances = navy
        .destination()
        .map(|target| zone_hop_distances_from(target, ocean));
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let mut actual: NavyPriorityTable<f32> = NavyPriorityTable::default();
    for &ship_id in navy.ships.keys() {
        let Some(ship) = navy_state.find_ship(ship_id) else {
            continue;
        };
        let distance = distances
            .as_ref()
            .map_or(0, |distances| ship_turn_distance(ship, distances).min(5));
        let weight = MISSION_ORDER_DISTANCE_DECAY[distance as usize];
        accumulate_ship_categories(ship, &mut actual, &baselines, weight);
    }
    let required = NavyPriorityTable::from_array(navy.required_equipage_bits.map(f32::from_bits));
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

fn mission_efficiency(mission: Mission<'_>) -> f32 {
    let sum = |bits: &[u32]| bits.iter().map(|&value| f32::from_bits(value)).sum::<f32>();
    let army = mission
        .data
        .army()
        .map(|army| sum(&army.required_equipage_bits));
    let navy = mission
        .data
        .navy()
        .map(|navy| sum(&navy.required_equipage_bits));
    // Retail sums each arm separately, adding zero for an invasion without a beachhead.
    let cost = match mission.data {
        MissionData::Invade { .. } => {
            army.expect("invasion has an army") + navy.unwrap_or_default()
        }
        _ => army.or(navy).expect("mission has an army or a navy"),
    };
    f32::from_bits(mission.importance_bits) / cost
}

fn army_target(data: &MissionData) -> Option<ProvinceId> {
    match data {
        MissionData::AttackProvince(attack) | MissionData::Invade { attack, .. } => {
            attack.present_province
        }
        MissionData::DefendProvince { province, .. } => Some(*province),
        _ => None,
    }
}

fn army_vector(mission: &MissionData, military_units: &MilitaryUnits) -> ActionClassScores {
    let mut scores = ActionClassScores::default();
    let Some(army) = mission.army() else {
        return scores;
    };
    let target = army_target(mission);
    for id in army.units.iter().rev() {
        let unit = &military_units.unit(*id);
        let scale = if unit.stationed_province == target {
            1.0
        } else {
            0.8
        };
        accumulate_unit_priority(*unit, &mut scores, scale, PROVINCE_UNIT_ORDER_WEIGHT);
    }
    scores
}

fn army_satisfaction(mission: Mission<'_>, military_units: &MilitaryUnits) -> f32 {
    let Some(army) = mission.data.army() else {
        return 0.0;
    };
    let actual = army_vector(mission.data, military_units).components();
    let required = army.required_equipage_bits.map(f32::from_bits);
    let mut numerator = 0.0_f64;
    let mut denominator = 0.0_f64;
    for index in 0..5 {
        let target = required[index];
        let mut value = actual[index];
        if target < value {
            value = (value - target) * 0.25 + target;
        }
        denominator += f64::from(target);
        numerator += (f64::from(value) * f64::from(target)).sqrt();
    }
    (numerator / denominator) as f32
}

fn army_remaining_priority(mission: Mission<'_>, military_units: &MilitaryUnits) -> f32 {
    let remaining = 1.0 - army_satisfaction(mission, military_units);
    let importance = f32::from_bits(mission.importance_bits);
    if remaining >= 0.0 {
        remaining * importance
    } else {
        remaining / importance
    }
}

fn army_lack_profile(mission: Mission<'_>, military_units: &MilitaryUnits) -> [f32; 5] {
    let army = mission.data.army().expect("army mission has army state");
    let actual = army_vector(mission.data, military_units).components();
    let required = army.required_equipage_bits.map(f32::from_bits);
    let mut lack = [0.0; 5];
    let mut total = 0.0;
    for index in 0..5 {
        lack[index] = (required[index] - actual[index]).max(0.0).trunc();
        total += lack[index];
    }
    if total == 0.0 {
        total = 1.0;
    }
    lack.map(|value| value / total)
}

fn army_unit_fitness(
    unit: MilitaryUnit<'_>,
    target: Option<ProvinceId>,
    reference: [f32; 5],
) -> f64 {
    let mut scores = ActionClassScores::default();
    accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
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
    let distance_penalty: f32 = if unit.stationed_province == target {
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
    metrics: Option<&NationOrderPriorityMetrics>,
) -> f32 {
    let Some(metrics) = metrics else {
        return 1.0;
    };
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
    use crate::military::insert_ship;
    use crate::territory::set_country_status;
    use crate::test_support::{defend_mission, game_state};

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
        state.provinces[province] = ProvinceRecord {
            owner: Some(owner),
            former_owner: Some(owner),
            last_turn_tick: 0,
            ..Default::default()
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
        state.provinces[ProvinceId::new(0)].linked_tiles = vec![TileId::new(1)];

        let eligible = MajorNationId::new(0);
        let ineligible = MajorNationId::new(1);
        state.nations.majors[&eligible]
            .economy
            .purchased_items_by_resource[ResourceKind::Food] = 5;
        state.nations.majors[&eligible].city.stockpile[ResourceKind::Food] = 1;
        state.nations.majors[&ineligible]
            .economy
            .purchased_items_by_resource[ResourceKind::Food] = 7;
        state.nations.majors[&ineligible].city.stockpile[ResourceKind::Food] = 2;
        set_country_status(
            ineligible.nation(),
            CountryStatus::ProtectorateOf(NationId::new(0)),
            &mut state.nations,
        );

        let mut expected = state.clone();
        expected.access(
            |mut map: ResMut<MapMgr>,
             mut provinces: ProvincesMut,
             market: Res<TradeMarketState>,
             technology: Res<TechnologyState>,
             nations: Res<Nations>| {
                recompute_tile_strategic_score_heatmap(
                    &mut map,
                    &mut provinces,
                    &market,
                    &technology,
                    &nations,
                )
            },
        );
        for province in ProvinceId::all() {
            state.provinces[province].city_score = 1;
        }
        state.map.city_score_total = 1;

        state.run(do_military_cleanup);

        assert_eq!(
            state.navy[ShipId::new(0)].selection,
            ShipSelection::Available
        );
        assert_eq!(
            state.navy[ShipId::new(1)].selection,
            ShipSelection::Reserved
        );
        assert_eq!(
            state.map.city_score_total, expected.map.city_score_total,
            "cleanup must rebuild the heatmap, not keep a corrupted total"
        );
        assert_ne!(state.map.city_score_total, 1);
        for province in ProvinceId::all() {
            assert_eq!(
                state.provinces[province].city_score,
                expected.provinces[province].city_score
            );
        }
        assert_eq!(
            state.nations.majors[&eligible].city.stockpile[ResourceKind::Food],
            6
        );
        assert_eq!(
            state.nations.majors[&eligible]
                .economy
                .purchased_items_by_resource[ResourceKind::Food],
            0
        );
        assert_eq!(
            state.nations.majors[&ineligible].city.stockpile[ResourceKind::Food],
            2,
            "protectorates skip purchase commit"
        );
        assert_eq!(
            state.nations.majors[&ineligible]
                .economy
                .purchased_items_by_resource[ResourceKind::Food],
            7
        );
    }

    #[test]
    fn friendly_peers_are_scaled_before_comparing_with_the_strongest_rival() {
        use DefenseMinisterPersonality as Minister;
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.diplomacy.standings[nation.nation()][NationId::new(1)] = 99;
        state.diplomacy.standings[nation.nation()][NationId::new(2)] = 100;
        let mut metrics = NationOrderPriorityMetrics::default();
        metrics.weighted_military[1] = 60.0;
        metrics.weighted_military[2] = 100.0;
        metrics.queue_divergence[2] = 100.0;
        for (defense_minister, military, mission) in [
            (Minister::Napoleon, 60.0, 100.0),
            (Minister::Bismarck, 90.0, 60.0),
            (Minister::Pirate, 60.0, 100.0),
            (Minister::Defender, 75.0, 75.0),
            (Minister::Bully, 70.0, 80.0),
        ] {
            state.nations.major_mut(nation).auto = Some(AutoGreatPowerState {
                defense_minister,
                ..Default::default()
            });
            state.read(
                |map: Res<MapMgr>,
                 provinces: Provinces,
                 ocean: Res<Ocean>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 navy: Navy,
                 missions: Missions| {
                    write_ai_pressure_scores(
                        nation,
                        &mut metrics,
                        &map,
                        &provinces,
                        &ocean,
                        &diplomacy,
                        &nations,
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
        let state = game_state();
        let mut mission = defend_mission(NationId::new(0), ProvinceId::new(3));
        mission.data.army_mut().unwrap().required_equipage_bits =
            [0.0, 3.75, 0.0, 2.0, 0.0].map(f32::to_bits);
        let mut pools = [5, 6, 7, 8, 9, 0, 0, 0, 0];
        state.read(
            |ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             military_units: MilitaryUnits,
             navy: Navy| {
                accumulate_development_lack(
                    &mission.data,
                    &mut pools,
                    &ocean,
                    &technology,
                    &military_units,
                    &navy,
                )
            },
        );
        assert_eq!(pools, [5, 9, 7, 10, 9, 0, 0, 0, 0]);
    }

    fn station_unit(
        state: &mut GameSnapshot,
        nation: MajorNationId,
        province: ProvinceId,
        kind: MilitaryUnitKind,
    ) -> MilitaryUnitId {
        let id = state.unit_ids.next_military();
        let unit = MilitaryUnitRecord::raised(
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

        state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy,
             mut missions: MissionsMut| {
                assign_unassigned_units_to_army_missions(
                    nation.nation(),
                    &NationOrderPriorityMetrics::default(),
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                    &mut missions,
                )
            },
        );

        // Both score -0.45646043999. The first score stored as f32 is slightly lower.
        let army = state.missions[&mission].data.army().unwrap();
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

        state.run(do_military_cleanup);

        let MissionData::DefendProvince { army, .. } = &state.missions[&mission].data else {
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

        state.run(do_military_cleanup);

        assert!(state.missions.is_empty());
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

        state.run(do_military_cleanup);

        assert_eq!(state.navy.task_forces().len(), 1);
        assert_eq!(
            state.navy[TaskForceId::new(0)].order,
            TaskForceOrder::Patrol
        );
        assert_eq!(
            state.navy.task_force_of_ship(ShipId::new(0)),
            Some(TaskForceId::new(0))
        );
        assert_eq!(state.navy.task_force_of_ship(ShipId::new(1)), None);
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
        let id = state.run(|world| insert_ship(damaged, world));
        let mut mission = control_sea_mission(NationId::new(0));
        mission.data.navy_mut().unwrap().ships.insert(id, true);
        let mut pools = [0; 9];
        state.read(
            |ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             military_units: MilitaryUnits,
             navy: Navy| {
                accumulate_development_lack(
                    &mission.data,
                    &mut pools,
                    &ocean,
                    &technology,
                    &military_units,
                    &navy,
                )
            },
        );
        assert_eq!(pools, [0, 0, 0, 0, 0, 0, 0, 0, -125]);
        let metrics = state.read(
            |map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy,
             missions: Missions| {
                recompute_nation_order_priority_metrics(
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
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
            state.run(|world| insert_ship(ship(0, ShipSelection::Available), world)),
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
        let efficiency = state.read(|missions: Missions| mission_efficiency(missions.mission(id)));
        assert_eq!(efficiency, 1.0);

        state.access(|military_units: MilitaryUnits, mut missions: MissionsMut| {
            release_reassignable_mission_constituents(
                nation.nation(),
                &military_units,
                &mut missions,
            )
        });
        let data = &state.missions[&id].data;
        assert!(data.navy().unwrap().ships.is_empty());
        assert!(data.army().unwrap().units.iter().copied().eq([militia]));
        assert_eq!(
            state.read(|military_units: MilitaryUnits, missions: Missions| {
                unassigned_army_units(nation.nation(), &military_units, &missions)
            }),
            [mobile]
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

        state.access(|navy: Navy, mut missions: MissionsMut| {
            assign_unassigned_ships_to_navy_missions(nation, &navy, &mut missions)
        });

        let ships = |id: MissionId| &state.missions[&id].data.navy().unwrap().ships;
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

        state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy,
             mut missions: MissionsMut| {
                reassess_missions_with_metrics(
                    nation.nation(),
                    None,
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                    &mut missions,
                )
            },
        );

        assert_eq!(
            state.missions[&mission].state, 0,
            "capitol province uses state 0"
        );
        assert_eq!(
            state.missions[&mission].importance_bits,
            (2500.0_f32 / 5000.0).to_bits()
        );
        let MissionData::DefendProvince { army, .. } = &state.missions[&mission].data else {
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

        state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy,
             mut missions: MissionsMut| {
                reassess_missions_with_metrics(
                    nation.nation(),
                    None,
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                    &mut missions,
                )
            },
        );

        let MissionData::AttackProvince(attack) = &state.missions[&mission].data else {
            panic!("expected an attack-province mission");
        };
        let scale = 1.9_f32;
        assert_eq!(
            attack.army.required_equipage_bits,
            [27.0, 36.0, 0.0, 17.0, 20.0].map(|weight| (weight * scale * 0.01).to_bits())
        );
        assert_eq!(
            state.missions[&mission].importance_bits,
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

        state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Provinces,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<Nations>,
             military_units: MilitaryUnits,
             navy: Navy,
             mut missions: MissionsMut| {
                reassess_missions_with_metrics(
                    nation.nation(),
                    None,
                    &turn,
                    &map,
                    &provinces,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &military_units,
                    &navy,
                    &mut missions,
                )
            },
        );

        let MissionData::ControlSeaZone(navy) = &state.missions[&mission].data else {
            panic!("expected a control-sea mission");
        };
        assert_eq!(
            navy.required_equipage_bits,
            [40.0_f32, 40.0, 20.0, 0.0].map(|weight| weight.to_bits())
        );
        assert_eq!(navy.state, NavyMissionSelection::AssembleAtPort);
        assert_eq!(state.missions[&mission].state, 2);
    }
}
