//! Military cleanup phase (`TSimMgr` turn-state 0x15).

use crate::advisory_missions::zone_nation_key_mask;
use crate::combat_moves::normalized_province_owner;
use crate::diplomacy_phase::council::rebuild_council_ballot;
use crate::diplomacy_phase::status_of;
use crate::military::{
    NAVY_ARMS_BY_SHIP_TYPE, PROVINCE_UNIT_ORDER_WEIGHT, accumulate_unit_priority, capitol_province,
    cross_nation_support_score, province_mission_importance, stationed_unit_scores,
};
use crate::military_phase::{
    eligible_great_power, militia_kind, recompute_tile_strategic_score_heatmap,
};
use crate::missions::{ActingPower, for_ai_powers};
use crate::navy_orders::assessment::{advance_navy_selection_state, review_navy_missions};
use crate::navy_orders::execution::clear_all_transient_navy_orders;
use crate::navy_orders::{
    NavyPriorityComponent, NavyPriorityTable, accumulate_ship_categories, navy_category_baselines,
    ship_turn_distance, zone_hop_distances_from,
};
use crate::technology::upgrade_type;
use crate::territory::do_nation_territories_share_region_class;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::query::QueryData;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;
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
#[derive(Clone, Debug, Default, PartialEq, Resource)]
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

/// Retail delivers purchases after military planning and before the council ballot.
pub(crate) fn military_cleanup_phase() -> ScheduleConfigs<ScheduleSystem> {
    (
        clear_all_transient_navy_orders,
        recompute_tile_strategic_score_heatmap,
        measure_forces,
        write_ai_pressure_scores,
        for_ai_powers(
            (
                adopt_militia,
                review_missions(),
                prune_invalid_missions,
                rank_missions,
                release_reinforcements,
                assign_ships,
                reinforce_armies,
                plan_ai_military_development,
            )
                .chain(),
        ),
        deliver_purchases,
        (|turn: Res<TurnState>| turn.council_this_turn()).pipe(rebuild_council_ballot),
    )
        .chain()
}

#[cfg(any(test, feature = "oracle"))]
pub fn do_military_cleanup(world: &mut World) {
    Schedule::default()
        .set_executor(bevy_ecs::schedule::SingleThreadedExecutor::new())
        .add_systems(military_cleanup_phase())
        .run(world);
}

fn deliver_purchases(mut powers: Query<(&CountryStatus, &mut TradeLedger, &mut Stockpile)>) {
    for (status, mut ledger, mut stock) in &mut powers {
        if eligible_great_power(status) {
            ledger.settle_purchased_items(&mut stock);
        }
    }
}

/// Mobile troops count first. Adding the militia afterwards preserves the
/// rounding of both scores while sorting the unit population only once.
pub(crate) fn measure_forces(
    technology: Res<TechnologyState>,
    units: FightingUnits,
    ships: FightingShips,
    powers: Query<(&NationId, &CountryStatus), With<MilitaryBudget>>,
    mut metrics: ResMut<NationOrderPriorityMetrics>,
) {
    *metrics = NationOrderPriorityMetrics::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let mut fleets = NationTable::<NavyPriorityTable<f32>>::default();
    let mut sea_arms = NationTable::<i32>::default();
    for ship in &ships {
        let nation = ship.0.0;
        accumulate_ship_categories(ship, &mut fleets[nation], &baselines, 1.0);
        sea_arms[nation] += NAVY_ARMS_BY_SHIP_TYPE[*ship.2];
    }
    let mut armies = NationTable::<ActionClassScores>::default();
    let mut land_arms = NationTable::<i32>::default();
    let mut militia = Vec::new();
    for (_, &Owner(nation), &kind, &strength, &experience, _) in units.iter().sort::<&Seniority>() {
        land_arms[nation] += kind.arms_required();
        let unit = (kind, strength, experience);
        if kind.is_militia_category() {
            militia.push((nation, unit));
        } else {
            accumulate_unit_priority(unit, &mut armies[nation], 1.0, UNIT_PRIORITY_WEIGHT);
        }
    }
    let mobile = armies.clone();
    for (nation, unit) in militia {
        accumulate_unit_priority(unit, &mut armies[nation], 1.0, UNIT_PRIORITY_WEIGHT);
    }
    for (&nation, status) in &powers {
        if !eligible_great_power(status) {
            continue;
        }
        let slot = usize::from(nation.get());
        metrics.queue_divergence[slot] = queue_divergence(fleets[nation]);
        metrics.mobile_score[slot] = mobile[nation].similarity(TACTICAL_COMPOSITION.fort_siege);
        metrics.mobile_divergence[slot] = mobile[nation].similarity(TACTICAL_COMPOSITION.baseline);
        metrics.combined_divergence[slot] =
            armies[nation].similarity(TACTICAL_COMPOSITION.baseline);
        metrics.weighted_military[slot] = weighted_mobile_score(
            metrics.mobile_score[slot],
            land_arms[nation],
            sea_arms[nation],
        );
    }
}

pub(crate) fn write_ai_pressure_scores(
    mut metrics: ResMut<NationOrderPriorityMetrics>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    ocean: Res<Ocean>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    holdings: Query<&Holdings>,
    homes: Query<&HomeTile>,
    powers: Query<(&NationId, &CountryStatus, &AutoGreatPowerState)>,
    navy: FightingShips,
    missions: Query<(&Owner, &MissionObjective)>,
) {
    let mut scattered = NationTable::<usize>::default();
    for (owner, objective) in &missions {
        if *objective == MissionObjective::ScatteredShips {
            scattered[owner.0] += 1;
        }
    }
    for (&id, status, ai) in &powers {
        if !eligible_great_power(status) {
            continue;
        }
        let nation = MajorNationId::from_nation(id).unwrap();
        let slot = usize::from(nation.get());
        let colonies = MinorNationId::all()
            .map(|minor| minor.nation())
            .filter(|&minor| {
                nations
                    .get(minor, &statuses)
                    .is_some_and(|status| status.is_colony_of(id))
            });
        let mut total_regions = 0;
        let mut compatible_regions = 0;
        for country in std::iter::once(id).chain(colonies) {
            for &province in &nations.read(country, &holdings).0 {
                total_regions += 1;
                if province_is_mission_compatible(
                    province, &map, &provinces, &owners, &ocean, &nations, &homes, &navy,
                ) {
                    compatible_regions += 1;
                }
            }
        }
        let active_missions = scattered[id];
        let own_unit_divergence =
            metrics.combined_divergence[slot] - metrics.mobile_divergence[slot];
        // Retail divides even when the nation owns no regions.
        let unit_divergence = own_unit_divergence / total_regions as f32;
        metrics.unit_divergence[slot] = unit_divergence;

        let (military_factor, mission_factor) = ai.defense_minister.escalation_multipliers();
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
                &map,
                &nations,
                &statuses,
                &holdings,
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
}

/// An invasion reviews its beachhead first. The army determines the shared
/// stage and importance, even when the invasion has no beachhead.
pub(crate) fn review_missions() -> ScheduleConfigs<ScheduleSystem> {
    (
        review_navy_missions::<false>,
        assess_army_objectives,
        assess_province_defenses,
    )
        .chain()
}

fn assess_army_objectives(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    scores: Query<&CityScore>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    homes: Query<&HomeTile>,
    units: FightingUnits,
    mut missions: Query<(
        &MissionObjective,
        &mut MissionStage,
        &mut Importance,
        &mut ArmyAssignment,
    )>,
) {
    let nation = power.id.nation();
    let capitol = capitol_province(nation, &map, &nations, &homes);
    let mut armies = missions.iter_many_mut(&roster.queues[nation]).matched();
    while let Some((&objective, mut stage, mut importance, mut army)) = armies.fetch_next() {
        let (target, priority) = match objective {
            MissionObjective::DefendProvince(province) => {
                (province, if capitol == Some(province) { 0 } else { 2 })
            }
            MissionObjective::AttackProvince(attack) | MissionObjective::Invade(attack) => {
                army.required = attack_required_equipage(
                    attack.target_province,
                    &turn,
                    &provinces,
                    &forts,
                    &units,
                );
                (attack.target_province, 2)
            }
            _ => unreachable!("only defenses, attacks and invasions have armies"),
        };
        stage.set_if_neq(MissionStage(priority));
        importance.set_if_neq(Importance(province_mission_importance(
            target, nation, &map, &provinces, &owners, &scores, &nations, &statuses,
        )));
    }
}

fn assess_province_defenses(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    metrics: Res<NationOrderPriorityMetrics>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    units: FightingUnits,
    navy: FightingShips,
    landings: Landings,
    mut missions: Query<(&MissionObjective, &mut ArmyAssignment)>,
) {
    let nation = power.id.nation();
    let slot = usize::from(power.id.get());
    let mut pressure = metrics.unit_divergence[slot];
    if pressure <= 0.0 {
        pressure = 1.0;
    }
    let frontier = metrics.expansion_pressure[slot] + pressure;
    let fighting = NationId::all().any(|other| at_war(nation, other, &diplomacy));
    let costs = militia_kind(nation, &technology)
        .class_weights()
        .components();
    let sum: i32 = costs.iter().map(|&cost| i32::from(cost)).sum();
    // VC5 keeps both operations in x87 precision until the store.
    let militia = if sum == 0 {
        [0.0; 5]
    } else {
        costs.map(|cost| (f64::from(cost) * f64::from(pressure) / f64::from(sum)) as f32)
    };
    let mut armies = missions.iter_many_mut(&roster.queues[nation]).matched();
    while let Some((&objective, mut army)) = armies.fetch_next() {
        let MissionObjective::DefendProvince(province) = objective else {
            continue;
        };
        if !province_is_mission_compatible(
            province, &map, &provinces, &owners, &ocean, &nations, &homes, &navy,
        ) {
            army.required = militia;
            continue;
        }
        let mut scale = frontier;
        if fighting {
            let cross = cross_nation_support_score(
                province, &map, &provinces, &owners, &forts, &diplomacy, &units, &landings,
            ) * 0.8;
            if scale < cross {
                scale = cross;
            }
        }
        let profile = if provinces.read(province, &forts).0 == FortLevel::None {
            TACTICAL_COMPOSITION.baseline
        } else {
            TACTICAL_COMPOSITION.fort_garrison
        };
        army.required = profile
            .components()
            .map(|weight| (f64::from(weight) * f64::from(scale) * 0.01) as f32);
    }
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
        kind.zone().secondary_neighbors.contains(&province)
            && zone_nation_key_mask(zone, navy) & exclude != 0
    })
}

/// The first defense in queue order takes the unassigned local militia.
fn adopt_militia(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    provinces: Res<ProvinceEntities>,
    units: Query<(Entity, &Owner, &Seniority, &MilitaryUnitKind, &StationedIn)>,
    mut missions: Query<(Entity, &MissionObjective, &mut ArmyAssignment)>,
) {
    let nation = power.id.nation();
    let mut defenses = HashMap::new();
    for (mission, objective, _) in missions.iter_many(&roster.queues[nation]).matched() {
        if let &MissionObjective::DefendProvince(province) = objective {
            defenses.entry(provinces[province]).or_insert(mission);
        }
    }
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., army)| army.units.iter().copied())
        .collect();
    let mut recruits = Vec::new();
    for (unit, owner, seniority, kind, station) in &units {
        if owner.0 == nation
            && kind.is_militia_category()
            && !assigned.contains(&unit)
            && let Some(&defense) = defenses.get(&station.0)
        {
            recruits.push((seniority, unit, defense));
        }
    }
    recruits.sort_by_key(|&(seniority, ..)| seniority);
    for (_, unit, defense) in recruits {
        missions.get_mut(defense).unwrap().2.units.insert(unit);
    }
}

fn prune_invalid_missions(
    power: Res<ActingPower>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    roster: Res<MissionRoster>,
    missions: Query<(Entity, &MissionObjective, Option<&NavyAssignment>)>,
    mut commands: Commands,
) {
    let nation = power.id.nation();
    let borders_empire = |zone: OceanZoneId| {
        ocean.zones[usize::from(zone.get())]
            .zone()
            .secondary_neighbors
            .iter()
            .any(|&province| {
                provinces.read(province, &owners).0.is_some_and(|owner| {
                    owner == nation || status_of(owner, &nations, &statuses).is_colony_of(nation)
                })
            })
    };
    for (mission, &objective, navy) in missions.iter_many(&roster.queues[nation]).matched() {
        let has_port = navy.is_some_and(|navy| navy.resolved_port_zone.is_some());
        let valid = match objective {
            MissionObjective::DefendProvince(province) => {
                normalized_province_owner(province, &provinces, &owners, &nations, &statuses)
                    == Some(nation)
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
        if !valid {
            commands.entity(mission).despawn();
        }
    }
}

/// Queue ranking and reinforcement selection use the same priority inputs.
#[derive(QueryData)]
struct MissionPriority {
    stage: &'static MissionStage,
    marker: &'static MissionMarker,
    objective: &'static MissionObjective,
    importance: &'static Importance,
}

/// Sort one power's queue in place. Retail's quicksort consumes CRT draws,
/// including for ties, before the held flags change.
fn rank_missions(
    power: Res<ActingPower>,
    mut rng: ResMut<SimulationRng>,
    mut roster: ResMut<MissionRoster>,
    missions: Query<(
        MissionPriority,
        Option<&ArmyAssignment>,
        Option<&NavyAssignment>,
    )>,
    mut held: Query<&mut Held>,
) {
    let queue = &mut roster.queues[power.id.nation()];
    let rank = |mission| {
        let (priority, army, navy) = missions.get(mission).unwrap();
        (
            priority.stage.0,
            priority.marker.0,
            army.is_some(),
            mission_efficiency(priority.objective, priority.importance, army, navy),
        )
    };
    rng.crt_rand.sort_by(queue, |a, b| {
        let (left, _, _, lhs) = rank(a);
        let (right, _, _, rhs) = rank(b);
        left.cmp(&right)
            .then_with(|| rhs.partial_cmp(&lhs).unwrap_or(std::cmp::Ordering::Equal))
    });

    let mut next_by_class = [None; 4];
    for &mission in queue.iter() {
        let (_, marker, _, efficiency) = rank(mission);
        if marker != 0 && !held.get(mission).unwrap().0 {
            next_by_class[usize::from(marker)] = Some((mission, efficiency));
        }
    }
    let mut available = 3_u8;
    for &mission in queue.iter() {
        let (stage, marker, has_army, efficiency) = rank(mission);
        let next = &mut next_by_class[usize::from(marker)];
        if next.is_some_and(|(id, _)| id == mission) {
            *next = None;
        }
        let mut eligible =
            (marker & available == marker || stage == 0) && (marker & 1 == 0 || has_army);
        if eligible && marker != 0 {
            if next.is_some_and(|(_, score)| efficiency < score * 1.1) {
                eligible = false;
            } else {
                available &= !marker;
            }
        }
        held.get_mut(mission).unwrap().set_if_neq(Held(!eligible));
    }
}

fn release_reinforcements(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    kinds: Query<&MilitaryUnitKind>,
    mut armies: Query<&mut ArmyAssignment>,
    mut navies: Query<&mut NavyAssignment>,
) {
    let queue = &roster.queues[power.id.nation()];
    let mut armies = armies.iter_many_mut(queue).matched();
    while let Some(mut army) = armies.fetch_next() {
        army.units
            .retain(|&unit| kinds.get(unit).is_ok_and(|kind| kind.is_militia_category()));
    }
    let mut navies = navies.iter_many_mut(queue).matched();
    while let Some(mut navy) = navies.fetch_next() {
        navy.ships.clear();
    }
}

fn assign_ships(
    power: Res<ActingPower>,
    fleet: Res<FleetRoster>,
    ships: Query<(Entity, &Owner), With<ShipId>>,
    roster: Res<MissionRoster>,
    mut missions: Query<(Entity, &Held, &mut NavyAssignment)>,
) {
    let nation = power.id.nation();
    let Some((first, ..)) = missions
        .iter_many(&roster.queues[nation])
        .matched()
        .find(|(_, held, _)| !held.0)
    else {
        return;
    };
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., navy)| navy.ships.keys().copied())
        .collect();
    let (_, _, mut navy) = missions.get_mut(first).unwrap();
    for (ship, owner) in ships.iter_many(fleet.ships()).matched() {
        if owner.0 == nation && !assigned.contains(&ship) {
            navy.ships.insert(ship, false);
        }
    }
}

fn reinforce_armies(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    provinces: Res<ProvinceEntities>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    units: FightingUnits,
    enlisted: Query<(Entity, &Seniority, &Owner), With<MilitaryUnitId>>,
    navy: FightingShips,
    mut missions: Query<(
        Entity,
        MissionPriority,
        &Held,
        &mut ArmyAssignment,
        Option<&mut NavyAssignment>,
    )>,
) {
    struct Candidate {
        mission: Entity,
        stage: u8,
        marker: u8,
        target: Option<Entity>,
        priority: f32,
        efficiency: f32,
    }
    let nation = power.id.nation();
    let mut candidates = Vec::new();
    for (mission, rank, held, army, fleet) in missions.iter_many(&roster.queues[nation]).matched() {
        if !held.0 {
            let target = army_target(rank.objective, &provinces);
            candidates.push(Candidate {
                mission,
                target,
                stage: rank.stage.0,
                marker: rank.marker.0,
                priority: army_remaining_priority(army, target, rank.importance.0, &units),
                efficiency: mission_efficiency(rank.objective, rank.importance, Some(army), fleet),
            });
        }
    }
    if candidates.is_empty() {
        return;
    }
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., army, _)| &army.units)
        .collect();
    let mut available: Vec<_> = enlisted
        .iter()
        .filter(|(unit, _, owner)| owner.0 == nation && !assigned.contains(unit))
        .map(|(unit, seniority, _)| (seniority, unit))
        .collect();
    available.sort_by_key(|&(seniority, _)| seniority);
    while !available.is_empty() {
        let mut winner = 0;
        let mut runner_up = None;
        for (index, candidate) in candidates.iter().enumerate() {
            if runner_up.is_none() && candidate.priority > 0.0 && candidate.marker & 1 != 0 {
                runner_up = Some(index);
            }
            let best = &candidates[winner];
            if (candidate.priority > 0.0 && best.stage > candidate.stage)
                || (!(best.priority > 0.0 && best.stage < candidate.stage)
                    && best.priority < candidate.priority)
            {
                winner = index;
            }
        }
        let best = &candidates[winner];
        if let Some(other) = runner_up
            && candidates[other].stage <= best.stage
            && best.marker & 1 == 0
            && best.efficiency < candidates[other].efficiency
        {
            winner = other;
        }
        let chosen = &mut candidates[winner];
        let target = chosen.target;
        let (_, rank, _, mut army, fleet) = missions.get_mut(chosen.mission).unwrap();
        let reference = army_lack_profile(&army, target, &units);
        let mut best_index = 0;
        let mut best_score = 0.0_f32;
        for (index, &(_, unit)) in available.iter().enumerate() {
            let score = army_unit_fitness(unit, target, reference, &units);
            // VC5 compares the returned x87 value with the previous winner
            // stored as a float, rounding only when the winner changes.
            if index == 0 || f64::from(best_score) < score {
                best_index = index;
                best_score = score as f32;
            }
        }
        army.units.insert(available.remove(best_index).1);
        // Joining a mission changes only this army's satisfaction. Province
        // strength and needs stay fixed. A beachhead still advances each time.
        chosen.priority = army_remaining_priority(&army, target, rank.importance.0, &units);
        if let Some(mut fleet) = fleet {
            advance_navy_selection_state(
                nation,
                &mut fleet,
                &map,
                &ocean,
                &technology,
                &diplomacy,
                &navy,
            );
        }
    }
}

pub(crate) fn plan_ai_military_development(
    power: Res<ActingPower>,
    provinces: Res<ProvinceEntities>,
    ocean: Res<Ocean>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    mut powers: Query<(&TransportNeeds, &mut InteriorCivilianState)>,
    units: FightingUnits,
    navy: FightingShips,
    roster: Res<MissionRoster>,
    missions: Query<(
        &Held,
        &MissionObjective,
        Option<&ArmyAssignment>,
        Option<&NavyAssignment>,
    )>,
) {
    let nation = power.id;
    let (needs, mut interior) = powers.get_mut(power.entity).unwrap();
    let mut pools = [0_i32; 9];
    for (held, objective, army, navy_mission) in missions
        .iter_many(&roster.queues[nation.nation()])
        .matched()
    {
        if held.0 {
            continue;
        }
        if let Some(army) = army {
            accumulate_army_lack(army, army_target(objective, &provinces), &mut pools, &units);
        }
        if let Some(assignment) = navy_mission {
            accumulate_navy_lack(assignment, &mut pools, &ocean, &technology, &navy);
        }
    }

    // The most experienced unit of each kind decides what its upgrade is worth.
    let mut qualities = MilitaryUnitTable::<Option<i16>>::default();
    for (_, owner, &kind, _, experience, _) in &units {
        if owner.0 == nation.nation() {
            qualities[kind] = qualities[kind].max(Some(experience.0));
        }
    }

    let average = interior.average_development_order_allocation;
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
            let score = weighted as f32 / ai_city_action_cost(kind, false, &market, needs);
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
            let Some(upgrade) = upgrade_type(nation, original, &technology) else {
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
                / ai_city_action_cost(upgrade, true, &market, needs);
            if score > best_score {
                best_score = score;
                selected = Some(AiDevelopmentSelection::LandUnit(upgrade));
            }
        }

        for class in 0..4 {
            let Some(ship_type) = enabled_industry_type_for_class(class, &technology) else {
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
            let score = weighted / ai_industry_action_cost(ship_type, &market);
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
            interior.pending_development_actions.push(action);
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

fn ai_industry_action_cost(ship_type: ShipType, market: &TradeMarket) -> f32 {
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
    kind: MilitaryUnitKind,
    skip_context: bool,
    market: &TradeMarket,
    needs: &TransportNeeds,
) -> f32 {
    let profile = AI_CITY_ACTION_COSTS[usize::from(kind.retail())];
    let horses = needs.need_current_by_type[ResourceKind::Horses];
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::territory::set_country_status;
    use crate::test_support::navy_record;
    use crate::test_support::{
        add_ship, attack_mission, control_sea_mission, defend_mission, game_state, mission_records,
        province_records,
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
        expected
            .run_system_cached(recompute_tile_strategic_score_heatmap)
            .unwrap();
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
        assert_eq!(world.nation::<Stockpile>(eligible)[ResourceKind::Food], 6);
        assert_eq!(
            world
                .nation::<TradeLedger>(eligible)
                .purchased_items_by_resource[ResourceKind::Food],
            0
        );
        assert_eq!(
            world.nation::<Stockpile>(ineligible)[ResourceKind::Food],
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
        use imperialism_model::DefenseMinisterPersonality as Minister;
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
            world.insert_resource(metrics);
            world.run_system_cached(write_ai_pressure_scores).unwrap();
            metrics = world.resource::<NationOrderPriorityMetrics>().clone();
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
        crate::missions::run_step(nation, world, reinforce_armies);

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
        let mission = crate::test_support::entity(mission_id, world);
        world.despawn(mission);
        assert_eq!(pools, [0, 0, 0, 0, 0, 0, 0, 0, -125]);
        world.run_system_cached(measure_forces).unwrap();
        let metrics = world.resource::<NationOrderPriorityMetrics>();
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
        navy.state = NavyMissionSelection::ExecuteAtTarget;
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
        crate::missions::run_step(nation, world, release_reinforcements);
        let data = &mission_records(world)[&id].data;
        assert!(data.navy().unwrap().ships.is_empty());
        assert!(data.army().unwrap().units.iter().copied().eq([militia]));
        assert_eq!(
            data.navy().unwrap().state,
            NavyMissionSelection::ExecuteAtTarget
        );

        crate::missions::run_step(nation, world, reinforce_armies);
        let data = &mission_records(world)[&id].data;
        assert!(
            data.army()
                .unwrap()
                .units
                .iter()
                .copied()
                .eq([militia, mobile])
        );
        assert_eq!(
            data.navy().unwrap().state,
            NavyMissionSelection::AssembleAtPort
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
        crate::missions::run_step(MajorNationId::new(0), world, assign_ships);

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
        crate::missions::run_step(nation, state, review_missions());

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
        crate::missions::run_step(nation, state, review_missions());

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
        crate::missions::run_step(nation, state, review_missions());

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
