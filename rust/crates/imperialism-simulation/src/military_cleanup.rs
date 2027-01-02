//! Military cleanup phase (`TSimMgr` turn-state 0x15).

use crate::diplomacy_phase::council::rebuild_council_ballot;
use crate::military::{
    DefendedProvinces, NAVY_ARMS_BY_SHIP_TYPE, PROVINCE_UNIT_ORDER_WEIGHT,
    accumulate_unit_priority, cross_nation_support_score, garrisons,
};
use crate::military_phase::{
    eligible_great_power, militia_kind, recompute_tile_strategic_score_heatmap,
};
use crate::missions::AiPowers;
use crate::navy_orders::assessment::{advance_beachheads, review_expeditions, review_home_fleets};
use crate::navy_orders::execution::clear_all_transient_navy_orders;
use crate::navy_orders::{
    NavyPriorityComponent, NavyPriorityTable, accumulate_ship_categories, navy_category_baselines,
    ship_turn_distance, zone_hop_distances_from,
};
use crate::technology::upgrade_type;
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
        clear_all_transient_navy_orders(),
        recompute_tile_strategic_score_heatmap,
        measure_forces,
        map_frontiers,
        write_ai_pressure_scores,
        adopt_militia,
        review_home_fleets,
        review_expeditions,
        // The invasion's army sets its final stage and importance after its beachhead.
        assess_army_objectives,
        assess_province_defenses,
        prune_invalid_missions,
        rank_missions,
        release_reinforcements,
        assign_ships,
        reinforce_armies.pipe(advance_beachheads),
        military_needs.pipe(plan_ai_military_development),
        deliver_purchases,
        council_ratings
            .pipe(rebuild_council_ballot)
            .run_if(|turn: Res<TurnState>| turn.council_this_turn().is_some()),
    )
        .chain()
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

/// Territory and coastal exposure are fixed from the pressure calculation
/// through mission retirement. Count colonies towards their sovereign.
#[derive(Resource, Default)]
pub struct Frontiers {
    capital: NationTable<Option<ProvinceId>>,
    sovereign: ProvinceTable<Option<NationId>>,
    exposed: ProvinceTable<bool>,
    regions: NationTable<u32>,
    total: NationTable<usize>,
    defended: NationTable<usize>,
}

impl Frontiers {
    pub fn share_region_class(&self, a: NationId, b: NationId) -> bool {
        self.regions[a] & self.regions[b] != 0
    }
}

pub fn map_frontiers(
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    countries: Query<(&NationId, &CountryStatus, &HomeTile, &Holdings)>,
    provinces: Query<(&ProvinceId, &ProvinceOwner)>,
    ships: Query<(&Owner, &SeaZone), With<ShipType>>,
    mut fronts: ResMut<Frontiers>,
) {
    *fronts = Frontiers::default();
    let mut sovereign = NationTable::from_fn(|nation| nation);
    for (&nation, status, home, _) in &countries {
        fronts.capital[nation] = home.0.and_then(|tile| map[tile].province);
        if let CountryStatus::ColonyOf(master) = status {
            sovereign[nation] = *master;
        }
    }
    let mut coast = ProvinceTable::<u16>::default();
    for (&Owner(owner), &SeaZone(zone)) in &ships {
        if let Some(zone) = ocean.zones.get(usize::from(zone.get())) {
            for &province in &zone.zone().secondary_neighbors {
                coast[province] |= 1 << owner.get();
            }
        }
    }
    let mut owners = ProvinceTable::default();
    for (&id, &ProvinceOwner(owner)) in &provinces {
        owners[id] = owner;
        fronts.sovereign[id] = owner.map(|nation| sovereign[nation]);
    }
    for province in ProvinceId::all() {
        let land = &map.provinces[province];
        let owner = owners[province];
        let own_flag = owner
            .and_then(MajorNationId::from_nation)
            .map_or(0, |id| 1 << id.get());
        fronts.exposed[province] = owner.is_some_and(|id| fronts.capital[id] == Some(province))
            || coast[province] & !own_flag & 0x7f != 0
            || land.adjacency.iter().any(|&neighbor| {
                let other = owners[neighbor];
                other != owner && other.is_none_or(|id| MajorNationId::from_nation(id).is_some())
            });
    }
    for (&id, _, _, holdings) in &countries {
        let nation = sovereign[id];
        for &province in &holdings.0 {
            fronts.total[nation] += 1;
            fronts.defended[nation] += usize::from(fronts.exposed[province]);
            if let Some(region) = map.provinces[province].region_class {
                fronts.regions[id] |= 1 << region;
                fronts.regions[nation] |= 1 << region;
            }
        }
    }
}

pub(crate) fn write_ai_pressure_scores(
    mut metrics: ResMut<NationOrderPriorityMetrics>,
    fronts: Res<Frontiers>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    powers: Query<(&NationId, &CountryStatus, &AutoGreatPowerState)>,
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
        let total_regions = fronts.total[id];
        let compatible_regions = fronts.defended[id];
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
            let mut military_score = if fronts.share_region_class(id, peer.nation()) {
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

fn assess_army_objectives(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    fronts: Res<Frontiers>,
    cities: Query<(&CityScore, &Fortification)>,
    units: FightingUnits,
    mut missions: Query<(
        &MissionObjective,
        &mut MissionStage,
        &mut Importance,
        &mut ArmyAssignment,
    )>,
) {
    let mut garrisons = HashMap::new();
    for (_, _, &kind, &strength, &experience, station) in units.iter().sort::<&Seniority>() {
        if let Some(station) = station {
            accumulate_unit_priority(
                (kind, strength, experience),
                garrisons.entry(station.0).or_default(),
                1.0,
                PROVINCE_UNIT_ORDER_WEIGHT,
            );
        }
    }
    for (_, power) in powers.iter() {
        let nation = power.nation();
        let capitol = fronts.capital[nation];
        let mut armies = missions.iter_many_mut(&roster.queues[nation]).matched();
        while let Some((&objective, mut stage, mut importance, mut army)) = armies.fetch_next() {
            let (target, priority) = match objective {
                MissionObjective::DefendProvince(province) => {
                    (province, if capitol == Some(province) { 0 } else { 2 })
                }
                MissionObjective::AttackProvince(attack) | MissionObjective::Invade(attack) => {
                    let target = provinces[attack.target_province];
                    let (_, fort) = cities.get(target).unwrap();
                    army.required = attack_required_equipage(
                        &turn,
                        fort.0,
                        garrisons.get(&target).copied().unwrap_or_default(),
                    );
                    (attack.target_province, 2)
                }
                _ => unreachable!("only defenses, attacks and invasions have armies"),
            };
            stage.set_if_neq(MissionStage(priority));
            let adjacent = &map.provinces[target].adjacency;
            let friendly = adjacent
                .iter()
                .filter(|&&id| fronts.sovereign[id] == Some(nation))
                .count();
            let (city, _) = cities.get(provinces[target]).unwrap();
            let value = f64::from(city.0) * (1.0 + friendly as f64 / adjacent.len().max(1) as f64);
            importance.set_if_neq(Importance(
                value as f32 / crate::advisory_missions::MISSION_SCORE_DIVISOR,
            ));
        }
    }
}

fn assess_province_defenses(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    metrics: Res<NationOrderPriorityMetrics>,
    map: Res<MapMgr>,
    provinces: DefendedProvinces,
    fronts: Res<Frontiers>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    units: FightingUnits,
    landings: Landings,
    mut missions: Query<(&MissionObjective, &mut ArmyAssignment)>,
) {
    let garrisons = garrisons(provinces.iter(), units.iter().sort::<&Seniority>());
    for (_, power) in powers.iter() {
        let nation = power.nation();
        let slot = usize::from(power.get());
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
            if !fronts.exposed[province] {
                army.required = militia;
                continue;
            }
            let mut scale = frontier;
            if fighting {
                let cross = cross_nation_support_score(
                    province,
                    &map,
                    &garrisons,
                    &diplomacy,
                    landings.capacities(province),
                ) * 0.8;
                if scale < cross {
                    scale = cross;
                }
            }
            let profile = if garrisons[province].fort == FortLevel::None {
                TACTICAL_COMPOSITION.baseline
            } else {
                TACTICAL_COMPOSITION.fort_garrison
            };
            army.required = profile
                .components()
                .map(|weight| (f64::from(weight) * f64::from(scale) * 0.01) as f32);
        }
    }
}

fn attack_required_equipage(
    turn: &TurnState,
    fort_level: FortLevel,
    scores: ActionClassScores,
) -> [f32; 5] {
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

/// The first defense in queue order takes the unassigned local militia.
fn adopt_militia(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    provinces: Res<ProvinceEntities>,
    units: Query<(Entity, &Owner, &Seniority, &MilitaryUnitKind, &StationedIn)>,
    mut missions: Query<(Entity, &MissionObjective, &mut ArmyAssignment)>,
) {
    let mut defenses = HashMap::new();
    for (_, power) in powers.iter() {
        let nation = power.nation();
        for (mission, objective, _) in missions.iter_many(&roster.queues[nation]).matched() {
            if let &MissionObjective::DefendProvince(province) = objective {
                defenses
                    .entry((nation, provinces[province]))
                    .or_insert(mission);
            }
        }
    }
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., army)| army.units.iter().copied())
        .collect();
    let mut recruits = Vec::new();
    for (unit, owner, seniority, kind, station) in &units {
        if kind.is_militia_category()
            && !assigned.contains(&unit)
            && let Some(&defense) = defenses.get(&(owner.0, station.0))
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
    powers: AiPowers,
    fronts: Res<Frontiers>,
    ocean: Res<Ocean>,
    roster: Res<MissionRoster>,
    missions: Query<(Entity, &MissionObjective, Option<&NavyAssignment>)>,
    mut commands: Commands,
) {
    for (_, power) in powers.iter() {
        let nation = power.nation();
        let borders_empire = |zone: OceanZoneId| {
            ocean.zones[usize::from(zone.get())]
                .zone()
                .secondary_neighbors
                .iter()
                .any(|&province| fronts.sovereign[province] == Some(nation))
        };
        for (mission, &objective, navy) in missions.iter_many(&roster.queues[nation]).matched() {
            let has_port = navy.is_some_and(|navy| navy.resolved_port_zone.is_some());
            let valid = match objective {
                MissionObjective::DefendProvince(province) => {
                    fronts.sovereign[province] == Some(nation)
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
    powers: AiPowers,
    mut rng: ResMut<SimulationRng>,
    mut roster: ResMut<MissionRoster>,
    missions: Query<(
        MissionPriority,
        Option<&ArmyAssignment>,
        Option<&NavyAssignment>,
    )>,
    mut held: Query<&mut Held>,
) {
    for (_, power) in powers.iter() {
        let queue = &mut roster.queues[power.nation()];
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
}

fn release_reinforcements(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    kinds: Query<&MilitaryUnitKind>,
    mut armies: Query<&mut ArmyAssignment>,
    mut navies: Query<&mut NavyAssignment>,
) {
    for (_, power) in powers.iter() {
        let queue = &roster.queues[power.nation()];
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
}

fn assign_ships(
    powers: AiPowers,
    fleet: Res<FleetRoster>,
    ships: Query<(Entity, &Owner), With<ShipId>>,
    roster: Res<MissionRoster>,
    mut missions: Query<(Entity, &Held, &mut NavyAssignment)>,
) {
    let mut recipients = NationTable::<Option<Entity>>::default();
    for (_, power) in powers.iter() {
        let nation = power.nation();
        recipients[nation] = missions
            .iter_many(&roster.queues[nation])
            .matched()
            .find_map(|(mission, held, _)| (!held.0).then_some(mission));
    }
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., navy)| navy.ships.keys().copied())
        .collect();
    for (ship, owner) in ships.iter_many(fleet.ships()).matched() {
        if let Some(first) = recipients[owner.0]
            && !assigned.contains(&ship)
        {
            missions.get_mut(first).unwrap().2.ships.insert(ship, false);
        }
    }
}

fn reinforce_armies(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    provinces: Res<ProvinceEntities>,
    units: Query<(Entity, FightingUnit<'static>), With<MilitaryUnitId>>,
    mut missions: Query<(
        Entity,
        MissionPriority,
        &Held,
        &mut ArmyAssignment,
        Option<&NavyAssignment>,
    )>,
) -> Vec<Entity> {
    struct Candidate {
        mission: Entity,
        stage: u8,
        marker: u8,
        target: Option<Entity>,
        priority: f32,
        efficiency: f32,
        actual: [f32; 5],
    }
    let assigned: HashSet<_> = missions
        .iter()
        .flat_map(|(.., army, _)| army.units.iter().copied())
        .collect();
    let mut reserves = NationTable::<Vec<_>>::default();
    for (unit, data) in &units {
        if !assigned.contains(&unit) {
            reserves[data.1.0].push((unit, data));
        }
    }
    let strength = |army: &ArmyAssignment, target| {
        army_vector(
            target,
            units
                .iter_many(army.units.iter().rev())
                .matched()
                .map(|(_, data)| data),
        )
    };
    let mut beachheads = Vec::new();
    for (_, power) in powers.iter() {
        let nation = power.nation();
        let available = &mut reserves[nation];
        available.sort_by_key(|(_, (seniority, ..))| *seniority);
        let mut candidates = Vec::new();
        for (mission, rank, held, army, fleet) in
            missions.iter_many(&roster.queues[nation]).matched()
        {
            if !held.0 {
                let target = army_target(rank.objective, &provinces);
                let actual = strength(army, target);
                candidates.push(Candidate {
                    actual,
                    mission,
                    target,
                    stage: rank.stage.0,
                    marker: rank.marker.0,
                    priority: army_remaining_priority(army.required, actual, rank.importance.0),
                    efficiency: mission_efficiency(
                        rank.objective,
                        rank.importance,
                        Some(army),
                        fleet,
                    ),
                });
            }
        }
        if candidates.is_empty() {
            continue;
        }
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
            let reference = army_lack_profile(army.required, chosen.actual);
            let mut best_index = 0;
            let mut best_score = 0.0_f32;
            for (index, &(_, unit)) in available.iter().enumerate() {
                let score = army_unit_fitness(unit, target, reference);
                // VC5 compares the returned x87 value with the previous winner
                // stored as a float, rounding only when the winner changes.
                if index == 0 || f64::from(best_score) < score {
                    best_index = index;
                    best_score = score as f32;
                }
            }
            army.units.insert(available.remove(best_index).0);
            // Joining a mission changes only this army's satisfaction. Province
            // strength and needs stay fixed. A beachhead still advances each time.
            chosen.actual = strength(&army, target);
            chosen.priority =
                army_remaining_priority(army.required, chosen.actual, rank.importance.0);
            if fleet.is_some() {
                beachheads.push(chosen.mission);
            }
        }
    }
    beachheads
}

#[derive(Default)]
pub(crate) struct MilitaryNeeds {
    pools: [i32; 9],
    qualities: MilitaryUnitTable<Option<i16>>,
}

/// Assignments determine demand. Production choices only need the resulting
/// shortages and the best unit of each kind that could be upgraded.
pub(crate) fn military_needs(
    provinces: Res<ProvinceEntities>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    units: FightingUnits,
    navy: FightingShips,
    roster: Res<MissionRoster>,
    missions: Query<(
        &Held,
        &MissionObjective,
        Option<&ArmyAssignment>,
        Option<&NavyAssignment>,
    )>,
) -> MajorNationTable<MilitaryNeeds> {
    let mut needs = MajorNationTable::<MilitaryNeeds>::default();
    for (_, owner, &kind, _, experience, _) in &units {
        if let Some(nation) = MajorNationId::from_nation(owner.0) {
            let best = &mut needs[nation].qualities[kind];
            *best = (*best).max(Some(experience.0));
        }
    }
    for nation in MajorNationId::all() {
        let pools = &mut needs[nation].pools;
        for (held, objective, army, navy_mission) in missions
            .iter_many(&roster.queues[nation.nation()])
            .matched()
        {
            if held.0 {
                continue;
            }
            if let Some(army) = army {
                let actual = army_vector(
                    army_target(objective, &provinces),
                    units.iter_many(army.units.iter().rev()).matched(),
                );
                accumulate_army_lack(army.required, actual, pools);
            }
            if let Some(assignment) = navy_mission {
                accumulate_navy_lack(
                    assignment,
                    pools,
                    &ocean,
                    &technology,
                    navy.iter_many(assignment.ships.keys()).matched(),
                );
            }
        }
    }
    needs
}

fn plan_ai_military_development(
    In(demand): In<MajorNationTable<MilitaryNeeds>>,
    technology: Res<TechnologyState>,
    market: Res<TradeMarket>,
    mut powers: Query<
        (
            &NationId,
            &CountryStatus,
            &TransportNeeds,
            &mut InteriorCivilianState,
        ),
        With<AutoGreatPowerState>,
    >,
) {
    for (&id, status, needs, mut interior) in &mut powers {
        if eligible_great_power(status) {
            let nation = MajorNationId::from_nation(id).unwrap();
            let average = interior.average_development_order_allocation;
            interior
                .pending_development_actions
                .extend(demand[nation].orders(nation, average, &technology, &market, needs));
        }
    }
}

impl MilitaryNeeds {
    pub(crate) fn orders(
        &self,
        nation: MajorNationId,
        average: i32,
        technology: &TechnologyState,
        market: &TradeMarket,
        needs: &TransportNeeds,
    ) -> Vec<PendingDevelopmentAction> {
        let mut orders = Vec::new();
        let mut pools = self.pools;
        let qualities = &self.qualities;
        let city_limit = average + 2;
        let industry_limit = average / 2 + 1;
        let mut city_count = 0;
        let mut industry_count = 0;
        for _ in 0..99 {
            let mut selected = None;
            let mut best_score = 0.0_f32;
            for index in 0..MilitaryUnitKind::LENGTH {
                let kind = MilitaryUnitKind::from_index(index as u8)
                    .expect("military unit index is in range");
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
                let score = weighted as f32 / ai_city_action_cost(kind, false, market, needs);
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
                    / ai_city_action_cost(upgrade, true, market, needs);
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
                break;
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
                break;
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
                orders.push(action);
            }
            subtract_development_costs(&mut pools, selection, &technology.industry_enabled_by_slot);
        }
        orders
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

fn accumulate_army_lack(required: [f32; 5], actual: [f32; 5], pools: &mut [i32; 9]) {
    for index in 0..5 {
        // A supplied class cannot cancel demand from earlier missions.
        pools[index] += (required[index] - actual[index]).max(0.0) as i32;
    }
}

fn accumulate_navy_lack<'a>(
    assignment: &NavyAssignment,
    pools: &mut [i32; 9],
    ocean: &Ocean,
    technology: &TechnologyState,
    ships: impl Iterator<Item = FightingShip<'a>>,
) {
    let distances = assignment
        .destination()
        .map(|target| zone_hop_distances_from(target, ocean));
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let mut actual: NavyPriorityTable<f32> = NavyPriorityTable::default();
    for ship in ships {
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

fn army_vector<'a>(
    target: Option<Entity>,
    units: impl Iterator<Item = FightingUnit<'a>>,
) -> [f32; 5] {
    let mut scores = ActionClassScores::default();
    for (_, _, &kind, &strength, &experience, station) in units {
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
    scores.components()
}

fn army_remaining_priority(required: [f32; 5], actual: [f32; 5], importance: f32) -> f32 {
    let mut numerator = 0.0_f64;
    let mut denominator = 0.0_f64;
    for (target, mut value) in required.into_iter().zip(actual) {
        if target < value {
            value = (value - target) * 0.25 + target;
        }
        denominator += f64::from(target);
        numerator += (f64::from(value) * f64::from(target)).sqrt();
    }
    let remaining = 1.0 - (numerator / denominator) as f32;
    if remaining >= 0.0 {
        remaining * importance
    } else {
        remaining / importance
    }
}

fn army_lack_profile(required: [f32; 5], actual: [f32; 5]) -> [f32; 5] {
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
    (_, _, &kind, &strength, &experience, station): FightingUnit<'_>,
    target: Option<Entity>,
    reference: [f32; 5],
) -> f64 {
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
    use crate::test_support::navy_record;
    use crate::test_support::{
        add_ship, attack_mission, control_sea_mission, defend_mission, game_state, mission_records,
        province_records,
    };

    fn ship(selection: ShipSelection) -> ShipRecord {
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
            .insert_ship(ShipId::new(0), ship(ShipSelection::Transient));
        state
            .navy
            .insert_ship(ShipId::new(1), ship(ShipSelection::Reserved));
        state.map.city_score_total = 1;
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
        state.nations.major_mut(ineligible).common.status =
            CountryStatus::ProtectorateOf(eligible.nation());
        let world = &mut state.start();
        world.run_schedule(RetailStep::MilitaryCleanup);

        assert_eq!(
            navy_record(world)[ShipId::new(0)].selection,
            ShipSelection::Available
        );
        assert_eq!(
            navy_record(world)[ShipId::new(1)].selection,
            ShipSelection::Reserved
        );
        // Undeveloped provinces without resources or a capital score 3,200.
        assert_eq!(world.resource::<MapMgr>().city_score_total, 3200);
        assert!(
            province_records(world)
                .as_array()
                .iter()
                .all(|province| province.city_score == 3200)
        );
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
        let mut pools = [5, 6, 7, 8, 9, 0, 0, 0, 0];
        accumulate_army_lack(
            [0.0, 3.75, 0.0, 2.0, 0.0],
            [8.0, 0.0, 4.0, 0.0, 5.0],
            &mut pools,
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
        state.nations.major_mut(MajorNationId::new(0)).auto = Some(AutoGreatPowerState::default());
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
        world.run_system_cached(reinforce_armies).unwrap();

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
        world.run_schedule(RetailStep::MilitaryCleanup);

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
        world.run_schedule(RetailStep::MilitaryCleanup);

        assert!(mission_records(world).is_empty());
    }

    #[test]
    fn cleanup_removes_sail_and_empty_task_forces_and_keeps_patrol() {
        let mut state = game_state();
        state
            .navy
            .insert_ship(ShipId::new(0), ship(ShipSelection::Available));
        state
            .navy
            .insert_ship(ShipId::new(1), ship(ShipSelection::Available));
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
        world.run_schedule(RetailStep::MilitaryCleanup);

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
        let mut damaged = ship(ShipSelection::Available);
        damaged.ship_type = ShipType::ShipOfTheLine;
        damaged.strength = 1600;
        let id = add_ship(&mut state, damaged);
        let mut pools = [0; 9];
        let world = &mut state.start();
        let ship = crate::test_support::ship(id, world);
        let data = world.entity(ship).get_components::<FightingShip>().unwrap();
        accumulate_navy_lack(
            &NavyAssignment::default(),
            &mut pools,
            world.resource(),
            world.resource(),
            std::iter::once(data),
        );
        assert_eq!(pools, [0, 0, 0, 0, 0, 0, 0, 0, -125]);
        world.run_system_cached(measure_forces).unwrap();
        let metrics = world.resource::<NationOrderPriorityMetrics>();
        assert_eq!(metrics.queue_divergence[0], 0.0);
    }

    #[test]
    fn invasion_scores_both_arms_and_releases_all_but_militia() {
        let mut state = game_state();
        state.nations.major_mut(MajorNationId::new(0)).auto = Some(AutoGreatPowerState::default());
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
        navy.ships
            .insert(add_ship(&mut state, ship(ShipSelection::Available)), true);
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
        let entity = crate::test_support::entity(id, world);
        let (objective, importance, army, navy) = world
            .entity(entity)
            .get_components::<(
                &MissionObjective,
                &Importance,
                &ArmyAssignment,
                &NavyAssignment,
            )>()
            .unwrap();
        assert_eq!(
            mission_efficiency(objective, importance, Some(army), Some(navy)),
            1.0
        );
        world.run_system_cached(release_reinforcements).unwrap();
        let data = &mission_records(world)[&id].data;
        assert!(data.navy().unwrap().ships.is_empty());
        assert!(data.army().unwrap().units.iter().copied().eq([militia]));
        assert_eq!(
            data.navy().unwrap().state,
            NavyMissionSelection::ExecuteAtTarget
        );
    }

    #[test]
    fn first_available_navy_mission_gets_loose_ships_in_roster_order() {
        let mut state = game_state();
        state.nations.major_mut(MajorNationId::new(0)).auto = Some(AutoGreatPowerState::default());
        let nation = NationId::new(0);
        let [held, first, last] = std::array::from_fn(|_| {
            let id = state.object_ids.mission();
            state.missions.insert(id, control_sea_mission(nation));
            id
        });
        state.missions[&held].held = true;
        let [a, reserved, b] = [9, 4, 1].map(|index| {
            let id = ShipId::new(index);
            state.navy.insert_ship(id, ship(ShipSelection::Available));
            id
        });
        state.missions[&held]
            .data
            .navy_mut()
            .unwrap()
            .ships
            .insert(reserved, true);

        let world = &mut state.start();
        world.run_system_cached(assign_ships).unwrap();

        let missions = mission_records(world);
        let ships = |id: MissionId| &missions[&id].data.navy().unwrap().ships;
        assert!(ships(held)[&reserved]);
        assert_eq!(ships(first).keys().copied().collect::<Vec<_>>(), [a, b]);
        assert!(ships(last).is_empty());
    }

    #[test]
    fn cleanup_values_the_capital_and_the_unfortified_attack_target() {
        let mut state = game_state();
        let power = MajorNationId::new(0);
        let nation = power.nation();
        let [capital, target] = [3, 4].map(ProvinceId::new);
        crate::test_support::seed_province(&mut state, 3, 0, &[]);
        crate::test_support::seed_province(&mut state, 4, 1, &[]);
        let player = state.nations.major_mut(power);
        player.auto = Some(AutoGreatPowerState::default());
        player.common.owned_regions.add(capital);
        player.common.home_tile = HomeTile(Some(TileId::new(2)));
        state.map[TileId::new(2)].province = Some(capital);
        let defense = state.object_ids.mission();
        let attack = state.object_ids.mission();
        state
            .missions
            .insert(defense, defend_mission(nation, capital));
        state
            .missions
            .insert(attack, attack_mission(nation, target));

        let mut world = state.start();
        world.run_schedule(RetailStep::MilitaryCleanup);

        let missions = mission_records(&world);
        let defense = &missions[&defense];
        let attack = &missions[&attack];
        assert_eq!(defense.state, 0);
        assert_eq!(f32::from_bits(defense.importance_bits), 13200.0 / 5000.0);
        assert_eq!(f32::from_bits(attack.importance_bits), 3200.0 / 5000.0);
        assert_eq!(
            defense
                .data
                .army()
                .unwrap()
                .required_equipage_bits
                .map(f32::from_bits),
            [0.4, 0.27, 0.0, 0.17, 0.16]
        );
        assert_eq!(
            attack
                .data
                .army()
                .unwrap()
                .required_equipage_bits
                .map(f32::from_bits),
            [27.0, 36.0, 0.0, 17.0, 20.0].map(|weight| weight * 1.9 * 0.01)
        );
    }
}
