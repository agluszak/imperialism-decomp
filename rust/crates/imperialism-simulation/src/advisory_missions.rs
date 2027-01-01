//! AutoGreatPower map missions, including `SelectAndQueueAdvisoryMapMissionsCase16` and its scorer.

use crate::diplomacy_phase::{event_eligible, is_auto, status_of};
use crate::military::{military_power, naval_force};
use crate::missions::plan_mission;
use crate::ocean::first_port_zone_for_nation;
use crate::provinces::{has_nation_neighbor, has_second_degree_link};
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

const ADVISORY_RESOURCE_KINDS: [ResourceKind; 4] = [
    ResourceKind::Timber,
    ResourceKind::Coal,
    ResourceKind::Iron,
    ResourceKind::Oil,
];

const TIER_THRESHOLDS: [[f32; 6]; 5] = [
    [1.5, 1.5, 2.5, 0.0, 2.25, 2.0],
    [1.75, 1.75, 2.5, 0.0, 2.25, 2.25],
    [2.0, 2.0, 2.0, 0.0, 1.5, 1.5],
    [2.0, 2.0, 3.0, 0.0, 2.0, 2.0],
    [1.5, 1.5, 2.5, 0.0, 1.75, 1.75],
];

const NEIGHBOR_UNIT_WEIGHT: MilitaryUnitTable<i32> = MilitaryUnitTable::from_array([
    70, 137, 135, 164, 165, 211, 193, 300, 95, 243, 230, 265, 230, 275, 323, 549, 170, 450, 471,
    495, 493, 1010, 715, 913, 193, 260, 360, 200, 200, 200,
]);

pub(crate) const MISSION_SCORE_DIVISOR: f32 = 5000.0;

const PORT_FRIENDLY_MULTIPLIER: f32 = 1.5;

const PORT_FOREIGN_MULTIPLIER: f32 = 1.25;

#[derive(Clone, Copy)]
struct AdvisoryCandidate {
    score: f32,
    route: AdvisoryRoute,
}

#[derive(Clone, Copy)]
enum ProvinceRoute {
    Direct,
    SecondDegree,
    Overseas(OceanZoneId),
}

#[derive(Clone, Copy)]
enum AdvisoryRoute {
    Attack(ProvinceId),
    Invade(ProvinceId, OceanZoneId),
    Blockade(OceanZoneId),
    DefendZone(OceanZoneId),
}

impl AdvisoryRoute {
    fn threshold(self, row: &[f32; 6]) -> f32 {
        match self {
            Self::Attack(_) => row[0],
            // Retail scores a sea candidate as an invasion before resolving
            // an untargeted zone into a control or escort mission.
            Self::Invade(..) | Self::DefendZone(_) => row[2],
            Self::Blockade(_) => row[4],
        }
    }
}

#[cfg(feature = "oracle")]
pub(crate) fn select_and_queue_advisory_map_missions(world: &mut World) {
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
                is_auto(nation, &nations, &autos)
            },
        ) {
            select_and_queue_advisory_map_missions_for(nation, world);
        }
    }
}

pub(crate) fn select_and_queue_advisory_map_missions_for(nation: MajorNationId, world: &mut World) {
    if world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            !is_auto(nation, &nations, &autos)
        },
    ) {
        return;
    }

    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>,
         mut rng: ResMut<SimulationRng>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         holdings: Query<&Holdings>,
         rivals: Query<&Rivals>,
         mut interior: Query<&mut InteriorCivilianState>,
         mut autos: Query<&mut AutoGreatPowerState>| {
            populate_case16_advisory_candidates(
                nation,
                &map,
                &provinces,
                &owners,
                &ocean,
                &mut rng,
                &diplomacy,
                &nations,
                &statuses,
                &holdings,
                &rivals,
                &mut interior,
                &mut autos,
            )
        },
    );

    let mut best: Option<AdvisoryCandidate> = None;
    let mut best_direct: Option<(f32, ProvinceId)> = None;

    world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         scores: Query<&CityScore>,
         ocean: Res<Ocean>,
         mut rng: ResMut<SimulationRng>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         (statuses, holdings, homes, rivals): (
            Query<&CountryStatus>,
            Query<&Holdings>,
            Query<&HomeTile>,
            Query<&Rivals>,
        ),
         (mut autos, production, stockpiles, workforces): (
            Query<&mut AutoGreatPowerState>,
            Query<&Production>,
            Query<&Stockpile>,
            Query<&Workforce>,
        ),
         units: FightingUnits,
         navy: FightingShips| {
            for province in ProvinceId::all() {
                if province_target(nation, province, &nations, &autos.as_readonly())
                    != Some(AiTargetState::Candidate)
                {
                    continue;
                }
                let (zone, route) = match province_route(
                    nation, province, &map, &provinces, &owners, &ocean, &nations, &statuses,
                ) {
                    Some(ProvinceRoute::Direct) => (None, AdvisoryRoute::Attack(province)),
                    Some(ProvinceRoute::Overseas(zone)) => {
                        (Some(zone), AdvisoryRoute::Invade(province, zone))
                    }
                    // CollectSecondaryLinks requires our own province. A friendly
                    // link would already be direct, so ScoreProvinceByMode's
                    // different-owner check always gives this route zero. Keep
                    // its candidate flag and skip the overseas fallback.
                    Some(ProvinceRoute::SecondDegree) => continue,
                    None => {
                        set_province_target(
                            nation,
                            province,
                            AiTargetState::Unmarked,
                            &nations,
                            &mut autos,
                        );
                        continue;
                    }
                };
                let score = advisory_province_score(
                    nation,
                    province,
                    zone,
                    &map,
                    &provinces,
                    &owners,
                    &scores,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &holdings,
                    &homes,
                    &production,
                    &stockpiles,
                    &workforces,
                    &units,
                    &navy,
                );
                if zone.is_none() && best_direct.is_none_or(|(best_score, _)| score > best_score) {
                    best_direct = Some((score, province));
                }
                if score > best.map_or(0.0, |best| best.score) {
                    best = Some(AdvisoryCandidate { score, route });
                }
            }

            for ordinal in (0..ocean.zones.len()).rev() {
                if zone_target(nation, ordinal, &nations, &autos.as_readonly())
                    != Some(AiTargetState::Candidate)
                {
                    continue;
                }
                let zone = OceanZoneId::new(ordinal as u16);
                let score = map_action_context_score(
                    nation,
                    zone,
                    &map,
                    &provinces,
                    &scores,
                    &ocean,
                    &mut rng,
                    &technology,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &homes,
                    &rivals,
                    &production,
                    &units,
                    &navy,
                );
                if score > best.map_or(0.0, |best| best.score) {
                    let route = match ocean.zones[ordinal] {
                        ZoneKind::PortZone(_) => AdvisoryRoute::Blockade(zone),
                        ZoneKind::Zone(_) => AdvisoryRoute::DefendZone(zone),
                    };
                    best = Some(AdvisoryCandidate { score, route });
                }
            }
        },
    );

    if let Some(best) = best {
        let skill = world
            .nation::<Ministers>(nation)
            .defense_minister_skill_index;
        let skill = usize::try_from(skill).expect("defense minister skill is a table row");
        if best.route.threshold(&TIER_THRESHOLDS[skill]) < best.score {
            queue_advisory_mission(nation, best.route, world);
        } else if let Some((_, region)) = best_direct
            && nation_has_war_relation(nation.nation(), world.resource::<DiplomacyState>())
            && !world.access(|missions: Query<(&Owner, &MissionMarker)>| {
                missions
                    .iter()
                    .any(|(owner, marker)| owner.0 == nation.nation() && marker.0 & 1 != 0)
            })
        {
            queue_advisory_mission(nation, AdvisoryRoute::Attack(region), world);
        }
    }

    let any_eligible_at_war = world.access(
        |diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            MajorNationId::all().any(|other| {
                at_war(other.nation(), nation.nation(), &diplomacy)
                    && event_eligible(other.nation(), &nations, &statuses)
            })
        },
    );
    if !any_eligible_at_war {
        return;
    }
    for ordinal in (0..world.resource::<Ocean>().zones.len()).rev() {
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                zone_target(nation, ordinal, &nations, &autos) == Some(AiTargetState::MissionQueued)
            },
        ) {
            continue;
        }
        let zone = OceanZoneId::new(ordinal as u16);
        if world.access(
            |provinces: Res<ProvinceEntities>, owners: ProvinceOwners, ocean: Res<Ocean>| {
                !zone_has_secondary_neighbor_owner(
                    zone,
                    nation.nation(),
                    &provinces,
                    &owners,
                    &ocean,
                )
            },
        ) {
            continue;
        }
        let mask = world.access(|navy: FightingShips| zone_nation_key_mask(zone, &navy));
        for other in MajorNationId::all() {
            if other == nation {
                continue;
            }
            if !at_war(
                nation.nation(),
                other.nation(),
                world.resource::<DiplomacyState>(),
            ) {
                continue;
            }
            if mask & (1 << other.get()) == 0 {
                continue;
            }
            world.access(
                |nations: Res<NationEntities>, mut autos: Query<&mut AutoGreatPowerState>| {
                    set_zone_target(
                        nation,
                        ordinal,
                        AiTargetState::Candidate,
                        &nations,
                        &mut autos,
                    )
                },
            );
            queue_advisory_mission(nation, AdvisoryRoute::DefendZone(zone), world);
        }
    }
}

fn populate_case16_advisory_candidates(
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    rng: &mut SimulationRng,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    rivals: &Query<&Rivals>,
    interior: &mut Query<&mut InteriorCivilianState>,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    for province in ProvinceId::all() {
        if province_target(nation, province, nations, &autos.as_readonly())
            == Some(AiTargetState::Candidate)
        {
            set_province_target(nation, province, AiTargetState::Unmarked, nations, autos);
        }
    }

    let flagged_majors: Vec<MajorNationId> = MajorNationId::all()
        .filter(|&slot| {
            nations.contains(slot.nation()) && nations.read(nation, rivals).0[slot.nation()] != 0
        })
        .collect();
    for slot in flagged_majors {
        let owned = owned_regions_of(slot.nation(), nations, holdings).to_vec();
        for region in owned {
            mark_province_candidate(
                nation, region, map, provinces, owners, ocean, nations, autos,
            );
        }
        if event_eligible(slot.nation(), nations, statuses) {
            let colony_regions: Vec<ProvinceId> = MinorNationId::all()
                .filter(|&minor| {
                    status_of(minor.nation(), nations, statuses).is_colony_of(slot.nation())
                })
                .flat_map(|minor| {
                    owned_regions_of(minor.nation(), nations, holdings)
                        .iter()
                        .copied()
                })
                .collect();
            for region in colony_regions {
                mark_province_candidate(
                    nation, region, map, provinces, owners, ocean, nations, autos,
                );
            }
        }
    }

    let flagged_minors: Vec<NationId> = MinorNationId::all()
        .map(MinorNationId::nation)
        .filter(|&minor| nations.read(nation, rivals).0[minor] != 0)
        .collect();
    for minor in flagged_minors {
        let owned = owned_regions_of(minor, nations, holdings).to_vec();
        for region in owned {
            mark_province_candidate(
                nation, region, map, provinces, owners, ocean, nations, autos,
            );
        }
    }

    if nation_has_war_relation(nation.nation(), diplomacy) {
        let interior = nations.write(nation, interior).into_inner();
        for resource in ADVISORY_RESOURCE_KINDS {
            interior.historical_need_by_resource[resource] = 0;
        }
        return;
    }

    for resource in ADVISORY_RESOURCE_KINDS {
        let need = nations.read(nation, interior).historical_need_by_resource[resource];
        if need < 5 {
            continue;
        }
        let mut candidates = Vec::new();
        for rec in ProvinceId::all() {
            let Some(owner) = provinces.read(rec, owners).0 else {
                continue;
            };
            if diplomacy.relationships[nation.nation()][owner] == DiplomaticRelationship::Alliance {
                continue;
            }
            if let CountryStatus::ColonyOf(master) = status_of(owner, nations, statuses)
                && diplomacy.relationships[nation.nation()][master]
                    == DiplomaticRelationship::Alliance
            {
                continue;
            }
            if province_target(nation, rec, nations, &autos.as_readonly())
                != Some(AiTargetState::Unmarked)
            {
                continue;
            }
            if i32::from(map.provinces[rec].resource_presence_mask) & (1 << resource as i32) == 0 {
                continue;
            }
            let mut score = diplomacy.standings[nation.nation()][owner];
            let link_bonus = match province_route(
                nation, rec, map, provinces, owners, ocean, nations, statuses,
            ) {
                Some(ProvinceRoute::Direct) => 0,
                Some(ProvinceRoute::SecondDegree) => 0x14,
                Some(ProvinceRoute::Overseas(_)) => 0x28,
                None => continue,
            };
            score = score.wrapping_add(link_bonus);
            if MajorNationId::from_nation(owner).is_some()
                && event_eligible(owner, nations, statuses)
            {
                score = score.wrapping_add(0x14);
            }
            candidates.push((score, rec));
        }
        let mut ranked = Vec::new();
        for candidate in candidates {
            insert_scored(&mut ranked, candidate, rng);
        }
        for &(_, region) in ranked.iter().take(2) {
            mark_province_candidate(
                nation, region, map, provinces, owners, ocean, nations, autos,
            );
        }
    }
}

fn mark_province_candidate(
    nation: MajorNationId,
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    nations: &NationEntities,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    if province_target(nation, province, nations, &autos.as_readonly())
        != Some(AiTargetState::Unmarked)
    {
        return;
    }
    if province_mission_node_available(province, nation, map, provinces, owners, ocean) {
        set_province_target(nation, province, AiTargetState::Candidate, nations, autos);
    }
}

/// `QueueMapActionMissionsForPortZoneCandidates`. Mission IDs follow
/// ascending nation order, even though setup places capitals in reverse.
pub(crate) fn queue_initial_map_missions(world: &mut World) {
    for nation in MajorNationId::all() {
        if world.access(
            |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                !is_auto(nation, &nations, &autos)
            },
        ) || world.nation::<HomeTile>(nation).0.is_none()
        {
            continue;
        }
        let held = world.nation::<Holdings>(nation).0.clone();
        for province in held {
            queue_province_defense(nation, province, world);
        }
        let Some(port) = world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
            first_port_zone_for_nation(nation.nation(), &map, &ocean)
        }) else {
            continue;
        };
        // Only the link present when this port was created counts. Later
        // ports can append reverse links and always have larger ordinals.
        let Some(&neighbor) = world.resource::<Ocean>().zones[usize::from(port.get())]
            .zone()
            .primary_neighbors
            .first()
            .filter(|other| other.get() < port.get())
        else {
            continue;
        };
        for zone in [neighbor, port] {
            queue_map_mission(
                nation,
                world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
                    zone_defense(nation, zone, &map, &ocean)
                }),
                0.0,
                world,
            );
        }
        queue_map_mission(
            nation,
            MissionData::ScatteredShips(empty_navy_mission(None, None)),
            0.001,
            world,
        );
    }
}

/// The same availability gate applies at setup and on acquiring a province.
pub(crate) fn queue_province_defense(
    nation: MajorNationId,
    province: ProvinceId,
    world: &mut World,
) {
    if world.access(
        |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
            !is_auto(nation, &nations, &autos)
        },
    ) {
        return;
    }
    if world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         ocean: Res<Ocean>| {
            !province_mission_node_available(province, nation, &map, &provinces, &owners, &ocean)
        },
    ) {
        world.access(
            |nations: Res<NationEntities>, mut autos: Query<&mut AutoGreatPowerState>| {
                set_province_target(
                    nation,
                    province,
                    AiTargetState::Unmarked,
                    &nations,
                    &mut autos,
                )
            },
        );
        return;
    }
    let data = MissionData::DefendProvince {
        province,
        army: empty_army(),
    };
    queue_map_mission(nation, data, 0.0, world);
}

fn zone_defense(
    nation: MajorNationId,
    zone: OceanZoneId,
    map: &MapMgr,
    ocean: &Ocean,
) -> MissionData {
    if Some(zone) == first_port_zone_for_nation(nation.nation(), map, ocean) {
        MissionData::Escort(empty_navy_mission(Some(zone), Some(zone)))
    } else {
        MissionData::ControlSeaZone(empty_navy_mission(Some(zone), None))
    }
}

fn queue_advisory_mission(nation: MajorNationId, route: AdvisoryRoute, world: &mut World) {
    use AdvisoryRoute::*;
    let data = match route {
        Invade(target, zone) => MissionData::Invade {
            attack: attack_mission(target),
            beachhead: Some(empty_navy_mission(Some(zone), None)),
        },
        Attack(target)
            if world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    province_target(nation, target, &nations, &autos)
                        == Some(AiTargetState::Candidate)
                },
            ) =>
        {
            MissionData::AttackProvince(attack_mission(target))
        }
        Blockade(port)
            if world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    zone_target(nation, usize::from(port.get()), &nations, &autos)
                        == Some(AiTargetState::Candidate)
                },
            ) =>
        {
            let target = world.resource::<Ocean>().zones[usize::from(port.get())]
                .zone()
                .primary_neighbors
                .first()
                .copied();
            MissionData::BlockadePort {
                navy: empty_navy_mission(target, None),
                port_zone: port,
            }
        }
        DefendZone(zone)
            if world.access(
                |nations: Res<NationEntities>, autos: Query<&AutoGreatPowerState>| {
                    zone_target(nation, usize::from(zone.get()), &nations, &autos)
                        == Some(AiTargetState::Candidate)
                },
            ) =>
        {
            world.access(|map: Res<MapMgr>, ocean: Res<Ocean>| {
                zone_defense(nation, zone, &map, &ocean)
            })
        }
        _ => return,
    };
    let importance = world.access(
        |map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         scores: Query<&CityScore>,
         ocean: Res<Ocean>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         homes: Query<&HomeTile>| match &data {
            MissionData::ControlSeaZone(navy) | MissionData::BlockadePort { navy, .. } => navy
                .target_zone
                .map(|zone| {
                    control_sea_zone_importance(
                        nation, zone, &map, &provinces, &scores, &ocean, &nations, &statuses,
                        &homes,
                    )
                })
                .unwrap_or(0.0),
            _ => 0.0,
        },
    );
    queue_map_mission(nation, data, importance, world);
}

fn queue_map_mission(nation: MajorNationId, data: MissionData, importance: f32, world: &mut World) {
    let queued = AiTargetState::MissionQueued;
    let mut path_nation = None;
    let mut marker = 0;
    world.access(
        |provinces: Res<ProvinceEntities>,
         owners: ProvinceOwners,
         nations: Res<NationEntities>,
         mut autos: Query<&mut AutoGreatPowerState>| {
            match &data {
                MissionData::AttackProvince(attack) | MissionData::Invade { attack, .. } => {
                    path_nation = provinces.read(attack.target_province, &owners).0;
                    marker = if matches!(data, MissionData::Invade { .. }) {
                        3
                    } else {
                        1
                    };
                    set_province_target(
                        nation,
                        attack.target_province,
                        queued,
                        &nations,
                        &mut autos,
                    );
                }
                MissionData::DefendProvince { province, .. } => {
                    set_province_target(nation, *province, queued, &nations, &mut autos)
                }
                MissionData::ControlSeaZone(navy) | MissionData::Escort(navy) => {
                    if let Some(zone) = navy.target_zone {
                        set_zone_target(
                            nation,
                            usize::from(zone.get()),
                            queued,
                            &nations,
                            &mut autos,
                        );
                    }
                }
                MissionData::BlockadePort { port_zone, .. } => set_zone_target(
                    nation,
                    usize::from(port_zone.get()),
                    queued,
                    &nations,
                    &mut autos,
                ),
                MissionData::ScatteredShips(_) | MissionData::Beachhead(_) => {}
            }
        },
    );
    let id = world.resource_mut::<ObjectIdAllocator>().mission();
    plan_mission(
        id,
        MissionRecord {
            nation: nation.nation(),
            data,
            path_nation,
            state: 2,
            importance_bits: importance.to_bits(),
            held: false,
            marker,
        },
        world,
    );
}

fn advisory_province_score(
    nation: MajorNationId,
    province: ProvinceId,
    zone: Option<OceanZoneId>,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let Some(owner) = provinces.read(province, owners).0 else {
        return 0.0;
    };
    // Keep retail's multiplication order for ties at the scoring threshold.
    let major = MajorNationId::from_nation(owner).is_some();
    let strength = province_strength_factor(province, owner, provinces, nations, holdings, units);
    let standing = standing_factor(nation, owner, diplomacy);
    let value = province_score_factor(nation, province, map, provinces, owners, scores, diplomacy);
    if let Some(zone) = zone {
        let score = zone_value_factor(
            zone, map, provinces, scores, ocean, nations, statuses, homes,
        ) * value;
        let army = army_power_factor(
            owner, nations, statuses, production, stockpiles, workforces, units,
        );
        if major {
            score
                * navy_zone_factor(zone, owner, ocean, navy)
                * standing
                * navy_power_factor(
                    owner, technology, nations, statuses, production, units, navy,
                )
                * strength
                * army
        } else {
            score * standing * strength * army
        }
    } else {
        let score = value * standing * strength;
        if !major {
            return score;
        }
        let army = army_power_factor(
            owner, nations, statuses, production, stockpiles, workforces, units,
        );
        let score = score * army * army;
        score * score
    }
}

fn army_power_factor(
    selected: NationId,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
) -> f32 {
    force_ratio_factor(
        selected,
        |slot| military_power(slot, nations, production, stockpiles, workforces, units),
        nations,
        statuses,
    )
}

fn navy_power_factor(
    selected: NationId,
    technology: &TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    production: &Query<&Production>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    force_ratio_factor(
        selected,
        |slot| naval_force(slot, technology, nations, production, units, navy),
        nations,
        statuses,
    )
}

fn force_ratio_factor(
    selected: NationId,
    power: impl Fn(MajorNationId) -> f32,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> f32 {
    let mut sum = 0.0_f32;
    let mut result = 0.0_f32;
    for slot in MajorNationId::all() {
        if !event_eligible(slot.nation(), nations, statuses) {
            continue;
        }
        let power = power(slot);
        sum += power;
        if slot.nation() == selected {
            result = power;
        }
    }
    if result == 0.0 {
        result = 1.0;
    }
    let gps = nations
        .majors()
        .filter(|&major| *nations.read(major, statuses) == CountryStatus::Independent)
        .count() as f32;
    (sum - -6.0) / (gps * result - -6.0)
}

fn province_strength_factor(
    province: ProvinceId,
    selected: NationId,
    provinces: &ProvinceEntities,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    units: &FightingUnits,
) -> f32 {
    let owned = owned_regions_of(selected, nations, holdings).len() as f32;
    let node = weighted_neighbor_score(provinces[province], units) as f32 * owned;
    (sum_weighted_neighbor_scores(selected, provinces, nations, holdings, units) as f32 - -100.0)
        / (node - -100.0)
}

fn navy_zone_factor(
    zone: OceanZoneId,
    selected: NationId,
    ocean: &Ocean,
    navy: &FightingShips,
) -> f32 {
    let Some(major) = MajorNationId::from_nation(selected) else {
        return 0.0;
    };
    let in_zone = navy_priority_in_zone(major, zone, navy) as f32
        * zone_count_with_nation_bit(major, ocean, navy) as f32;
    (navy_priority_total(major, navy) as f32 - -6.0) / (in_zone - -6.0)
}

fn standing_factor(nation: MajorNationId, selected: NationId, diplomacy: &DiplomacyState) -> f32 {
    100.0 / f32::from(diplomacy.standings[nation.nation()][selected])
}

fn province_score_factor(
    nation: MajorNationId,
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    scores: &Query<&CityScore>,
    diplomacy: &DiplomacyState,
) -> f32 {
    let total = map.city_score_total;
    let mut result = provinces.read(province, scores).0 as f32 / total as f32;
    if map.provinces[province].former_owner == Some(nation.nation())
        && let Some(owner) = provinces.read(province, owners).0
        && owner != nation.nation()
        && at_war(nation.nation(), owner, diplomacy)
    {
        result *= 1.5;
    }
    result
}

fn zone_value_factor(
    zone: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> f32 {
    let global = global_zone_value_average(map, provinces, scores, ocean, nations, statuses, homes);
    if global == 0 {
        return 0.0;
    }
    zone_value_average(
        zone, map, provinces, scores, ocean, nations, statuses, homes,
    ) as f32
        / global as f32
}

fn map_action_context_score(
    nation: MajorNationId,
    zone: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    rng: &mut SimulationRng,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
    rivals: &Query<&Rivals>,
    production: &Query<&Production>,
    units: &FightingUnits,
    navy: &FightingShips,
) -> f32 {
    let active: Vec<NationId> = NationId::all()
        .filter(|&slot| nations.read(nation, rivals).0[slot] != 0)
        .collect();
    let mut selected = NationId::new(0);
    let mut composite = 0.0_f32;
    match active.len() {
        0 => {
            let mut independents = Vec::new();
            for slot in MajorNationId::all().map(MajorNationId::nation) {
                if slot == nation.nation()
                    || !nations.contains(slot)
                    || status_of(slot, nations, statuses) != CountryStatus::Independent
                {
                    continue;
                }
                insert_scored(
                    &mut independents,
                    (diplomacy.standings[nation.nation()][slot], slot),
                    rng,
                );
            }
            if let Some((_, slot)) = independents.first() {
                selected = *slot;
            }
        }
        1 => selected = active[0],
        _ => {
            let mut best_priority = 0;
            for slot in MajorNationId::all() {
                if nations.read(nation, rivals).0[slot.nation()] == 0 {
                    continue;
                }
                let priority = navy_priority_in_zone(slot, zone, navy);
                if priority > best_priority {
                    best_priority = priority;
                    selected = slot.nation();
                }
            }
            if best_priority == 0 {
                composite = 1.0;
            }
        }
    }
    #[allow(clippy::float_cmp)]
    if composite == 0.0 {
        let f2 = navy_power_factor(
            selected, technology, nations, statuses, production, units, navy,
        );
        let f4 = navy_zone_factor(zone, selected, ocean, navy);
        let f5 = standing_factor(nation, selected, diplomacy);
        let f7 = zone_value_factor(
            zone, map, provinces, scores, ocean, nations, statuses, homes,
        );
        composite = f5 * f7 * f2 * f4;
    }
    composite
}

fn weighted_neighbor_score(province: Entity, units: &FightingUnits) -> i32 {
    units
        .iter()
        .filter(|(.., station)| *station == Some(&StationedIn(province)))
        .map(|(_, _, &kind, ..)| NEIGHBOR_UNIT_WEIGHT[kind])
        .sum()
}

fn sum_weighted_neighbor_scores(
    owner: NationId,
    provinces: &ProvinceEntities,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    units: &FightingUnits,
) -> i32 {
    owned_regions_of(owner, nations, holdings)
        .iter()
        .map(|&province| weighted_neighbor_score(provinces[province], units))
        .sum()
}

fn navy_priority_in_zone(nation: MajorNationId, zone: OceanZoneId, navy: &FightingShips) -> i32 {
    navy.iter()
        .filter(|(owner, location, ..)| owner.0 == nation.nation() && location.0 == zone)
        .map(ship_studliness)
        .sum()
}

fn navy_priority_total(nation: MajorNationId, navy: &FightingShips) -> i32 {
    navy.iter()
        .filter(|(owner, ..)| owner.0 == nation.nation())
        .map(ship_studliness)
        .sum()
}

fn zone_count_with_nation_bit(nation: MajorNationId, ocean: &Ocean, navy: &FightingShips) -> i32 {
    let bit = 1u16 << nation.get();
    ocean
        .zones
        .iter()
        .enumerate()
        .filter(|(ordinal, _)| {
            zone_nation_key_mask(OceanZoneId::new(*ordinal as u16), navy) & bit != 0
        })
        .count() as i32
}

pub(crate) fn zone_nation_key_mask(zone: OceanZoneId, navy: &FightingShips) -> u16 {
    let mut mask = 0u16;
    for (owner, location, ..) in navy {
        if location.0 == zone {
            mask |= 1 << owner.0.get();
        }
    }
    mask
}

pub(crate) fn zone_value_average(
    zone: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> i32 {
    match &ocean.zones[usize::from(zone.get())] {
        ZoneKind::PortZone(port) => {
            let Some(owner) = map[port.port_tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
            else {
                return 0;
            };
            if !event_eligible(owner, nations, statuses) {
                return 0;
            }
            nations
                .get(owner, homes)
                .and_then(|home| home.0)
                .and_then(|home| map[home].province)
                .map(|province| provinces.read(province, scores).0)
                .unwrap_or(0)
        }
        ZoneKind::Zone(zone) => {
            if zone.secondary_neighbors.is_empty() {
                return 0;
            }
            let sum: i32 = zone
                .secondary_neighbors
                .iter()
                .map(|&province| provinces.read(province, scores).0)
                .sum();
            sum / zone.secondary_neighbors.len() as i32
        }
    }
}

fn global_zone_value_average(
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> i32 {
    if ocean.zones.is_empty() {
        return 0;
    }
    let sum: i32 = (0..ocean.zones.len())
        .map(|ordinal| {
            zone_value_average(
                OceanZoneId::new(ordinal as u16),
                map,
                provinces,
                scores,
                ocean,
                nations,
                statuses,
                homes,
            )
        })
        .sum();
    sum / ocean.zones.len() as i32
}

pub(crate) fn control_sea_zone_importance(
    nation: MajorNationId,
    target: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> f32 {
    sea_zone_importance(
        nation.nation(),
        target,
        map,
        provinces,
        scores,
        ocean,
        nations,
        statuses,
        homes,
    )
}

pub(crate) fn sea_zone_importance(
    nation: NationId,
    target: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> f32 {
    sea_zone_importance_score(
        nation, target, map, provinces, scores, ocean, nations, statuses, homes,
    ) / MISSION_SCORE_DIVISOR
}

pub(crate) fn sea_zone_importance_score(
    nation: NationId,
    target: OceanZoneId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
) -> f32 {
    let mut score = zone_value_average(
        target, map, provinces, scores, ocean, nations, statuses, homes,
    ) as f32;
    for (_ordinal, kind) in ocean.zones.iter().enumerate().rev() {
        let ZoneKind::PortZone(port) = kind else {
            continue;
        };
        if port.zone.primary_neighbors.first().copied() != Some(target) {
            continue;
        }
        let owner = map[port.port_tile]
            .owner_nation
            .and_then(TileOwnerTag::nation);
        score *= if owner == Some(nation) {
            PORT_FRIENDLY_MULTIPLIER
        } else {
            PORT_FOREIGN_MULTIPLIER
        };
    }
    score
}

/// `IsNodeTypeLinkUnavailableAndNoActiveMapActionContext` checks the
/// nation itself. Colony links are considered later when scoring the route.
fn province_mission_node_available(
    province: ProvinceId,
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
) -> bool {
    let nation = nation.nation();
    has_nation_neighbor(province, nation, map, provinces, owners)
        || has_second_degree_link(province, nation, map, provinces, owners)
        || ocean.context_containing_province(province).is_some()
}

fn province_route(
    nation: MajorNationId,
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> Option<ProvinceRoute> {
    let nation = nation.nation();
    if has_nation_neighbor(province, nation, map, provinces, owners)
        || map.provinces[province].adjacency.iter().any(|&neighbor| {
            provinces
                .read(neighbor, owners)
                .0
                .is_some_and(|owner| status_of(owner, nations, statuses).is_colony_of(nation))
        })
    {
        return Some(ProvinceRoute::Direct);
    }
    if has_second_degree_link(province, nation, map, provinces, owners) {
        return Some(ProvinceRoute::SecondDegree);
    }
    newest_context_containing_province(province, ocean).map(ProvinceRoute::Overseas)
}

fn newest_context_containing_province(province: ProvinceId, ocean: &Ocean) -> Option<OceanZoneId> {
    ocean
        .zones
        .iter()
        .enumerate()
        .rev()
        .find_map(|(ordinal, zone)| {
            zone.zone()
                .secondary_neighbors
                .contains(&province)
                .then_some(OceanZoneId::new(ordinal as u16))
        })
}

pub(crate) fn zone_has_secondary_neighbor_owner(
    zone: OceanZoneId,
    nation: NationId,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    ocean: &Ocean,
) -> bool {
    ocean.zones[usize::from(zone.get())]
        .zone()
        .secondary_neighbors
        .iter()
        .any(|&province| provinces.read(province, owners).0 == Some(nation))
}

fn nation_has_war_relation(nation: NationId, diplomacy: &DiplomacyState) -> bool {
    NationId::all().any(|other| at_war(nation, other, diplomacy))
}

fn owned_regions_of<'a>(
    nation: NationId,
    nations: &NationEntities,
    holdings: &'a Query<&Holdings>,
) -> &'a [ProvinceId] {
    nations
        .get(nation, holdings)
        .map(|holdings| holdings.0.as_slice())
        .unwrap_or(&[])
}

fn province_target(
    nation: MajorNationId,
    province: ProvinceId,
    nations: &NationEntities,
    autos: &Query<&AutoGreatPowerState>,
) -> Option<AiTargetState> {
    nations
        .get(nation, autos)
        .map(|auto| auto.province_targets[province])
}

fn set_province_target(
    nation: MajorNationId,
    province: ProvinceId,
    flag: AiTargetState,
    nations: &NationEntities,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    if let Some(mut auto) = nations.get_mut(nation, autos) {
        auto.province_targets[province] = flag;
    }
}

fn zone_target(
    nation: MajorNationId,
    ordinal: usize,
    nations: &NationEntities,
    autos: &Query<&AutoGreatPowerState>,
) -> Option<AiTargetState> {
    nations
        .get(nation, autos)
        .and_then(|auto| auto.zone_targets.get(ordinal).copied())
}

fn set_zone_target(
    nation: MajorNationId,
    ordinal: usize,
    flag: AiTargetState,
    nations: &NationEntities,
    autos: &mut Query<&mut AutoGreatPowerState>,
) {
    if let Some(mut auto) = nations.get_mut(nation, autos)
        && let Some(slot) = auto.zone_targets.get_mut(ordinal)
    {
        *slot = flag;
    }
}

fn insert_scored<T>(list: &mut Vec<(i16, T)>, candidate: (i16, T), rng: &mut SimulationRng) {
    for index in 0..list.len() {
        let ordering = match candidate.0.cmp(&list[index].0) {
            std::cmp::Ordering::Greater => std::cmp::Ordering::Greater,
            std::cmp::Ordering::Less => std::cmp::Ordering::Less,
            std::cmp::Ordering::Equal => {
                if rng.next_crt_rand() % 2 != 0 {
                    std::cmp::Ordering::Greater
                } else {
                    std::cmp::Ordering::Less
                }
            }
        };
        if ordering != std::cmp::Ordering::Greater {
            list.insert(index, candidate);
            return;
        }
    }
    list.push(candidate);
}

fn ship_studliness((_, _, &ship_type, strength, experience): FightingShip<'_>) -> i32 {
    let desc = imperialism_model::NAVY_DESCRIPTORS[ship_type];
    let task_force = desc.task_force_weight;
    if task_force == 0 {
        return 0;
    }
    let quantity_term = i32::from(experience.0) / 100;
    let navy_term = (quantity_term + desc.navy_priority_weight * 10 + 5) / 10;
    let resolve_term = (quantity_term + desc.resolve_weight * 10 + 5) / 10;
    ((navy_term + desc.calculate_weight) * 100 + resolve_term + i32::from(strength.0)) / task_force
}

fn empty_army() -> ArmyMissionState {
    ArmyMissionState {
        required_equipage_bits: [0; 5],
        units: Default::default(),
    }
}

fn attack_mission(target: ProvinceId) -> AttackMissionState {
    AttackMissionState {
        army: empty_army(),
        present_province: None,
        target_province: target,
        amassing_province: None,
    }
}

fn empty_navy_mission(
    target_zone: Option<OceanZoneId>,
    resolved_port_zone: Option<OceanZoneId>,
) -> NavyMissionState {
    NavyMissionState {
        target_zone,
        resolved_port_zone,
        selected_ship: None,
        task_force: None,
        state: NavyMissionSelection::AssembleAtPort,
        required_equipage_bits: [0; 4],
        ships: Default::default(),
    }
}
