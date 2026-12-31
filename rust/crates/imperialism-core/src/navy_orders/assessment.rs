use super::*;
use crate::advisory_missions::{control_sea_zone_importance_bits, sea_zone_importance_score};
use crate::diplomacy_phase::status_of;
use crate::military_cleanup::reassess_attack_mission;
use crate::ocean::first_port_zone_for_nation;

pub(crate) fn reassess_navy_mission(
    mission: MissionId,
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
        MissionData::ScatteredShips(_) => reassess_scattered_ships(mission, missions),
        MissionData::ControlSeaZone(_)
        | MissionData::Beachhead(_)
        | MissionData::BlockadePort { .. }
        | MissionData::Escort(_) => reassess_navy_order_mission(
            mission, turn, map, provinces, ocean, technology, diplomacy, nations, navy, missions,
        ),
        MissionData::Invade { attack, .. } => {
            let target = attack.target_province;
            write_control_sea_needs(
                mission, map, ocean, technology, diplomacy, nations, navy, missions,
            );
            advance_navy_selection_state(
                mission, map, ocean, technology, diplomacy, navy, missions,
            );
            reassess_attack_mission(
                mission,
                target,
                turn,
                provinces,
                nations,
                military_units,
                missions,
            );
        }
        MissionData::AttackProvince(_) | MissionData::DefendProvince { .. } => {}
    }
}

fn reassess_scattered_ships(mission: MissionId, missions: &mut MissionsMut) {
    missions.mission_mut(mission).state.0 = 3;
    missions.mission_mut(mission).importance_bits.0 = 0.001_f32.to_bits();
    let required = navy_required_from_profile(NAVY_CONTROL_PROFILE, 1.0);
    if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
        navy.required_equipage_bits = required;
    }
}

fn reassess_navy_order_mission(
    mission: MissionId,
    turn: &TurnState,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy_state: &Navy,
    missions: &mut MissionsMut,
) {
    let nation = missions.mission(mission).nation;
    match missions.mission(mission).data {
        MissionData::BlockadePort { .. } => {
            missions.mission_mut(mission).state.0 = 3;
        }
        MissionData::Escort(_) => {
            missions.mission_mut(mission).state.0 = 2;
        }
        _ => {
            missions.mission_mut(mission).state.0 = control_sea_lifecycle_state(
                mission,
                map,
                ocean,
                technology,
                diplomacy,
                navy_state,
                &missions.as_readonly(),
            );
        }
    }
    match missions.mission(mission).data {
        MissionData::Escort(_) => {
            missions.mission_mut(mission).importance_bits.0 =
                escort_importance_bits(nation, map, provinces, ocean, nations);
        }
        MissionData::ControlSeaZone(navy)
        | MissionData::Beachhead(navy)
        | MissionData::BlockadePort { navy, .. } => {
            if let Some(target) = navy.target_zone
                && let Some(major) = MajorNationId::from_nation(nation)
            {
                missions.mission_mut(mission).importance_bits.0 =
                    control_sea_zone_importance_bits(major, target, map, provinces, ocean, nations);
            }
        }
        _ => {}
    }
    match missions.mission(mission).data {
        MissionData::Escort(_) => write_escort_needs(
            mission, turn, map, ocean, technology, diplomacy, nations, navy_state, missions,
        ),
        _ => write_control_sea_needs(
            mission, map, ocean, technology, diplomacy, nations, navy_state, missions,
        ),
    }
    advance_navy_selection_state(
        mission, map, ocean, technology, diplomacy, navy_state, missions,
    );
}

fn control_sea_lifecycle_state(
    mission: MissionId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy_state: &Navy,
    missions: &Missions,
) -> u8 {
    let nation = missions.mission(mission).nation;
    let Some(navy) = missions.mission(mission).data.navy() else {
        return 2;
    };
    let Some(target) = navy.target_zone else {
        return 2;
    };
    let Some(home) = first_port_zone_for_nation(nation, map, ocean) else {
        return 2;
    };
    if base_zone(home, ocean).primary_neighbors.first().copied() != Some(target) {
        return 2;
    }
    if hostile_navy_similarity(nation, target, technology, diplomacy, navy_state) > 0.0 {
        1
    } else {
        2
    }
}

fn escort_importance_bits(
    nation: NationId,
    map: &MapMgr,
    provinces: &Provinces,
    ocean: &Ocean,
    nations: &Nations,
) -> u32 {
    let Some(major) = MajorNationId::from_nation(nation) else {
        return 0;
    };
    let mut need_cap = nations.majors[&major].economy.capacities.transport;
    if need_cap == 0 {
        need_cap = 1;
    }
    let Some(home) = first_port_zone_for_nation(nation, map, ocean) else {
        return 0;
    };
    let Some(&cached) = base_zone(home, ocean).primary_neighbors.first() else {
        return 0;
    };
    let merchant = nations.majors[&major].economy.capacities.trade_offer;
    let importance = (f64::from(sea_zone_importance_score(
        nation, cached, map, provinces, ocean, nations,
    )) / f64::from(crate::advisory_missions::MISSION_SCORE_DIVISOR)
        * f64::from(merchant)
        / f64::from(need_cap)) as f32;
    importance.to_bits()
}

fn write_control_sea_needs(
    mission: MissionId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy_state: &Navy,
    missions: &mut MissionsMut,
) {
    let nation = missions.mission(mission).nation;
    let Some(navy) = missions.mission(mission).data.navy() else {
        return;
    };
    let Some(target) = navy.target_zone else {
        return;
    };
    let mut total =
        hostile_navy_similarity(nation, target, technology, diplomacy, navy_state) * 1.1;
    if total == 0.0 {
        total = 100.0;
    }
    let mut required = navy_required_from_profile(NAVY_CONTROL_PROFILE, total);
    if let MissionData::BlockadePort { port_zone, .. } = missions.mission(mission).data {
        let threat = (port_defense_score(
            nation, *port_zone, map, ocean, technology, diplomacy, nations, navy_state,
        ) * 0.5)
            .max(10.0);
        let floor = navy_required_from_profile(NAVY_ESCORT_PROFILE, threat);
        for (value, minimum) in required.iter_mut().zip(floor) {
            if f32::from_bits(*value) < f32::from_bits(minimum) {
                *value = minimum;
            }
        }
    }
    if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
        navy.required_equipage_bits = required;
    }
}

/// `TNavyMission::ScorePortDefense` counts the owner's intact ships in any port.
fn port_defense_score(
    nation: NationId,
    port_zone: OceanZoneId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy: &Navy,
) -> f32 {
    let Some(ZoneKind::PortZone(port)) = ocean.zones.get(usize::from(port_zone.get())) else {
        return 0.0;
    };
    let Some(owner) = map[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
    else {
        return 0.0;
    };
    if MajorNationId::from_nation(owner).is_none()
        && !MajorNationId::all()
            .any(|peer| nations.major_is_present(peer) && at_war(nation, peer.nation(), diplomacy))
    {
        return 0.0;
    }
    let vector = navy_vector(
        |ship| {
            ship.nation == owner
                && is_port_zone(ship.location, ocean)
                && ship.strength >= ship_stock_cap(ship.ship_type)
        },
        technology,
        navy,
    );
    navy_profile_similarity(vector, NAVY_ESCORT_PROFILE)
}

fn write_escort_needs(
    mission: MissionId,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    navy_state: &Navy,
    missions: &mut MissionsMut,
) {
    let nation = missions.mission(mission).nation;
    let year_threshold = (turn.economic_turn / 4) as f32 + 110.0;
    let mut total = 1.0_f32;
    for minor in MinorNationId::all() {
        if !escort_minor_eligible(minor.nation(), nation, year_threshold, diplomacy, nations) {
            continue;
        }
        let Some(home) = first_port_zone_for_nation(minor.nation(), map, ocean) else {
            continue;
        };
        let Some(&target) = base_zone(home, ocean).primary_neighbors.first() else {
            continue;
        };
        total += navy_profile_similarity(
            navy_vector(
                |ship| ship.location == target && at_war(nation, ship.nation, diplomacy),
                technology,
                navy_state,
            ),
            NAVY_ESCORT_PROFILE,
        );
    }
    if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
        navy.required_equipage_bits = navy_required_from_profile(NAVY_ESCORT_PROFILE, total);
    }
}

fn escort_minor_eligible(
    minor: NationId,
    mission_nation: NationId,
    year_threshold: f32,
    diplomacy: &DiplomacyState,
    nations: &Nations,
) -> bool {
    if nations.common(minor).is_none() {
        return false;
    }
    match status_of(minor, nations) {
        CountryStatus::ProtectorateOf(master) => master == mission_nation,
        CountryStatus::Independent | CountryStatus::ColonyOf(_) => {
            f32::from(diplomacy.standings[minor][mission_nation]) > year_threshold
        }
    }
}

fn advance_navy_selection_state(
    mission: MissionId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy_state: &Navy,
    missions: &mut MissionsMut,
) {
    let Some(navy) = missions.mission(mission).data.navy() else {
        return;
    };
    if navy.ships.is_empty() {
        if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
            navy.state = NavyMissionSelection::AssembleAtPort;
        }
        return;
    }
    let nation = missions.mission(mission).nation;
    let next = match navy.state {
        NavyMissionSelection::AssembleAtPort => {
            let near = assigned_navy_readiness(navy, 1, ocean, technology, navy_state);
            if near >= 1.0 {
                let at_target = assigned_navy_readiness(navy, 0, ocean, technology, navy_state);
                if at_target >= 1.0 {
                    NavyMissionSelection::ExecuteAtTarget
                } else {
                    NavyMissionSelection::EvadeAtTarget
                }
            } else {
                NavyMissionSelection::AssembleAtPort
            }
        }
        NavyMissionSelection::EvadeAtTarget => NavyMissionSelection::ExecuteAtTarget,
        NavyMissionSelection::ExecuteAtTarget => {
            let near = assigned_navy_readiness(navy, 1, ocean, technology, navy_state);
            if near < 0.8 {
                if let Some(target) = navy.target_zone {
                    let refreshed =
                        safest_nearby_zone(target, nation, map, ocean, diplomacy, navy_state);
                    if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
                        navy.resolved_port_zone = refreshed;
                    }
                }
                NavyMissionSelection::AssembleAtPort
            } else {
                NavyMissionSelection::ExecuteAtTarget
            }
        }
    };
    if let Some(navy) = missions.mission_mut(mission).data.navy_mut() {
        navy.state = next;
    }
}

fn assigned_navy_readiness(
    navy: &NavyMissionState,
    distance_threshold: i16,
    ocean: &Ocean,
    technology: &TechnologyState,
    navy_state: &Navy,
) -> f32 {
    let near = navy.target_zone;
    let far = navy.resolved_port_zone.filter(|&zone| Some(zone) != near);
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let near_distances = near.map(|zone| zone_hop_distances_from(zone, ocean));
    let far_distances = far.map(|zone| zone_hop_distances_from(zone, ocean));
    let mut vector = NavyPriorityTable::default();
    for &id in navy.ships.keys() {
        let Some(ship) = navy_state.find_ship(id) else {
            continue;
        };
        let near_ok = match &near_distances {
            None => true,
            Some(distances) => ship_turn_distance(ship, distances) <= distance_threshold,
        };
        let far_ok = far_distances
            .as_ref()
            .is_some_and(|distances| ship_turn_distance(ship, distances) <= distance_threshold);
        if near_ok || far_ok {
            accumulate_ship_categories(ship, &mut vector, &baselines, 1.0);
        }
    }
    let required = NavyPriorityTable::from_array(navy.required_equipage_bits.map(f32::from_bits));
    let mut numerator = 0.0;
    let mut denominator = 0.0;
    for component in NavyPriorityComponent::ALL {
        numerator += (required[component] * vector[component]).sqrt();
        denominator += required[component];
    }
    if denominator == 0.0 {
        0.0
    } else {
        numerator / denominator
    }
}

fn hostile_navy_similarity(
    nation: NationId,
    zone: OceanZoneId,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: &Navy,
) -> f32 {
    navy_zone_similarity_score(
        zone,
        |ship| at_war(nation, ship.nation, diplomacy),
        technology,
        navy,
    )
}

pub(crate) fn navy_zone_similarity_score(
    zone: OceanZoneId,
    matches: impl Fn(Ship<'_>) -> bool,
    technology: &TechnologyState,
    navy: &Navy,
) -> f32 {
    let vector = navy_vector(
        |ship| ship.location == zone && matches(ship),
        technology,
        navy,
    );
    navy_profile_similarity(vector, NAVY_CONTROL_PROFILE)
}

fn navy_vector(
    matches: impl Fn(Ship<'_>) -> bool,
    technology: &TechnologyState,
    navy: &Navy,
) -> NavyPriorityTable<f32> {
    let mut vector = NavyPriorityTable::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for (_, ship) in navy.ships().filter(|&(_, ship)| matches(ship)) {
        accumulate_ship_categories(ship, &mut vector, &baselines, 1.0);
    }
    vector
}

fn navy_profile_similarity(vector: NavyPriorityTable<f32>, profile: NavyPriorityTable<i16>) -> f32 {
    let sum: f64 = vector.values().copied().map(f64::from).sum();
    if sum == 0.0 {
        return 0.0;
    }
    let mut divergence = 0.0;
    for component in NavyPriorityComponent::ALL {
        divergence +=
            (f64::from(vector[component]) / sum - f64::from(profile[component]) * 0.01).abs();
    }
    (sum * (1.0 - divergence * 0.5)) as f32
}

#[cfg(test)]
mod tests {
    use super::super::tests::{frigate, zone};
    use super::*;
    use crate::military::insert_ship;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::Res;

    #[test]
    fn port_defense_excludes_damaged_ships_and_ships_at_sea() {
        let mut state = game_state();
        let owner = NationId::new(1);
        let port = OceanZoneId::new(0);
        let sea = OceanZoneId::new(1);
        let tile = TileId::new(300);
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        state.ocean.zones = vec![
            ZoneKind::PortZone(PortZone {
                zone: zone(vec![sea]),
                port_tile: tile,
            }),
            ZoneKind::Zone(zone(vec![port])),
        ];
        state.run(|world| insert_ship(frigate(owner, port, NavalAggression::Cautious), world));
        state.run(|world| insert_ship(frigate(owner, sea, NavalAggression::Cautious), world));
        let damaged =
            state.run(|world| insert_ship(frigate(owner, port, NavalAggression::Cautious), world));
        state.navy[damaged].strength -= 1;
        assert_eq!(
            state.read(
                |map: Res<MapMgr>,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<Nations>,
                 navy: Navy| port_defense_score(
                    NationId::new(0),
                    port,
                    &map,
                    &ocean,
                    &technology,
                    &diplomacy,
                    &nations,
                    &navy
                )
            ),
            176.6
        );
    }

    #[test]
    fn reassess_advances_navy_state_when_assigned_ships_are_on_the_target() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.nations.majors[&MajorNationId::new(0)].auto = Some(AutoGreatPowerState::default());
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        state.navy.insert_ship(
            ShipId::new(0),
            ShipRecord {
                ship_type: ShipType::Frigate,
                location: OceanZoneId::new(0),
                aggression: NavalAggression::Cautious,
                nation,
                name: String::new(),
                strength: 900,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionRecord {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(0)),
                    resolved_port_zone: None,
                    selected_ship: None,
                    state: NavyMissionSelection::AssembleAtPort,
                    required_equipage_bits: [0; 4],
                    task_force: None,
                    ships: [(ShipId::new(0), false)].into_iter().collect(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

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
                reassess_navy_mission(
                    mission,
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
        assert_eq!(navy.state, NavyMissionSelection::ExecuteAtTarget);
    }

    #[test]
    fn damaged_hostile_frigate_uses_retail_integer_strength_ratio() {
        let mut state = game_state();
        let nation = NationId::new(0);
        let hostile = NationId::new(1);
        state.nations.majors[&MajorNationId::new(0)].auto = Some(AutoGreatPowerState::default());
        state.diplomacy.relationships[nation][hostile] = DiplomaticRelationship::War;
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        state.navy.insert_ship(
            ShipId::new(0),
            ShipRecord {
                ship_type: ShipType::Frigate,
                location: OceanZoneId::new(0),
                aggression: NavalAggression::Cautious,
                nation: hostile,
                name: String::new(),
                strength: 899,
                experience: 0,
                selection: ShipSelection::Available,
            },
        );
        let mission = state.object_ids.mission();
        state.missions.insert(
            mission,
            MissionRecord {
                nation,
                data: MissionData::ControlSeaZone(NavyMissionState {
                    target_zone: Some(OceanZoneId::new(0)),
                    resolved_port_zone: None,
                    selected_ship: None,
                    task_force: None,
                    state: NavyMissionSelection::AssembleAtPort,
                    required_equipage_bits: [0; 4],
                    ships: Default::default(),
                }),
                path_nation: None,
                state: 2,
                importance_bits: 0,
                held: false,
                marker: 0,
            },
        );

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
                reassess_navy_mission(
                    mission,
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
        let empty_zone = [40.0_f32, 40.0, 20.0, 0.0].map(|weight| weight.to_bits());
        assert_eq!(navy.required_equipage_bits, empty_zone);
    }
}
