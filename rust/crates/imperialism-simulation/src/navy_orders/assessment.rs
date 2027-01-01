use super::*;
use crate::advisory_missions::{control_sea_zone_importance, sea_zone_importance_score};
use crate::diplomacy_phase::status_of;
use crate::military_cleanup::reassess_attack_mission;
use crate::missions::ReviewedMissions;
use crate::ocean::first_port_zone_for_nation;
use imperialism_model::{
    CityScore, CountryStatus, DiplomacyState, Fortification, HomeTile, Importance, MajorNationId,
    MapMgr, MinorNationId, MissionObjective, MissionStage, NationCapacities, NationEntities,
    NationId, NavyAssignment, NavyMissionSelection, Ocean, OceanZoneId, Owner, ProvinceEntities,
    TechnologyState, TileOwnerTag, TurnState, ZoneKind, at_war,
};

pub(crate) fn reassess_navy_mission(
    mission: Entity,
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
    missions: &mut ReviewedMissions,
) {
    let (&Owner(nation), &objective, mut stage, mut importance, army, assignment) =
        missions.get_mut(mission).expect("the mission is planned");
    match objective {
        MissionObjective::AttackProvince(_) | MissionObjective::DefendProvince(_) => return,
        MissionObjective::ScatteredShips => {
            stage.set_if_neq(MissionStage(3));
            importance.set_if_neq(Importance(0.001));
            if let Some(mut assignment) = assignment {
                assignment.required = navy_required_from_profile(NAVY_CONTROL_PROFILE, 1.0);
            }
            return;
        }
        MissionObjective::Invade(attack) => {
            if let Some(mut assignment) = assignment {
                write_control_sea_needs(
                    nation,
                    objective,
                    &mut assignment,
                    map,
                    ocean,
                    technology,
                    diplomacy,
                    nations,
                    navy,
                );
                advance_navy_selection_state(
                    nation,
                    &mut assignment,
                    map,
                    ocean,
                    technology,
                    diplomacy,
                    navy,
                );
            }
            reassess_attack_mission(
                nation,
                attack.target_province,
                &mut stage,
                &mut importance,
                &mut army.expect("an invasion has an army"),
                turn,
                map,
                provinces,
                owners,
                forts,
                scores,
                nations,
                statuses,
                units,
            );
            return;
        }
        MissionObjective::ControlSeaZone
        | MissionObjective::Beachhead
        | MissionObjective::BlockadePort(_)
        | MissionObjective::Escort => {}
    }
    let mut assignment = assignment.expect("a naval mission has ships assigned");
    stage.set_if_neq(MissionStage(match objective {
        MissionObjective::BlockadePort(_) => 3,
        MissionObjective::Escort => 2,
        _ => control_sea_lifecycle_state(
            nation,
            &assignment,
            map,
            ocean,
            technology,
            diplomacy,
            navy,
        ),
    }));
    if objective == MissionObjective::Escort {
        importance.set_if_neq(Importance(escort_importance(
            nation, map, provinces, scores, ocean, nations, statuses, homes, capacities,
        )));
        write_escort_needs(
            nation,
            &mut assignment,
            turn,
            map,
            ocean,
            technology,
            diplomacy,
            nations,
            statuses,
            navy,
        );
    } else {
        if let Some(target) = assignment.target_zone
            && let Some(major) = MajorNationId::from_nation(nation)
        {
            importance.set_if_neq(Importance(control_sea_zone_importance(
                major, target, map, provinces, scores, ocean, nations, statuses, homes,
            )));
        }
        write_control_sea_needs(
            nation,
            objective,
            &mut assignment,
            map,
            ocean,
            technology,
            diplomacy,
            nations,
            navy,
        );
    }
    advance_navy_selection_state(
        nation,
        &mut assignment,
        map,
        ocean,
        technology,
        diplomacy,
        navy,
    );
}

fn control_sea_lifecycle_state(
    nation: NationId,
    assignment: &NavyAssignment,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy_state: &FightingShips,
) -> u8 {
    let Some(target) = assignment.target_zone else {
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

fn escort_importance(
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    scores: &Query<&CityScore>,
    ocean: &Ocean,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    homes: &Query<&HomeTile>,
    capacities: &Query<&NationCapacities>,
) -> f32 {
    let Some(major) = MajorNationId::from_nation(nation) else {
        return 0.0;
    };
    let mut need_cap = nations.read(major, capacities).transport;
    if need_cap == 0 {
        need_cap = 1;
    }
    let Some(home) = first_port_zone_for_nation(nation, map, ocean) else {
        return 0.0;
    };
    let Some(&cached) = base_zone(home, ocean).primary_neighbors.first() else {
        return 0.0;
    };
    let merchant = nations.read(major, capacities).trade_offer;
    (f64::from(sea_zone_importance_score(
        nation, cached, map, provinces, scores, ocean, nations, statuses, homes,
    )) / f64::from(crate::advisory_missions::MISSION_SCORE_DIVISOR)
        * f64::from(merchant)
        / f64::from(need_cap)) as f32
}

fn write_control_sea_needs(
    nation: NationId,
    objective: MissionObjective,
    assignment: &mut NavyAssignment,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    navy_state: &FightingShips,
) {
    let Some(target) = assignment.target_zone else {
        return;
    };
    let mut total =
        hostile_navy_similarity(nation, target, technology, diplomacy, navy_state) * 1.1;
    if total == 0.0 {
        total = 100.0;
    }
    let mut required = navy_required_from_profile(NAVY_CONTROL_PROFILE, total);
    if let MissionObjective::BlockadePort(port_zone) = objective {
        let threat = (port_defense_score(
            nation, port_zone, map, ocean, technology, diplomacy, nations, navy_state,
        ) * 0.5)
            .max(10.0);
        let floor = navy_required_from_profile(NAVY_ESCORT_PROFILE, threat);
        for (value, minimum) in required.iter_mut().zip(floor) {
            if *value < minimum {
                *value = minimum;
            }
        }
    }
    assignment.required = required;
}

/// `TNavyMission::ScorePortDefense` counts the owner's intact ships in any port.
fn port_defense_score(
    nation: NationId,
    port_zone: OceanZoneId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    navy: &FightingShips,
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
            .any(|peer| nations.contains(peer) && at_war(nation, peer.nation(), diplomacy))
    {
        return 0.0;
    }
    let vector = navy_vector(
        |(holder, zone, &ship_type, strength, _)| {
            holder.0 == owner
                && is_port_zone(zone.0, ocean)
                && strength.0 >= ship_stock_cap(ship_type)
        },
        technology,
        navy,
    );
    navy_profile_similarity(vector, NAVY_ESCORT_PROFILE)
}

fn write_escort_needs(
    nation: NationId,
    assignment: &mut NavyAssignment,
    turn: &TurnState,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    navy_state: &FightingShips,
) {
    let year_threshold = (turn.economic_turn / 4) as f32 + 110.0;
    let mut total = 1.0_f32;
    for minor in MinorNationId::all() {
        if !escort_minor_eligible(
            minor.nation(),
            nation,
            year_threshold,
            diplomacy,
            nations,
            statuses,
        ) {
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
                |(owner, zone, ..)| zone.0 == target && at_war(nation, owner.0, diplomacy),
                technology,
                navy_state,
            ),
            NAVY_ESCORT_PROFILE,
        );
    }
    assignment.required = navy_required_from_profile(NAVY_ESCORT_PROFILE, total);
}

fn escort_minor_eligible(
    minor: NationId,
    mission_nation: NationId,
    year_threshold: f32,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
) -> bool {
    if !nations.contains(minor) {
        return false;
    }
    match status_of(minor, nations, statuses) {
        CountryStatus::ProtectorateOf(master) => master == mission_nation,
        CountryStatus::Independent | CountryStatus::ColonyOf(_) => {
            f32::from(diplomacy.standings[minor][mission_nation]) > year_threshold
        }
    }
}

fn advance_navy_selection_state(
    nation: NationId,
    assignment: &mut NavyAssignment,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy_state: &FightingShips,
) {
    use NavyMissionSelection::{AssembleAtPort, EvadeAtTarget, ExecuteAtTarget};

    let readiness = |distance_threshold| {
        assigned_navy_readiness(
            assignment,
            distance_threshold,
            ocean,
            technology,
            navy_state,
        )
    };
    let next = if assignment.ships.is_empty() {
        AssembleAtPort
    } else {
        match assignment.selection {
            AssembleAtPort if readiness(1) >= 1.0 => {
                if readiness(0) >= 1.0 {
                    ExecuteAtTarget
                } else {
                    EvadeAtTarget
                }
            }
            AssembleAtPort => AssembleAtPort,
            EvadeAtTarget => ExecuteAtTarget,
            ExecuteAtTarget if readiness(1) < 0.8 => {
                if let Some(target) = assignment.target_zone {
                    assignment.resolved_port_zone =
                        safest_nearby_zone(target, nation, map, ocean, diplomacy, navy_state);
                }
                AssembleAtPort
            }
            ExecuteAtTarget => ExecuteAtTarget,
        }
    };
    assignment.selection = next;
}

fn assigned_navy_readiness(
    assignment: &NavyAssignment,
    distance_threshold: i16,
    ocean: &Ocean,
    technology: &TechnologyState,
    navy_state: &FightingShips,
) -> f32 {
    let near = assignment.target_zone;
    let far = assignment
        .resolved_port_zone
        .filter(|&zone| Some(zone) != near);
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    let near_distances = near.map(|zone| zone_hop_distances_from(zone, ocean));
    let far_distances = far.map(|zone| zone_hop_distances_from(zone, ocean));
    let mut vector = NavyPriorityTable::default();
    for ship in navy_state.iter_many(assignment.ships.keys()).flatten() {
        let (_, zone, &ship_type, ..) = ship;
        let near_ok = match &near_distances {
            None => true,
            Some(distances) => {
                ship_turn_distance(ship_type, zone.0, distances) <= distance_threshold
            }
        };
        let far_ok = far_distances.as_ref().is_some_and(|distances| {
            ship_turn_distance(ship_type, zone.0, distances) <= distance_threshold
        });
        if near_ok || far_ok {
            accumulate_ship_categories(ship, &mut vector, &baselines, 1.0);
        }
    }
    let required = NavyPriorityTable::from_array(assignment.required);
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
    navy: &FightingShips,
) -> f32 {
    navy_zone_similarity_score(
        zone,
        |owner| at_war(nation, owner, diplomacy),
        technology,
        navy,
    )
}

pub(crate) fn navy_zone_similarity_score(
    zone: OceanZoneId,
    matches: impl Fn(NationId) -> bool,
    technology: &TechnologyState,
    navy: &FightingShips,
) -> f32 {
    let vector = navy_vector(
        |(owner, location, ..)| location.0 == zone && matches(owner.0),
        technology,
        navy,
    );
    navy_profile_similarity(vector, NAVY_CONTROL_PROFILE)
}

fn navy_vector(
    matches: impl Fn(FightingShip<'_>) -> bool,
    technology: &TechnologyState,
    navy: &FightingShips,
) -> NavyPriorityTable<f32> {
    let mut vector = NavyPriorityTable::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for ship in navy.iter().filter(|&ship| matches(ship)) {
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
    use crate::StartGame;
    use crate::military_cleanup::{NationOrderPriorityMetrics, reassess_missions};
    use crate::test_support::{add_ship, game_state, mission_records};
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
        add_ship(&mut state, frigate(owner, port, NavalAggression::Cautious));
        add_ship(&mut state, frigate(owner, sea, NavalAggression::Cautious));
        let damaged = add_ship(&mut state, frigate(owner, port, NavalAggression::Cautious));
        state.navy[damaged].strength -= 1;
        let world = &mut state.start();
        assert_eq!(
            world.access(
                |map: Res<MapMgr>,
                 ocean: Res<Ocean>,
                 technology: Res<TechnologyState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 navy: FightingShips| port_defense_score(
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

    fn reassess(world: &mut World, nation: NationId) {
        let metrics = NationOrderPriorityMetrics::default();
        world
            .run_system_cached_with(reassess_missions, (Owner(nation), &metrics))
            .unwrap();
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

        let state = &mut state.start();
        reassess(state, nation);

        let MissionData::ControlSeaZone(navy) = &mission_records(state)[&mission].data else {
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

        let state = &mut state.start();
        reassess(state, nation);

        let MissionData::ControlSeaZone(navy) = &mission_records(state)[&mission].data else {
            panic!("expected a control-sea mission");
        };
        let empty_zone = [40.0_f32, 40.0, 20.0, 0.0].map(|weight| weight.to_bits());
        assert_eq!(navy.required_equipage_bits, empty_zone);
    }
}
