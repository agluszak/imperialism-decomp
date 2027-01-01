use super::*;
use crate::advisory_missions::{MISSION_SCORE_DIVISOR, ZoneValues};
use crate::diplomacy_phase::status_of;
use crate::missions::ActingPower;
use crate::ocean::first_port_zone_for_nation;

/// The opening oracle calls Reassess only for missions with IsHospitalMission().
pub(crate) fn review_navy_missions<const HOSPITAL_ONLY: bool>(
    power: Res<ActingPower>,
    roster: Res<MissionRoster>,
    zones: ZoneValues,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    capacities: Query<&NationCapacities>,
    navy: FightingShips,
    mut missions: Query<(
        &MissionObjective,
        &mut MissionStage,
        &mut Importance,
        &mut NavyAssignment,
    )>,
) {
    use MissionObjective::*;
    let nation = power.id.nation();
    let home = port_approach(nation, &zones.map, &zones.ocean);
    let mut fleets = missions.iter_many_mut(&roster.queues[nation]).matched();
    while let Some((&objective, mut stage, mut importance, mut assignment)) = fleets.fetch_next() {
        match objective {
            ScatteredShips => {
                stage.set_if_neq(MissionStage(3));
                importance.set_if_neq(Importance(0.001));
                assignment.required = navy_required_from_profile(NAVY_CONTROL_PROFILE, 1.0);
                continue;
            }
            Escort => {
                stage.set_if_neq(MissionStage(2));
                let score = home.map_or(0.0, |zone| {
                    let capacity = capacities.get(power.entity).unwrap();
                    let transport = if capacity.transport == 0 {
                        1
                    } else {
                        capacity.transport
                    };
                    (f64::from(zones.score(nation, zone)) / f64::from(MISSION_SCORE_DIVISOR)
                        * f64::from(capacity.trade_offer)
                        / f64::from(transport)) as f32
                });
                importance.set_if_neq(Importance(score));
                assignment.required =
                    escort_needs(nation, &turn, &zones, &technology, &diplomacy, &navy);
            }
            _ if HOSPITAL_ONLY && objective != ControlSeaZone => continue,
            ControlSeaZone | Beachhead | BlockadePort(_) | Invade(_) => {
                let target = assignment.target_zone;
                let threat = target.map_or(0.0, |zone| {
                    navy_zone_similarity_score(
                        zone,
                        |owner| at_war(nation, owner, &diplomacy),
                        &technology,
                        &navy,
                    )
                });
                // The invasion's army sets its stage and importance.
                if !matches!(objective, Invade(_)) {
                    stage.set_if_neq(MissionStage(match objective {
                        BlockadePort(_) => 3,
                        _ if target == home && threat > 0.0 => 1,
                        _ => 2,
                    }));
                    if let Some(zone) = target {
                        importance.set_if_neq(Importance(zones.importance(nation, zone)));
                    }
                }
                if target.is_some() {
                    let blockade = match objective {
                        BlockadePort(port) => Some(port_defense_score(
                            nation,
                            port,
                            &zones,
                            &technology,
                            &diplomacy,
                            &navy,
                        )),
                        _ => None,
                    };
                    assignment.required = control_sea_needs(threat, blockade);
                }
            }
            AttackProvince(_) | DefendProvince(_) => unreachable!("land missions have no fleet"),
        }
        advance_navy_selection_state(
            nation,
            &mut assignment,
            &zones.map,
            &zones.ocean,
            &technology,
            &diplomacy,
            &navy,
        );
    }
}

fn port_approach(nation: NationId, map: &MapMgr, ocean: &Ocean) -> Option<OceanZoneId> {
    let port = first_port_zone_for_nation(nation, map, ocean)?;
    base_zone(port, ocean).primary_neighbors.first().copied()
}

fn control_sea_needs(threat: f32, port_defense: Option<f32>) -> [f32; 4] {
    let total = if threat == 0.0 { 100.0 } else { threat * 1.1 };
    let mut required = navy_required_from_profile(NAVY_CONTROL_PROFILE, total);
    if let Some(defense) = port_defense {
        let floor = navy_required_from_profile(NAVY_ESCORT_PROFILE, (defense * 0.5).max(10.0));
        for (value, minimum) in required.iter_mut().zip(floor) {
            if *value < minimum {
                *value = minimum;
            }
        }
    }
    required
}

/// `TNavyMission::ScorePortDefense` counts the owner's intact ships in any port.
fn port_defense_score(
    nation: NationId,
    port_zone: OceanZoneId,
    zones: &ZoneValues,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: &FightingShips,
) -> f32 {
    let Some(ZoneKind::PortZone(port)) = zones.ocean.zones.get(usize::from(port_zone.get())) else {
        return 0.0;
    };
    let Some(owner) = zones.map[port.port_tile]
        .owner_nation
        .and_then(TileOwnerTag::nation)
    else {
        return 0.0;
    };
    if MajorNationId::from_nation(owner).is_none()
        && !MajorNationId::all()
            .any(|peer| zones.nations.contains(peer) && at_war(nation, peer.nation(), diplomacy))
    {
        return 0.0;
    }
    let vector = navy_vector(
        |(holder, zone, &ship_type, strength, _)| {
            holder.0 == owner
                && is_port_zone(zone.0, &zones.ocean)
                && strength.0 >= ship_stock_cap(ship_type)
        },
        technology,
        navy,
    );
    navy_profile_similarity(vector, NAVY_ESCORT_PROFILE)
}

fn escort_needs(
    nation: NationId,
    turn: &TurnState,
    zones: &ZoneValues,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: &FightingShips,
) -> [f32; 4] {
    let year_threshold = (turn.economic_turn / 4) as f32 + 110.0;
    let mut total = 1.0_f32;
    for minor in MinorNationId::all().map(MinorNationId::nation) {
        if !zones.nations.contains(minor) {
            continue;
        }
        let eligible = match status_of(minor, &zones.nations, &zones.statuses) {
            CountryStatus::ProtectorateOf(master) => master == nation,
            CountryStatus::Independent | CountryStatus::ColonyOf(_) => {
                f32::from(diplomacy.standings[minor][nation]) > year_threshold
            }
        };
        if !eligible {
            continue;
        }
        let Some(target) = port_approach(minor, &zones.map, &zones.ocean) else {
            continue;
        };
        let hostile = navy_vector(
            |(owner, zone, ..)| zone.0 == target && at_war(nation, owner.0, diplomacy),
            technology,
            navy,
        );
        total += navy_profile_similarity(hostile, NAVY_ESCORT_PROFILE);
    }
    navy_required_from_profile(NAVY_ESCORT_PROFILE, total)
}

pub(crate) fn advance_navy_selection_state(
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
    use crate::military_cleanup::{NationOrderPriorityMetrics, review_missions};
    use crate::missions::run_step;
    use crate::test_support::{
        add_ship, attack_mission, control_sea_mission, game_state, mission_records,
    };
    use bevy_ecs::system::RunSystemOnce;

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
        let score = world
            .run_system_once(
                move |zones: ZoneValues,
                      tech: Res<TechnologyState>,
                      diplomacy: Res<DiplomacyState>,
                      navy: FightingShips| {
                    port_defense_score(NationId::new(0), port, &zones, &tech, &diplomacy, &navy)
                },
            )
            .unwrap();
        assert_eq!(score, 176.6);
    }

    #[test]
    fn reassess_advances_navy_state_when_assigned_ships_are_on_the_target() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        let ship = add_ship(
            &mut state,
            frigate(
                nation.nation(),
                OceanZoneId::new(0),
                NavalAggression::Cautious,
            ),
        );
        let id = state.object_ids.mission();
        let mut mission = control_sea_mission(nation.nation());
        mission.data.navy_mut().unwrap().ships.insert(ship, false);
        state.missions.insert(id, mission);

        let world = &mut state.start();
        run_step(nation, world, review_navy_missions::<false>);

        let missions = mission_records(world);
        let navy = missions[&id].data.navy().unwrap();
        assert_eq!(navy.state, NavyMissionSelection::ExecuteAtTarget);
    }

    #[test]
    fn damaged_hostile_frigate_uses_retail_integer_strength_ratio() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let hostile = NationId::new(1);
        state.nations.majors[&nation].auto = Some(AutoGreatPowerState::default());
        state.diplomacy.relationships[nation.nation()][hostile] = DiplomaticRelationship::War;
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        let ship = add_ship(
            &mut state,
            frigate(hostile, OceanZoneId::new(0), NavalAggression::Cautious),
        );
        state.navy[ship].strength -= 1;
        let id = state.object_ids.mission();
        state
            .missions
            .insert(id, control_sea_mission(nation.nation()));

        let world = &mut state.start();
        run_step(nation, world, review_navy_missions::<false>);

        let missions = mission_records(world);
        let navy = missions[&id].data.navy().unwrap();
        let empty_zone = [40.0_f32, 40.0, 20.0, 0.0].map(f32::to_bits);
        assert_eq!(navy.required_equipage_bits, empty_zone);
    }

    #[test]
    fn invasion_reviews_both_arms_of_the_acting_power() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        let target = ProvinceId::new(4);
        state.provinces[target].city_score = 1000;
        let mut mission = attack_mission(nation.nation(), target);
        let MissionData::AttackProvince(attack) = mission.data else {
            unreachable!()
        };
        let MissionData::ControlSeaZone(beachhead) = control_sea_mission(nation.nation()).data
        else {
            unreachable!()
        };
        mission.state = 3;
        mission.data = MissionData::Invade {
            attack,
            beachhead: Some(beachhead),
        };
        let id = state.object_ids.mission();
        let peer = state.object_ids.mission();
        state.missions.insert(id, mission.clone());
        let other = MissionRecord {
            nation: NationId::new(1),
            ..mission.clone()
        };
        state.missions.insert(peer, other.clone());

        let world = &mut state.start();
        world.init_resource::<NationOrderPriorityMetrics>();
        run_step(nation, world, review_navy_missions::<true>);
        assert_eq!(mission_records(world)[&id], mission);
        run_step(nation, world, review_missions());

        let missions = mission_records(world);
        assert_eq!(missions[&peer], other);
        assert_eq!(missions[&id].state, 2);
        assert_eq!(missions[&id].importance_bits, 0.2_f32.to_bits());
        let MissionData::Invade {
            attack,
            beachhead: Some(navy),
        } = &missions[&id].data
        else {
            panic!("expected an invasion with a beachhead");
        };
        assert_eq!(
            attack.army.required_equipage_bits,
            [27.0_f32, 36.0, 0.0, 17.0, 20.0].map(|weight| (weight * 1.9 * 0.01).to_bits())
        );
        assert_eq!(
            navy.required_equipage_bits,
            [40.0_f32, 40.0, 20.0, 0.0].map(f32::to_bits)
        );
    }
}
