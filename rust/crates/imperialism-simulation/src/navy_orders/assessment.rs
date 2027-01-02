use super::*;
use crate::advisory_missions::{MISSION_SCORE_DIVISOR, ZoneValues};
use crate::missions::AiPowers;
use bevy_ecs::system::SystemParam;

type FleetMission = (
    &'static MissionObjective,
    &'static mut MissionStage,
    &'static mut Importance,
    &'static mut NavyAssignment,
);

/// The fleets that retail reviews at the opening of a game.
pub(crate) fn review_home_fleets(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    zones: ZoneValues,
    turn: Res<TurnState>,
    capacities: Query<&NationCapacities>,
    navy: NavalStrength,
    mut missions: Query<FleetMission>,
) {
    let threshold = (turn.economic_turn / 4) as f32 + 110.0;
    for (entity, power) in powers.iter() {
        let nation = power.nation();
        let home = zones.port_approach(nation);
        let mut fleets = missions.iter_many_mut(&roster.queues[nation]).matched();
        while let Some((&objective, mut stage, mut importance, mut fleet)) = fleets.fetch_next() {
            match objective {
                MissionObjective::ScatteredShips => {
                    stage.set_if_neq(MissionStage(3));
                    importance.set_if_neq(Importance(0.001));
                    fleet.required = navy_required_from_profile(NAVY_CONTROL_PROFILE, 1.0);
                    continue;
                }
                MissionObjective::Escort => {
                    stage.set_if_neq(MissionStage(2));
                    let score = home.map_or(0.0, |zone| {
                        let capacity = capacities.get(entity).unwrap();
                        escort_importance(zones.score(nation, zone), capacity)
                    });
                    importance.set_if_neq(Importance(score));
                    let routes = zones.escort_routes(nation, threshold, &navy.diplomacy);
                    fleet.required = navy.escort_needs(nation, routes);
                }
                MissionObjective::ControlSeaZone => {
                    stage.set_if_neq(navy.control_sea(nation, &mut fleet, home, None));
                    if let Some(zone) = fleet.target_zone {
                        importance.set_if_neq(Importance(zones.importance(nation, zone)));
                    }
                }
                _ => continue,
            }
            navy.advance(nation, &mut fleet, &zones.map, &zones.ocean);
        }
    }
}

pub(crate) fn review_expeditions(
    powers: AiPowers,
    roster: Res<MissionRoster>,
    zones: ZoneValues,
    navy: NavalStrength,
    mut missions: Query<FleetMission>,
) {
    for (_, power) in powers.iter() {
        let nation = power.nation();
        let home = zones.port_approach(nation);
        let mut fleets = missions.iter_many_mut(&roster.queues[nation]).matched();
        while let Some((&objective, mut stage, mut importance, mut fleet)) = fleets.fetch_next() {
            let defense = match objective {
                MissionObjective::BlockadePort(port) => Some(navy.port_defense_score(
                    nation,
                    port,
                    &zones.map,
                    &zones.ocean,
                    &zones.nations,
                )),
                MissionObjective::Beachhead | MissionObjective::Invade(_) => None,
                _ => continue,
            };
            let priority = navy.control_sea(nation, &mut fleet, home, defense);
            // The army determines an invasion's shared stage and importance.
            if !matches!(objective, MissionObjective::Invade(_)) {
                stage.set_if_neq(priority);
                if let Some(zone) = fleet.target_zone {
                    importance.set_if_neq(Importance(zones.importance(nation, zone)));
                }
            }
            navy.advance(nation, &mut fleet, &zones.map, &zones.ocean);
        }
    }
}

/// Each reinforcement moves the beachhead one step, even for repeated missions.
pub(crate) fn advance_beachheads(
    In(reinforced): In<Vec<Entity>>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    navy: NavalStrength,
    mut missions: Query<(&Owner, &mut NavyAssignment)>,
) {
    for mission in reinforced {
        let (owner, mut fleet) = missions.get_mut(mission).unwrap();
        navy.advance(owner.0, &mut fleet, &map, &ocean);
    }
}

impl ZoneValues<'_, '_> {
    fn port_approach(&self, nation: NationId) -> Option<OceanZoneId> {
        let port = self.ocean.first_port_for_nation(&self.map, nation)?;
        let zone = base_zone(port, &self.ocean);
        zone.primary_neighbors.first().copied()
    }

    fn escort_routes(
        &self,
        nation: NationId,
        threshold: f32,
        diplomacy: &DiplomacyState,
    ) -> impl Iterator<Item = OceanZoneId> {
        self.nations
            .minors()
            .map(MinorNationId::nation)
            .filter(move |&minor| {
                let (&status, _) = self.countries.get(self.nations[minor]).unwrap();
                match status {
                    CountryStatus::ProtectorateOf(master) => master == nation,
                    CountryStatus::Independent | CountryStatus::ColonyOf(_) => {
                        f32::from(diplomacy.standings[minor][nation]) > threshold
                    }
                }
            })
            .filter_map(|minor| self.port_approach(minor))
    }
}

fn escort_importance(score: f32, capacity: &NationCapacities) -> f32 {
    let transport = match capacity.transport {
        0 => 1,
        n => n,
    };
    (f64::from(score) / f64::from(MISSION_SCORE_DIVISOR) * f64::from(capacity.trade_offer)
        / f64::from(transport)) as f32
}

/// Relative fighting strength in a zone or within reach of an assignment.
#[derive(SystemParam)]
pub(crate) struct NavalStrength<'w, 's> {
    ships: FightingShips<'w, 's>,
    technology: Res<'w, TechnologyState>,
    diplomacy: Res<'w, DiplomacyState>,
}

impl NavalStrength<'_, '_> {
    fn control_sea(
        &self,
        nation: NationId,
        fleet: &mut NavyAssignment,
        home: Option<OceanZoneId>,
        defense: Option<f32>,
    ) -> MissionStage {
        let priority = if defense.is_some() { 3 } else { 2 };
        let Some(target) = fleet.target_zone else {
            return MissionStage(priority);
        };
        let threat = navy_zone_similarity_score(
            target,
            |owner| at_war(nation, owner, &self.diplomacy),
            &self.technology,
            self.ships.iter(),
        );
        let total = if threat == 0.0 { 100.0 } else { threat * 1.1 };
        fleet.required = navy_required_from_profile(NAVY_CONTROL_PROFILE, total);
        if let Some(defense) = defense {
            let floor = navy_required_from_profile(NAVY_ESCORT_PROFILE, (defense * 0.5).max(10.0));
            for (value, minimum) in fleet.required.iter_mut().zip(floor) {
                *value = value.max(minimum);
            }
        } else if Some(target) == home && threat > 0.0 {
            return MissionStage(1);
        }
        MissionStage(priority)
    }

    /// `TNavyMission::ScorePortDefense` counts the owner's intact ships in any port.
    fn port_defense_score(
        &self,
        nation: NationId,
        port_zone: OceanZoneId,
        map: &MapMgr,
        ocean: &Ocean,
        nations: &NationEntities,
    ) -> f32 {
        let Some(ZoneKind::PortZone(port)) = ocean.zones.get(usize::from(port_zone.get())) else {
            return 0.0;
        };
        let tile = &map[port.port_tile];
        let Some(owner) = tile.owner_nation.and_then(TileOwnerTag::nation) else {
            return 0.0;
        };
        if MajorNationId::from_nation(owner).is_none()
            && !nations
                .majors()
                .any(|peer| at_war(nation, peer.nation(), &self.diplomacy))
        {
            return 0.0;
        }
        let intact = self
            .ships
            .iter()
            .filter(|&(holder, zone, &ship_type, strength, _)| {
                holder.0 == owner
                    && is_port_zone(zone.0, ocean)
                    && strength.0 >= ship_stock_cap(ship_type)
            });
        navy_profile_similarity(navy_vector(intact, &self.technology), NAVY_ESCORT_PROFILE)
    }

    fn escort_needs(
        &self,
        nation: NationId,
        routes: impl Iterator<Item = OceanZoneId>,
    ) -> [f32; 4] {
        let mut total = 1.0_f32;
        for target in routes {
            let hostile = self.ships.iter().filter(|(owner, zone, ..)| {
                zone.0 == target && at_war(nation, owner.0, &self.diplomacy)
            });
            total += navy_profile_similarity(
                navy_vector(hostile, &self.technology),
                NAVY_ESCORT_PROFILE,
            );
        }
        navy_required_from_profile(NAVY_ESCORT_PROFILE, total)
    }

    fn advance(&self, nation: NationId, fleet: &mut NavyAssignment, map: &MapMgr, ocean: &Ocean) {
        use NavyMissionSelection::{AssembleAtPort, EvadeAtTarget, ExecuteAtTarget};
        fleet.selection = match fleet.selection {
            _ if fleet.ships.is_empty() => AssembleAtPort,
            AssembleAtPort if self.readiness(fleet, 1, ocean) >= 1.0 => {
                if self.readiness(fleet, 0, ocean) >= 1.0 {
                    ExecuteAtTarget
                } else {
                    EvadeAtTarget
                }
            }
            EvadeAtTarget => ExecuteAtTarget,
            ExecuteAtTarget if self.readiness(fleet, 1, ocean) < 0.8 => {
                if let Some(target) = fleet.target_zone {
                    fleet.resolved_port_zone = safest_nearby_zone(
                        target,
                        nation,
                        map,
                        ocean,
                        &self.diplomacy,
                        self.ships.iter(),
                    );
                }
                AssembleAtPort
            }
            current => current,
        };
    }

    fn readiness(&self, fleet: &NavyAssignment, turns: i16, ocean: &Ocean) -> f32 {
        let distances = |zone| zone_hop_distances_from(zone, ocean);
        let near = fleet.target_zone.map(distances);
        let far = fleet
            .resolved_port_zone
            .filter(|&zone| Some(zone) != fleet.target_zone)
            .map(distances);
        let available =
            self.ships
                .iter_many(fleet.ships.keys())
                .matched()
                .filter(|&(_, zone, &kind, ..)| {
                    let reachable =
                        |distances: &[i16]| ship_turn_distance(kind, zone.0, distances) <= turns;
                    near.as_deref().is_none_or(reachable) || far.as_deref().is_some_and(reachable)
                });
        let vector = navy_vector(available, &self.technology);
        let denominator: f32 = fleet.required.iter().sum();
        if denominator == 0.0 {
            return 0.0;
        }
        let numerator: f32 = fleet
            .required
            .iter()
            .zip(vector.values())
            .map(|(required, present)| (required * present).sqrt())
            .sum();
        numerator / denominator
    }
}

pub(crate) fn navy_zone_similarity_score<'a>(
    zone: OceanZoneId,
    matches: impl Fn(NationId) -> bool,
    technology: &TechnologyState,
    ships: impl IntoIterator<Item = FightingShip<'a>>,
) -> f32 {
    let local = ships
        .into_iter()
        .filter(|(owner, location, ..)| location.0 == zone && matches(owner.0));
    control_score(navy_vector(local, technology))
}

pub(crate) fn control_score(vector: NavyPriorityTable<f32>) -> f32 {
    navy_profile_similarity(vector, NAVY_CONTROL_PROFILE)
}

fn navy_vector<'a>(
    ships: impl Iterator<Item = FightingShip<'a>>,
    technology: &TechnologyState,
) -> NavyPriorityTable<f32> {
    let mut vector = NavyPriorityTable::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for ship in ships {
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
    use crate::test_support::{
        add_ship, attack_mission, control_sea_mission, game_state, mission_records, push_unit,
        seed_province,
    };

    const AI: NationId = NationId::new(0);
    const PEER: NationId = NationId::new(1);
    const SEA: OceanZoneId = OceanZoneId::new(0);
    const PORT: OceanZoneId = OceanZoneId::new(1);

    fn coast() -> GameSnapshot {
        let mut game = game_state();
        let nation = game.nations.major_mut(MajorNationId::new(0));
        nation.auto = Some(AutoGreatPowerState::default());
        let province = ProvinceId::new(0);
        nation.common.owned_regions.0.push(province);
        seed_province(&mut game, province.get(), AI.get(), &[]);
        let port_tile = TileId::new(1);
        game.map[port_tile].former_owner_nation = Some(TileOwnerTag::from_nation(AI));
        game.ocean.zones = vec![
            ZoneKind::Zone(Zone {
                secondary_neighbors: vec![province],
                ..zone(vec![PORT])
            }),
            ZoneKind::PortZone(PortZone {
                zone: zone(vec![SEA]),
                port_tile,
            }),
        ];
        game
    }

    fn patrol() -> MissionRecord {
        let mut mission = control_sea_mission(AI);
        mission.data.navy_mut().unwrap().resolved_port_zone = Some(PORT);
        mission
    }

    #[test]
    fn port_defense_excludes_damaged_ships_and_ships_at_sea() {
        let mut game = coast();
        game.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(PEER));
        add_ship(&mut game, frigate(PEER, PORT, NavalAggression::Cautious));
        add_ship(&mut game, frigate(PEER, SEA, NavalAggression::Cautious));
        let damaged = add_ship(&mut game, frigate(PEER, PORT, NavalAggression::Cautious));
        game.navy[damaged].strength -= 1;
        let mut mission = patrol();
        let MissionData::ControlSeaZone(navy) = mission.data else {
            unreachable!()
        };
        mission.data = MissionData::BlockadePort {
            navy,
            port_zone: PORT,
        };
        let id = game.object_ids.mission();
        game.missions.insert(id, mission);

        let world = &mut game.start();
        world.run_schedule(crate::RetailStep::MilitaryCleanup);

        // One intact frigate at port scores 176.6. Only the third category rises.
        let missions = mission_records(world);
        assert_eq!(missions[&id].state, 3);
        assert_eq!(
            missions[&id].data.navy().unwrap().required_equipage_bits,
            [40.0_f32, 40.0, 26.49, 0.0].map(f32::to_bits)
        );
    }

    #[test]
    fn assigned_ships_at_the_target_begin_execution() {
        let mut game = coast();
        let ship = add_ship(&mut game, frigate(AI, SEA, NavalAggression::Cautious));
        let id = game.object_ids.mission();
        let mut mission = patrol();
        mission.data.navy_mut().unwrap().ships.insert(ship, false);
        game.missions.insert(id, mission);

        let world = &mut game.start();
        world.run_schedule(crate::RetailStep::MilitaryCleanup);

        let missions = mission_records(world);
        let navy = missions[&id].data.navy().unwrap();
        assert_eq!(navy.state, NavyMissionSelection::ExecuteAtTarget);
    }

    #[test]
    fn damaged_hostile_frigate_uses_retail_integer_strength_ratio() {
        let mut game = coast();
        game.diplomacy.relationships[AI][PEER] = DiplomaticRelationship::War;
        let ship = add_ship(&mut game, frigate(PEER, SEA, NavalAggression::Cautious));
        game.navy[ship].strength -= 1;
        let id = game.object_ids.mission();
        game.missions.insert(id, patrol());

        let world = &mut game.start();
        world.run_schedule(crate::RetailStep::MilitaryCleanup);

        let missions = mission_records(world);
        assert_eq!(missions[&id].state, 2);
        let navy = missions[&id].data.navy().unwrap();
        let empty_zone = [40.0_f32, 40.0, 20.0, 0.0].map(f32::to_bits);
        assert_eq!(navy.required_equipage_bits, empty_zone);
    }

    fn invasion(nation: NationId) -> MissionRecord {
        let mut mission = attack_mission(nation, ProvinceId::new(4));
        let MissionData::AttackProvince(attack) = mission.data else {
            unreachable!()
        };
        mission.state = 3;
        mission.marker = 3;
        mission.data = MissionData::Invade {
            attack,
            beachhead: control_sea_mission(nation).data.navy().cloned(),
        };
        mission
    }

    #[test]
    fn each_army_reinforcement_advances_the_fleet_one_turn_from_its_target() {
        use NavyMissionSelection::{AssembleAtPort, EvadeAtTarget, ExecuteAtTarget};
        for (recruits, expected) in [
            (0, AssembleAtPort),
            (1, EvadeAtTarget),
            (2, ExecuteAtTarget),
        ] {
            let mut game = coast();
            let ship = add_ship(&mut game, frigate(AI, PORT, NavalAggression::Cautious));
            for _ in 0..recruits {
                push_unit(&mut game, AI.get(), 0, MilitaryUnitKind::Regulars, None);
            }
            let id = game.object_ids.mission();
            game.missions.insert(id, invasion(AI));

            let world = &mut game.start();
            world.run_schedule(crate::RetailStep::MilitaryCleanup);

            let missions = mission_records(world);
            let mission = &missions[&id].data;
            assert_eq!(mission.army().unwrap().units.len(), recruits);
            let fleet = mission.navy().unwrap();
            assert!(fleet.ships.contains_key(&ship));
            assert_eq!(fleet.state, expected, "{recruits} reinforcements");
        }
    }

    #[test]
    fn cleanup_reviews_both_arms_of_an_invasion_only_for_computer_players() {
        let mut game = coast();
        let id = game.object_ids.mission();
        let peer = game.object_ids.mission();
        game.missions.insert(id, invasion(AI));
        game.missions.insert(peer, invasion(PEER));

        let world = &mut game.start();
        world.run_schedule(crate::RetailStep::HomeFleets);
        assert_eq!(mission_records(world)[&id], invasion(AI));
        world.run_schedule(crate::RetailStep::MilitaryCleanup);

        let missions = mission_records(world);
        assert_eq!(missions[&peer], invasion(PEER));
        assert_eq!(missions[&id].state, 2);
        assert_eq!(
            missions[&id].importance_bits,
            (3200.0_f32 / 5000.0).to_bits()
        );
        let result = &missions[&id].data;
        assert_eq!(
            result.army().unwrap().required_equipage_bits,
            [27.0_f32, 36.0, 0.0, 17.0, 20.0].map(|weight| (weight * 1.9 * 0.01).to_bits())
        );
        assert_eq!(
            result.navy().unwrap().required_equipage_bits,
            [40.0_f32, 40.0, 20.0, 0.0].map(f32::to_bits)
        );
    }
}
