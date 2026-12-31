use super::*;

impl GameState {
    pub(crate) fn reassess_navy_mission(&mut self, mission: MissionId) {
        match &self.missions[&mission].data {
            MissionData::ScatteredShips(_) => self.reassess_scattered_ships(mission),
            MissionData::ControlSeaZone(_)
            | MissionData::Beachhead(_)
            | MissionData::BlockadePort { .. }
            | MissionData::Escort(_) => self.reassess_navy_order_mission(mission),
            MissionData::Invade { attack, .. } => {
                let target = attack.target_province;
                self.write_control_sea_needs(mission);
                self.advance_navy_selection_state(mission);
                self.reassess_attack_mission(mission, target);
            }
            MissionData::AttackProvince(_) | MissionData::DefendProvince { .. } => {}
        }
    }

    fn reassess_scattered_ships(&mut self, mission: MissionId) {
        self.missions[&mission].state = 3;
        self.missions[&mission].importance_bits = 0.001_f32.to_bits();
        let required = navy_required_from_profile(NAVY_CONTROL_PROFILE, 1.0);
        if let Some(navy) = self.missions[&mission].data.navy_mut() {
            navy.required_equipage_bits = required;
        }
    }

    fn reassess_navy_order_mission(&mut self, mission: MissionId) {
        let nation = self.missions[&mission].nation;
        match &self.missions[&mission].data {
            MissionData::BlockadePort { .. } => {
                self.missions[&mission].state = 3;
            }
            MissionData::Escort(_) => {
                self.missions[&mission].state = 2;
            }
            _ => {
                self.missions[&mission].state = self.control_sea_lifecycle_state(mission);
            }
        }
        match &self.missions[&mission].data {
            MissionData::Escort(_) => {
                self.missions[&mission].importance_bits = self.escort_importance_bits(nation);
            }
            MissionData::ControlSeaZone(navy)
            | MissionData::Beachhead(navy)
            | MissionData::BlockadePort { navy, .. } => {
                if let Some(target) = navy.target_zone
                    && let Some(major) = MajorNationId::from_nation(nation)
                {
                    self.missions[&mission].importance_bits =
                        self.control_sea_zone_importance_bits(major, target);
                }
            }
            _ => {}
        }
        match &self.missions[&mission].data {
            MissionData::Escort(_) => self.write_escort_needs(mission),
            _ => self.write_control_sea_needs(mission),
        }
        self.advance_navy_selection_state(mission);
    }

    fn control_sea_lifecycle_state(&self, mission: MissionId) -> u8 {
        let nation = self.missions[&mission].nation;
        let Some(navy) = self.missions[&mission].data.navy() else {
            return 2;
        };
        let Some(target) = navy.target_zone else {
            return 2;
        };
        let Some(home) = self.first_port_zone_for_nation(nation) else {
            return 2;
        };
        if self.zone(home).primary_neighbors.first().copied() != Some(target) {
            return 2;
        }
        if self.hostile_navy_similarity(nation, target) > 0.0 {
            1
        } else {
            2
        }
    }

    fn escort_importance_bits(&self, nation: NationId) -> u32 {
        let Some(major) = MajorNationId::from_nation(nation) else {
            return 0;
        };
        let mut need_cap = self.nations.majors[&major].economy.capacities.transport;
        if need_cap == 0 {
            need_cap = 1;
        }
        let Some(home) = self.first_port_zone_for_nation(nation) else {
            return 0;
        };
        let Some(&cached) = self.zone(home).primary_neighbors.first() else {
            return 0;
        };
        let merchant = self.nations.majors[&major].economy.capacities.trade_offer;
        let importance = (f64::from(self.sea_zone_importance_score(nation, cached))
            / f64::from(crate::advisory_missions::MISSION_SCORE_DIVISOR)
            * f64::from(merchant)
            / f64::from(need_cap)) as f32;
        importance.to_bits()
    }

    fn write_control_sea_needs(&mut self, mission: MissionId) {
        let nation = self.missions[&mission].nation;
        let Some(navy) = self.missions[&mission].data.navy() else {
            return;
        };
        let Some(target) = navy.target_zone else {
            return;
        };
        let mut total = self.hostile_navy_similarity(nation, target) * 1.1;
        if total == 0.0 {
            total = 100.0;
        }
        let mut required = navy_required_from_profile(NAVY_CONTROL_PROFILE, total);
        if let MissionData::BlockadePort { port_zone, .. } = self.missions[&mission].data {
            let threat = (self.port_defense_score(nation, port_zone) * 0.5).max(10.0);
            let floor = navy_required_from_profile(NAVY_ESCORT_PROFILE, threat);
            for (value, minimum) in required.iter_mut().zip(floor) {
                if f32::from_bits(*value) < f32::from_bits(minimum) {
                    *value = minimum;
                }
            }
        }
        if let Some(navy) = self.missions[&mission].data.navy_mut() {
            navy.required_equipage_bits = required;
        }
    }

    /// `TNavyMission::ScorePortDefense` counts the owner's intact ships in any port.
    fn port_defense_score(&self, nation: NationId, port_zone: OceanZoneId) -> f32 {
        let Some(ZoneKind::PortZone(port)) = self.ocean.zones.get(usize::from(port_zone.get()))
        else {
            return 0.0;
        };
        let Some(owner) = self.map[port.port_tile]
            .owner_nation
            .and_then(TileOwnerTag::nation)
        else {
            return 0.0;
        };
        if MajorNationId::from_nation(owner).is_none()
            && !MajorNationId::all().any(|peer| {
                self.nations.major_is_present(peer) && self.at_war(nation, peer.nation())
            })
        {
            return 0.0;
        }
        let vector = self.navy_vector(|ship| {
            ship.nation == owner
                && self.is_port_zone(ship.location)
                && ship.strength >= ship_stock_cap(ship.ship_type)
        });
        Self::navy_profile_similarity(vector, NAVY_ESCORT_PROFILE)
    }

    fn write_escort_needs(&mut self, mission: MissionId) {
        let nation = self.missions[&mission].nation;
        let year_threshold = (self.turn.economic_turn / 4) as f32 + 110.0;
        let mut total = 1.0_f32;
        for minor in MinorNationId::all() {
            if !self.escort_minor_eligible(minor.nation(), nation, year_threshold) {
                continue;
            }
            let Some(home) = self.first_port_zone_for_nation(minor.nation()) else {
                continue;
            };
            let Some(&target) = self.zone(home).primary_neighbors.first() else {
                continue;
            };
            total += Self::navy_profile_similarity(
                self.navy_vector(|ship| {
                    ship.location == target && self.at_war(nation, ship.nation)
                }),
                NAVY_ESCORT_PROFILE,
            );
        }
        if let Some(navy) = self.missions[&mission].data.navy_mut() {
            navy.required_equipage_bits = navy_required_from_profile(NAVY_ESCORT_PROFILE, total);
        }
    }

    fn escort_minor_eligible(
        &self,
        minor: NationId,
        mission_nation: NationId,
        year_threshold: f32,
    ) -> bool {
        if self.nations.common(minor).is_none() {
            return false;
        }
        match self.status_of(minor) {
            CountryStatus::ProtectorateOf(master) => master == mission_nation,
            CountryStatus::Independent | CountryStatus::ColonyOf(_) => {
                f32::from(self.diplomacy.standings[minor][mission_nation]) > year_threshold
            }
        }
    }

    fn advance_navy_selection_state(&mut self, mission: MissionId) {
        let Some(navy) = self.missions[&mission].data.navy() else {
            return;
        };
        if navy.ships.is_empty() {
            if let Some(navy) = self.missions[&mission].data.navy_mut() {
                navy.state = NavyMissionSelection::AssembleAtPort;
            }
            return;
        }
        let nation = self.missions[&mission].nation;
        let next = match navy.state {
            NavyMissionSelection::AssembleAtPort => {
                let near = self.assigned_navy_readiness(navy, 1);
                if near >= 1.0 {
                    let at_target = self.assigned_navy_readiness(navy, 0);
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
                let near = self.assigned_navy_readiness(navy, 1);
                if near < 0.8 {
                    if let Some(target) = navy.target_zone {
                        let refreshed = self.safest_nearby_zone(target, nation);
                        if let Some(navy) = self.missions[&mission].data.navy_mut() {
                            navy.resolved_port_zone = refreshed;
                        }
                    }
                    NavyMissionSelection::AssembleAtPort
                } else {
                    NavyMissionSelection::ExecuteAtTarget
                }
            }
        };
        if let Some(navy) = self.missions[&mission].data.navy_mut() {
            navy.state = next;
        }
    }

    fn assigned_navy_readiness(&self, navy: &NavyMissionState, distance_threshold: i16) -> f32 {
        let near = navy.target_zone;
        let far = navy.resolved_port_zone.filter(|&zone| Some(zone) != near);
        let baselines = navy_category_baselines(&self.technology.industry_enabled_by_slot);
        let near_distances = near.map(|zone| self.zone_hop_distances_from(zone));
        let far_distances = far.map(|zone| self.zone_hop_distances_from(zone));
        let mut vector = NavyPriorityTable::default();
        for &id in navy.ships.keys() {
            let Some(ship) = self.ship(id) else {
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
        let required =
            NavyPriorityTable::from_array(navy.required_equipage_bits.map(f32::from_bits));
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

    fn hostile_navy_similarity(&self, nation: NationId, zone: OceanZoneId) -> f32 {
        self.navy_zone_similarity_score(zone, |ship| self.at_war(nation, ship.nation))
    }

    pub(crate) fn navy_zone_similarity_score(
        &self,
        zone: OceanZoneId,
        matches: impl Fn(&ShipState) -> bool,
    ) -> f32 {
        let vector = self.navy_vector(|ship| ship.location == zone && matches(ship));
        Self::navy_profile_similarity(vector, NAVY_CONTROL_PROFILE)
    }

    fn navy_vector(&self, matches: impl Fn(&ShipState) -> bool) -> NavyPriorityTable<f32> {
        let mut vector = NavyPriorityTable::default();
        let baselines = navy_category_baselines(&self.technology.industry_enabled_by_slot);
        for (_, ship) in self.navy.ships().filter(|(_, ship)| matches(ship)) {
            accumulate_ship_categories(ship, &mut vector, &baselines, 1.0);
        }
        vector
    }

    fn navy_profile_similarity(
        vector: NavyPriorityTable<f32>,
        profile: NavyPriorityTable<i16>,
    ) -> f32 {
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
}

#[cfg(test)]
mod tests {
    use super::super::tests::{frigate, zone};
    use super::*;
    use crate::test_support::game_state;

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
        state.insert_ship(frigate(owner, port, NavalAggression::Cautious));
        state.insert_ship(frigate(owner, sea, NavalAggression::Cautious));
        let damaged = state.insert_ship(frigate(owner, port, NavalAggression::Cautious));
        state.navy[damaged].strength -= 1;
        assert_eq!(state.port_defense_score(NationId::new(0), port), 176.6);
    }

    #[test]
    fn reassess_advances_navy_state_when_assigned_ships_are_on_the_target() {
        let mut state = game_state();
        let nation = NationId::new(0);
        state.nations.majors[&MajorNationId::new(0)].auto = Some(AutoGreatPowerState::default());
        state.ocean.zones = vec![ZoneKind::Zone(zone(Vec::new()))];
        state.navy.insert_ship(
            ShipId::new(0),
            ShipState {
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
            MissionState {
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

        state.reassess_navy_mission(mission);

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
            ShipState {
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
            MissionState {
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

        state.reassess_navy_mission(mission);

        let MissionData::ControlSeaZone(navy) = &state.missions[&mission].data else {
            panic!("expected a control-sea mission");
        };
        let empty_zone = [40.0_f32, 40.0, 20.0, 0.0].map(|weight| weight.to_bits());
        assert_eq!(navy.required_equipage_bits, empty_zone);
    }
}
