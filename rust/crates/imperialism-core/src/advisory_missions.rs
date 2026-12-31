//! AutoGreatPower map missions, including `SelectAndQueueAdvisoryMapMissionsCase16` and its scorer.

use crate::*;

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

impl GameState {
    #[cfg(feature = "oracle")]
    pub(crate) fn select_and_queue_advisory_map_missions(&mut self) {
        for nation in MajorNationId::all() {
            if !self.nation_is_eligible_for_optional_phase(nation.nation()) {
                continue;
            }
            if self.is_auto(nation) {
                self.select_and_queue_advisory_map_missions_for(nation);
            }
        }
    }

    pub(crate) fn select_and_queue_advisory_map_missions_for(&mut self, nation: MajorNationId) {
        if self.nations.majors[&nation].auto.is_none() {
            return;
        }

        self.populate_case16_advisory_candidates(nation);

        let mut best: Option<AdvisoryCandidate> = None;
        let mut best_direct: Option<(f32, ProvinceId)> = None;

        for province in ProvinceId::all() {
            if self.province_target(nation, province) != Some(AiTargetState::Candidate) {
                continue;
            }
            let (zone, route) = match self.province_route(nation, province) {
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
                    self.set_province_target(nation, province, AiTargetState::Unmarked);
                    continue;
                }
            };
            let score = self.advisory_province_score(nation, province, zone);
            if zone.is_none() && best_direct.is_none_or(|(best_score, _)| score > best_score) {
                best_direct = Some((score, province));
            }
            if score > best.map_or(0.0, |best| best.score) {
                best = Some(AdvisoryCandidate { score, route });
            }
        }

        for ordinal in (0..self.ocean.zones.len()).rev() {
            if self.zone_target(nation, ordinal) != Some(AiTargetState::Candidate) {
                continue;
            }
            let zone = OceanZoneId::new(ordinal as u16);
            let score = self.map_action_context_score(nation, zone);
            if score > best.map_or(0.0, |best| best.score) {
                let route = match self.ocean.zones[ordinal] {
                    ZoneKind::PortZone(_) => AdvisoryRoute::Blockade(zone),
                    ZoneKind::Zone(_) => AdvisoryRoute::DefendZone(zone),
                };
                best = Some(AdvisoryCandidate { score, route });
            }
        }

        if let Some(best) = best {
            let skill = self.nations.majors[&nation]
                .economy
                .defense_minister_skill_index;
            let skill = usize::try_from(skill).expect("defense minister skill is a table row");
            if best.route.threshold(&TIER_THRESHOLDS[skill]) < best.score {
                self.queue_advisory_mission(nation, best.route);
            } else if let Some((_, region)) = best_direct
                && self.nation_has_war_relation(nation.nation())
                && !self
                    .missions
                    .values()
                    .any(|mission| mission.nation == nation.nation() && mission.marker & 1 != 0)
            {
                self.queue_advisory_mission(nation, AdvisoryRoute::Attack(region));
            }
        }

        let any_eligible_at_war = MajorNationId::all().any(|other| {
            self.at_war(other.nation(), nation.nation()) && self.event_eligible(other.nation())
        });
        if !any_eligible_at_war {
            return;
        }
        for ordinal in (0..self.ocean.zones.len()).rev() {
            if self.zone_target(nation, ordinal) == Some(AiTargetState::MissionQueued) {
                continue;
            }
            let zone = OceanZoneId::new(ordinal as u16);
            if !self.zone_has_secondary_neighbor_owner(zone, nation.nation()) {
                continue;
            }
            let mask = self.zone_nation_key_mask(zone);
            for other in MajorNationId::all() {
                if other == nation {
                    continue;
                }
                if !self.at_war(nation.nation(), other.nation()) {
                    continue;
                }
                if mask & (1 << other.get()) == 0 {
                    continue;
                }
                self.set_zone_target(nation, ordinal, AiTargetState::Candidate);
                self.queue_advisory_mission(nation, AdvisoryRoute::DefendZone(zone));
            }
        }
    }

    fn populate_case16_advisory_candidates(&mut self, nation: MajorNationId) {
        for province in ProvinceId::all() {
            if self.province_target(nation, province) == Some(AiTargetState::Candidate) {
                self.set_province_target(nation, province, AiTargetState::Unmarked);
            }
        }

        let flagged_majors: Vec<MajorNationId> = MajorNationId::all()
            .filter(|&slot| {
                self.nations.common(slot.nation()).is_some()
                    && self.nations.majors[&nation].economy.candidate_nation_flags[slot.nation()]
                        != 0
            })
            .collect();
        for slot in flagged_majors {
            let owned = self.owned_regions_of(slot.nation()).to_vec();
            for region in owned {
                self.mark_province_candidate(nation, region);
            }
            if self.event_eligible(slot.nation()) {
                let colony_regions: Vec<ProvinceId> = MinorNationId::all()
                    .filter(|&minor| self.status_of(minor.nation()).is_colony_of(slot.nation()))
                    .flat_map(|minor| self.owned_regions_of(minor.nation()).iter().copied())
                    .collect();
                for region in colony_regions {
                    self.mark_province_candidate(nation, region);
                }
            }
        }

        let flagged_minors: Vec<NationId> = MinorNationId::all()
            .map(MinorNationId::nation)
            .filter(|&minor| {
                self.nations.majors[&nation].economy.candidate_nation_flags[minor] != 0
            })
            .collect();
        for minor in flagged_minors {
            let owned = self.owned_regions_of(minor).to_vec();
            for region in owned {
                self.mark_province_candidate(nation, region);
            }
        }

        if self.nation_has_war_relation(nation.nation()) {
            let interior = &mut self.nations.majors[&nation].economy.interior_civilian;
            for resource in ADVISORY_RESOURCE_KINDS {
                interior.historical_need_by_resource[resource] = 0;
            }
            return;
        }

        for resource in ADVISORY_RESOURCE_KINDS {
            let need = self.nations.majors[&nation]
                .economy
                .interior_civilian
                .historical_need_by_resource[resource];
            if need < 5 {
                continue;
            }
            let mut candidates = Vec::new();
            for rec in ProvinceId::all() {
                let Some(owner) = self.map.provinces[rec].owner() else {
                    continue;
                };
                if self.diplomacy.relationships[nation.nation()][owner]
                    == DiplomaticRelationship::Alliance
                {
                    continue;
                }
                if let CountryStatus::ColonyOf(master) = self.status_of(owner)
                    && self.diplomacy.relationships[nation.nation()][master]
                        == DiplomaticRelationship::Alliance
                {
                    continue;
                }
                if self.province_target(nation, rec) != Some(AiTargetState::Unmarked) {
                    continue;
                }
                if i32::from(self.map.provinces[rec].resource_presence_mask)
                    & (1 << resource as i32)
                    == 0
                {
                    continue;
                }
                let mut score = self.diplomacy.standings[nation.nation()][owner];
                let link_bonus = match self.province_route(nation, rec) {
                    Some(ProvinceRoute::Direct) => 0,
                    Some(ProvinceRoute::SecondDegree) => 0x14,
                    Some(ProvinceRoute::Overseas(_)) => 0x28,
                    None => continue,
                };
                score = score.wrapping_add(link_bonus);
                if MajorNationId::from_nation(owner).is_some() && self.event_eligible(owner) {
                    score = score.wrapping_add(0x14);
                }
                candidates.push((score, rec));
            }
            let mut ranked = Vec::new();
            for candidate in candidates {
                insert_scored(&mut ranked, candidate, &mut self.rng);
            }
            for &(_, region) in ranked.iter().take(2) {
                self.mark_province_candidate(nation, region);
            }
        }
    }

    fn mark_province_candidate(&mut self, nation: MajorNationId, province: ProvinceId) {
        if self.province_target(nation, province) != Some(AiTargetState::Unmarked) {
            return;
        }
        if self.province_mission_node_available(province, nation) {
            self.set_province_target(nation, province, AiTargetState::Candidate);
        }
    }

    /// `QueueMapActionMissionsForPortZoneCandidates`. Mission IDs follow
    /// ascending nation order, even though setup places capitals in reverse.
    pub(crate) fn queue_initial_map_missions(&mut self) {
        for nation in MajorNationId::all() {
            let major = self.nations.major(nation);
            if !major.is_auto() || major.common.home_tile.is_none() {
                continue;
            }
            for province in major.common.owned_regions().to_vec() {
                self.queue_province_defense(nation, province);
            }
            let Some(port) = self.first_port_zone_for_nation(nation.nation()) else {
                continue;
            };
            // Only the link present when this port was created counts. Later
            // ports can append reverse links and always have larger ordinals.
            let Some(&neighbor) = self.ocean.zones[usize::from(port.get())]
                .zone()
                .primary_neighbors
                .first()
                .filter(|other| other.get() < port.get())
            else {
                continue;
            };
            for zone in [neighbor, port] {
                self.queue_map_mission(nation, self.zone_defense(nation, zone), 0);
            }
            self.queue_map_mission(
                nation,
                MissionData::ScatteredShips(empty_navy_mission(None, None)),
                0.001_f32.to_bits(),
            );
        }
    }

    /// The same availability gate applies at setup and on acquiring a province.
    pub(crate) fn queue_province_defense(&mut self, nation: MajorNationId, province: ProvinceId) {
        if !self.is_auto(nation) {
            return;
        }
        if !self.province_mission_node_available(province, nation) {
            self.set_province_target(nation, province, AiTargetState::Unmarked);
            return;
        }
        let data = MissionData::DefendProvince {
            province,
            army: empty_army(),
        };
        self.queue_map_mission(nation, data, 0);
    }

    fn zone_defense(&self, nation: MajorNationId, zone: OceanZoneId) -> MissionData {
        if Some(zone) == self.first_port_zone_for_nation(nation.nation()) {
            MissionData::Escort(empty_navy_mission(Some(zone), Some(zone)))
        } else {
            MissionData::ControlSeaZone(empty_navy_mission(Some(zone), None))
        }
    }

    fn queue_advisory_mission(&mut self, nation: MajorNationId, route: AdvisoryRoute) {
        use AdvisoryRoute::*;
        let data = match route {
            Invade(target, zone) => MissionData::Invade {
                attack: attack_mission(target),
                beachhead: Some(empty_navy_mission(Some(zone), None)),
            },
            Attack(target)
                if self.province_target(nation, target) == Some(AiTargetState::Candidate) =>
            {
                MissionData::AttackProvince(attack_mission(target))
            }
            Blockade(port)
                if self.zone_target(nation, usize::from(port.get()))
                    == Some(AiTargetState::Candidate) =>
            {
                let target = self.ocean.zones[usize::from(port.get())]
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
                if self.zone_target(nation, usize::from(zone.get()))
                    == Some(AiTargetState::Candidate) =>
            {
                self.zone_defense(nation, zone)
            }
            _ => return,
        };
        let importance_bits = match &data {
            MissionData::ControlSeaZone(navy) | MissionData::BlockadePort { navy, .. } => navy
                .target_zone
                .map(|zone| self.control_sea_zone_importance_bits(nation, zone))
                .unwrap_or(0),
            _ => 0,
        };
        self.queue_map_mission(nation, data, importance_bits);
    }

    fn queue_map_mission(
        &mut self,
        nation: MajorNationId,
        data: MissionData,
        importance_bits: u32,
    ) {
        let queued = AiTargetState::MissionQueued;
        let mut path_nation = None;
        let mut marker = 0;
        match &data {
            MissionData::AttackProvince(attack) | MissionData::Invade { attack, .. } => {
                path_nation = self.map.provinces[attack.target_province].owner();
                marker = if matches!(data, MissionData::Invade { .. }) {
                    3
                } else {
                    1
                };
                self.set_province_target(nation, attack.target_province, queued);
            }
            MissionData::DefendProvince { province, .. } => {
                self.set_province_target(nation, *province, queued)
            }
            MissionData::ControlSeaZone(navy) | MissionData::Escort(navy) => {
                if let Some(zone) = navy.target_zone {
                    self.set_zone_target(nation, usize::from(zone.get()), queued);
                }
            }
            MissionData::BlockadePort { port_zone, .. } => {
                self.set_zone_target(nation, usize::from(port_zone.get()), queued)
            }
            MissionData::ScatteredShips(_) | MissionData::Beachhead(_) => {}
        }
        let id = self.object_ids.mission();
        self.insert_mission(
            id,
            MissionState {
                nation: nation.nation(),
                data,
                path_nation,
                state: 2,
                importance_bits,
                held: false,
                marker,
            },
        );
    }

    fn advisory_province_score(
        &self,
        nation: MajorNationId,
        province: ProvinceId,
        zone: Option<OceanZoneId>,
    ) -> f32 {
        let Some(owner) = self.map.provinces[province].owner() else {
            return 0.0;
        };
        // Keep retail's multiplication order for ties at the scoring threshold.
        let major = MajorNationId::from_nation(owner).is_some();
        let strength = self.province_strength_factor(province, owner);
        let standing = self.standing_factor(nation, owner);
        let value = self.province_score_factor(nation, province);
        if let Some(zone) = zone {
            let score = self.zone_value_factor(zone) * value;
            let army = self.army_power_factor(owner);
            if major {
                score
                    * self.navy_zone_factor(zone, owner)
                    * standing
                    * self.navy_power_factor(owner)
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
            let army = self.army_power_factor(owner);
            let score = score * army * army;
            score * score
        }
    }

    fn army_power_factor(&self, selected: NationId) -> f32 {
        self.force_ratio_factor(selected, Self::military_power)
    }

    fn navy_power_factor(&self, selected: NationId) -> f32 {
        self.force_ratio_factor(selected, Self::naval_force)
    }

    fn force_ratio_factor(
        &self,
        selected: NationId,
        power: fn(&Self, MajorNationId) -> f32,
    ) -> f32 {
        let mut sum = 0.0_f32;
        let mut result = 0.0_f32;
        for slot in MajorNationId::all() {
            if !self.event_eligible(slot.nation()) {
                continue;
            }
            let power = power(self, slot);
            sum += power;
            if slot.nation() == selected {
                result = power;
            }
        }
        if result == 0.0 {
            result = 1.0;
        }
        let gps = self.nations.independent_major_count() as f32;
        (sum - -6.0) / (gps * result - -6.0)
    }

    fn province_strength_factor(&self, province: ProvinceId, selected: NationId) -> f32 {
        let owned = self.owned_regions_of(selected).len() as f32;
        let node = self.weighted_neighbor_score(province) as f32 * owned;
        (self.sum_weighted_neighbor_scores(selected) as f32 - -100.0) / (node - -100.0)
    }

    fn navy_zone_factor(&self, zone: OceanZoneId, selected: NationId) -> f32 {
        let Some(major) = MajorNationId::from_nation(selected) else {
            return 0.0;
        };
        let in_zone = self.navy_priority_in_zone(major, zone) as f32
            * self.zone_count_with_nation_bit(major) as f32;
        (self.navy_priority_total(major) as f32 - -6.0) / (in_zone - -6.0)
    }

    fn standing_factor(&self, nation: MajorNationId, selected: NationId) -> f32 {
        100.0 / f32::from(self.diplomacy.standings[nation.nation()][selected])
    }

    fn province_score_factor(&self, nation: MajorNationId, province: ProvinceId) -> f32 {
        let total = self.map.city_score_total;
        let mut result = self.map.provinces[province].city_score() as f32 / total as f32;
        if self.map.provinces[province].former_owner() == Some(nation.nation())
            && let Some(owner) = self.map.provinces[province].owner()
            && owner != nation.nation()
            && self.at_war(nation.nation(), owner)
        {
            result *= 1.5;
        }
        result
    }

    fn zone_value_factor(&self, zone: OceanZoneId) -> f32 {
        let global = self.global_zone_value_average();
        if global == 0 {
            return 0.0;
        }
        self.zone_value_average(zone) as f32 / global as f32
    }

    fn map_action_context_score(&mut self, nation: MajorNationId, zone: OceanZoneId) -> f32 {
        let active: Vec<NationId> = NationId::all()
            .filter(|&slot| self.nations.majors[&nation].economy.candidate_nation_flags[slot] != 0)
            .collect();
        let mut selected = NationId::new(0);
        let mut composite = 0.0_f32;
        match active.len() {
            0 => {
                let mut independents = Vec::new();
                for slot in MajorNationId::all().map(MajorNationId::nation) {
                    if slot == nation.nation()
                        || self.nations.common(slot).is_none()
                        || self.status_of(slot) != CountryStatus::Independent
                    {
                        continue;
                    }
                    insert_scored(
                        &mut independents,
                        (self.diplomacy.standings[nation.nation()][slot], slot),
                        &mut self.rng,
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
                    if self.nations.majors[&nation].economy.candidate_nation_flags[slot.nation()]
                        == 0
                    {
                        continue;
                    }
                    let priority = self.navy_priority_in_zone(slot, zone);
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
            let f2 = self.navy_power_factor(selected);
            let f4 = self.navy_zone_factor(zone, selected);
            let f5 = self.standing_factor(nation, selected);
            let f7 = self.zone_value_factor(zone);
            composite = f5 * f7 * f2 * f4;
        }
        composite
    }

    fn weighted_neighbor_score(&self, province: ProvinceId) -> i32 {
        self.stationed_units(province)
            .map(|unit| NEIGHBOR_UNIT_WEIGHT[unit.unit_type])
            .sum()
    }

    fn sum_weighted_neighbor_scores(&self, owner: NationId) -> i32 {
        self.owned_regions_of(owner)
            .iter()
            .map(|&province| self.weighted_neighbor_score(province))
            .sum()
    }

    fn navy_priority_in_zone(&self, nation: MajorNationId, zone: OceanZoneId) -> i32 {
        self.navy
            .ships()
            .map(|(_, ship)| ship)
            .filter(|ship| ship.nation == nation.nation() && ship.location == zone)
            .map(ship_studliness)
            .sum()
    }

    fn navy_priority_total(&self, nation: MajorNationId) -> i32 {
        self.navy
            .ships()
            .map(|(_, ship)| ship)
            .filter(|ship| ship.nation == nation.nation())
            .map(ship_studliness)
            .sum()
    }

    fn zone_count_with_nation_bit(&self, nation: MajorNationId) -> i32 {
        let bit = 1u16 << nation.get();
        self.ocean
            .zones
            .iter()
            .enumerate()
            .filter(|(ordinal, _)| {
                self.zone_nation_key_mask(OceanZoneId::new(*ordinal as u16)) & bit != 0
            })
            .count() as i32
    }

    pub(crate) fn zone_nation_key_mask(&self, zone: OceanZoneId) -> u16 {
        let mut mask = 0u16;
        for (_, ship) in self.navy.ships() {
            if ship.location == zone {
                mask |= 1 << ship.nation.get();
            }
        }
        mask
    }

    pub(crate) fn zone_value_average(&self, zone: OceanZoneId) -> i32 {
        match &self.ocean.zones[usize::from(zone.get())] {
            ZoneKind::PortZone(port) => {
                let Some(owner) = self.map[port.port_tile]
                    .owner_nation
                    .and_then(TileOwnerTag::nation)
                else {
                    return 0;
                };
                if !self.event_eligible(owner) {
                    return 0;
                }
                self.nations
                    .home_tile(owner)
                    .and_then(|home| self.map[home].province)
                    .map(|province| self.map.provinces[province].city_score())
                    .unwrap_or(0)
            }
            ZoneKind::Zone(zone) => {
                if zone.secondary_neighbors.is_empty() {
                    return 0;
                }
                let sum: i32 = zone
                    .secondary_neighbors
                    .iter()
                    .map(|&province| self.map.provinces[province].city_score())
                    .sum();
                sum / zone.secondary_neighbors.len() as i32
            }
        }
    }

    fn global_zone_value_average(&self) -> i32 {
        if self.ocean.zones.is_empty() {
            return 0;
        }
        let sum: i32 = (0..self.ocean.zones.len())
            .map(|ordinal| self.zone_value_average(OceanZoneId::new(ordinal as u16)))
            .sum();
        sum / self.ocean.zones.len() as i32
    }

    pub(crate) fn control_sea_zone_importance_bits(
        &self,
        nation: MajorNationId,
        target: OceanZoneId,
    ) -> u32 {
        (self.sea_zone_importance(nation.nation(), target)).to_bits()
    }

    pub(crate) fn sea_zone_importance(&self, nation: NationId, target: OceanZoneId) -> f32 {
        self.sea_zone_importance_score(nation, target) / MISSION_SCORE_DIVISOR
    }

    pub(crate) fn sea_zone_importance_score(&self, nation: NationId, target: OceanZoneId) -> f32 {
        let mut score = self.zone_value_average(target) as f32;
        for (_ordinal, kind) in self.ocean.zones.iter().enumerate().rev() {
            let ZoneKind::PortZone(port) = kind else {
                continue;
            };
            if port.zone.primary_neighbors.first().copied() != Some(target) {
                continue;
            }
            let owner = self.map[port.port_tile]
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
    fn province_mission_node_available(&self, province: ProvinceId, nation: MajorNationId) -> bool {
        let nation = nation.nation();
        self.map.has_nation_neighbor(province, nation)
            || self.map.has_second_degree_link(province, nation)
            || self.ocean.context_containing_province(province).is_some()
    }

    fn province_route(&self, nation: MajorNationId, province: ProvinceId) -> Option<ProvinceRoute> {
        let nation = nation.nation();
        if self.map.has_nation_neighbor(province, nation)
            || self.map.provinces[province]
                .adjacency()
                .iter()
                .any(|&neighbor| {
                    self.map.provinces[neighbor]
                        .owner()
                        .is_some_and(|owner| self.status_of(owner).is_colony_of(nation))
                })
        {
            return Some(ProvinceRoute::Direct);
        }
        if self.map.has_second_degree_link(province, nation) {
            return Some(ProvinceRoute::SecondDegree);
        }
        self.newest_context_containing_province(province)
            .map(ProvinceRoute::Overseas)
    }

    fn newest_context_containing_province(&self, province: ProvinceId) -> Option<OceanZoneId> {
        self.ocean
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
        &self,
        zone: OceanZoneId,
        nation: NationId,
    ) -> bool {
        self.ocean.zones[usize::from(zone.get())]
            .zone()
            .secondary_neighbors
            .iter()
            .any(|&province| self.map.provinces[province].owner() == Some(nation))
    }

    fn nation_has_war_relation(&self, nation: NationId) -> bool {
        NationId::all().any(|other| self.at_war(nation, other))
    }

    fn owned_regions_of(&self, nation: NationId) -> &[ProvinceId] {
        self.nations
            .common(nation)
            .map(|common| common.owned_regions())
            .unwrap_or(&[])
    }

    fn province_target(
        &self,
        nation: MajorNationId,
        province: ProvinceId,
    ) -> Option<AiTargetState> {
        self.nations.majors[&nation]
            .auto
            .as_ref()
            .map(|auto| auto.province_targets[province])
    }

    fn set_province_target(
        &mut self,
        nation: MajorNationId,
        province: ProvinceId,
        flag: AiTargetState,
    ) {
        if let Some(auto) = self.nations.majors[&nation].auto.as_mut() {
            auto.province_targets[province] = flag;
        }
    }

    fn zone_target(&self, nation: MajorNationId, ordinal: usize) -> Option<AiTargetState> {
        self.nations.majors[&nation]
            .auto
            .as_ref()
            .and_then(|auto| auto.zone_targets.get(ordinal).copied())
    }

    fn set_zone_target(&mut self, nation: MajorNationId, ordinal: usize, flag: AiTargetState) {
        if let Some(auto) = self.nations.majors[&nation].auto.as_mut()
            && let Some(slot) = auto.zone_targets.get_mut(ordinal)
        {
            *slot = flag;
        }
    }
}

fn insert_scored<T>(list: &mut Vec<(i16, T)>, candidate: (i16, T), rng: &mut RngState) {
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

fn ship_studliness(ship: &ShipState) -> i32 {
    let desc = crate::navy_orders::NAVY_DESCRIPTORS[ship.ship_type];
    let task_force = desc.task_force_weight;
    if task_force == 0 {
        return 0;
    }
    let quantity_term = i32::from(ship.experience) / 100;
    let navy_term = (quantity_term + desc.navy_priority_weight * 10 + 5) / 10;
    let resolve_term = (quantity_term + desc.resolve_weight * 10 + 5) / 10;
    ((navy_term + desc.calculate_weight) * 100 + resolve_term + i32::from(ship.strength))
        / task_force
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
