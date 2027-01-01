//! The defense minister's initial missions and orders for a military turn.

use crate::diplomacy_phase::{event_eligible, status_of};
use crate::military::{ARMY_POWER_WEIGHT, NAVY_ARMS_BY_SHIP_TYPE, army_strength, naval_strength};
use crate::missions::ActingPower;
use crate::provinces::{has_nation_neighbor, has_second_degree_link};
use crate::{FightingShip, FightingShips, FightingUnits, ProvinceOwners};
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::{ScheduleSystem, SystemParam};
use imperialism_model::AiTargetState::{Candidate, MissionQueued, Unmarked};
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

pub(crate) const MISSION_SCORE_DIVISOR: f32 = 5000.0;

const PORT_FRIENDLY_MULTIPLIER: f32 = 1.5;

const PORT_FOREIGN_MULTIPLIER: f32 = 1.25;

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

/// A new mission goes to the tail of its power's queue. Commands reserve the
/// entity immediately so the roster and object IDs follow the same order.
#[derive(SystemParam)]
pub(crate) struct NewMissions<'w, 's> {
    commands: Commands<'w, 's>,
    ids: ResMut<'w, ObjectIdAllocator>,
    roster: ResMut<'w, MissionRoster>,
}

impl NewMissions<'_, '_> {
    fn spawn(
        &mut self,
        nation: NationId,
        objective: MissionObjective,
        path: PathNation,
        importance: Importance,
        forces: impl Bundle,
    ) {
        let marker = match objective {
            MissionObjective::AttackProvince(_) => 1,
            MissionObjective::Invade(_) => 3,
            _ => 0,
        };
        let mission = self.commands.spawn((
            self.ids.mission(),
            Owner(nation),
            objective,
            path,
            MissionStage(2),
            importance,
            Held(false),
            MissionMarker(marker),
            forces,
        ));
        self.roster.queues[nation].push(mission.id());
    }

    /// The same isolation check applies at setup and on acquiring a province.
    fn defend_province(
        &mut self,
        nation: NationId,
        province: ProvinceId,
        links: &ProvinceLinks,
        auto: &mut AutoGreatPowerState,
    ) {
        if !links.available(nation, province) {
            auto.province_targets[province] = Unmarked;
            return;
        }
        auto.province_targets[province] = MissionQueued;
        self.spawn(
            nation,
            MissionObjective::DefendProvince(province),
            PathNation(None),
            Importance(0.0),
            ArmyAssignment::default(),
        );
    }

    fn defend_zone(
        &mut self,
        nation: NationId,
        zone: OceanZoneId,
        port: Option<OceanZoneId>,
        importance: f32,
    ) {
        let escort = Some(zone) == port;
        self.spawn(
            nation,
            if escort {
                MissionObjective::Escort
            } else {
                MissionObjective::ControlSeaZone
            },
            PathNation(None),
            Importance(if escort { 0.0 } else { importance }),
            NavyAssignment {
                target_zone: Some(zone),
                resolved_port_zone: escort.then_some(zone),
                ..Default::default()
            },
        );
    }
}

/// `TAutoGreatPower::CreateInitialMissions`. Mission IDs follow ascending
/// nation order, even though setup places capitals in reverse.
pub(crate) fn initial_missions(
    nations: Res<NationEntities>,
    mut powers: Query<(&NationId, &HomeTile, &Holdings, &mut AutoGreatPowerState)>,
    links: ProvinceLinks,
    mut missions: NewMissions,
) {
    let mut ordered = powers.iter_many_mut(nations.in_slot_order()).matched();
    while let Some((&nation, home, held, mut auto)) = ordered.fetch_next() {
        if home.0.is_none() {
            continue;
        }
        for &province in &held.0 {
            missions.defend_province(nation, province, &links, &mut auto);
        }
        let Some(port) = links.ocean.first_port_for_nation(&links.map, nation) else {
            continue;
        };
        // Only the link present when this port was created counts. Later
        // ports can append reverse links and always have larger ordinals.
        let Some(&neighbor) = links.ocean.zones[usize::from(port.get())]
            .zone()
            .primary_neighbors
            .first()
            .filter(|other| other.get() < port.get())
        else {
            continue;
        };
        for zone in [neighbor, port] {
            if let Some(target) = auto.zone_targets.get_mut(usize::from(zone.get())) {
                *target = MissionQueued;
            }
            missions.defend_zone(nation, zone, Some(port), 0.0);
        }
        missions.spawn(
            nation,
            MissionObjective::ScatteredShips,
            PathNation(None),
            Importance(0.001),
            NavyAssignment::default(),
        );
    }
}

pub(crate) fn defend_acquired_province(
    In((nation, province)): In<(MajorNationId, ProvinceId)>,
    nations: Res<NationEntities>,
    mut powers: Query<&mut AutoGreatPowerState>,
    links: ProvinceLinks,
    mut missions: NewMissions,
) {
    if let Some(mut auto) = nations.get_mut(nation, &mut powers) {
        missions.defend_province(nation.nation(), province, &links, &mut auto);
    }
}

#[derive(SystemParam)]
pub(crate) struct ProvinceLinks<'w, 's> {
    map: Res<'w, MapMgr>,
    provinces: Res<'w, ProvinceEntities>,
    owners: ProvinceOwners<'w, 's>,
    ocean: Res<'w, Ocean>,
}

impl ProvinceLinks<'_, '_> {
    fn owner(&self, province: ProvinceId) -> Option<NationId> {
        self.provinces.read(province, &self.owners).0
    }

    /// `TMapMgr::IsProvinceIsolated` checks the nation itself. Colony links
    /// are considered later when scoring the route.
    fn available(&self, nation: NationId, province: ProvinceId) -> bool {
        has_nation_neighbor(province, nation, &self.map, &self.provinces, &self.owners)
            || has_second_degree_link(province, nation, &self.map, &self.provinces, &self.owners)
            || self.ocean.context_containing_province(province).is_some()
    }

    fn route(
        &self,
        nation: NationId,
        province: ProvinceId,
        nations: &NationEntities,
        statuses: &Query<&CountryStatus>,
    ) -> Option<ProvinceRoute> {
        if self.map.provinces[province]
            .adjacency
            .iter()
            .any(|&neighbor| {
                self.owner(neighbor).is_some_and(|owner| {
                    owner == nation || status_of(owner, nations, statuses).is_colony_of(nation)
                })
            })
        {
            return Some(ProvinceRoute::Direct);
        }
        if has_second_degree_link(province, nation, &self.map, &self.provinces, &self.owners) {
            return Some(ProvinceRoute::SecondDegree);
        }
        // GetSeaZoneAdjacentTo starts at the head of the newest-first list.
        let ordinal = self
            .ocean
            .zones
            .iter()
            .rposition(|zone| zone.zone().secondary_neighbors.contains(&province))?;
        Some(ProvinceRoute::Overseas(OceanZoneId::new(ordinal as u16)))
    }
}

/// `TAutoGreatPower::SelectAndQueueAdvisoryMapMissions` for one power.
pub(crate) fn advisory_orders() -> ScheduleConfigs<ScheduleSystem> {
    (mark_candidates, select_mission.pipe(queue_orders)).chain()
}

fn mark_candidates(
    acting: Res<ActingPower>,
    links: ProvinceLinks,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    holdings: Query<&Holdings>,
    mut powers: Query<(
        &Rivals,
        &mut InteriorCivilianState,
        &mut AutoGreatPowerState,
    )>,
    diplomacy: Res<DiplomacyState>,
    mut rng: ResMut<SimulationRng>,
) {
    let nation = acting.id.nation();
    let (rivals, mut interior, mut auto) = powers.get_mut(acting.entity).unwrap();
    let targets = &mut auto.province_targets;
    for province in ProvinceId::all() {
        if targets[province] == Candidate {
            targets[province] = Unmarked;
        }
    }

    let mut mark_enemy = |enemy: NationId| {
        for &province in &nations.read(enemy, &holdings).0 {
            if targets[province] == Unmarked && links.available(nation, province) {
                targets[province] = Candidate;
            }
        }
    };
    for rival in nations.ids().filter(|&id| rivals.0[id] != 0) {
        mark_enemy(rival);
        if MajorNationId::from_nation(rival).is_some() && event_eligible(rival, &nations, &statuses)
        {
            for colony in nations.minors().map(MinorNationId::nation) {
                if nations.read(colony, &statuses).is_colony_of(rival) {
                    mark_enemy(colony);
                }
            }
        }
    }

    let needs = &mut interior.historical_need_by_resource;
    if nation_has_war_relation(nation, &diplomacy) {
        for resource in ADVISORY_RESOURCE_KINDS {
            needs[resource] = 0;
        }
        return;
    }
    let allied = |owner: NationId| {
        diplomacy.relationships[nation][owner] == DiplomaticRelationship::Alliance
    };
    for resource in ADVISORY_RESOURCE_KINDS {
        if needs[resource] < 5 {
            continue;
        }
        let mut ranked = Vec::new();
        for province in ProvinceId::all() {
            let Some(owner) = links.owner(province) else {
                continue;
            };
            if targets[province] != Unmarked
                || allied(owner)
                || matches!(status_of(owner, &nations, &statuses), CountryStatus::ColonyOf(master) if allied(master))
                || i32::from(links.map.provinces[province].resource_presence_mask)
                    & (1 << resource as i32)
                    == 0
            {
                continue;
            }
            let penalty = match links.route(nation, province, &nations, &statuses) {
                Some(ProvinceRoute::Direct) => 0,
                Some(ProvinceRoute::SecondDegree) => 20,
                Some(ProvinceRoute::Overseas(_)) => 40,
                None => continue,
            };
            let mut score = diplomacy.standings[nation][owner].wrapping_add(penalty);
            if MajorNationId::from_nation(owner).is_some()
                && event_eligible(owner, &nations, &statuses)
            {
                score = score.wrapping_add(20);
            }
            insert_scored(&mut ranked, (score, province), &mut rng);
        }
        for (_, province) in ranked.into_iter().take(2) {
            if links.available(nation, province) {
                targets[province] = Candidate;
            }
        }
    }
}

/// Both sorted lists compare from the front and draw once for each tied
/// comparison, including ties below the last candidate we keep.
fn insert_scored<T>(list: &mut Vec<(i16, T)>, candidate: (i16, T), rng: &mut SimulationRng) {
    let index = list
        .iter()
        .position(|(score, _)| {
            candidate.0 < *score || (candidate.0 == *score && rng.next_crt_rand() % 2 == 0)
        })
        .unwrap_or(list.len());
    list.insert(index, candidate);
}

fn nation_has_war_relation(nation: NationId, diplomacy: &DiplomacyState) -> bool {
    NationId::all().any(|other| at_war(nation, other, diplomacy))
}

/// Orders can change diplomatic relations and fleet membership, but not
/// garrison strength or ship positions. Score both populations once per turn.
#[derive(Resource, Default)]
pub(crate) struct RelativeForces {
    army: NationTable<f32>,
    navy: NationTable<f32>,
    garrisons: ProvinceTable<i32>,
    priority: Vec<MajorNationTable<i32>>,
    total: MajorNationTable<i32>,
    occupied: MajorNationTable<i32>,
    masks: Vec<u16>,
}

impl RelativeForces {
    fn zone_factor(&self, zone: OceanZoneId, nation: NationId) -> f32 {
        let Some(major) = MajorNationId::from_nation(nation) else {
            return 0.0;
        };
        let local = self.priority[usize::from(zone.get())][major] as f32;
        (self.total[major] as f32 + 6.0) / (local * self.occupied[major] as f32 + 6.0)
    }
}

pub(crate) fn relative_forces(
    nations: Res<NationEntities>,
    powers: Query<(
        &NationId,
        &CountryStatus,
        &Production,
        &Stockpile,
        &Workforce,
    )>,
    technology: Res<TechnologyState>,
    units: FightingUnits,
    provinces: Query<&ProvinceId>,
    ships: FightingShips,
    ocean: Res<Ocean>,
    mut forces: ResMut<RelativeForces>,
) {
    let mut land = NationTable::<i32>::default();
    let mut sea = NationTable::<i32>::default();
    let mut scores = RelativeForces {
        priority: vec![MajorNationTable::default(); ocean.zones.len()],
        masks: vec![0; ocean.zones.len()],
        ..Default::default()
    };
    for (_, owner, &kind, _, _, station) in &units {
        land[owner.0] += kind.arms_required();
        if let Some(station) = station {
            scores.garrisons[*provinces.get(station.0).unwrap()] += ARMY_POWER_WEIGHT[kind];
        }
    }
    for ship in &ships {
        let (owner, location, &kind, ..) = ship;
        let Some(major) = MajorNationId::from_nation(owner.0) else {
            continue;
        };
        sea[owner.0] += NAVY_ARMS_BY_SHIP_TYPE[kind];
        let value = ship_studliness(ship);
        scores.total[major] += value;
        let zone = usize::from(location.0.get());
        if let Some(mask) = scores.masks.get_mut(zone) {
            let bit = 1 << major.get();
            if *mask & bit == 0 {
                scores.occupied[major] += 1
            }
            *mask |= bit;
            scores.priority[zone][major] += value;
        }
    }
    let mut count = 0.0;
    let mut total_army = 0.0;
    let mut total_navy = 0.0;
    for (&nation, status, production, stock, workforce) in
        powers.iter_many(nations.in_slot_order()).matched()
    {
        if *status == CountryStatus::Independent {
            count += 1.0;
        }
        if !crate::military_phase::eligible_great_power(status) {
            continue;
        }
        scores.army[nation] = army_strength(land[nation], production, stock, workforce);
        scores.navy[nation] = naval_strength(land[nation], sea[nation], production, &technology);
        total_army += scores.army[nation];
        total_navy += scores.navy[nation];
    }
    let ratio = |total: f32, power: f32| {
        let power = if power == 0.0 { 1.0 } else { power };
        (total + 6.0) / (count * power + 6.0)
    };
    for nation in NationId::all() {
        scores.army[nation] = ratio(total_army, scores.army[nation]);
        scores.navy[nation] = ratio(total_navy, scores.navy[nation]);
    }
    *forces = scores;
}

fn select_mission(
    forces: Res<RelativeForces>,
    acting: Res<ActingPower>,
    links: ProvinceLinks,
    zones: ZoneValues,
    holdings: Query<&Holdings>,
    mut powers: Query<(&Rivals, &Ministers, &mut AutoGreatPowerState)>,
    diplomacy: Res<DiplomacyState>,
    mut rng: ResMut<SimulationRng>,
    roster: Res<MissionRoster>,
    markers: Query<&MissionMarker>,
) -> Option<AdvisoryRoute> {
    let nation = acting.id.nation();
    let (rivals, ministers, mut auto) = powers.get_mut(acting.entity).unwrap();
    let mut best = None;
    let mut best_score = 0.0;
    let mut best_direct = None;
    let standing = |other: NationId| 100.0 / f32::from(diplomacy.standings[nation][other]);
    let average = zones.average();
    let zone_value = |zone| {
        if average == 0 {
            0.0
        } else {
            zones.value(zone) as f32 / average as f32
        }
    };

    for province in ProvinceId::all() {
        if auto.province_targets[province] != Candidate {
            continue;
        }
        let route = match links.route(nation, province, &zones.nations, &zones.statuses) {
            Some(ProvinceRoute::Direct) => AdvisoryRoute::Attack(province),
            Some(ProvinceRoute::Overseas(zone)) => AdvisoryRoute::Invade(province, zone),
            // A secondary link needs our own province. A friendly link would
            // already be direct, so the different owners give this route zero.
            // Keep the flag and suppress the overseas fallback.
            Some(ProvinceRoute::SecondDegree) => continue,
            None => {
                auto.province_targets[province] = Unmarked;
                continue;
            }
        };
        // Keep the multiplication order of ScoreProvinceByMode for ties at
        // the minister's threshold.
        let score = links.owner(province).map_or(0.0, |owner| {
            let major = MajorNationId::from_nation(owner).is_some();
            let held = zones
                .nations
                .get(owner, &holdings)
                .map_or(&[][..], |held| held.0.as_slice());
            let local = forces.garrisons[province] as f32 * held.len() as f32;
            let total: i32 = held.iter().map(|&id| forces.garrisons[id]).sum();
            let strength = (total as f32 + 100.0) / (local + 100.0);
            let mut value = zones.city_score(province) as f32 / zones.map.city_score_total as f32;
            if zones.map.provinces[province].former_owner == Some(nation)
                && nation != owner
                && at_war(nation, owner, &diplomacy)
            {
                value *= 1.5;
            }
            let army = forces.army[owner];
            if let AdvisoryRoute::Invade(_, zone) = route {
                let score = zone_value(zone) * value;
                if major {
                    score
                        * forces.zone_factor(zone, owner)
                        * standing(owner)
                        * forces.navy[owner]
                        * strength
                        * army
                } else {
                    score * standing(owner) * strength * army
                }
            } else {
                let score = value * standing(owner) * strength;
                if !major {
                    return score;
                }
                let score = score * army * army;
                score * score
            }
        });
        if matches!(route, AdvisoryRoute::Attack(_))
            && best_direct.is_none_or(|(previous, _)| score > previous)
        {
            best_direct = Some((score, route));
        }
        if score > best_score {
            best_score = score;
            best = Some(route);
        }
    }

    for (ordinal, kind) in zones.ocean.zones.iter().enumerate().rev() {
        if auto.zone_targets.get(ordinal) != Some(&Candidate) {
            continue;
        }
        let zone = OceanZoneId::new(ordinal as u16);
        let score = match zone_rival(
            nation,
            rivals,
            &zones,
            &diplomacy,
            &forces.priority[ordinal],
            &mut rng,
        ) {
            Some(other) => {
                standing(other)
                    * zone_value(zone)
                    * forces.navy[other]
                    * forces.zone_factor(zone, other)
            }
            None => 1.0,
        };
        if score > best_score {
            best_score = score;
            best = Some(match kind {
                ZoneKind::PortZone(_) => AdvisoryRoute::Blockade(zone),
                ZoneKind::Zone(_) => AdvisoryRoute::DefendZone(zone),
            });
        }
    }

    let best = best?;
    let skill = usize::try_from(ministers.defense_minister_skill_index)
        .expect("defense minister skill is a table row");
    if best.threshold(&TIER_THRESHOLDS[skill]) < best_score {
        return Some(best);
    }
    let (_, direct) = best_direct?;
    let at_war_without_attack = nation_has_war_relation(nation, &diplomacy)
        && !markers
            .iter_many(&roster.queues[nation])
            .matched()
            .any(|marker| marker.0 & 1 != 0);
    at_war_without_attack.then_some(direct)
}

/// With no rival, retail rebuilds the relationship list for *each* candidate
/// zone. With several, it scores a zone with no rival fleet as a flat 1.0.
fn zone_rival(
    nation: NationId,
    rivals: &Rivals,
    zones: &ZoneValues,
    diplomacy: &DiplomacyState,
    fleet: &MajorNationTable<i32>,
    rng: &mut SimulationRng,
) -> Option<NationId> {
    let mut active = NationId::all().filter(|&other| rivals.0[other] != 0);
    let Some(first) = active.next() else {
        let mut ranked = Vec::new();
        for other in zones.nations.majors().map(MajorNationId::nation) {
            if other != nation
                && *zones.nations.read(other, &zones.statuses) == CountryStatus::Independent
            {
                insert_scored(
                    &mut ranked,
                    (diplomacy.standings[nation][other], other),
                    rng,
                );
            }
        }
        return Some(ranked.first().map_or(NationId::new(0), |&(_, other)| other));
    };
    if active.next().is_none() {
        return Some(first);
    }
    let mut best = None;
    let mut priority = 0;
    for other in MajorNationId::all().filter(|other| rivals.0[other.nation()] != 0) {
        let force = fleet[other];
        if force > priority {
            priority = force;
            best = Some(other.nation());
        }
    }
    best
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

/// Strategic values use coastal city scores at sea, and the owner's capital
/// at a port. Mission creation and subsequent reviews use the same weighting.
#[derive(SystemParam)]
pub(crate) struct ZoneValues<'w, 's> {
    pub(crate) map: Res<'w, MapMgr>,
    pub(crate) ocean: Res<'w, Ocean>,
    provinces: Res<'w, ProvinceEntities>,
    scores: Query<'w, 's, &'static CityScore>,
    pub(crate) nations: Res<'w, NationEntities>,
    pub(crate) statuses: Query<'w, 's, &'static CountryStatus>,
    homes: Query<'w, 's, &'static HomeTile>,
}

impl ZoneValues<'_, '_> {
    fn city_score(&self, province: ProvinceId) -> i32 {
        self.provinces.read(province, &self.scores).0
    }

    fn value(&self, zone: OceanZoneId) -> i32 {
        match &self.ocean.zones[usize::from(zone.get())] {
            ZoneKind::PortZone(port) => self.map[port.port_tile]
                .owner_nation
                .and_then(TileOwnerTag::nation)
                .filter(|&owner| event_eligible(owner, &self.nations, &self.statuses))
                .and_then(|owner| self.nations.get(owner, &self.homes)?.0)
                .and_then(|home| self.map[home].province)
                .map_or(0, |province| self.city_score(province)),
            ZoneKind::Zone(zone) => {
                let coast = &zone.secondary_neighbors;
                let sum: i32 = coast
                    .iter()
                    .map(|&province| self.city_score(province))
                    .sum();
                sum.checked_div(coast.len() as i32).unwrap_or(0)
            }
        }
    }

    fn average(&self) -> i32 {
        let count = self.ocean.zones.len();
        let sum: i32 = (0..count)
            .map(|ordinal| self.value(OceanZoneId::new(ordinal as u16)))
            .sum();
        sum.checked_div(count as i32).unwrap_or(0)
    }

    pub(crate) fn score(&self, nation: NationId, target: OceanZoneId) -> f32 {
        let mut score = self.value(target) as f32;
        for (_, port) in self.ocean.port_zones().rev() {
            if port.zone.primary_neighbors.first() != Some(&target) {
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

    pub(crate) fn importance(&self, nation: NationId, target: OceanZoneId) -> f32 {
        self.score(nation, target) / MISSION_SCORE_DIVISOR
    }
}

fn queue_orders(
    In(route): In<Option<AdvisoryRoute>>,
    acting: Res<ActingPower>,
    mut autos: Query<&mut AutoGreatPowerState>,
    zones: ZoneValues,
    owners: ProvinceOwners,
    forces: Res<RelativeForces>,
    diplomacy: Res<DiplomacyState>,
    mut missions: NewMissions,
) {
    let nation = acting.id.nation();
    let mut auto = autos.get_mut(acting.entity).unwrap();
    let home = zones.ocean.first_port_for_nation(&zones.map, nation);
    if let Some(route) = route {
        match route {
            AdvisoryRoute::Attack(target) | AdvisoryRoute::Invade(target, _) => {
                // A beachhead belongs to the invasion. Only its province is marked.
                auto.province_targets[target] = MissionQueued;
                let path = PathNation(zones.provinces.read(target, &owners).0);
                let attack = Attack {
                    present_province: None,
                    target_province: target,
                    amassing_province: None,
                };
                let army = ArmyAssignment::default();
                if let AdvisoryRoute::Invade(_, zone) = route {
                    let beachhead = NavyAssignment {
                        target_zone: Some(zone),
                        ..Default::default()
                    };
                    missions.spawn(
                        nation,
                        MissionObjective::Invade(attack),
                        path,
                        Importance(0.0),
                        (army, beachhead),
                    );
                } else {
                    missions.spawn(
                        nation,
                        MissionObjective::AttackProvince(attack),
                        path,
                        Importance(0.0),
                        army,
                    );
                }
            }
            AdvisoryRoute::Blockade(port) => {
                let ordinal = usize::from(port.get());
                auto.zone_targets[ordinal] = MissionQueued;
                let target_zone = zones.ocean.zones[ordinal]
                    .zone()
                    .primary_neighbors
                    .first()
                    .copied();
                let importance = target_zone.map_or(0.0, |target| zones.importance(nation, target));
                missions.spawn(
                    nation,
                    MissionObjective::BlockadePort(port),
                    PathNation(None),
                    Importance(importance),
                    NavyAssignment {
                        target_zone,
                        ..Default::default()
                    },
                );
            }
            AdvisoryRoute::DefendZone(zone) => {
                auto.zone_targets[usize::from(zone.get())] = MissionQueued;
                missions.defend_zone(nation, zone, home, zones.importance(nation, zone));
            }
        }
    }

    if !zones.nations.majors().any(|other| {
        at_war(other.nation(), nation, &diplomacy)
            && event_eligible(other.nation(), &zones.nations, &zones.statuses)
    }) {
        return;
    }
    for (ordinal, status) in auto
        .zone_targets
        .iter_mut()
        .take(zones.ocean.zones.len())
        .enumerate()
        .rev()
    {
        let zone = OceanZoneId::new(ordinal as u16);
        if *status == MissionQueued
            || !zone_has_secondary_neighbor_owner(
                zone,
                nation,
                &zones.provinces,
                &owners,
                &zones.ocean,
            )
        {
            continue;
        }
        let mask = forces.masks[ordinal];
        // The queued check is outside the inner loop. Two enemies in one
        // previously unguarded zone get two missions, in nation order.
        for other in MajorNationId::all().map(MajorNationId::nation) {
            if other != nation
                && at_war(nation, other, &diplomacy)
                && mask & (1 << other.get()) != 0
            {
                *status = MissionQueued;
                missions.defend_zone(nation, zone, home, zones.importance(nation, zone));
            }
        }
    }
}

#[test]
fn tied_timber_candidates_draw_in_ranking_order_and_attack_in_province_order() {
    use crate::test_support::{game_state, seed_province};
    use crate::{NationAccess, StartGame};

    let mut state = game_state();
    let power = MajorNationId::new(0);
    let nation = power.nation();
    let enemy = MajorNationId::new(1);
    let ai = state.nations.major_mut(power);
    ai.auto = Some(AutoGreatPowerState::default());
    ai.economy.interior_civilian.historical_need_by_resource[ResourceKind::Timber] = 5;
    state.diplomacy.standings[nation][enemy.nation()] = 1;
    seed_province(&mut state, 0, 0, &[1, 2, 3, 4]);
    for id in 1..=4 {
        seed_province(&mut state, id, 1, &[0]);
        let province = ProvinceId::new(id);
        state
            .nations
            .major_mut(enemy)
            .common
            .owned_regions
            .add(province);
        state.map.provinces[province].resource_presence_mask = 1 << ResourceKind::Timber as u8;
        state.provinces[province].city_score = 100;
    }
    state.map.city_score_total = 400;
    // From seed 8, the first two ties insert at the front. Province 4
    // loses against all three entries, even though only two will advance.
    state.rng.seed_crt(8);
    let mut expected = state.rng;
    for _ in 0..5 {
        expected.next_crt_rand();
    }
    let mut world = state.start();
    crate::missions::run_step(
        power,
        &mut world,
        (relative_forces, advisory_orders()).chain(),
    );

    assert_eq!(*world.resource::<SimulationRng>(), expected);
    let targets = &world.nation::<AutoGreatPowerState>(power).province_targets;
    assert_eq!(
        &targets.as_array()[1..=4],
        &[Unmarked, MissionQueued, Candidate, Unmarked]
    );
    let queue = &world.resource::<MissionRoster>().queues[nation];
    assert_eq!(queue.len(), 1);
    let Some(MissionObjective::AttackProvince(attack)) = world.get(queue[0]) else {
        panic!("expected an attack");
    };
    assert_eq!(attack.target_province, ProvinceId::new(2));
}
