use crate::army_orders::stationed_units;
use crate::combat_moves::normalized_province_owner;
use crate::navy_orders::assessment::navy_zone_similarity_score;
use crate::navy_orders::execution::occupy_new_ship_zone;
use crate::navy_orders::roster::free_task_force;
use crate::ocean::first_port_zone_for_nation;
use crate::*;
use bevy_ecs::prelude::{Res, ResMut, Resource, World};
use enum_map::{Enum, EnumMap};
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

const MILITARY_MAINTENANCE_MULTIPLIER: i32 = 25;

const NAVY_ARMS_BY_SHIP_TYPE: ShipTypeTable<i32> =
    ShipTypeTable::from_array([0, 0, 0, 2, 5, 0, 0, 3, 6, 15, 0, 8, 24, 18]);

/// Shared process-local identity allocator for retail pointer-like objects.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Resource, Serialize)]
#[serde(transparent)]
pub struct ObjectIdAllocator(u32);

impl ObjectIdAllocator {
    fn next(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }

    pub fn ship(&mut self) -> ShipId {
        ShipId(self.next())
    }

    pub fn task_force(&mut self) -> TaskForceId {
        TaskForceId(self.next())
    }

    pub fn admiral(&mut self) -> AdmiralId {
        AdmiralId(self.next())
    }

    pub fn mission(&mut self) -> MissionId {
        MissionId(self.next())
    }
}

pub(crate) fn insert_mission(id: MissionId, mission: MissionState, world: &mut World) {
    let nation = mission.nation;
    let position = world.access(|missions: Res<Missions>| {
        missions
            .iter()
            .enumerate()
            .filter_map(|(index, (_, queued))| (queued.nation == nation).then_some(index + 1))
            .next_back()
            .unwrap_or_else(|| {
                missions
                    .values()
                    .position(|queued| queued.nation.get() > nation.get())
                    .unwrap_or(missions.len())
            })
    });
    world
        .resource_mut::<Missions>()
        .shift_insert(position, id, mission);
}

/// TNavyMission::Free also retires its task force. Invasion missions
/// own their naval assignment through the beachhead.
pub(crate) fn remove_mission(id: MissionId, world: &mut World) {
    if let Some(mission) = world.resource_mut::<Missions>().shift_remove(&id)
        && let Some(force) = mission.data.navy().and_then(|navy| navy.task_force)
    {
        free_task_force(force, world);
    }
}

pub(crate) fn army_unit_power(nation: NationId, military_units: &MilitaryUnits) -> i32 {
    military_units
        .values()
        .filter(|unit| unit.nation == nation)
        .map(|unit| unit.unit_type.arms_required())
        .sum()
}

pub(crate) fn navy_arms(nation: NationId, navy: &Navy) -> i32 {
    navy.ships()
        .map(|(_, ship)| ship)
        .filter(|ship| ship.nation == nation)
        .map(|ship| NAVY_ARMS_BY_SHIP_TYPE[ship.ship_type])
        .sum()
}

/// `TGreatPower::GetMilitaryPower`.
pub(crate) fn military_power(
    nation: MajorNationId,
    nations: &Nations,
    military_units: &MilitaryUnits,
) -> f32 {
    let army = army_unit_power(nation.nation(), military_units) as f32;
    let city = &nations.majors[&nation].city;
    let reinforcement = {
        let labor = i32::from(city.population.baseline_labor.low);
        let budget = i32::from(city.population.strength).min(labor);
        let arms = i32::from(city.stockpile[ResourceKind::Arms]);
        budget
            .min(arms)
            .min((army_unit_power(nation.nation(), military_units) / 2).max(0)) as f32
    };
    let metalworks = i32::from(city.production_orders[CityFacilitySlot::Metalworks]);
    let production = metalworks.min((army * 0.25) as i32);
    army + reinforcement + production as f32
}

/// `TGreatPower::GetTotalNavalForce`.
pub(crate) fn naval_force(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy_state: &Navy,
) -> f32 {
    let city = &nations.majors[&nation].city;
    let ship_production = technology.naval_production_capacity(
        i32::from(city.production_orders[CityFacilitySlot::LumberMill]),
        i32::from(city.production_orders[CityFacilitySlot::SteelMill]),
    );
    let navy = navy_arms(nation.nation(), navy_state) as f32;
    let production = ship_production.min(navy as i32) as f32;
    let army = army_unit_power(nation.nation(), military_units);
    let priority_cap = ((navy * 0.5) as i32).min(army) as f32;
    priority_cap + navy + production
}

pub(crate) fn military_power_score(
    nation: MajorNationId,
    military_units: &MilitaryUnits,
    navy: &Navy,
) -> i32 {
    let nation_id = nation.nation();
    military_units
        .values()
        .filter(|unit| unit.nation == nation_id)
        .map(|unit| unit.unit_type.arms_required())
        .sum::<i32>()
        + navy
            .ships()
            .map(|(_, ship)| ship)
            .filter(|ship| ship.nation == nation_id)
            .map(|ship| NAVY_ARMS_BY_SHIP_TYPE[ship.ship_type])
            .sum::<i32>()
        + 4
}

/// Charges one major nation for its current army and navy.
pub fn pay_for_military(
    nation: MajorNationId,
    nations: &mut Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
) {
    let arms = military_power_score(nation, military_units, navy) - 4;
    let charge = arms * MILITARY_MAINTENANCE_MULTIPLIER;

    let MajorNation {
        common,
        economy: major,
        ..
    } = &mut nations.majors[&nation];
    major.military_expenses = charge;
    common.treasury -= charge;
}

/// Inserts a ship. Retail newest-first traversal is explicit at its callers.
pub(crate) fn insert_ship(ship: ShipState, world: &mut World) -> ShipId {
    let id = world.resource_mut::<ObjectIdAllocator>().ship();
    world.resource_mut::<Navy>().insert_ship(id, ship);
    id
}

/// Retail `CreateNavyPrimaryOrderNodeAndAssignDisplayName` / `TShip::IShip`.
pub(crate) fn insert_named_ship(mut ship: ShipState, world: &mut World) -> ShipId {
    world.access(|mut rng: ResMut<RngState>, navy: Res<Navy>| {
        loop {
            ship.name =
                crate::mapped_flavor_text::generate_ethnic_name(&mut rng.zone_status, ship.nation);
            if !navy.ships().any(|(_, existing)| existing.name == ship.name) {
                break;
            }
        }
    });
    let id = insert_ship(ship, world);
    world.access(
        |turn: Res<TurnState>, mut map: ResMut<MapMgr>, ocean: Res<Ocean>, navy: Res<Navy>| {
            occupy_new_ship_zone(id, &turn, &mut map, &ocean, &navy)
        },
    );
    id
}

/// Retail `TAdmiral` construction and `NameThyself` duplicate retry.
pub(crate) fn insert_named_admiral(
    nation: NationId,
    ship: Option<ShipId>,
    world: &mut World,
) -> AdmiralId {
    let name = world.access(|mut rng: ResMut<RngState>, navy: Res<Navy>| {
        loop {
            let candidate =
                crate::mapped_flavor_text::generate_ethnic_name(&mut rng.zone_status, nation);
            if !navy
                .admirals()
                .any(|(_, existing)| existing.name == candidate)
            {
                break candidate;
            }
        }
    });
    let id = world.resource_mut::<ObjectIdAllocator>().admiral();
    world
        .resource_mut::<Navy>()
        .insert_admiral(
            id,
            AdmiralState {
                nation,
                name,
                experience: 0,
                ship,
            },
        )
        .expect("the ship was just recruited");
    id
}

pub fn ship(id: ShipId, navy: &Navy) -> Option<&ShipState> {
    navy.ship(id)
}

pub(crate) fn ships_in_zone_for_nation(
    zone: OceanZoneId,
    nation: NationId,
    navy: &Navy,
) -> impl Iterator<Item = ShipId> + '_ {
    navy.ships().rev().filter_map(move |(id, ship)| {
        (ship.location == zone && ship.nation == nation).then_some(id)
    })
}

pub fn task_force(id: TaskForceId, navy: &Navy) -> Option<&TaskForceState> {
    navy.task_force(id)
}

/// `TGreatPower::IsCapitolThreatened` for both land (mode 0) and navy (mode 1).
pub(crate) fn is_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
) -> bool {
    land_capitol_threatened(nation, map, diplomacy, nations, military_units, navy)
        || navy_capitol_threatened(nation, map, ocean, technology, diplomacy, navy)
}

pub(crate) fn land_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    nations: &Nations,
    military_units: &MilitaryUnits,
    navy: &Navy,
) -> bool {
    let Some(capitol) = capitol_province(nation.nation(), map, nations) else {
        return false;
    };
    stationed_unit_scores(capitol, military_units).similarity(TACTICAL_COMPOSITION.baseline)
        < cross_nation_support_score(capitol, map, diplomacy, military_units, navy)
}

pub(crate) fn navy_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: &Navy,
) -> bool {
    let Some(port) = first_port_zone_for_nation(nation.nation(), map, ocean) else {
        return false;
    };
    let neighbors = match &ocean.zones[usize::from(port.get())] {
        ZoneKind::PortZone(port) => &port.zone.primary_neighbors,
        ZoneKind::Zone(zone) => &zone.primary_neighbors,
    };
    let Some(&first) = neighbors.first() else {
        return false;
    };
    navy_zone_similarity_score(
        first,
        |ship| ship.nation == nation.nation(),
        technology,
        navy,
    ) < navy_zone_similarity_score(
        first,
        |ship| diplomacy.relationships[nation.nation()][ship.nation] == DiplomaticRelationship::War,
        technology,
        navy,
    )
}

/// `TCountry::GetCapitolProvince`: the province/city record of the nation's home tile.
pub fn capitol_province(nation: NationId, map: &MapMgr, nations: &Nations) -> Option<ProvinceId> {
    let home = nations.home_tile(nation)?;
    map[home].province
}

pub(crate) fn province_mission_importance_bits(
    province: ProvinceId,
    nation: NationId,
    map: &MapMgr,
    nations: &Nations,
) -> u32 {
    let record = &map.provinces[province];
    let mut score = record.city_score() as f32;
    let adjacent = record.adjacency();
    if !adjacent.is_empty() {
        let matches = adjacent
            .iter()
            .filter(|&&neighbor| normalized_province_owner(neighbor, map, nations) == Some(nation))
            .count();
        score = (f64::from(record.city_score()) * (matches as f64 / adjacent.len() as f64 + 1.0))
            as f32;
    }
    (score / 5000.0).to_bits()
}

pub(crate) fn stationed_unit_scores(
    province: ProvinceId,
    military_units: &MilitaryUnits,
) -> ActionClassScores {
    let mut scores = ActionClassScores::default();
    for unit in stationed_units(province, military_units) {
        accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
    }
    scores
}

pub(crate) fn cross_nation_support_score(
    province: ProvinceId,
    map: &MapMgr,
    diplomacy: &DiplomacyState,
    military_units: &MilitaryUnits,
    navy: &Navy,
) -> f32 {
    let Some(owner) = map.provinces[province].owner() else {
        return 0.0;
    };
    let mut scores = ActionClassScores::default();
    let mut budget =
        MajorNationTable::from_fn(|nation| invasion_capacity(nation.nation(), province, navy));
    for candidate in ProvinceId::all() {
        let Some(candidate_owner) = map.provinces[candidate].owner() else {
            continue;
        };
        let Some(candidate_major) = MajorNationId::from_nation(candidate_owner) else {
            continue;
        };
        if candidate_owner == owner
            || diplomacy.relationships[candidate_owner][owner] != DiplomaticRelationship::War
        {
            continue;
        }
        if map.provinces[province].adjacency().contains(&candidate) {
            for unit in stationed_units(candidate, military_units) {
                if !unit.unit_type.is_militia_category() {
                    accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
                }
            }
        } else if budget[candidate_major] > 0 && province_has_port(candidate, map) {
            for unit in stationed_units(candidate, military_units) {
                if unit.unit_type.is_militia_category() {
                    continue;
                }
                let cost = unit.unit_type.arms_carried();
                let remaining = &mut budget[candidate_major];
                if cost < *remaining {
                    accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
                    *remaining -= cost;
                }
            }
        }
    }
    // IsCapitolThreatened inverts the fort/open-field row sense used by the
    // tactical projection scorer: fort present uses the open-field profile.
    let profile = if map.provinces[province].fort_level() != FortLevel::None {
        TACTICAL_COMPOSITION.open_field
    } else {
        TACTICAL_COMPOSITION.fort_siege
    };
    scores.similarity(profile)
}

pub(crate) fn invasion_capacity(nation: NationId, province: ProvinceId, navy: &Navy) -> i32 {
    navy.task_forces()
        .filter(|(_, force)| {
            force.nation == nation
                && force.order == TaskForceOrder::Marines
                && force.target == TaskForceTarget::Province(province)
        })
        .flat_map(|(_, force)| force.ship_ids())
        .filter_map(|ship| crate::military::ship(ship, navy))
        .map(|ship| {
            if ship.strength > 0 {
                NAVY_ARMS_BY_SHIP_TYPE[ship.ship_type]
            } else {
                0
            }
        })
        .sum()
}

pub(crate) fn province_has_port(province: ProvinceId, map: &MapMgr) -> bool {
    map.provinces[province]
        .linked_tiles
        .iter()
        .any(|&tile| map[tile].flags.contains(TileFlags::PORT))
}

pub(crate) const PROVINCE_UNIT_ORDER_WEIGHT: f32 = 33.0;

/// Five action-class weights (`requiredEquipageByClass` / `GetAttribute(0..4)`).
/// Classes follow the tactical AI class table: infantry, cavalry, artillery,
/// armor, and support (sappers, engineers, generals).
#[derive(Clone, Copy, Default)]
pub(crate) struct ActionClassWeights {
    pub(crate) infantry: i16,
    pub(crate) cavalry: i16,
    pub(crate) artillery: i16,
    pub(crate) armor: i16,
    pub(crate) support: i16,
}

impl ActionClassWeights {
    const fn new(infantry: i16, cavalry: i16, artillery: i16, armor: i16, support: i16) -> Self {
        Self {
            infantry,
            cavalry,
            artillery,
            armor,
            support,
        }
    }

    pub(crate) const fn components(self) -> [i16; 5] {
        [
            self.infantry,
            self.cavalry,
            self.artillery,
            self.armor,
            self.support,
        ]
    }
}

/// Retail `g_awTacticalCompositionReferenceProfiles_00697870` rows 0–3.
pub(crate) struct TacticalCompositions {
    pub(crate) baseline: ActionClassWeights,
    pub(crate) fort_siege: ActionClassWeights,
    pub(crate) open_field: ActionClassWeights,
    pub(crate) fort_garrison: ActionClassWeights,
}

pub(crate) const TACTICAL_COMPOSITION: TacticalCompositions = TacticalCompositions {
    baseline: ActionClassWeights::new(40, 27, 0, 17, 16),
    fort_siege: ActionClassWeights::new(27, 36, 0, 17, 20),
    open_field: ActionClassWeights::new(26, 31, 20, 23, 0),
    fort_garrison: ActionClassWeights::new(40, 22, 0, 38, 0),
};

/// Scaled `GetAttribute` values from `g_UnitTypeStatTable_0066EB88`.
/// The seventh retail short is unused (divisor 0) and omitted.
#[derive(Clone, Copy)]
struct UnitTypeStats {
    classes: ActionClassWeights,
    dampen: i16,
}

impl UnitTypeStats {
    const fn new(
        infantry: i16,
        cavalry: i16,
        artillery: i16,
        armor: i16,
        support: i16,
        dampen: i16,
    ) -> Self {
        // GetAttribute and GetTypeAttribute use signed 32-bit multiplication
        // and division. Several late-game values exceed i16 when scaled by 100.
        const fn scale(raw: i16, divisor: i32) -> i16 {
            (raw as i32 * 100 / divisor) as i16
        }
        Self {
            classes: ActionClassWeights::new(
                scale(infantry, 150),
                scale(cavalry, 150),
                scale(artillery, 65),
                scale(armor, 75),
                scale(support, 100),
            ),
            dampen: scale(dampen, 250),
        }
    }
}

const UNIT_TYPE_STATS: MilitaryUnitTable<UnitTypeStats> = MilitaryUnitTable::from_array([
    UnitTypeStats::new(0x0026, 0x0014, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0032, 0x0019, 0x0001, 0x0001, 0x0023, 0x004b),
    UnitTypeStats::new(0x004b, 0x001e, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x005e, 0x002d, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0023, 0x0028, 0x0001, 0x0001, 0x0046, 0x0032),
    UnitTypeStats::new(0x0028, 0x005a, 0x0001, 0x0001, 0x003c, 0x0000),
    UnitTypeStats::new(0x000a, 0x0091, 0x001e, 0x0032, 0x0005, 0x0000),
    UnitTypeStats::new(0x001e, 0x0014, 0x003c, 0x0046, 0x0005, 0x0000),
    UnitTypeStats::new(0x005c, 0x0030, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x0082, 0x0046, 0x0001, 0x0001, 0x006e, 0x0087),
    UnitTypeStats::new(0x00dc, 0x0050, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x00fa, 0x0064, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x004d, 0x0064, 0x0001, 0x0001, 0x00dc, 0x006e),
    UnitTypeStats::new(0x007d, 0x00c8, 0x0001, 0x0001, 0x00b9, 0x0000),
    UnitTypeStats::new(0x0016, 0x00fa, 0x006e, 0x00f0, 0x000a, 0x0000),
    UnitTypeStats::new(0x006e, 0x0021, 0x00b9, 0x0113, 0x000a, 0x0000),
    UnitTypeStats::new(0x00ff, 0x0082, 0x0001, 0x0001, 0x005f, 0x0000),
    UnitTypeStats::new(0x015e, 0x00be, 0x0001, 0x0001, 0x0140, 0x00f0),
    UnitTypeStats::new(0x0258, 0x00dc, 0x0001, 0x0001, 0x0064, 0x0000),
    UnitTypeStats::new(0x02a3, 0x010e, 0x0001, 0x0001, 0x0064, 0x0000),
    UnitTypeStats::new(0x015e, 0x00fa, 0x0001, 0x0001, 0x02bc, 0x0000),
    UnitTypeStats::new(0x02bc, 0x0352, 0x0001, 0x0001, 0x0226, 0x0000),
    UnitTypeStats::new(0x0064, 0x0226, 0x01f4, 0x028a, 0x0096, 0x0000),
    UnitTypeStats::new(0x0258, 0x00a0, 0x0271, 0x03c0, 0x0028, 0x0000),
    UnitTypeStats::new(0x000d, 0x000a, 0x009b, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0030, 0x0020, 0x01c2, 0x0001, 0x001e, 0x0000),
    UnitTypeStats::new(0x00f0, 0x0078, 0x04b0, 0x0001, 0x0050, 0x0000),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
]);

impl MilitaryUnitKind {
    pub(crate) fn class_weights(self) -> ActionClassWeights {
        UNIT_TYPE_STATS[self].classes
    }
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Serialize)]
pub(crate) struct ActionClassScores {
    pub(crate) infantry: f32,
    pub(crate) cavalry: f32,
    pub(crate) artillery: f32,
    pub(crate) armor: f32,
    pub(crate) support: f32,
}

impl ActionClassScores {
    pub(crate) fn add_assign(&mut self, other: Self) {
        self.infantry += other.infantry;
        self.cavalry += other.cavalry;
        self.artillery += other.artillery;
        self.armor += other.armor;
        self.support += other.support;
    }

    pub(crate) fn subtract_assign(&mut self, other: Self) {
        self.infantry -= other.infantry;
        self.cavalry -= other.cavalry;
        self.artillery -= other.artillery;
        self.armor -= other.armor;
        self.support -= other.support;
    }

    pub(crate) fn components(self) -> [f32; 5] {
        [
            self.infantry,
            self.cavalry,
            self.artillery,
            self.armor,
            self.support,
        ]
    }
    pub(crate) fn similarity(self, profile: ActionClassWeights) -> f32 {
        let sum = self.infantry + self.cavalry + self.artillery + self.armor + self.support;
        #[allow(clippy::float_cmp)]
        if sum == 0.0 {
            return 0.0;
        }
        let accum = f64::from(class_diff(self.infantry, profile.infantry, sum))
            + f64::from(class_diff(self.cavalry, profile.cavalry, sum))
            + f64::from(class_diff(self.artillery, profile.artillery, sum))
            + f64::from(class_diff(self.armor, profile.armor, sum))
            + f64::from(class_diff(self.support, profile.support, sum));
        (f64::from(sum) * (1.0 - accum * 0.5)) as f32
    }
}

fn class_diff(component: f32, target: i16, sum: f32) -> f32 {
    let diff = (f64::from(component / sum) - f64::from(target) * 0.01) as f32;
    diff.abs()
}

pub(crate) fn accumulate_unit_priority(
    unit: &MilitaryUnitState,
    scores: &mut ActionClassScores,
    scale: f32,
    weight: f32,
) {
    let UnitTypeStats {
        classes: stats,
        dampen,
    } = UNIT_TYPE_STATS[unit.unit_type()];
    // The retail code stores the two factors and each vector component as
    // floats, but evaluates the products with double constants on the x87.
    let strength = f64::from(unit.strength()) * 0.002;
    let experience = 1.0 + f64::from(unit.experience() / 100) * 0.1;
    let scale = f64::from((strength * experience * f64::from(scale)) as f32);
    let dampen = f64::from((1.0 + f64::from(dampen) * f64::from(weight) * 0.0001) as f32);
    let add = |score: &mut f32, attribute: i16, factor: f64| {
        *score = (f64::from(*score) + f64::from(attribute) * factor) as f32;
    };
    add(
        &mut scores.infantry,
        stats.infantry,
        strength * scale * dampen,
    );
    add(&mut scores.cavalry, stats.cavalry, scale * dampen);
    add(&mut scores.artillery, stats.artillery, scale);
    add(&mut scores.armor, stats.armor, scale);
    add(&mut scores.support, stats.support, scale * dampen);
}

/// A ship in primary-list order. Runtime relationships use stable IDs; retail
/// ordinals are translated by `imperialism-formats`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ShipState {
    pub ship_type: ShipType,
    pub location: OceanZoneId,
    pub aggression: NavalAggression,
    pub nation: NationId,
    pub name: String,
    pub strength: i16,
    pub experience: i16,
    pub selection: ShipSelection,
}

/// Retail's three ship-selection flags: free, one-pass transient, and reserved.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum ShipSelection {
    Available,
    Transient,
    Reserved,
}

impl ShipSelection {
    pub const fn retail(self) -> i32 {
        match self {
            Self::Available => 0,
            Self::Transient => 1,
            Self::Reserved => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Available),
            1 => Some(Self::Transient),
            2 => Some(Self::Reserved),
            _ => None,
        }
    }
}

/// The three retail `agr0`–`agr2` navy engagement levels.
#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, PartialEq, Serialize)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum NavalAggression {
    Cautious,
    Balanced,
    Aggressive,
}

pub type NavalAggressionTable<T> = EnumMap<NavalAggression, T>;

impl NavalAggression {
    pub const fn retail(self) -> i32 {
        match self {
            Self::Cautious => 0,
            Self::Balanced => 1,
            Self::Aggressive => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Cautious),
            1 => Some(Self::Balanced),
            2 => Some(Self::Aggressive),
            _ => None,
        }
    }
}

/// A navy secondary-order node (`TAdmiral`) in head-first list order.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AdmiralState {
    pub nation: NationId,
    pub name: String,
    pub experience: i16,
    pub ship: Option<ShipId>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum TaskForceTarget {
    None,
    Zone(OceanZoneId),
    Province(ProvinceId),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i32)]
#[serde(try_from = "i32", into = "i32")]
pub enum TaskForceOrder {
    None = 0,
    Sail = 1,
    Patrol = 3,
    Transit = 4,
    Marines = 5,
    Blockade = 6,
    Escort = 7,
    Repair = 8,
    Evade = 9,
}

impl TryFrom<i32> for TaskForceOrder {
    type Error = &'static str;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::None,
            1 => Self::Sail,
            3 => Self::Patrol,
            4 => Self::Transit,
            5 => Self::Marines,
            6 => Self::Blockade,
            7 => Self::Escort,
            8 => Self::Repair,
            9 => Self::Evade,
            _ => return Err("unrecognized naval order"),
        })
    }
}

impl From<TaskForceOrder> for i32 {
    fn from(order: TaskForceOrder) -> Self {
        order as i32
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArmyMissionState {
    /// Exact IEEE-754 bits retained for deterministic mission scoring.
    pub required_equipage_bits: [u32; 5],
    pub units: IndexSet<MilitaryUnitId>,
}

/// The three target-selection stages used while assigning a navy mission.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum NavyMissionSelection {
    AssembleAtPort,
    EvadeAtTarget,
    ExecuteAtTarget,
}

impl NavyMissionSelection {
    pub const fn retail(self) -> i32 {
        match self {
            Self::AssembleAtPort => 0,
            Self::EvadeAtTarget => 1,
            Self::ExecuteAtTarget => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::AssembleAtPort),
            1 => Some(Self::EvadeAtTarget),
            2 => Some(Self::ExecuteAtTarget),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyMissionState {
    pub target_zone: Option<OceanZoneId>,
    pub resolved_port_zone: Option<OceanZoneId>,
    pub selected_ship: Option<ShipId>,
    pub task_force: Option<TaskForceId>,
    pub state: NavyMissionSelection,
    /// Exact IEEE-754 bits retained for deterministic mission scoring.
    pub required_equipage_bits: [u32; 4],
    pub ships: IndexMap<ShipId, bool>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AttackMissionState {
    pub army: ArmyMissionState,
    pub present_province: Option<ProvinceId>,
    pub target_province: ProvinceId,
    pub amassing_province: Option<ProvinceId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MissionData {
    AttackProvince(AttackMissionState),
    Invade {
        attack: AttackMissionState,
        beachhead: Option<NavyMissionState>,
    },
    DefendProvince {
        province: ProvinceId,
        army: ArmyMissionState,
    },
    ControlSeaZone(NavyMissionState),
    Escort(NavyMissionState),
    ScatteredShips(NavyMissionState),
    BlockadePort {
        navy: NavyMissionState,
        port_zone: OceanZoneId,
    },
    Beachhead(NavyMissionState),
}

impl MissionData {
    pub(crate) fn navy(&self) -> Option<&NavyMissionState> {
        match self {
            Self::ControlSeaZone(navy)
            | Self::Escort(navy)
            | Self::ScatteredShips(navy)
            | Self::Beachhead(navy) => Some(navy),
            Self::BlockadePort { navy, .. } => Some(navy),
            Self::Invade { beachhead, .. } => beachhead.as_ref(),
            Self::AttackProvince(_) | Self::DefendProvince { .. } => None,
        }
    }

    pub(crate) fn navy_mut(&mut self) -> Option<&mut NavyMissionState> {
        match self {
            Self::ControlSeaZone(navy)
            | Self::Escort(navy)
            | Self::ScatteredShips(navy)
            | Self::Beachhead(navy) => Some(navy),
            Self::BlockadePort { navy, .. } => Some(navy),
            Self::Invade { beachhead, .. } => beachhead.as_mut(),
            Self::AttackProvince(_) | Self::DefendProvince { .. } => None,
        }
    }

    pub(crate) fn army(&self) -> Option<&ArmyMissionState> {
        match self {
            Self::AttackProvince(attack) | Self::Invade { attack, .. } => Some(&attack.army),
            Self::DefendProvince { army, .. } => Some(army),
            Self::ControlSeaZone(_)
            | Self::Escort(_)
            | Self::ScatteredShips(_)
            | Self::BlockadePort { .. }
            | Self::Beachhead(_) => None,
        }
    }

    pub(crate) fn army_mut(&mut self) -> Option<&mut ArmyMissionState> {
        match self {
            Self::AttackProvince(attack) | Self::Invade { attack, .. } => Some(&mut attack.army),
            Self::DefendProvince { army, .. } => Some(army),
            Self::ControlSeaZone(_)
            | Self::Escort(_)
            | Self::ScatteredShips(_)
            | Self::BlockadePort { .. }
            | Self::Beachhead(_) => None,
        }
    }
}

/// Casualties, detached troops and eliminated armies must leave both the
/// national roster and every assignment. Preserve surviving roster order.
pub(crate) fn remove_military_units_where(
    remove: impl Fn(MilitaryUnitId, &MilitaryUnitState) -> bool,
    military_units: &mut MilitaryUnits,
    missions: &mut Missions,
) {
    let before = military_units.len();
    military_units.retain(|&id, unit| !remove(id, unit));
    if military_units.len() == before {
        return;
    }
    release_from_army_missions(missions, |id| !military_units.contains_key(&id));
}

/// Take units off every army assignment, keeping the order of the others.
pub(crate) fn release_from_army_missions(
    missions: &mut IndexMap<MissionId, MissionState>,
    released: impl Fn(MilitaryUnitId) -> bool,
) {
    for army in missions
        .values_mut()
        .filter_map(|mission| mission.data.army_mut())
    {
        army.units.retain(|&id| !released(id));
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MissionState {
    pub nation: NationId,
    pub data: MissionData,
    pub path_nation: Option<NationId>,
    /// Open retail lifecycle code; currently produced as 2 and preserved from saves.
    pub state: u8,
    /// Exact IEEE-754 importance-score bits.
    pub importance_bits: u32,
    /// Whether retail's AI assignment pass is currently holding this mission.
    pub held: bool,
    /// Open retail mission-status byte; bit zero is consumed by current retail AI logic.
    pub marker: u8,
}
