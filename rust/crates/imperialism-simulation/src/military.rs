use crate::army::garrison;
use crate::navy_orders::assessment::navy_zone_similarity_score;
use crate::navy_orders::execution::occupy_new_ship_zone;
use crate::ocean::first_port_zone_for_nation;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::system::SystemParam;
use enum_map::EnumMap;
use imperialism_model::*;

const MILITARY_MAINTENANCE_MULTIPLIER: i32 = 25;

pub(crate) const ARMY_POWER_WEIGHT: MilitaryUnitTable<i32> = MilitaryUnitTable::from_array([
    70, 137, 135, 164, 165, 211, 193, 300, 95, 243, 230, 265, 230, 275, 323, 549, 170, 450, 471,
    495, 493, 1010, 715, 913, 193, 260, 360, 200, 200, 200,
]);

pub(crate) const NAVY_ARMS_BY_SHIP_TYPE: ShipTypeTable<i32> =
    ShipTypeTable::from_array([0, 0, 0, 2, 5, 0, 0, 3, 6, 15, 0, 8, 24, 18]);

pub(crate) fn army_unit_power(nation: NationId, units: &FightingUnits) -> i32 {
    units
        .iter()
        .filter(|(_, owner, ..)| owner.0 == nation)
        .map(|(_, _, kind, ..)| kind.arms_required())
        .sum()
}

pub(crate) fn navy_arms(nation: NationId, navy: &FightingShips) -> i32 {
    navy.iter()
        .filter(|(owner, ..)| owner.0 == nation)
        .map(|(_, _, &ship_type, ..)| NAVY_ARMS_BY_SHIP_TYPE[ship_type])
        .sum()
}

/// `TGreatPower::GetMilitaryPower`.
pub(crate) fn military_power(
    nation: MajorNationId,
    nations: &NationEntities,
    production: &Query<&Production>,
    stockpiles: &Query<&Stockpile>,
    workforces: &Query<&Workforce>,
    units: &FightingUnits,
) -> f32 {
    army_strength(
        army_unit_power(nation.nation(), units),
        nations.read(nation, production),
        nations.read(nation, stockpiles),
        nations.read(nation, workforces),
    )
}

pub(crate) fn army_strength(
    army: i32,
    production: &Production,
    stock: &Stockpile,
    workforce: &Workforce,
) -> f32 {
    let labor = i32::from(workforce.baseline_labor.low);
    let budget = i32::from(workforce.strength).min(labor);
    let arms = i32::from(stock[ResourceKind::Arms]);
    let reinforcement = budget.min(arms).min((army / 2).max(0)) as f32;
    let metalworks = i32::from(production.production_orders[CityFacilitySlot::Metalworks]);
    let army = army as f32;
    let production = metalworks.min((army * 0.25) as i32);
    army + reinforcement + production as f32
}

/// `TGreatPower::GetTotalNavalForce`.
pub(crate) fn naval_force(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &NationEntities,
    production: &Query<&Production>,
    units: &FightingUnits,
    navy_state: &FightingShips,
) -> f32 {
    naval_strength(
        army_unit_power(nation.nation(), units),
        navy_arms(nation.nation(), navy_state),
        nations.read(nation, production),
        technology,
    )
}

pub(crate) fn naval_strength(
    army: i32,
    navy: i32,
    production: &Production,
    technology: &TechnologyState,
) -> f32 {
    let orders = &production.production_orders;
    let ship_production = technology.naval_production_capacity(
        i32::from(orders[CityFacilitySlot::LumberMill]),
        i32::from(orders[CityFacilitySlot::SteelMill]),
    );
    let navy = navy as f32;
    let production = ship_production.min(navy as i32) as f32;
    let priority_cap = ((navy * 0.5) as i32).min(army) as f32;
    priority_cap + navy + production
}

pub(crate) fn military_power_score(
    nation: MajorNationId,
    units: &FightingUnits,
    navy: &FightingShips,
) -> i32 {
    army_unit_power(nation.nation(), units) + navy_arms(nation.nation(), navy) + 4
}

/// Count every unit and ship, including detached units and ships outside a fleet.
/// Maintenance depends on ownership and kind alone, regardless of strength.
pub(crate) fn military_arms(
    units: Query<(&Owner, &MilitaryUnitKind)>,
    ships: Query<(&Owner, &ShipType)>,
) -> NationTable<i32> {
    let mut arms = NationTable::default();
    for (owner, kind) in &units {
        arms[owner.0] += kind.arms_required();
    }
    for (owner, &kind) in &ships {
        arms[owner.0] += NAVY_ARMS_BY_SHIP_TYPE[kind];
    }
    arms
}

/// `TGreatPower::PayForMilitary` writes expenses even when the last unit is gone.
pub(crate) fn charge_maintenance(arms: i32, treasury: &mut Treasury, budget: &mut MilitaryBudget) {
    budget.military_expenses = arms * MILITARY_MAINTENANCE_MULTIPLIER;
    treasury.0 -= budget.military_expenses;
}

pub(crate) fn observe_commands(world: &mut World) {
    world.add_observer(register_ship);
    world.add_observer(occupy_new_ship_zone);
    world.add_observer(commission_admiral);
}

#[derive(EntityEvent)]
struct LaunchShip {
    entity: Entity,
}

#[derive(EntityEvent)]
pub(crate) struct ShipLaunched {
    pub entity: Entity,
}

/// `TShip::IShip`. The caller can assign an admiral to the new ship immediately.
pub(crate) fn launch_ship(
    nation: NationId,
    kind: ShipType,
    zone: OceanZoneId,
    aggression: NavalAggression,
    commands: &mut Commands,
) -> Entity {
    let entity = commands
        .spawn((
            kind,
            Owner(nation),
            SeaZone(zone),
            JoinsOrder(true),
            aggression,
            Strength(crate::city::ship_stock_cap(kind)),
            Experience(0),
            ShipSelection::Available,
        ))
        .id();
    commands.trigger(LaunchShip { entity });
    entity
}

// Register each ship before naming the next. Two launches in one order can
// draw the same name, in which case the second must consume another draw.
fn register_ship(
    launch: On<LaunchShip>,
    owners: Query<&Owner>,
    names: Query<&UnitName, With<ShipId>>,
    mut rng: ResMut<SimulationRng>,
    mut ids: ResMut<ObjectIdAllocator>,
    mut roster: ResMut<FleetRoster>,
    mut commands: Commands,
) {
    let nation = owners.get(launch.entity).unwrap().0;
    let name = unused_name(nation, &mut rng, |name| {
        names.iter().any(|existing| existing.0 == name)
    });
    let id = ids.ship();
    commands.entity(launch.entity).insert((id, name));
    roster.ships.insert(id, launch.entity);
    commands.trigger(ShipLaunched {
        entity: launch.entity,
    });
}

#[derive(Event)]
pub(crate) struct CommissionAdmiral {
    pub nation: NationId,
    pub flagship: Option<Entity>,
}

fn commission_admiral(
    order: On<CommissionAdmiral>,
    names: Query<&UnitName, With<AdmiralId>>,
    mut rng: ResMut<SimulationRng>,
    mut ids: ResMut<ObjectIdAllocator>,
    mut roster: ResMut<FleetRoster>,
    mut commands: Commands,
) {
    let name = unused_name(order.nation, &mut rng, |name| {
        names.iter().any(|existing| existing.0 == name)
    });
    let id = ids.admiral();
    let mut admiral = commands.spawn((id, Owner(order.nation), name, Experience(0)));
    if let Some(ship) = order.flagship {
        admiral.insert(Leads(ship));
    }
    roster.admirals.insert(id, admiral.id());
}

/// Draw names until no ship, or no admiral, has it.
fn unused_name(
    nation: NationId,
    rng: &mut SimulationRng,
    taken: impl Fn(&str) -> bool,
) -> UnitName {
    loop {
        let name = crate::mapped_flavor_text::generate_ethnic_name(&mut rng.zone_status, nation);
        if !taken(&name) {
            return UnitName(name);
        }
    }
}

/// `TGreatPower::IsCapitolThreatened` for both land (mode 0) and navy (mode 1).
pub(crate) fn is_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    units: &FightingUnits,
    navy: &FightingShips,
    landings: &Landings,
) -> bool {
    land_capitol_threatened(
        nation, map, provinces, owners, forts, diplomacy, nations, homes, units, landings,
    ) || navy_capitol_threatened(nation, map, ocean, technology, diplomacy, navy)
}

pub(crate) fn land_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    units: &FightingUnits,
    landings: &Landings,
) -> bool {
    let Some(capitol) = capitol_province(nation.nation(), map, nations, homes) else {
        return false;
    };
    stationed_unit_scores(provinces[capitol], units).similarity(TACTICAL_COMPOSITION.baseline)
        < cross_nation_support_score(
            capitol, map, provinces, owners, forts, diplomacy, units, landings,
        )
}

pub(crate) fn navy_capitol_threatened(
    nation: MajorNationId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: &FightingShips,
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
    navy_zone_similarity_score(first, |owner| owner == nation.nation(), technology, navy)
        < navy_zone_similarity_score(
            first,
            |owner| diplomacy.relationships[nation.nation()][owner] == DiplomaticRelationship::War,
            technology,
            navy,
        )
}

/// `TCountry::GetCapitolProvince`: the province/city record of the nation's home tile.
pub fn capitol_province(
    nation: NationId,
    map: &MapMgr,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
) -> Option<ProvinceId> {
    let home = nations.get(nation, homes).and_then(|home| home.0)?;
    map[home].province
}

pub(crate) fn stationed_unit_scores(province: Entity, units: &FightingUnits) -> ActionClassScores {
    let mut scores = ActionClassScores::default();
    for unit in garrison(province, units) {
        accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
    }
    scores
}

pub(crate) fn cross_nation_support_score(
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    diplomacy: &DiplomacyState,
    units: &FightingUnits,
    landings: &Landings,
) -> f32 {
    let Some(owner) = provinces.read(province, owners).0 else {
        return 0.0;
    };
    let mut scores = ActionClassScores::default();
    let mut budget =
        MajorNationTable::from_fn(|nation| landings.capacity(nation.nation(), province));
    for candidate in ProvinceId::all() {
        let Some(candidate_owner) = provinces.read(candidate, owners).0 else {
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
        if map.provinces[province].adjacency.contains(&candidate) {
            for unit in garrison(provinces[candidate], units) {
                if !unit.0.is_militia_category() {
                    accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
                }
            }
        } else if budget[candidate_major] > 0 && province_has_port(candidate, map) {
            for unit in garrison(provinces[candidate], units) {
                if unit.0.is_militia_category() {
                    continue;
                }
                let cost = unit.0.arms_carried();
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
    let profile = if provinces.read(province, forts).0 != FortLevel::None {
        TACTICAL_COMPOSITION.open_field
    } else {
        TACTICAL_COMPOSITION.fort_siege
    };
    scores.similarity(profile)
}

/// The arms that a nation's marine landings can put ashore.
#[derive(SystemParam)]
pub struct Landings<'w, 's> {
    forces: Query<
        'w,
        's,
        (
            &'static Owner,
            &'static TaskForceOrder,
            &'static TaskForceTarget,
            &'static FleetMembers,
        ),
    >,
    ships: Query<'w, 's, (&'static ShipType, &'static Strength)>,
}

impl Landings<'_, '_> {
    pub(crate) fn capacity(&self, nation: NationId, province: ProvinceId) -> i32 {
        self.forces
            .iter()
            .filter(|&(owner, &order, &target, _)| {
                owner.0 == nation
                    && order == TaskForceOrder::Marines
                    && target == TaskForceTarget::Province(province)
            })
            .flat_map(|(.., members)| self.ships.iter_many(members.iter()).flatten())
            .filter(|(_, strength)| strength.0 > 0)
            .map(|(&ship_type, _)| NAVY_ARMS_BY_SHIP_TYPE[ship_type])
            .sum()
    }
}

pub(crate) fn province_has_port(province: ProvinceId, map: &MapMgr) -> bool {
    map.provinces[province]
        .linked_tiles
        .iter()
        .any(|&tile| map[tile].flags.contains(TileFlags::PORT))
}

pub(crate) const PROVINCE_UNIT_ORDER_WEIGHT: f32 = 33.0;

pub(crate) fn accumulate_unit_priority(
    (kind, strength, experience): (MilitaryUnitKind, Strength, Experience),
    scores: &mut ActionClassScores,
    scale: f32,
    weight: f32,
) {
    let UnitTypeStats {
        classes: stats,
        dampen,
    } = UNIT_TYPE_STATS[kind];
    // The retail code stores the two factors and each vector component as
    // floats, but evaluates the products with double constants on the x87.
    let strength = f64::from(strength.0) * 0.002;
    let experience = 1.0 + f64::from(experience.0 / 100) * 0.1;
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

pub type NavalAggressionTable<T> = EnumMap<NavalAggression, T>;
