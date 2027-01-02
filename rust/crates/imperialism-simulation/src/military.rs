use crate::navy_orders::assessment::control_score;
use crate::navy_orders::execution::occupy_new_ship_zone;
use crate::navy_orders::{NavyPriorityTable, accumulate_ship_categories, navy_category_baselines};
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

/// The limits on `GetMilitaryPower` and `GetTotalNavalForce` stay fixed
/// through diplomacy, even when a colony contributes its army mid-turn.
#[derive(Default)]
pub(crate) struct MilitaryCapacity {
    reinforcements: i32,
    metalworks: i32,
    shipbuilding: i32,
}

impl MilitaryCapacity {
    pub(crate) fn new(
        production: &Production,
        stock: &Stockpile,
        workforce: &Workforce,
        technology: &TechnologyState,
    ) -> Self {
        let orders = &production.production_orders;
        let labor = i32::from(workforce.baseline_labor.low);
        let budget = i32::from(workforce.strength).min(labor);
        Self {
            reinforcements: budget.min(i32::from(stock[ResourceKind::Arms])),
            metalworks: i32::from(orders[CityFacilitySlot::Metalworks]),
            shipbuilding: technology.naval_production_capacity(
                i32::from(orders[CityFacilitySlot::LumberMill]),
                i32::from(orders[CityFacilitySlot::SteelMill]),
            ),
        }
    }

    pub(crate) fn army_strength(&self, army: i32) -> f32 {
        let reinforcement = self.reinforcements.min((army / 2).max(0)) as f32;
        let army = army as f32;
        let production = self.metalworks.min((army * 0.25) as i32);
        army + reinforcement + production as f32
    }

    pub(crate) fn naval_strength(&self, army: i32, navy: i32) -> f32 {
        let navy = navy as f32;
        let production = self.shipbuilding.min(navy as i32) as f32;
        let priority_cap = ((navy * 0.5) as i32).min(army) as f32;
        priority_cap + navy + production
    }
}

/// Count every unit and ship, including detached units and ships outside a fleet.
/// Maintenance depends on ownership and kind alone, regardless of strength.
pub fn military_arms(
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

pub(crate) fn register(app: &mut bevy_app::App) {
    app.add_observer(register_ship);
    app.add_observer(occupy_new_ship_zone);
    app.add_observer(commission_admiral);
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

pub(crate) fn navy_capitol_threatened<'a>(
    nation: MajorNationId,
    map: &MapMgr,
    ocean: &Ocean,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    navy: impl Iterator<Item = FightingShip<'a>>,
) -> bool {
    let Some(first) = capital_approach(nation.nation(), map, ocean) else {
        return false;
    };
    let mut friendly = NavyPriorityTable::default();
    let mut hostile = NavyPriorityTable::default();
    let baselines = navy_category_baselines(&technology.industry_enabled_by_slot);
    for ship @ (owner, zone, ..) in navy {
        if zone.0 != first {
            continue;
        }
        if owner.0 == nation.nation() {
            accumulate_ship_categories(ship, &mut friendly, &baselines, 1.0);
        }
        if diplomacy.relationships[nation.nation()][owner.0] == DiplomaticRelationship::War {
            accumulate_ship_categories(ship, &mut hostile, &baselines, 1.0);
        }
    }
    control_score(friendly) < control_score(hostile)
}

pub(crate) fn capital_approach(
    nation: NationId,
    map: &MapMgr,
    ocean: &Ocean,
) -> Option<OceanZoneId> {
    let port = ocean.first_port_for_nation(map, nation)?;
    ocean.zones[usize::from(port.get())]
        .zone()
        .primary_neighbors
        .first()
        .copied()
}

/// A strength comparison can involve every hostile province. Group the
/// stationed troops once, preserving the seniority order used for landings.
#[derive(Default)]
pub(crate) struct Garrison {
    pub owner: Option<NationId>,
    pub fort: FortLevel,
    troops: Vec<Troop>,
}

pub(crate) type DefendedProvinces<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static ProvinceId,
        &'static ProvinceOwner,
        &'static Fortification,
    ),
>;

pub(crate) fn garrisons<'a>(
    provinces: impl Iterator<Item = (Entity, &'a ProvinceId, &'a ProvinceOwner, &'a Fortification)>,
    armies: impl Iterator<Item = FightingUnit<'a>>,
) -> ProvinceTable<Garrison> {
    let mut stationed = bevy_ecs::entity::EntityHashMap::<Vec<Troop>>::default();
    for (_, _, &kind, &strength, &experience, station) in armies {
        if let Some(station) = station {
            stationed
                .entry(station.0)
                .or_default()
                .push((kind, strength, experience));
        }
    }
    let mut result = ProvinceTable::default();
    for (entity, &id, owner, fort) in provinces {
        result[id] = Garrison {
            owner: owner.0,
            fort: fort.0,
            troops: stationed.remove(&entity).unwrap_or_default(),
        };
    }
    result
}

impl Garrison {
    pub fn scores(&self) -> ActionClassScores {
        let mut scores = ActionClassScores::default();
        for &unit in &self.troops {
            accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT);
        }
        scores
    }
}

pub(crate) fn cross_nation_support_score(
    province: ProvinceId,
    map: &MapMgr,
    garrisons: &ProvinceTable<Garrison>,
    diplomacy: &DiplomacyState,
    landing_capacity: MajorNationTable<i32>,
) -> f32 {
    let Some(owner) = garrisons[province].owner else {
        return 0.0;
    };
    let enemies = ProvinceId::all().filter_map(|candidate| {
        let other = garrisons[candidate].owner?;
        (other != owner && at_war(other, owner, diplomacy)).then_some((candidate, other))
    });
    let mut scores = ActionClassScores::default();
    supporting_units(
        province,
        map,
        landing_capacity,
        enemies,
        |candidate| garrisons[candidate].troops.iter().copied(),
        |_, unit| accumulate_unit_priority(unit, &mut scores, 1.0, PROVINCE_UNIT_ORDER_WEIGHT),
    );
    support_score(scores, garrisons[province].fort)
}

pub(crate) type Troop = (MilitaryUnitKind, Strength, Experience);

/// Ground forces and marine landings share the same projection rule. Respect
/// the order of the provinces and their garrisons when spending landing capacity.
pub(crate) fn supporting_units<Units: IntoIterator<Item = Troop>>(
    province: ProvinceId,
    map: &MapMgr,
    mut budget: MajorNationTable<i32>,
    candidates: impl IntoIterator<Item = (ProvinceId, NationId)>,
    mut stationed: impl FnMut(ProvinceId) -> Units,
    mut contribute: impl FnMut(NationId, Troop),
) {
    for (candidate, owner) in candidates {
        let Some(major) = MajorNationId::from_nation(owner) else {
            continue;
        };
        let adjacent = map.provinces[province].adjacency.contains(&candidate);
        if !adjacent && (budget[major] <= 0 || !province_has_port(candidate, map)) {
            continue;
        }
        for unit in stationed(candidate) {
            if unit.0.is_militia_category() {
                continue;
            }
            if !adjacent {
                let cost = unit.0.arms_carried();
                if cost >= budget[major] {
                    continue;
                }
                budget[major] -= cost;
            }
            contribute(owner, unit);
        }
    }
}

pub(crate) fn support_score(scores: ActionClassScores, fort: FortLevel) -> f32 {
    // IsCapitolThreatened inverts the tactical scorer's fort/open-field rows.
    let profile = if fort != FortLevel::None {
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
    fn bound_for(&self, province: ProvinceId) -> impl Iterator<Item = (NationId, &FleetMembers)> {
        self.forces
            .iter()
            .filter_map(move |(owner, &order, &target, members)| {
                (order == TaskForceOrder::Marines && target == TaskForceTarget::Province(province))
                    .then_some((owner.0, members))
            })
    }

    fn arms(&self, members: &FleetMembers) -> i32 {
        self.ships
            .iter_many(members.iter())
            .flatten()
            .filter(|(_, strength)| strength.0 > 0)
            .map(|(&ship_type, _)| NAVY_ARMS_BY_SHIP_TYPE[ship_type])
            .sum()
    }

    pub(crate) fn capacity(&self, nation: NationId, province: ProvinceId) -> i32 {
        self.bound_for(province)
            .filter(|&(owner, _)| owner == nation)
            .map(|(_, members)| self.arms(members))
            .sum()
    }

    pub(crate) fn capacities(&self, province: ProvinceId) -> MajorNationTable<i32> {
        let mut capacity = MajorNationTable::default();
        for (owner, members) in self.bound_for(province) {
            if let Some(power) = MajorNationId::from_nation(owner) {
                capacity[power] += self.arms(members);
            }
        }
        capacity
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
