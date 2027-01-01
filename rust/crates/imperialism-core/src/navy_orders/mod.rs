//! Navy mission `GiveOrders`, hop-limited sail, and `CarryOutOrders` type 1/5/8.

use crate::advisory_missions::zone_nation_key_mask;
use crate::diplomacy_phase::at_war;
use crate::*;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};

const UNREACHED: i16 = 0x29a;

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
pub(crate) enum NavyPriorityComponent {
    Resolve,
    Strength,
    Descriptor,
    Industry,
}

impl NavyPriorityComponent {
    pub(crate) const ALL: [Self; 4] = [
        Self::Resolve,
        Self::Strength,
        Self::Descriptor,
        Self::Industry,
    ];
}

pub(crate) type NavyPriorityTable<T> = EnumMap<NavyPriorityComponent, T>;

/// Retail navy toolbar classes `cls0` through `cls3`.
#[derive(Clone, Copy, Debug, Enum, Eq, Ord, PartialEq, PartialOrd)]
#[repr(i16)]
pub enum NavyToolbarClass {
    Class0,
    Class1,
    Class2,
    Class3,
}

pub type NavyToolbarClassTable<T> = EnumMap<NavyToolbarClass, T>;

impl NavyToolbarClass {
    pub const fn from_retail(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::Class0),
            1 => Some(Self::Class1),
            2 => Some(Self::Class2),
            3 => Some(Self::Class3),
            _ => None,
        }
    }
}

/// Recovered navy-order descriptor columns. One semantic record; not the C++
/// dword-column layout.
#[derive(Clone, Copy, Debug)]
pub(crate) struct NavyOrderDescriptor {
    pub(crate) resolve_weight: i32,
    pub(crate) calculate_weight: i32,
    pub(crate) task_force_weight: i32,
    pub(crate) stock_cap: i32,
    pub(crate) navy_priority_weight: i32,
    pub(crate) resource_weight: i32,
    pub(crate) toolbar_class: Option<NavyToolbarClass>,
    pub(crate) descriptor_weight: i32,
    pub(crate) priority_tier: i32,
}

#[allow(clippy::too_many_arguments)]
const fn navy_descriptor(
    resolve_weight: i32,
    calculate_weight: i32,
    task_force_weight: i32,
    stock_cap: i32,
    navy_priority_weight: i32,
    resource_weight: i32,
    toolbar_class: Option<NavyToolbarClass>,
    descriptor_weight: i32,
    priority_tier: i32,
) -> NavyOrderDescriptor {
    NavyOrderDescriptor {
        resolve_weight,
        calculate_weight,
        task_force_weight,
        stock_cap,
        navy_priority_weight,
        resource_weight,
        toolbar_class,
        descriptor_weight,
        priority_tier,
    }
}

pub(crate) const NAVY_DESCRIPTORS: ShipTypeTable<NavyOrderDescriptor> =
    ShipTypeTable::from_array([
        navy_descriptor(0, 0, 0, 0, 0, 0, None, 0, 0),
        navy_descriptor(0, 0, 100, 600, 0, 2, None, 1, 0),
        navy_descriptor(0, 0, 95, 1000, 0, 4, None, 1, 0),
        navy_descriptor(300, 5, 90, 900, 4, 0, Some(NavyToolbarClass::Class1), 3, 1),
        navy_descriptor(600, 6, 80, 1700, 3, 0, Some(NavyToolbarClass::Class0), 2, 1),
        navy_descriptor(0, 0, 95, 900, 0, 8, None, 1, 0),
        navy_descriptor(0, 0, 100, 600, 0, 4, None, 1, 0),
        navy_descriptor(300, 7, 80, 700, 7, 0, Some(NavyToolbarClass::Class2), 5, 2),
        navy_descriptor(500, 8, 45, 1200, 5, 0, Some(NavyToolbarClass::Class3), 3, 2),
        navy_descriptor(
            1000,
            10,
            40,
            1800,
            6,
            0,
            Some(NavyToolbarClass::Class0),
            4,
            3,
        ),
        navy_descriptor(0, 0, 75, 1200, 0, 16, None, 1, 0),
        navy_descriptor(600, 9, 50, 1000, 8, 0, Some(NavyToolbarClass::Class1), 6, 3),
        navy_descriptor(
            2000,
            13,
            30,
            2800,
            7,
            0,
            Some(NavyToolbarClass::Class3),
            5,
            4,
        ),
        navy_descriptor(
            1800,
            13,
            45,
            2200,
            9,
            0,
            Some(NavyToolbarClass::Class2),
            6,
            4,
        ),
    ]);

/// Retail industrial-cost lookup used by navy category 3. Separate from the
/// arms table even though the numbers currently match.
const INDUSTRY_COST: ShipTypeTable<i16> =
    ShipTypeTable::from_array([0, 0, 0, 2, 5, 0, 0, 3, 6, 15, 0, 8, 24, 18]);

pub(crate) fn ship_stock_cap(ship_type: ShipType) -> i16 {
    NAVY_DESCRIPTORS[ship_type].stock_cap as i16
}

pub(crate) fn ship_creates_navy_object(ship_type: ShipType) -> bool {
    NAVY_DESCRIPTORS[ship_type].toolbar_class.is_some()
}

pub(crate) fn ship_capabilities(ship_type: ShipType) -> ShipCapabilities {
    let descriptor = NAVY_DESCRIPTORS[ship_type];
    ShipCapabilities {
        resolve_weight: descriptor.resolve_weight as i16,
        calculation_weight: descriptor.calculate_weight as i16,
        task_force_weight: descriptor.task_force_weight as i16,
        stock_capacity: descriptor.stock_cap as i16,
        navy_priority_weight: descriptor.navy_priority_weight as i16,
        resource_weight: descriptor.resource_weight as i16,
    }
}

pub(crate) fn navy_category_baselines(
    enabled: &IndustryCapabilityTable<bool>,
) -> NavyPriorityTable<i32> {
    let mut totals = NavyPriorityTable::default();
    let mut enabled_count = 0;
    for slot in IndustryCapabilitySlot::ALL.into_iter().skip(1) {
        let ship_type = ShipType::from_index(slot.retail())
            .expect("ship type index is inside the descriptor table");
        let descriptor = NAVY_DESCRIPTORS[ship_type];
        if descriptor.resolve_weight <= 0 || !enabled[slot] {
            continue;
        }
        enabled_count += 1;
        let calc = descriptor.calculate_weight;
        totals[NavyPriorityComponent::Resolve] += descriptor.resolve_weight * calc * calc;
        totals[NavyPriorityComponent::Strength] +=
            (calc * descriptor.stock_cap * 100) / descriptor.task_force_weight;
        totals[NavyPriorityComponent::Descriptor] += descriptor.navy_priority_weight;
        totals[NavyPriorityComponent::Industry] += i32::from(INDUSTRY_COST[ship_type]);
    }
    if enabled_count == 0 {
        return totals;
    }
    let half = enabled_count / 2;
    NavyPriorityTable::from_array(
        totals
            .as_array()
            .map(|total| (total + half) / enabled_count),
    )
}

pub(crate) fn ship_priority_contribution(
    (_, _, &ship_type, strength, experience): FightingShip<'_>,
    category: NavyPriorityComponent,
    baselines: &NavyPriorityTable<i32>,
) -> i32 {
    let divisor = baselines[category];
    if divisor == 0 {
        return 0;
    }
    let descriptor = NAVY_DESCRIPTORS[ship_type];
    match category {
        NavyPriorityComponent::Resolve => {
            let quantity_term = i32::from(experience.0 / 100) + descriptor.resolve_weight * 10 + 5;
            let weight = descriptor.calculate_weight;
            (quantity_term / 10 * weight * weight * 100) / divisor
        }
        NavyPriorityComponent::Strength => {
            let weight = descriptor.calculate_weight;
            (weight * i32::from(strength.0) * 10000) / (descriptor.task_force_weight * divisor)
        }
        NavyPriorityComponent::Descriptor => (descriptor.descriptor_weight * 100) / divisor,
        NavyPriorityComponent::Industry => {
            if strength.0 < 1 {
                0
            } else {
                (i32::from(INDUSTRY_COST[ship_type]) * 100) / divisor
            }
        }
    }
}

fn descriptor_weight(ship_type: ShipType) -> i32 {
    NAVY_DESCRIPTORS[ship_type].descriptor_weight
}

pub(crate) mod assessment;
pub(crate) mod execution;
pub(crate) mod map_action;
pub(crate) mod naval_battle;
pub(crate) mod player;
pub(crate) mod roster;

pub use execution::{NavyOrdersContinuation, PendingNavalBattle};
pub(crate) use map_action::NavyRosterTarget;
pub use map_action::{NavyFocus, NavyMapAction};
pub use naval_battle::{
    NavalBattleAction, NavyActionRejection, NavyBattle, NavyBattleProgress, NavyBattleStage,
    NavyTargeting, NavyUnit,
};
pub use player::{NavyOrder, NavyToolbarCounts};

/// The slowest selected ship sets the range for map orders, movement and escape.
pub(crate) fn slowest_selected_speed(
    members: &FleetMembers,
    ships: &Query<(&ShipType, &JoinsOrder)>,
) -> Option<i32> {
    ships
        .iter_many(members.iter())
        .flatten()
        .filter(|(_, joins)| joins.0)
        .map(|(&ship_type, _)| descriptor_weight(ship_type))
        .min()
}

pub(crate) fn zone_hop_distances_from(origin: OceanZoneId, ocean: &Ocean) -> Vec<i16> {
    let mut distances = vec![UNREACHED; ocean.zones.len()];
    let start = usize::from(origin.get());
    if start >= distances.len() {
        return distances;
    }
    distances[start] = 0;
    let mut queue = vec![origin];
    let mut head = 0;
    while head < queue.len() {
        let current = queue[head];
        head += 1;
        let current_index = usize::from(current.get());
        let next_level = distances[current_index] + 1;
        for &neighbor in &base_zone(current, ocean).primary_neighbors {
            let neighbor_index = usize::from(neighbor.get());
            if neighbor_index < distances.len() && next_level < distances[neighbor_index] {
                distances[neighbor_index] = next_level;
                queue.push(neighbor);
            }
        }
    }
    distances
}

fn safest_nearby_zone(
    zone: OceanZoneId,
    nation: NationId,
    map: &MapMgr,
    ocean: &Ocean,
    diplomacy: &DiplomacyState,
    navy: &FightingShips,
) -> Option<OceanZoneId> {
    let mut best = None;
    let mut best_wars = -1_i32;
    for &neighbor in &base_zone(zone, ocean).primary_neighbors {
        if is_port_zone(neighbor, ocean) && !port_owned_by(neighbor, nation, map, ocean) {
            continue;
        }
        let mask = zone_nation_key_mask(neighbor, navy);
        let wars = MajorNationId::all()
            .filter(|other| {
                mask & (1 << other.get()) != 0 && at_war(nation, other.nation(), diplomacy)
            })
            .count() as i32;
        if wars > best_wars {
            best_wars = wars;
            best = Some(neighbor);
        }
    }
    best
}

fn is_port_zone(zone: OceanZoneId, ocean: &Ocean) -> bool {
    matches!(
        ocean.zones.get(usize::from(zone.get())),
        Some(ZoneKind::PortZone(_))
    )
}

fn port_owned_by(zone: OceanZoneId, nation: NationId, map: &MapMgr, ocean: &Ocean) -> bool {
    let Some(ZoneKind::PortZone(port)) = ocean.zones.get(usize::from(zone.get())) else {
        return false;
    };
    map[port.port_tile].owner_nation == Some(TileOwnerTag::from_nation(nation))
}

fn base_zone(zone: OceanZoneId, ocean: &Ocean) -> &Zone {
    ocean.zones[usize::from(zone.get())].zone()
}

impl NavyMissionState {
    pub(crate) fn destination(&self) -> Option<OceanZoneId> {
        match self.state {
            NavyMissionSelection::AssembleAtPort => self.resolved_port_zone,
            NavyMissionSelection::EvadeAtTarget | NavyMissionSelection::ExecuteAtTarget => {
                self.target_zone
            }
        }
    }
}

const NAVY_CONTROL_PROFILE: NavyPriorityTable<i16> = NavyPriorityTable::from_array([40, 40, 20, 0]);
const NAVY_ESCORT_PROFILE: NavyPriorityTable<i16> = NavyPriorityTable::from_array([40, 30, 30, 0]);

fn navy_required_from_profile(profile: NavyPriorityTable<i16>, total: f32) -> [u32; 4] {
    profile.as_array().map(|weight| {
        // Retail multiplies the two float operands first, then promotes that product for
        // the final multiply by the double-precision 0.01 global.
        ((f64::from(f32::from(weight) * total) * 0.01) as f32).to_bits()
    })
}

fn hop_distance(distances: &[i16], zone: OceanZoneId) -> i16 {
    distances
        .get(usize::from(zone.get()))
        .copied()
        .unwrap_or(UNREACHED)
}

/// `TShip::GetTurnDistanceTo` rounds partial turns up.
pub(crate) fn ship_turn_distance(ship_type: ShipType, zone: OceanZoneId, distances: &[i16]) -> i16 {
    let speed = descriptor_weight(ship_type) as i16;
    if speed == 0 {
        return UNREACHED;
    }
    (hop_distance(distances, zone) + speed - 1) / speed
}

/// `AddShipToCategoryVector` uses integer division for the first three
/// categories. Industry retains its distance weight even on damaged ships.
pub(crate) fn accumulate_ship_categories(
    ship: FightingShip<'_>,
    vector: &mut NavyPriorityTable<f32>,
    baselines: &NavyPriorityTable<i32>,
    weight: f32,
) {
    let (_, _, &ship_type, strength, _) = ship;
    let cap = ship_stock_cap(ship_type);
    if cap == 0 {
        return;
    }
    let strength_scale = f32::from(strength.0 / cap) * weight;
    for component in NavyPriorityComponent::ALL {
        let score = ship_priority_contribution(ship, component, baselines) as f32;
        vector[component] += match component {
            NavyPriorityComponent::Industry => score * weight,
            _ => score * strength_scale,
        };
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::military::navy_capitol_threatened;
    use crate::navy_orders::assessment::navy_zone_similarity_score;
    use crate::test_support::{add_ship, game_state};
    use bevy_ecs::prelude::Res;

    pub(super) fn frigate(
        nation: NationId,
        location: OceanZoneId,
        aggression: NavalAggression,
    ) -> ShipRecord {
        ShipRecord {
            ship_type: ShipType::Frigate,
            location,
            aggression,
            nation,
            name: String::new(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        }
    }

    pub(super) fn opposing_forces(
        state: &mut GameSnapshot,
        attacker: NationId,
        defender: NationId,
        location: OceanZoneId,
    ) -> [(ShipId, TaskForceId); 2] {
        [
            encounter_force(state, attacker, location, TaskForceOrder::Patrol),
            encounter_force(state, defender, location, TaskForceOrder::Blockade),
        ]
    }

    pub(super) fn encounter_force(
        state: &mut GameSnapshot,
        nation: NationId,
        location: OceanZoneId,
        order: TaskForceOrder,
    ) -> (ShipId, TaskForceId) {
        let ship = state.object_ids.ship();
        let force = state.object_ids.task_force();
        state
            .navy
            .insert_ship(ship, frigate(nation, location, NavalAggression::Balanced));
        state
            .navy
            .insert_task_force(
                force,
                TaskForceRecord::from_parts(
                    NavalAggression::Balanced,
                    order,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    [(ship, true)].into_iter().collect(),
                ),
            )
            .unwrap();
        (ship, force)
    }

    pub(super) fn zone(neighbors: Vec<OceanZoneId>) -> Zone {
        Zone {
            primary_neighbors: neighbors,
            ..Zone::default()
        }
    }

    #[test]
    fn frigate_contribution_is_nonzero_for_enabled_types() {
        let enabled = IndustryCapabilityTable::from_array([
            true, true, true, true, true, false, false, false, false, false, false, false, false,
            false,
        ]);
        let baselines = navy_category_baselines(&enabled);
        let mut state = game_state();
        let id = add_ship(
            &mut state,
            frigate(
                NationId::new(0),
                OceanZoneId::new(0),
                NavalAggression::Cautious,
            ),
        );
        state.read(|roster: Res<FleetRoster>, navy: FightingShips| {
            let ship = navy.get(roster.ship(id).unwrap()).unwrap();
            for component in [
                NavyPriorityComponent::Resolve,
                NavyPriorityComponent::Descriptor,
            ] {
                assert!(ship_priority_contribution(ship, component, &baselines) > 0);
            }
        });
    }

    #[test]
    fn damaged_ship_contributes_only_distance_weighted_industry() {
        let mut state = game_state();
        let zone = OceanZoneId::new(0);
        let id = add_ship(
            &mut state,
            frigate(NationId::new(0), zone, NavalAggression::Cautious),
        );
        assert_eq!(
            state.read(|technology: Res<TechnologyState>, navy: FightingShips| {
                navy_zone_similarity_score(zone, |_| true, &technology, &navy)
            }),
            153.4
        );
        let ship = &mut state.navy[id];
        ship.ship_type = ShipType::ShipOfTheLine;
        ship.strength = 1600;
        let baselines = navy_category_baselines(&state.technology.industry_enabled_by_slot);
        let mut vector = NavyPriorityTable::default();
        state.read(|roster: Res<FleetRoster>, navy: FightingShips| {
            let ship = navy.get(roster.ship(id).unwrap()).unwrap();
            let (_, zone, &ship_type, ..) = ship;
            assert_eq!(ship_turn_distance(ship_type, zone.0, &[2]), 1);
            assert_eq!(ship_turn_distance(ship_type, zone.0, &[3]), 2);
            accumulate_ship_categories(ship, &mut vector, &baselines, 0.8);
        });
        assert_eq!(*vector.as_array(), [0.0, 0.0, 0.0, 100.0]);
        assert_eq!(
            state.read(|technology: Res<TechnologyState>, navy: FightingShips| {
                navy_zone_similarity_score(zone, |_| true, &technology, &navy)
            }),
            0.0
        );
    }

    #[test]
    fn navy_capitol_warning_fires_when_hostile_ships_outscore_friendly() {
        let mut state = game_state();
        let tile = TileId::new(1);
        state.map[tile].former_owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
        state.ocean.zones = vec![
            ZoneKind::Zone(zone(vec![OceanZoneId::new(1)])),
            ZoneKind::PortZone(PortZone {
                zone: zone(vec![OceanZoneId::new(0)]),
                port_tile: tile,
            }),
        ];
        assert!(!state.read(
            |map: Res<MapMgr>,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             navy: FightingShips| navy_capitol_threatened(
                MajorNationId::new(0),
                &map,
                &ocean,
                &technology,
                &diplomacy,
                &navy
            )
        ));
        state.navy.insert_ship(
            ShipId::new(0),
            frigate(
                NationId::new(1),
                OceanZoneId::new(0),
                NavalAggression::Cautious,
            ),
        );
        state.diplomacy.relationships[NationId::new(0)][NationId::new(1)] =
            DiplomaticRelationship::War;
        assert!(state.read(
            |map: Res<MapMgr>,
             ocean: Res<Ocean>,
             technology: Res<TechnologyState>,
             diplomacy: Res<DiplomacyState>,
             navy: FightingShips| navy_capitol_threatened(
                MajorNationId::new(0),
                &map,
                &ocean,
                &technology,
                &diplomacy,
                &navy
            )
        ));
    }
}
