use crate::city_transport_phase::CitySlot;
use crate::civilian_phase::rebuild_nation_resource_yields;
use crate::civilians::{front_civilian_of, hire_civilian};
use crate::diplomacy_phase::relationships::set_relationship;
use crate::military::insert_named_ship;
use crate::military_phase::{add_militia, insert_land_unit};
use crate::news::announce_later;
use crate::transport::allocate_transport_needs;
#[cfg(test)]
use crate::{FightingUnits, military::army_unit_power};
use crate::{NationAccess, SeaPatrols, WorldAccess};
use imperialism_model::{
    AutoGreatPowerState, CityPhase, CivilianLocation, CivilianUnitKind, CivilianUnitRecord,
    CountryStatus, Development, Difficulty, DiplomacyEligible, DiplomacyState, Fortification,
    Holdings, HomeTile, MajorNationId, MapMgr, MilitaryOrderCode, MilitaryUnitKind,
    MilitaryUnitRecord, MilitaryUnitTable, MinorNationId, NationCapacities, NationEntities,
    NationId, NavalAggression, Ocean, OceanZoneId, OutputCounts, Owner, PendingActionKind,
    PendingActions, PendingWorkState, ProducedUnit, ProvinceEntities, ProvinceId, RosterNumber,
    Seniority, ShipRecord, ShipSelection, ShipType, SimulationRng, StandingCivilians, TileFlags,
    TileId, TileOwnerTag, TownState, TownTile, Towns, TransportNeeds, TurnState, UnitIdAllocator,
    UnitName, UnitNaming,
};

use bevy_ecs::prelude::{Commands, In, Query, Res, ResMut, World};
use imperialism_model::MilitaryRecruitOrderTable;

fn english_ordinal(value: i16) -> String {
    let value = i32::from(value);
    let suffix = match value % 10 {
        1 if value != 11 => "st",
        2 if value != 12 => "nd",
        3 if value != 13 => "rd",
        _ => "th",
    };
    format!("{value}{suffix}")
}

pub(crate) fn find_reachable_recruit_spawn_tile(
    start: TileId,
    allow_reserved: bool,
    map: &MapMgr,
    civilians: &StandingCivilians,
) -> Option<TileId> {
    let owner = map[start].owner_nation;
    let nation = owner.and_then(TileOwnerTag::nation);
    let geometry = map.geometry();
    let mut visited = vec![false; imperialism_model::STRATEGIC_TILE_COUNT];
    let mut pending = vec![start];

    while let Some(tile_id) = pending.pop() {
        let idx = usize::from(tile_id.get());
        if visited[idx] {
            continue;
        }
        visited[idx] = true;
        if map[tile_id].owner_nation != owner {
            continue;
        }

        let occupied =
            nation.is_some_and(|nation| front_civilian_of(nation, tile_id, civilians).is_some());
        if !occupied
            && (!map[tile_id].flags.contains(TileFlags::RECRUITMENT_RESERVED) || allow_reserved)
        {
            return Some(tile_id);
        }

        for neighbor in geometry.neighbors(tile_id).iter().rev().flatten() {
            pending.push(*neighbor);
        }
    }
    None
}

pub fn produce_civilian_recruits(
    nation: MajorNationId,
    unit_kind: CivilianUnitKind,
    pending_delta: i16,
    world: &mut World,
) {
    let nation_id = nation.nation();
    if pending_delta == 0 {
        return;
    }
    let home_tile = world
        .nation::<HomeTile>(nation)
        .0
        .expect("civilian recruit production requires a home town tile");

    let metric = &mut world
        .nation_mut::<OutputCounts>(nation)
        .into_inner()
        .civilian_recruit_count_by_kind[unit_kind];
    *metric += pending_delta;

    if pending_delta > 0 {
        for _ in 0..pending_delta {
            let Some(tile) = world.access(|map: Res<MapMgr>, civilians: StandingCivilians| {
                find_reachable_recruit_spawn_tile(
                    home_tile,
                    unit_kind == CivilianUnitKind::Engineer,
                    &map,
                    &civilians,
                )
            }) else {
                continue;
            };
            insert_idle_civilian(nation_id, unit_kind, CivilianLocation::OnMap(tile), world);
        }
    }

    world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         autos: Query<&AutoGreatPowerState>,
         mut pending: ResMut<PendingWorkState>| {
            announce_later(
                nation,
                ProducedUnit::CivilianRecruit(unit_kind),
                pending_delta,
                &turn,
                nations.get(nation, &autos).is_some(),
                &mut pending,
            )
        },
    );
    if unit_kind == CivilianUnitKind::Miner {
        world.nation_mut::<CityPhase>(nation).serialized_state += 1;
    }
}

/// `TGreatPower::SetHomeCityTileAndDisplayName` after the home tile is already bound.
///
/// Scenario maps skip only the random-map civilian grant, not yields, transport
/// allocation, the self relationship, or `InitialMilitia`.
pub fn finalize_home_city_setup(nation: MajorNationId, world: &mut World) {
    if world.nation::<HomeTile>(nation).0.is_none() {
        return;
    }
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         provinces: Res<ProvinceEntities>,
         development: Query<&Development>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         mut capacities: Query<&mut NationCapacities>,
         mut needs: Query<&mut TransportNeeds>,
         autos: Query<&AutoGreatPowerState>,
         towns: Query<&Towns>,
         town_tiles: Query<&TownTile>,
         mut town_states: Query<&mut TownState>,
         patrols: SeaPatrols| {
            rebuild_nation_resource_yields(
                nation,
                &turn,
                &map,
                &provinces,
                &development,
                &diplomacy,
                &nations,
                &homes,
                &mut capacities,
                &mut needs,
                &autos,
                &towns,
                &town_tiles,
                &mut town_states,
                &patrols,
            );
            allocate_transport_needs(nation, &nations, &mut capacities, &mut needs);
        },
    );
    if world.resource::<TurnState>().scenario_map.is_none() {
        grant_opening_civilians_for_nation(nation, world);
    }
    world.access(
        |mut diplomacy: ResMut<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>| {
            set_relationship(
                nation.nation(),
                nation.nation(),
                0x100,
                &mut diplomacy,
                &nations,
                &statuses,
            )
        },
    );
    initial_militia(nation.nation(), world);
}

/// One nation's prospector/engineer pair, plus the Introductory human extras.
pub fn grant_opening_civilians_for_nation(nation: MajorNationId, world: &mut World) {
    if world.nation::<HomeTile>(nation).0.is_none() {
        return;
    }
    spawn_opening_civilian(nation, CivilianUnitKind::Prospector, false, world);
    spawn_opening_civilian(nation, CivilianUnitKind::Engineer, true, world);
    world
        .nation_mut::<OutputCounts>(nation)
        .ship_order_count_by_type[ShipType::Trader] += 2;
    if world.access(
        |turn: Res<TurnState>,
         nations: Res<NationEntities>,
         eligible: Query<&DiplomacyEligible>| {
            turn.difficulty == Difficulty::Introductory && nations.read(nation, &eligible).0
        },
    ) {
        world
            .nation_mut::<OutputCounts>(nation)
            .ship_order_count_by_type[ShipType::Trader] += 6;
        spawn_opening_civilian(nation, CivilianUnitKind::Prospector, false, world);
        spawn_opening_civilian(nation, CivilianUnitKind::Miner, false, world);
        spawn_opening_civilian(nation, CivilianUnitKind::Farmer, false, world);
    }
}

fn spawn_opening_civilian(
    nation: MajorNationId,
    kind: CivilianUnitKind,
    allow_reserved: bool,
    world: &mut World,
) {
    let nation_id = nation.nation();
    let home = world
        .nation::<HomeTile>(nation)
        .0
        .expect("opening civilians require a home town tile");
    let location = world.access(|map: Res<MapMgr>, civilians: StandingCivilians| {
        find_reachable_recruit_spawn_tile(home, allow_reserved, &map, &civilians)
            .map(CivilianLocation::OnMap)
            .unwrap_or(CivilianLocation::OffMap)
    });
    insert_idle_civilian(nation_id, kind, location, world);
}

pub(crate) fn insert_idle_civilian(
    nation_id: NationId,
    kind: CivilianUnitKind,
    location: CivilianLocation,
    world: &mut World,
) {
    let id = world.resource_mut::<UnitIdAllocator>().next_civilian();
    hire_civilian(
        id,
        CivilianUnitRecord::idle(nation_id, kind, location),
        world,
    );
}

/// `TCountry::InitialMilitia`.
fn initial_militia(nation: NationId, world: &mut World) {
    if world.resource::<TurnState>().scenario_map.is_some() {
        world.access(
            |mut map: ResMut<MapMgr>,
             provinces: Res<ProvinceEntities>,
             mut forts: Query<&mut Fortification>,
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>| {
                if let Some(home) = nations.get(nation, &homes).and_then(|home| home.0)
                    && let Some(province) = map[home].province
                {
                    set_province_capital_fortification(province, &mut map, &provinces, &mut forts);
                }
            },
        );
        return;
    }

    let owned = world.nation::<Holdings>(nation).0.to_vec();
    let garrison_orders = matches!(
        world.resource::<TurnState>().difficulty,
        Difficulty::Introductory | Difficulty::Easy
    );
    let garrison_order = if garrison_orders {
        MilitaryOrderCode::Sleep
    } else {
        MilitaryOrderCode::Idle
    };
    let major = MajorNationId::from_nation(nation);
    let diplomacy_eligible = major.is_some_and(|major| world.nation::<DiplomacyEligible>(major).0);
    let extra_ai_army = major.is_some()
        && !diplomacy_eligible
        && world.resource::<TurnState>().difficulty == Difficulty::NighOnImpossible;
    let introductory_navy = major.is_some()
        && diplomacy_eligible
        && world.resource::<TurnState>().difficulty == Difficulty::Introductory;
    let extra_militia = matches!(
        world.resource::<TurnState>().difficulty,
        Difficulty::Hard | Difficulty::NighOnImpossible
    );
    let militia_count = if extra_militia { 4 } else { 3 };
    let bonus_regulars =
        major.is_some() && world.resource::<MapMgr>().scenario_tag.starts_with('+');

    for province in owned {
        if let Some(capital) = world.resource::<MapMgr>().provinces[province].city_tile
            && world.resource::<MapMgr>()[capital]
                .flags
                .has_base_transport()
        {
            for kind in [
                MilitaryUnitKind::Regulars,
                MilitaryUnitKind::Regulars,
                MilitaryUnitKind::Artillery,
            ] {
                insert_land_unit(nation, kind, Some(province), garrison_order, world);
            }
            world.access(
                |mut map: ResMut<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 mut forts: Query<&mut Fortification>| {
                    set_province_capital_fortification(province, &mut map, &provinces, &mut forts)
                },
            );
            if extra_ai_army {
                for kind in [
                    MilitaryUnitKind::LightArtillery,
                    MilitaryUnitKind::Cuirassiers,
                ] {
                    insert_land_unit(nation, kind, Some(province), garrison_order, world);
                }
                if let Some(home) = world.nation::<HomeTile>(nation).0
                    && let Some(port) = world.resource::<Ocean>().port_zone_for_tile(home)
                {
                    spawn_opening_frigate(nation, port, world);
                }
            }
            if introductory_navy
                && let Some(home) = world.nation::<HomeTile>(nation).0
                && let Some(port) = world.resource::<Ocean>().port_zone_for_tile(home)
                && let Some(&neighbor) = world.resource::<Ocean>().zones[usize::from(port.get())]
                    .zone()
                    .primary_neighbors
                    .first()
            {
                spawn_opening_frigate(nation, neighbor, world);
            }
        }
        for _ in 0..militia_count {
            add_militia(nation, province, world);
        }
        if extra_militia && major.is_none() {
            insert_land_unit(
                nation,
                MilitaryUnitKind::Artillery,
                Some(province),
                MilitaryOrderCode::Idle,
                world,
            );
        }
        if bonus_regulars {
            insert_land_unit(
                nation,
                MilitaryUnitKind::Regulars,
                Some(province),
                MilitaryOrderCode::Sleep,
                world,
            );
        }
    }
    world.access(
        |mut rng: ResMut<SimulationRng>,
         nations: Res<NationEntities>,
         mut unit_names: Query<&mut UnitNaming>,
         mut units: UnnamedUnits| {
            if major.is_some() {
                name_land_units(nation, &mut rng, &nations, &mut unit_names, &mut units);
            }
        },
    )
}

/// `RebuildSecondaryNationStateForSlot` adds a final pair of Regulars at home.
/// Starting minor rosters are numbered locally, leaving recruitment counters at one.
pub(crate) fn grant_minor_starting_units(world: &mut World) {
    let minors: Vec<_> = world.resource::<NationEntities>().minors().collect();
    for nation in minors.into_iter().map(MinorNationId::nation) {
        let Some(home) = world.nation::<HomeTile>(nation).0 else {
            continue;
        };
        initial_militia(nation, world);
        for _ in 0..2 {
            insert_land_unit(
                nation,
                MilitaryUnitKind::Regulars,
                world.resource::<MapMgr>()[home].province,
                MilitaryOrderCode::Sleep,
                world,
            );
        }
        world.access(
            |mut rng: ResMut<SimulationRng>,
             nations: Res<NationEntities>,
             unit_names: Query<&UnitNaming>,
             mut units: UnnamedUnits| {
                assign_land_unit_names(nation, &mut rng, &nations, &unit_names, &mut units)
            },
        );
    }
}

fn set_province_capital_fortification(
    province: ProvinceId,
    map: &mut MapMgr,
    provinces: &ProvinceEntities,
    forts: &mut Query<&mut Fortification>,
) {
    if let Some(capital) = map.provinces[province].city_tile {
        map[capital]
            .flags
            .insert(TileFlags::PROVINCE_CAPITAL_FORTIFICATION);
    }
    provinces.write(province, forts).increment();
}

fn spawn_opening_frigate(nation: NationId, location: OceanZoneId, world: &mut World) {
    if !crate::city::ship_creates_navy_object(ShipType::Frigate) {
        return;
    }
    insert_named_ship(
        ShipRecord {
            ship_type: ShipType::Frigate,
            location,
            aggression: NavalAggression::Cautious,
            nation,
            name: String::new(),
            strength: crate::city::ship_stock_cap(ShipType::Frigate),
            experience: 0,
            selection: ShipSelection::Available,
        },
        world,
    );
}

/// The units that [`name_land_units`] gives a number and a name.
pub(crate) type UnnamedUnits<'w, 's> = Query<
    'w,
    's,
    (
        &'static Seniority,
        &'static Owner,
        &'static MilitaryUnitKind,
        &'static mut RosterNumber,
        &'static mut UnitName,
    ),
>;

pub(crate) fn name_land_units(
    nation: NationId,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    unit_names: &mut Query<&mut UnitNaming>,
    units: &mut UnnamedUnits,
) {
    let (ordinals, counter) =
        assign_land_unit_names(nation, rng, nations, &unit_names.as_readonly(), units);

    nations.write(nation, unit_names).unit_name_ordinal_by_type = ordinals;
    nations.write(nation, unit_names).unit_name_counter = counter;
}

fn assign_land_unit_names(
    nation: NationId,
    rng: &mut SimulationRng,
    nations: &NationEntities,
    unit_names: &Query<&UnitNaming>,
    units: &mut UnnamedUnits,
) -> (MilitaryUnitTable<i16>, i16) {
    let (mut ordinals, mut counter) = {
        (
            nations.read(nation, unit_names).unit_name_ordinal_by_type,
            nations.read(nation, unit_names).unit_name_counter,
        )
    };
    let mut unnamed: Vec<_> = units
        .iter_mut()
        .filter(|(_, owner, _, number, _)| owner.0 == nation && number.0 == 0)
        .collect();
    unnamed.sort_unstable_by_key(|(seniority, ..)| **seniority);
    for (_, _, &kind, mut number, mut name) in unnamed {
        name.0 = if let Some(type_name) = kind.roster_name() {
            let ordinal = ordinals[kind];
            ordinals[kind] = ordinal + 1;
            format!("{} {type_name}", english_ordinal(ordinal))
        } else {
            let candidate = loop {
                let candidate =
                    crate::mapped_flavor_text::generate_ethnic_name(&mut rng.zone_status, nation);
                if candidate.chars().count() <= 7 {
                    break candidate;
                }
            };
            format!("General  {candidate}")
        };
        number.0 = counter;
        counter += 1;
    }
    (ordinals, counter)
}

pub(crate) type Recruits = MilitaryRecruitOrderTable<(MilitaryUnitKind, i16)>;

/// Army growth checks happen after *each* recruit. Keep the first crossing
/// even if this batch eventually passes another threshold.
pub(crate) fn muster_regiments(
    In(orders): In<Recruits>,
    mut slot: ResMut<CitySlot>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    mut cities: Query<(&HomeTile, &mut PendingActions, &mut CityPhase)>,
    mut pending: ResMut<PendingWorkState>,
    mut ids: ResMut<UnitIdAllocator>,
    mut commands: Commands,
) {
    let (home, mut actions, mut phase) = cities.get_mut(slot.entity).unwrap();
    let experienced = actions.0[PendingActionKind::ConqueredCapitalArmoryUpgrade]
        .status()
        .has_reached(imperialism_model::PendingActionStatus::HANDLED);
    for (_, (kind, quantity)) in orders {
        if quantity == 0 {
            continue;
        }
        for _ in 0..quantity {
            let home = home.0.expect("military production requires a home");
            let province = map[home].province.expect("the home has a province");
            let mut unit = MilitaryUnitRecord::spawn(
                slot.nation.nation(),
                kind,
                Some(province),
                MilitaryOrderCode::Idle,
            );
            if experienced {
                unit.experience = 100;
            }
            slot.raise(unit, &mut ids, &mut commands);
            slot.army_arms += kind.arms_required();
            let action = &mut actions.0[PendingActionKind::ArmyGrowthReward];
            if let Some(level) = action.growth_reward_level()
                && let Some(payload) =
                    pending_military_action_payload(slot.army_arms, i32::from(level))
            {
                action.queue_with_payload(payload);
            }
        }
        announce_later(
            slot.nation,
            ProducedUnit::MilitaryRecruit(kind),
            quantity,
            &turn,
            slot.auto,
            &mut pending,
        );
        if kind == MilitaryUnitKind::Minutemen {
            phase.serialized_state += 1;
        }
    }
}

#[cfg(any(test, feature = "oracle"))]
pub fn produce_military_recruits(
    nation: MajorNationId,
    kind: MilitaryUnitKind,
    quantity: i16,
    world: &mut World,
) {
    let (slots, next) = world
        .run_system_cached(crate::city_transport_phase::city_slots)
        .unwrap();
    let mut slot = slots[nation].unwrap();
    slot.next_seniority = next;
    world.insert_resource(slot);
    let mut orders = Recruits::from_fn(|_| (kind, 0));
    orders.as_mut_slice()[0].1 = quantity;
    world
        .run_system_cached_with(muster_regiments, orders)
        .unwrap();
    world.remove_resource::<CitySlot>();
}

fn pending_military_action_payload(military_power: i32, current_level: i32) -> Option<i16> {
    if (15..40).contains(&military_power) && current_level == 0 {
        Some(1)
    } else if (40..70).contains(&military_power) && current_level < 2 {
        Some(2)
    } else if (70..120).contains(&military_power) && current_level < 3 {
        Some(3)
    } else if (120..170).contains(&military_power) && current_level < 4 {
        Some(4)
    } else if (220..270).contains(&military_power) && current_level < 5 {
        Some(5)
    } else if (270..320).contains(&military_power) && current_level < 6 {
        Some(6)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StartGame;
    use crate::test_support::{civilian_records, game_state, push_unit, unit_records};
    use imperialism_model::*;

    fn civilian(nation: u8, tile: TileId) -> CivilianUnitRecord {
        CivilianUnitRecord::idle(
            NationId::new(nation),
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(tile),
        )
    }

    fn spawn_tile(start: TileId, allow_reserved: bool, world: &mut World) -> Option<TileId> {
        world.access(|map: Res<MapMgr>, civilians: StandingCivilians| {
            find_reachable_recruit_spawn_tile(start, allow_reserved, &map, &civilians)
        })
    }

    fn game(home_town_tile: TileId) -> GameSnapshot {
        let mut state = game_state();
        let nation = state.nations.major_mut(MajorNationId::new(0));
        nation.common.treasury.0 = 0;
        nation.common.home_tile.0 = Some(home_town_tile);
        nation.city.population = Workforce::from_labor(LaborPool::new(7, 0, 0));
        nation.towns = [(
            home_town_tile,
            imperialism_model::TownState::for_frog_city(MajorNationId::new(0).nation()),
        )]
        .into_iter()
        .collect();
        state.unit_ids = imperialism_model::UnitIdAllocator::from_retail(40);
        let water = TileState {
            terrain: imperialism_model::TerrainKind::Water,
            ..TileState::default()
        };
        state.map = MapMgr::new(
            MapTopology::Wrapping,
            vec![water; imperialism_model::STRATEGIC_TILE_COUNT],
        );
        state.rng = SimulationRng {
            crt_rand: RetailCrtRng::from_state(1),
            map_generation: RetailLcg::from_state(0),
            zone_status: RetailLcg::from_state(0),
        };
        state
    }

    #[test]
    fn follows_retail_depth_first_neighbor_order() {
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let start = geometry.tile(2, 10).unwrap();
        let first_neighbor = geometry
            .neighbor(start, imperialism_model::HexDirection::NorthEast)
            .unwrap();
        let mut state = game(start);
        state.map[start].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state.map[first_neighbor].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state
            .civilian_units
            .insert(CivilianUnitId::new(1), civilian(0, start));

        let world = &mut state.start();
        assert_eq!(spawn_tile(start, false, world), Some(first_neighbor));
    }

    #[test]
    fn active_flag_two_is_allowed_only_for_the_retail_unit_type() {
        let start = TileId::new(200);
        let mut state = game(start);
        state.map[start].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state.map[start].flags = TileFlags::RECRUITMENT_RESERVED;

        let world = &mut state.start();
        assert_eq!(spawn_tile(start, false, world), None);
        assert_eq!(spawn_tile(start, true, world), Some(start));
    }

    #[test]
    fn occupancy_checks_the_tile_owner_not_an_unrelated_civilian() {
        let start = TileId::new(200);
        let mut state = game(start);
        state.map[start].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state
            .civilian_units
            .insert(CivilianUnitId::new(1), civilian(1, start));

        let world = &mut state.start();
        assert_eq!(spawn_tile(start, false, world), Some(start));
    }

    #[test]
    fn repeated_recruitment_observes_each_newly_occupied_tile() {
        let geometry = MapGeometry::new(MapTopology::Wrapping);
        let start = geometry.tile(2, 10).unwrap();
        let first_neighbor = geometry
            .neighbor(start, imperialism_model::HexDirection::NorthEast)
            .unwrap();
        let mut state = game(start);
        state.map[start].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state.map[first_neighbor].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        state
            .civilian_units
            .insert(CivilianUnitId::new(40), civilian(0, start));
        let world = &mut state.start();
        produce_civilian_recruits(MajorNationId::new(0), CivilianUnitKind::Forester, 2, world);

        assert_eq!(civilian_records(world).len(), 2);
        // The entire order is announced, including a recruit with no open tile.
        assert_eq!(
            world.resource::<PendingWorkState>().nations[MajorNationId::new(0)].turn_summary,
            [TurnSummary {
                turn_tick: 1,
                count: 2,
                unit: ProducedUnit::CivilianRecruit(CivilianUnitKind::Forester),
            },]
        );
        assert_eq!(
            civilian_records(world)[&CivilianUnitId::new(41)]
                .location
                .tile(),
            Some(first_neighbor)
        );
        assert_eq!(world.resource::<UnitIdAllocator>().current(), 41);
        assert_eq!(
            world
                .nation::<OutputCounts>(MajorNationId::new(0))
                .civilian_recruit_count_by_kind[CivilianUnitKind::Forester],
            2
        );
    }

    #[test]
    fn repeated_recruit_announcements_are_newest_first_and_preserve_rng() {
        let home = TileId::new(200);
        let mut state = game(home);
        let nation = MajorNationId::new(0);
        state.map[home].province = Some(ProvinceId::new(17));
        let rng = state.rng;
        let world = &mut state.start();
        produce_civilian_recruits(nation, CivilianUnitKind::Farmer, 1, world);
        produce_military_recruits(nation, MilitaryUnitKind::Hussars, 2, world);
        produce_military_recruits(nation, MilitaryUnitKind::Skirmishers, 3, world);
        assert_eq!(*world.resource::<SimulationRng>(), rng);
        assert_eq!(
            world.resource::<PendingWorkState>().nations[nation]
                .turn_summary
                .iter()
                .map(|record| record.unit)
                .collect::<Vec<_>>(),
            [
                ProducedUnit::MilitaryRecruit(MilitaryUnitKind::Skirmishers),
                ProducedUnit::MilitaryRecruit(MilitaryUnitKind::Hussars),
                ProducedUnit::CivilianRecruit(CivilianUnitKind::Farmer),
            ]
        );
    }

    #[test]
    fn automatic_powers_produce_recruits_silently() {
        let home = TileId::new(200);
        let mut state = game(home);
        let nation = MajorNationId::new(0);
        state.map[home].province = Some(ProvinceId::new(17));
        state.nations.major_mut(nation).auto =
            Some(imperialism_model::AutoGreatPowerState::default());
        let world = &mut state.start();
        produce_civilian_recruits(nation, CivilianUnitKind::Miner, 1, world);
        produce_military_recruits(nation, MilitaryUnitKind::Skirmishers, 1, world);
        assert_eq!(civilian_records(world).len(), 1);
        assert_eq!(unit_records(world).len(), 1);
        assert!(
            world.resource::<PendingWorkState>().nations[nation]
                .turn_summary
                .is_empty()
        );
    }

    #[test]
    fn negative_quantity_skips_spawns_but_keeps_retail_tail_effects() {
        let start = TileId::new(200);
        let mut state = game(start);
        state.map[start].owner_nation = Some(imperialism_model::TileOwnerTag::new(0));
        let world = &mut state.start();
        produce_civilian_recruits(MajorNationId::new(0), CivilianUnitKind::Miner, -2, world);

        assert!(civilian_records(world).is_empty());
        assert_eq!(
            world
                .nation::<OutputCounts>(MajorNationId::new(0))
                .civilian_recruit_count_by_kind[CivilianUnitKind::Miner],
            -2
        );
        assert_eq!(
            world
                .nation::<CityPhase>(MajorNationId::new(0))
                .serialized_state,
            1
        );
    }

    fn game_with_skirmishers() -> GameSnapshot {
        let home_tile = TileId::new(200);
        let mut state = game(home_tile);
        state.map[home_tile].province = Some(ProvinceId::new(17));
        for _ in 0..14 {
            let id = push_unit(&mut state, 0, 17, MilitaryUnitKind::Skirmishers, None);
            state.military_units[&id].strength = 500;
        }
        state
    }

    #[test]
    fn military_recruitment_queues_only_the_first_reached_power_threshold() {
        let world = &mut game_with_skirmishers().start();
        produce_military_recruits(
            MajorNationId::new(0),
            MilitaryUnitKind::Skirmishers,
            2,
            world,
        );

        assert_eq!(
            world.access(|units: FightingUnits| army_unit_power(NationId::new(0), &units)),
            16
        );
        assert!(unit_records(world).contains_key(&MilitaryUnitId::new(55)));
        assert!(unit_records(world).contains_key(&MilitaryUnitId::new(56)));

        assert_eq!(
            world.nation::<PendingActions>(MajorNationId::new(0)).0
                [PendingActionKind::ArmyGrowthReward]
                .status(),
            imperialism_model::PendingActionStatus::QUEUED
        );
        assert_eq!(
            world.nation::<PendingActions>(MajorNationId::new(0)).0
                [PendingActionKind::ArmyGrowthReward]
                .payload(),
            Some(1)
        );
    }

    #[test]
    fn military_recruitment_uses_pending_status_not_payload_as_the_growth_level() {
        let mut state = game_with_skirmishers();
        state
            .nations
            .major_mut(MajorNationId::new(0))
            .economy
            .pending_actions
            .0[PendingActionKind::ArmyGrowthReward] = imperialism_model::PendingActionState::new(
            imperialism_model::PendingActionStatus::HANDLED,
            Some(6),
        );
        let world = &mut state.start();
        produce_military_recruits(
            MajorNationId::new(0),
            MilitaryUnitKind::Skirmishers,
            1,
            world,
        );

        let pending = world.nation::<PendingActions>(MajorNationId::new(0)).0
            [PendingActionKind::ArmyGrowthReward];
        assert_eq!(
            pending.status(),
            imperialism_model::PendingActionStatus::QUEUED
        );
        assert_eq!(pending.payload(), Some(1));
    }

    #[test]
    fn military_pending_action_thresholds_preserve_the_retail_gap() {
        for (power, expected) in [
            (14, None),
            (15, Some(1)),
            (39, Some(1)),
            (40, Some(2)),
            (69, Some(2)),
            (70, Some(3)),
            (119, Some(3)),
            (120, Some(4)),
            (169, Some(4)),
            (170, None),
            (219, None),
            (220, Some(5)),
            (269, Some(5)),
            (270, Some(6)),
            (319, Some(6)),
            (320, None),
        ] {
            assert_eq!(pending_military_action_payload(power, 0), expected);
        }
        assert_eq!(pending_military_action_payload(15, 1), None);
        assert_eq!(pending_military_action_payload(40, 2), None);
        assert_eq!(pending_military_action_payload(270, 6), None);
    }

    #[test]
    fn negative_military_quantity_runs_only_the_retail_tail() {
        let home_tile = TileId::new(200);
        let world = &mut game(home_tile).start();
        produce_military_recruits(
            MajorNationId::new(0),
            MilitaryUnitKind::Minutemen,
            -2,
            world,
        );

        assert!(unit_records(world).is_empty());
        assert_eq!(
            world
                .nation::<CityPhase>(MajorNationId::new(0))
                .serialized_state,
            1
        );
        assert_eq!(
            world.resource::<PendingWorkState>().nations[MajorNationId::new(0)].turn_summary,
            vec![TurnSummary {
                turn_tick: 1,
                unit: ProducedUnit::MilitaryRecruit(MilitaryUnitKind::Minutemen),
                count: -2,
            }]
        );
    }
}
