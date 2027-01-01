use crate::city_transport_phase::CitySlot;
use crate::civilian_phase::count_resource_yields;
use crate::civilians::hire_civilian;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::military::launch_ship;
use crate::military_phase::militia_kind;
use crate::news::announce_later;
#[cfg(test)]
use crate::{FightingUnits, NationAccess, military::army_unit_power};
use bevy_ecs::prelude::*;
use imperialism_model::*;

pub(crate) fn observe_commands(world: &mut World) {
    world.add_observer(
        (|place: On<PlaceCity>| place.entity)
            .pipe(count_resource_yields)
            .pipe(set_city_policies),
    );
    world.add_observer(grant_opening_civilians);
    world.add_observer(train_civilians);
    world.add_observer(recruit_civilian);
    world.add_observer(initial_militia);
    world.add_observer(name_land_units);
}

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
    civilians: impl Iterator<Item = (NationId, Option<TileId>)>,
) -> Option<TileId> {
    let owner = map[start].owner_nation;
    let nation = owner.and_then(TileOwnerTag::nation);
    let occupied: Vec<_> = civilians
        .filter_map(|(id, tile)| if Some(id) == nation { tile } else { None })
        .collect();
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

        if !occupied.contains(&tile_id)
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

#[derive(Event)]
pub(crate) struct CivilianRecruits {
    pub nation: MajorNationId,
    pub kind: CivilianUnitKind,
    pub quantity: i16,
}

pub fn produce_civilian_recruits(
    nation: MajorNationId,
    kind: CivilianUnitKind,
    quantity: i16,
    world: &mut World,
) {
    world.trigger(CivilianRecruits {
        nation,
        kind,
        quantity,
    });
    world.flush();
}

fn train_civilians(
    order: On<CivilianRecruits>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut cities: Query<(
        &HomeTile,
        &mut OutputCounts,
        &mut CityPhase,
        Has<AutoGreatPowerState>,
    )>,
    mut pending: ResMut<PendingWorkState>,
    mut commands: Commands,
) {
    let CivilianRecruits {
        nation,
        kind,
        quantity,
    } = *order;
    if quantity == 0 {
        return;
    }
    let entity = nations.nation(nation).unwrap();
    let (home, mut output, mut phase, auto) = cities.get_mut(entity).unwrap();
    let home = home
        .0
        .expect("civilian recruit production requires a home town tile");
    output.civilian_recruit_count_by_kind[kind] += quantity;
    for _ in 0..quantity {
        commands.trigger(RecruitCivilian {
            nation: nation.nation(),
            kind,
            home,
            opening: false,
        });
    }
    announce_later(
        nation,
        ProducedUnit::CivilianRecruit(kind),
        quantity,
        &turn,
        auto,
        &mut pending,
    );
    if kind == CivilianUnitKind::Miner {
        phase.serialized_state += 1;
    }
}

#[derive(EntityEvent)]
struct PlaceCity {
    entity: Entity,
}

/// `TGreatPower::PlaceCity` visits bound homes in ascending slot order.
/// A power's civilians and regiments share an ID sequence with the next power.
pub(crate) fn home_city_setup(
    nations: Res<NationEntities>,
    cities: Query<(Entity, &HomeTile), With<CityOrders>>,
    mut commands: Commands,
) {
    for (entity, home) in cities.iter_many(nations.in_slot_order()).matched() {
        if home.0.is_some() {
            commands.trigger(PlaceCity { entity });
        }
    }
}

fn set_city_policies(
    In(entity): In<Entity>,
    turn: Res<TurnState>,
    mut cities: Query<(&NationId, &mut NationCapacities, &mut TransportNeeds)>,
    mut commands: Commands,
) {
    let (&nation, mut capacities, mut needs) = cities.get_mut(entity).unwrap();
    needs.allocate_transport_needs(&mut capacities);
    if turn.scenario_map.is_none() {
        let power = MajorNationId::from_nation(nation).unwrap();
        commands.trigger(GrantOpeningCivilians(power));
    }
    commands.trigger(InitialMilitia(nation));
}

#[derive(Event)]
pub struct GrantOpeningCivilians(pub MajorNationId);

fn grant_opening_civilians(
    grant: On<GrantOpeningCivilians>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut cities: Query<(&HomeTile, &DiplomacyEligible, &mut OutputCounts)>,
    mut commands: Commands,
) {
    use CivilianUnitKind::{Engineer, Farmer, Miner, Prospector};
    let (home, eligible, mut output) = cities.get_mut(nations.nation(grant.0).unwrap()).unwrap();
    let Some(home) = home.0 else {
        return;
    };
    let mut recruit = |kind| {
        commands.trigger(RecruitCivilian {
            nation: grant.0.nation(),
            kind,
            home,
            opening: true,
        })
    };
    recruit(Prospector);
    recruit(Engineer);
    output.ship_order_count_by_type[ShipType::Trader] += 2;
    if turn.difficulty == Difficulty::Introductory && eligible.0 {
        output.ship_order_count_by_type[ShipType::Trader] += 6;
        recruit(Prospector);
        recruit(Miner);
        recruit(Farmer);
    }
}

#[derive(Event)]
pub(crate) struct RecruitCivilian {
    pub nation: NationId,
    pub kind: CivilianUnitKind,
    pub home: TileId,
    pub opening: bool,
}

/// The next recruit sees this tile as occupied. Only the opening grant keeps
/// civilians who find no free tile.
fn recruit_civilian(
    order: On<RecruitCivilian>,
    map: Res<MapMgr>,
    mut civilians: crate::civilians::CivilianPlaces,
    mut ids: ResMut<UnitIdAllocator>,
    mut commands: Commands,
) {
    let tile = find_reachable_recruit_spawn_tile(
        order.home,
        order.kind == CivilianUnitKind::Engineer,
        &map,
        civilians
            .iter()
            .map(|(_, _, owner, location, _)| (owner.0, location.tile())),
    );
    let location = match tile {
        Some(tile) => CivilianLocation::OnMap(tile),
        None if order.opening => CivilianLocation::OffMap,
        None => return,
    };
    let mut next = 0;
    for (_, cycle, _, current, mut depth) in &mut civilians {
        next = next.max(cycle.0 + 1);
        if tile.is_some() && *current == location {
            depth.0 += 1;
        }
    }
    commands.spawn((
        ids.next_civilian(),
        CycleOrder(next),
        Owner(order.nation),
        order.kind,
        location,
        StackDepth(0),
        CivilianWorkOrder::Idle,
        FinishedWork::default(),
        RosterNumber(0),
        Registered(false),
    ));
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

#[derive(Event)]
struct InitialMilitia(NationId);

pub(crate) fn grant_minor_starting_units(nations: Res<NationEntities>, mut commands: Commands) {
    for minor in nations.minors() {
        commands.trigger(InitialMilitia(minor.nation()));
    }
}

/// `TCountry::InitialMilitia`. Scenarios get only a fort at the home province.
fn initial_militia(
    order: On<InitialMilitia>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    countries: Query<(&Holdings, &HomeTile, Option<&DiplomacyEligible>)>,
    mut diplomacy: ResMut<DiplomacyState>,
    statuses: Query<&CountryStatus>,
    mut map: ResMut<MapMgr>,
    ocean: Res<Ocean>,
    provinces: Res<ProvinceEntities>,
    mut forts: Query<&mut Fortification>,
    technology: Res<TechnologyState>,
    seniorities: Query<&Seniority>,
    mut ids: ResMut<UnitIdAllocator>,
    mut commands: Commands,
) {
    use MilitaryOrderCode::{Idle, Sleep};
    use MilitaryUnitKind::{Artillery, Cuirassiers, LightArtillery, Regulars};
    let nation = order.0;
    let (owned, home, eligible) = nations.read(nation, &countries);
    let Some(home) = home.0 else {
        return;
    };
    let major = MajorNationId::from_nation(nation).is_some();
    if major {
        set_relationship(nation, nation, 0x100, &mut diplomacy, |id| {
            nations.get(id, &statuses).copied()
        });
    }
    if turn.scenario_map.is_some() {
        if let Some(province) = map[home].province {
            fortify(
                province,
                &mut map,
                &mut provinces.write(province, &mut forts),
            );
        }
        return;
    }

    let human = eligible.is_some_and(|eligible| eligible.0);
    let garrison = match turn.difficulty {
        Difficulty::Introductory | Difficulty::Easy => Sleep,
        _ => Idle,
    };
    let extra_army = major && !human && turn.difficulty == Difficulty::NighOnImpossible;
    let hard = matches!(
        turn.difficulty,
        Difficulty::Hard | Difficulty::NighOnImpossible
    );
    let militia = militia_kind(nation, &technology);
    let mut next = seniorities.iter().max().map_or(0, |last| last.0 + 1);
    let mut raise = |kind, province: Option<ProvinceId>, code, commands: &mut Commands| {
        let mut unit = commands.spawn((
            ids.next_military(),
            Seniority(next),
            Owner(nation),
            kind,
            MilitaryOrder::new(code),
            RosterNumber(0),
            UnitName(String::new()),
            Strength(500),
            Experience(0),
            RetailUnitFields::newly_raised(kind, province),
        ));
        if let Some(province) = province {
            unit.insert(StationedIn(provinces[province]));
        }
        next += 1;
    };
    for &province in &owned.0 {
        if let Some(capital) = map.provinces[province].city_tile
            && map[capital].flags.has_base_transport()
        {
            for kind in [Regulars, Regulars, Artillery] {
                raise(kind, Some(province), garrison, &mut commands);
            }
            fortify(
                province,
                &mut map,
                &mut provinces.write(province, &mut forts),
            );
            if extra_army {
                for kind in [LightArtillery, Cuirassiers] {
                    raise(kind, Some(province), garrison, &mut commands);
                }
            }
            let port = ocean.port_zone_for_tile(home);
            let zone = if extra_army {
                port
            } else if major && human && turn.difficulty == Difficulty::Introductory {
                port.and_then(|port| {
                    ocean.zones[usize::from(port.get())]
                        .zone()
                        .primary_neighbors
                        .first()
                        .copied()
                })
            } else {
                None
            };
            if let Some(zone) = zone {
                launch_ship(
                    nation,
                    ShipType::Frigate,
                    zone,
                    NavalAggression::Cautious,
                    &mut commands,
                );
            }
        }
        for _ in 0..if hard { 4 } else { 3 } {
            raise(militia, Some(province), Sleep, &mut commands);
        }
        if hard && !major {
            raise(Artillery, Some(province), Idle, &mut commands);
        }
        if major && map.scenario_tag.starts_with('+') {
            raise(Regulars, Some(province), Sleep, &mut commands);
        }
    }
    // `RebuildSecondaryNationStateForSlot` adds a final pair of Regulars at home.
    if !major {
        for _ in 0..2 {
            raise(Regulars, map[home].province, Sleep, &mut commands);
        }
    }
    commands.trigger(NameLandUnits(nation));
}

fn fortify(province: ProvinceId, map: &mut MapMgr, fort: &mut Fortification) {
    if let Some(capital) = map.provinces[province].city_tile {
        map[capital]
            .flags
            .insert(TileFlags::PROVINCE_CAPITAL_FORTIFICATION);
    }
    fort.increment();
}

#[derive(Event)]
pub(crate) struct NameLandUnits(pub NationId);

fn name_land_units(
    order: On<NameLandUnits>,
    mut rng: ResMut<SimulationRng>,
    nations: Res<NationEntities>,
    mut names: Query<&mut UnitNaming>,
    mut units: Query<(
        &Seniority,
        &Owner,
        &MilitaryUnitKind,
        &mut RosterNumber,
        &mut UnitName,
    )>,
) {
    let nation = order.0;
    let mut names = nations.write(nation, &mut names);
    let mut ordinals = names.unit_name_ordinal_by_type;
    let mut counter = names.unit_name_counter;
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
    // Minor rosters are numbered locally, leaving recruitment counters at one.
    if MajorNationId::from_nation(nation).is_some() {
        names.unit_name_ordinal_by_type = ordinals;
        names.unit_name_counter = counter;
    }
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
    use bevy_ecs::system::RunSystemOnce;

    fn civilian(nation: u8, tile: TileId) -> CivilianUnitRecord {
        CivilianUnitRecord::idle(
            NationId::new(nation),
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(tile),
        )
    }

    fn spawn_tile(start: TileId, allow_reserved: bool, world: &mut World) -> Option<TileId> {
        world
            .run_system_once(move |map: Res<MapMgr>, civilians: StandingCivilians| {
                find_reachable_recruit_spawn_tile(
                    start,
                    allow_reserved,
                    &map,
                    civilians
                        .iter()
                        .map(|(_, _, owner, location, _)| (owner.0, location.tile())),
                )
            })
            .unwrap()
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
            world
                .run_system_once(|units: FightingUnits| army_unit_power(NationId::new(0), &units))
                .unwrap(),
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
