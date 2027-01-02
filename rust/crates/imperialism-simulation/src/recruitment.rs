use crate::city_transport_phase::CitySlot;
use crate::civilian_phase::count_resource_yields;
use crate::diplomacy_phase::relationships::set_relationship;
use crate::military::launch_ship;
use crate::military_phase::militia_kind;
use crate::news::announce_later;
#[cfg(test)]
use crate::{NationAccess, military::military_arms};
use bevy_ecs::prelude::*;
use imperialism_model::*;

pub(crate) fn register(app: &mut bevy_app::App) {
    app.add_observer(
        (|place: On<PlaceCity>| place.entity)
            .pipe(count_resource_yields())
            .pipe(set_city_policies),
    );
    app.add_observer(grant_opening_civilians);
    app.add_observer(train_civilians);
    app.add_observer(recruit_civilian);
    app.add_observer(initial_militia);
    app.add_observer(scenario_army);
    app.add_observer(name_land_units);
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
pub struct CivilianRecruits {
    pub nation: MajorNationId,
    pub kind: CivilianUnitKind,
    pub quantity: i16,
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
    let entity = nations[nation];
    let (home, mut output, mut phase, auto) = cities.get_mut(entity).unwrap();
    let home = home
        .0
        .expect("civilian recruit production requires a home town tile");
    output.civilian_recruit_count_by_kind[kind] += quantity;
    for _ in 0..quantity {
        commands.trigger(RecruitCivilian {
            nation: nation.nation(),
            kind,
            site: RecruitSite::Trained(home),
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
    let (home, eligible, mut output) = cities.get_mut(nations[grant.0]).unwrap();
    let Some(home) = home.0 else {
        return;
    };
    let mut recruit = |kind| {
        commands.trigger(RecruitCivilian {
            nation: grant.0.nation(),
            kind,
            site: RecruitSite::Opening(home),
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
    pub site: RecruitSite,
}

pub(crate) enum RecruitSite {
    Scenario(TileId),
    Opening(TileId),
    Trained(TileId),
}

/// The next recruit sees this tile as occupied. Only the opening grant keeps
/// civilians who find no free tile.
fn recruit_civilian(
    order: On<RecruitCivilian>,
    map: Res<MapMgr>,
    mut civilians: Query<(&CycleOrder, &Owner, &CivilianLocation, &mut StackDepth)>,
    mut ids: ResMut<UnitIdAllocator>,
    mut commands: Commands,
) {
    let location = match order.site {
        RecruitSite::Scenario(tile) => CivilianLocation::OnMap(tile),
        RecruitSite::Trained(home) | RecruitSite::Opening(home) => {
            match find_reachable_recruit_spawn_tile(
                home,
                order.kind == CivilianUnitKind::Engineer,
                &map,
                civilians
                    .iter()
                    .map(|(_, owner, location, _)| (owner.0, location.tile())),
            ) {
                Some(tile) => CivilianLocation::OnMap(tile),
                None if matches!(order.site, RecruitSite::Opening(_)) => CivilianLocation::OffMap,
                None => return,
            }
        }
    };
    let mut next = 0;
    for (cycle, _, current, mut depth) in &mut civilians {
        next = next.max(cycle.0 + 1);
        if location != CivilianLocation::OffMap && *current == location {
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

/// A new regiment has the same initial strength, orders and saved paths
/// whether it was raised by a city, a scenario or a militia levy.
pub(crate) fn regiment(
    nation: NationId,
    kind: MilitaryUnitKind,
    province: Option<ProvinceId>,
    code: MilitaryOrderCode,
) -> impl Bundle {
    (
        Owner(nation),
        kind,
        MilitaryOrder::new(code),
        RosterNumber(0),
        UnitName(String::new()),
        Strength(500),
        Experience(0),
        RetailUnitFields::newly_raised(kind, province),
    )
}

#[derive(Event)]
pub(crate) struct ScenarioArmy {
    pub province: ProvinceId,
    pub kind: MilitaryUnitKind,
    pub count: u32,
}

fn scenario_army(
    order: On<ScenarioArmy>,
    provinces: Res<ProvinceEntities>,
    owners: Query<&ProvinceOwner>,
    seniorities: Query<&Seniority>,
    mut ids: ResMut<UnitIdAllocator>,
    mut rng: ResMut<SimulationRng>,
    mut commands: Commands,
) {
    let province = provinces[order.province];
    let nation = owners
        .get(province)
        .unwrap()
        .0
        .expect("scenario army province has an owner");
    let next = seniorities.iter().max().map_or(0, |last| last.0 + 1);
    for offset in 0..order.count {
        let mut unit = commands.spawn((
            ids.next_military(),
            Seniority(next + offset),
            StationedIn(province),
            regiment(
                nation,
                order.kind,
                Some(order.province),
                MilitaryOrderCode::Sleep,
            ),
        ));
        if order.kind.tactical_category() == ArmyUnitCategory::Generals {
            unit.insert(UnitName(crate::mapped_flavor_text::generate_ethnic_name(
                &mut rng.zone_status,
                nation,
            )));
        }
    }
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
    let (owned, home, eligible) = countries.get(nations[nation]).unwrap();
    let Some(home) = home.0 else {
        return;
    };
    let major = MajorNationId::from_nation(nation).is_some();
    if major {
        set_relationship(nation, nation, 0x100, &mut diplomacy, |id| {
            nations
                .nation(id)
                .and_then(|entity| statuses.get(entity).ok())
                .copied()
        });
    }
    if turn.scenario_map.is_some() {
        if let Some(province) = map[home].province {
            fortify(
                province,
                &mut map,
                &mut forts.get_mut(provinces[province]).unwrap(),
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
            regiment(nation, kind, province, code),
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
                &mut forts.get_mut(provinces[province]).unwrap(),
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
    let mut names = names.get_mut(nations[nation]).unwrap();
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
    provinces: Res<ProvinceEntities>,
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
            let mut unit = commands.spawn((
                ids.next_military(),
                slot.next_seniority(),
                StationedIn(provinces[province]),
                regiment(
                    slot.nation.nation(),
                    kind,
                    Some(province),
                    MilitaryOrderCode::Idle,
                ),
            ));
            if experienced {
                unit.insert(Experience(100));
            }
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
    let (mut slots, next) = world
        .run_system_cached(crate::city_transport_phase::city_slots)
        .unwrap();
    let mut slot = slots[nation].take().unwrap();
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
        let mut civilians = world.query::<(&Owner, &CivilianLocation)>();
        find_reachable_recruit_spawn_tile(
            start,
            allow_reserved,
            world.resource(),
            civilians
                .iter(world)
                .map(|(owner, location)| (owner.0, location.tile())),
        )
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
    fn scenario_armies_and_stacked_civilians_share_the_script_id_sequence() {
        use ScenarioInstruction::{CreateArmy, CreateCivilian};
        let tile = TileId::new(1);
        let province = ProvinceId::new(2);
        let mut game = game_state();
        game.provinces[province].owner = Some(NationId::new(0));
        let world = &mut game.start();
        let instructions = [
            CreateCivilian {
                tile,
                kind: CivilianUnitKind::Miner,
            },
            CreateArmy {
                province,
                kind: MilitaryUnitKind::Regulars,
                count: 2,
            },
            CreateCivilian {
                tile,
                kind: CivilianUnitKind::Engineer,
            },
        ];
        crate::scenario::apply_scenario_script(&instructions, world);

        let army = unit_records(world);
        assert!(
            army.keys()
                .copied()
                .eq([MilitaryUnitId::new(2), MilitaryUnitId::new(3)])
        );
        let workers = civilian_records(world);
        assert_eq!(workers[&CivilianUnitId::new(1)].stack_depth, 1);
        let engineer = &workers[&CivilianUnitId::new(4)];
        assert_eq!(engineer.location, CivilianLocation::OnMap(tile));
        assert_eq!(engineer.stack_depth, 0);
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
        world.trigger(CivilianRecruits {
            nation: MajorNationId::new(0),
            kind: CivilianUnitKind::Forester,
            quantity: 2,
        });
        world.flush();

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
        world.trigger(CivilianRecruits {
            nation,
            kind: CivilianUnitKind::Farmer,
            quantity: 1,
        });
        world.flush();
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
        world.trigger(CivilianRecruits {
            nation,
            kind: CivilianUnitKind::Miner,
            quantity: 1,
        });
        world.flush();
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
        world.trigger(CivilianRecruits {
            nation: MajorNationId::new(0),
            kind: CivilianUnitKind::Miner,
            quantity: -2,
        });
        world.flush();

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
            world.run_system_once(military_arms).unwrap()[NationId::new(0)],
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
