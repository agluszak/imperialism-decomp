//! Shared constructors for `imperialism-simulation` unit tests.
//!
//! These build a canonical, correlated [`GameSnapshot`]/[`MajorNation`]/[`CityState`]
//! so individual tests override only the fields they exercise instead of pasting
//! full struct literals.

use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use indexmap::IndexMap;
use std::sync::LazyLock;

/// Stops wherever the player can take part, without comments from the ministers.
pub(crate) const OPTIONS: TurnOptions = TurnOptions {
    alerts: false,
    tactical_battles: true,
    music: true,
};
pub(crate) const WITH_ALERTS: TurnOptions = TurnOptions {
    alerts: true,
    ..OPTIONS
};
pub(crate) const WITHOUT_MUSIC: TurnOptions = TurnOptions {
    music: false,
    ..OPTIONS
};

pub(crate) fn random_start(difficulty: Difficulty) -> GameSnapshot {
    static PREVIEW: LazyLock<RandomSetupPreview> = LazyLock::new(|| {
        let mut sea_zone_marker_crt = RetailCrtRng::from_state(1);
        let _ = sea_zone_marker_crt.next_rand();
        generate_random_setup_preview_with_clock_seed(
            b"Woopnist",
            MapTopology::Wrapping,
            1,
            sea_zone_marker_crt,
        )
    });
    create_random_game(
        &PREVIEW,
        MajorNationId::new(6),
        difficulty,
        "Testland",
        true,
        1,
        &random_game_names(),
    )
}

pub(crate) fn normal_start() -> &'static GameSnapshot {
    static GAME: LazyLock<GameSnapshot> = LazyLock::new(|| random_start(Difficulty::Normal));
    &GAME
}

pub(crate) fn random_game_names() -> RandomGameNames {
    let mut localized_nation_names = NationTable::default();
    let mut province_names_by_nation = NationTable::default();
    for nation in NationId::all() {
        localized_nation_names[nation] = format!("N{}", nation.get());
        let count = if MajorNationId::from_nation(nation).is_some() {
            8
        } else {
            4
        };
        province_names_by_nation[nation] = (0..count)
            .map(|ordinal| format!("N{}P{}", nation.get(), ordinal + 1))
            .collect();
    }
    RandomGameNames {
        name_nation: NationId::new(6),
        localized_nation_names,
        province_names_by_nation,
        zone_headline_templates: (0..24).map(|status| format!("S{status} [1]")).collect(),
        fallback_ocean_names: (0..37).map(|index| format!("Ocean{index}")).collect(),
    }
}

/// The ship or task force that a saved game calls by this number.
pub(crate) fn ship(id: ShipId, world: &World) -> Entity {
    let roster = world.resource::<FleetRoster>();
    roster.ship(id).expect("the game has the ship")
}

pub(crate) fn force(id: TaskForceId, world: &World) -> Entity {
    let roster = world.resource::<FleetRoster>();
    roster.task_force(id).expect("the game has the force")
}

/// The town `nation` has on `tile`.
pub(crate) fn town(nation: MajorNationId, tile: TileId, world: &World) -> Option<Entity> {
    world
        .nation::<Towns>(nation)
        .iter()
        .find(|&town| world.get::<TownTile>(town).unwrap().0 == tile)
}

/// The nations as a save would list them.
pub(crate) fn nation_records(world: &World) -> NationRecords {
    GamePart::capture(world)
}

/// The military units as a save would list them.
pub(crate) fn unit_records(world: &World) -> MilitaryUnitRecords {
    GamePart::capture(world)
}

/// The civilians as a save would list them.
pub(crate) fn civilian_records(world: &World) -> CivilianUnitRecords {
    GamePart::capture(world)
}

/// The provinces as a save would list them.
pub(crate) fn province_records(world: &World) -> ProvinceRecords {
    GamePart::capture(world)
}

/// The missions as a save would list them.
pub(crate) fn mission_records(world: &World) -> MissionRecords {
    GamePart::capture(world)
}

/// The ships, admirals and task forces as a save would list them.
pub(crate) fn navy_record(world: &World) -> NavyRecord {
    GamePart::capture(world)
}

pub(crate) fn add_ship(game: &mut GameSnapshot, ship: ShipRecord) -> ShipId {
    let id = game.object_ids.ship();
    game.navy.insert_ship(id, ship);
    id
}

/// A minimal city with a small three-band population and no stock.
pub(crate) fn city() -> CityState {
    CityState {
        population: Workforce::from_labor(LaborPool::new(4, 2, 1)),
        ..CityState::inactive()
    }
}

/// A neutral major-nation rule state with default tables and capacities.
pub(crate) fn great_power_state() -> GreatPowerState {
    GreatPowerState {
        diplomacy_eligible: DiplomacyEligible(true),
        ministers: Ministers {
            foreign_minister_personality: ForeignMinisterPersonality::Base,
            foreign_minister_skill_index: 0,
            defense_minister_skill_index: 0,
        },
        foreign_trade: ForeignTradeState::for_random_start(ForeignMinisterPersonality::Base),
        capacities: NationCapacities::default(),
        needs: TransportNeeds::default(),
        ledger: TradeLedger::default(),
        deal_book: DealBook::default(),
        aid: AidAllocation::default(),
        development_grant_by_nation: DevelopmentGrants::default(),
        foreign_policies: ForeignPolicies::default(),
        colony_boycott_flags: ColonyBoycotts::default(),
        candidate_nation_flags: Rivals::default(),
        credit: Credit::default(),
        budget: BudgetPool::default(),
        military_budget: MilitaryBudget::default(),
        interior_civilian: InteriorCivilianState::default(),
        pending_actions: PendingActions::default(),
        pending_ship: PendingShip::default(),
        progress: CampaignProgress::default(),
    }
}

pub(crate) fn trading_nation() -> GreatPowerState {
    GreatPowerState {
        capacities: NationCapacities::from_array([0, 0, 15, 11]),
        ..great_power_state()
    }
}

/// A present major nation with common state, rule state, and a city.
pub(crate) fn major_nation() -> MajorNation {
    MajorNation {
        auto: None,
        common: NationCommonState::from_parts(
            String::new(),
            imperialism_model::CountryStatus::Independent,
            Vec::new(),
            1_000,
            Some(TileId::new(1)),
            NationTable::default(),
        ),
        economy: great_power_state(),
        city: city(),
        towns: [(TileId::new(1), TownState::for_frog_city(NationId::new(0)))]
            .into_iter()
            .collect(),
    }
}

/// Provide the home regions needed to compute the map's serialized overlay anchors.
pub(crate) fn game_with_home_provinces() -> GameSnapshot {
    let mut game = game_state();
    for major in MajorNationId::all() {
        let home = TileId::new(u16::from(major.get()) + 1);
        let province = ProvinceId::new(u16::from(major.get()));
        game.nations.major_mut(major).common.home_tile.0 = Some(home);
        game.map[home].province = Some(province);
        game.map[home].owner_nation = Some(TileOwnerTag::from_nation(major.nation()));
        game.map.provinces[province].region_class = Some(1);
    }
    game
}

/// A game state with seven valid major nations and an empty world.
pub(crate) fn game_state() -> GameSnapshot {
    let mut diplomacy_rng = RetailCrtRng::from_state(1);
    let mut state = GameSnapshot {
        turn: TurnState {
            scenario_map: None,
            economic_turn: 1,
            diplomacy_year_term_raw: 1914,
            selected_asset_set: 0,
            phase: imperialism_model::PhaseCode::STRATEGIC_MAP,
            turn_flow_status_flags: 0,
            phase_state_by_decade: TurnState::DEFAULT_COUNCILS,
            difficulty: Difficulty::Easy,
            active_nation: NationId::new(0),
            last_turn_alert_tick: 0,
            turn_cooldown_defer_counter: 0,
            music_poll_count: 0,
            music_muted: false,
        },
        unit_ids: imperialism_model::UnitIdAllocator::default(),
        map: MapMgr::new(
            imperialism_model::MapTopology::Bounded,
            vec![imperialism_model::TileState::default(); imperialism_model::STRATEGIC_TILE_COUNT],
        ),
        provinces: Default::default(),
        ocean: Ocean::default(),
        rng: SimulationRng {
            crt_rand: RetailCrtRng::from_state(1),
            map_generation: RetailLcg::from_state(1),
            zone_status: RetailLcg::from_state(1),
        },
        market: TradeMarket::default(),
        technology: imperialism_model::TechnologyState::default(),
        diplomacy: imperialism_model::DiplomacyState::for_random_start(
            imperialism_model::MajorNationId::new(0),
            Difficulty::Normal,
            &mut diplomacy_rng,
        ),
        nations: NationRecords::new(
            MajorNationTable::from_fn(|_nation| major_nation()),
            IndexMap::new(),
        ),
        military_units: Default::default(),
        civilian_units: Default::default(),
        object_ids: imperialism_model::ObjectIdAllocator::default(),
        navy: Default::default(),
        missions: Default::default(),
        news: imperialism_model::NewsState::default(),
        pending: imperialism_model::PendingWorkState::default(),
        battle_reports: Default::default(),
        continuation: imperialism_model::TurnContinuation::None,
        data: GameData::default(),
    };
    // Town markers must sit on owned land. The turn loop reaches city/transport
    // on this fixture, and that phase rebuilds yields from those markers.
    state.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
    state
}

pub(crate) fn seed_province(state: &mut GameSnapshot, province: u16, owner: u8, adjacency: &[u16]) {
    state.map.provinces[ProvinceId::new(province)] = ProvinceLand {
        former_owner: Some(NationId::new(owner)),
        adjacency: adjacency.iter().copied().map(ProvinceId::new).collect(),
        adjacency_anchor_tiles: vec![TileId::new(0); adjacency.len()],
        region_class: Some(0),
        ..ProvinceLand::default()
    };
    state.provinces[ProvinceId::new(province)] = ProvinceRecord {
        owner: Some(NationId::new(owner)),
        last_turn_tick: 0,
        ..ProvinceRecord::default()
    };
}

pub(crate) fn push_unit(
    state: &mut GameSnapshot,
    nation: u8,
    province: u16,
    kind: MilitaryUnitKind,
    dest: Option<u16>,
) -> MilitaryUnitId {
    let id = state.unit_ids.next_military();
    let mut unit = MilitaryUnitRecord::spawn(
        NationId::new(nation),
        kind,
        Some(ProvinceId::new(province)),
        MilitaryOrderCode::Idle,
    );
    unit.strength = 400;
    if let Some(dest) = dest {
        unit.order.code = MilitaryOrderCode::Redeploy;
        unit.order.target = Some(ProvinceId::new(dest));
    }
    state.military_units.insert(id, unit);
    id
}

pub(crate) fn attack_mission(nation: NationId, target: ProvinceId) -> MissionRecord {
    MissionRecord {
        nation,
        data: MissionData::AttackProvince(AttackMissionState {
            army: ArmyMissionState {
                required_equipage_bits: [0; 5],
                units: Default::default(),
            },
            present_province: Some(ProvinceId::new(0)),
            target_province: target,
            amassing_province: None,
        }),
        path_nation: Some(NationId::new(1)),
        state: 2,
        importance_bits: 0,
        held: false,
        marker: 1,
    }
}

pub(crate) fn control_sea_mission(nation: NationId) -> MissionRecord {
    MissionRecord {
        nation,
        data: MissionData::ControlSeaZone(NavyMissionState {
            target_zone: Some(OceanZoneId::new(0)),
            resolved_port_zone: None,
            selected_ship: None,
            state: NavyMissionSelection::AssembleAtPort,
            required_equipage_bits: [0; 4],
            task_force: None,
            ships: Default::default(),
        }),
        path_nation: None,
        state: 2,
        importance_bits: 0,
        held: false,
        marker: 0,
    }
}

pub(crate) fn defend_mission(nation: NationId, province: ProvinceId) -> MissionRecord {
    MissionRecord {
        nation,
        data: MissionData::DefendProvince {
            province,
            army: ArmyMissionState {
                required_equipage_bits: [0; 5],
                units: Default::default(),
            },
        },
        path_nation: None,
        state: 2,
        importance_bits: 0,
        held: false,
        marker: 0,
    }
}

pub(crate) fn diplomacy_order(
    world: &mut World,
    target: NationId,
    request: DiplomacyRequest,
) -> Result<(), PlayerDiplomacyRefusal> {
    #[derive(Resource)]
    struct Reply(Result<(), PlayerDiplomacyRefusal>);
    let observer = world
        .add_observer(|answer: On<DiplomacyOrdered>, mut commands: Commands| {
            commands.insert_resource(Reply(answer.result));
        })
        .id();
    world.trigger(OrderDiplomacy { target, request });
    world.flush();
    world.despawn(observer);
    world.remove_resource::<Reply>().unwrap().0
}

pub(crate) fn preview_order(world: &World, target: NationId, action: DiplomacyMapAction) -> bool {
    let source = world.resource::<TurnState>().active_major_nation();
    let status = world
        .resource::<NationEntities>()
        .nation(target)
        .and_then(|entity| world.get::<CountryStatus>(entity))
        .copied();
    player_diplomacy_map_action_is_valid(
        source,
        target,
        action,
        world.resource(),
        world.resource(),
        status,
        world.nation(source),
        world.nation(source),
        world.nation(source),
    )
}

pub(crate) fn set_diplomacy_grant(
    source: MajorNationId,
    target: NationId,
    grant: Option<DiplomacyGrant>,
    world: &mut World,
) -> bool {
    let entity = world.resource::<NationEntities>().nation(source).unwrap();
    world
        .query::<DiplomacyAccount>()
        .get_mut(world, entity)
        .unwrap()
        .set_grant(target, grant)
}

pub(crate) fn answer_diplomacy(accept: bool, world: &mut World) {
    world.insert_resource(crate::diplomacy_phase::DiplomacyAnswer(accept));
    world.run_schedule(crate::RetailStep::Diplomacy);
}

/// The entity of a unit, ship, mission or other object that a save identifies.
pub(crate) fn entity<Id: Component + Copy + Eq + std::fmt::Debug>(
    id: Id,
    world: &mut World,
) -> Entity {
    world
        .query::<(Entity, &Id)>()
        .iter(world)
        .find(|(_, other)| **other == id)
        .unwrap_or_else(|| panic!("the game has no {id:?}"))
        .0
}
