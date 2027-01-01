//! Shared constructors for `imperialism-core` unit tests.
//!
//! These build a canonical, correlated [`GameSnapshot`]/[`MajorNation`]/[`CityState`]
//! so individual tests override only the fields they exercise instead of pasting
//! full struct literals.

use crate::game::GamePart;
use crate::*;
use bevy_ecs::prelude::*;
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
        population: PopulationState::from_labor(LaborPool::new(4, 2, 1)),
        ..CityState::inactive()
    }
}

/// A neutral major-nation rule state with default tables and capacities.
pub(crate) fn great_power_state() -> GreatPowerState {
    GreatPowerState {
        diplomacy_eligible: true,
        foreign_minister_personality: crate::ForeignMinisterPersonality::Base,
        foreign_minister_skill_index: 0,
        foreign_trade: crate::ForeignTradeState::for_random_start(
            crate::ForeignMinisterPersonality::Base,
        ),
        development_grant_by_nation: NationTable::default(),
        defense_minister_skill_index: 0,
        capacities: NationCapacities::default(),
        grant_total_cost: 0,
        unfilled_trade_offer_count: 0,
        diplomacy_policy_by_nation: NationTable::default(),
        diplomacy_grants_by_nation: NationTable::default(),
        need_current_by_type: ResourceTable::default(),
        need_target_by_type: ResourceTable::default(),
        relation_delta_current: ResourceTable::default(),
        purchased_items_by_resource: ResourceTable::default(),
        item_potentials: ResourceTable::default(),
        unfilled_trade_turns_by_resource: ResourceTable::default(),
        transported_items_by_resource: ResourceTable::default(),
        remembered_trade_offers_by_resource: ResourceTable::default(),
        deal_book: crate::TradeCommodityTable::default(),
        pending_ship: None,
        interior_civilian: Box::default(),
        aid_allocation_by_minor_nation: MinorNationTable::default(),
        budget_pool_base: 0,
        budget_pool_delta: 0,
        special_resource_trade_balance: 0,
        scenario_initialized: false,
        turn_finished: false,
        pending_actions: PendingActionTable::default(),
        candidate_nation_flags: NationTable::default(),
        colony_boycott_flags: NationTable::default(),
        diplomacy_budget_base: 0,
        escalation_counter: 0,
        pending_commitment_cost: 0,
        pressure_counter: 0,
        army_movement_budget: 0,
        aid_allocation_total: 0,
        military_expenses: 0,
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
            crate::CountryStatus::Independent,
            Vec::new(),
            1_000,
            Some(TileId::new(1)),
            NationTable::default(),
        ),
        economy: great_power_state(),
        city: city(),
        towns: [(
            TileId::new(1),
            TownState::for_frog_city(TileId::new(1), NationId::new(0)),
        )]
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
        game.nations.major_mut(major).common.home_tile = Some(home);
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
            phase: crate::PhaseCode::STRATEGIC_MAP,
            turn_flow_status_flags: 0,
            phase_state_by_decade: TurnState::DEFAULT_COUNCILS,
            difficulty: Difficulty::Easy,
            active_nation: NationId::new(0),
            last_turn_alert_tick: 0,
            turn_cooldown_defer_counter: 0,
            music_poll_count: 0,
            music_muted: false,
        },
        unit_ids: crate::UnitIdAllocator::default(),
        map: MapMgr::new(
            crate::MapTopology::Bounded,
            vec![crate::TileState::default(); crate::STRATEGIC_TILE_COUNT],
        ),
        provinces: Default::default(),
        ocean: Ocean::default(),
        rng: RngState {
            crt_rand: RetailCrtRng::from_state(1),
            map_generation: RetailLcg::from_state(1),
            zone_status: RetailLcg::from_state(1),
        },
        market: TradeMarketState::default(),
        technology: crate::TechnologyState::default(),
        diplomacy: crate::DiplomacyState::for_random_start(
            crate::MajorNationId::new(0),
            Difficulty::Normal,
            &mut diplomacy_rng,
        ),
        nations: Nations::new(
            MajorNationTable::from_fn(|_nation| major_nation()),
            IndexMap::new(),
        ),
        military_units: Default::default(),
        civilian_units: Default::default(),
        object_ids: crate::ObjectIdAllocator::default(),
        navy: Default::default(),
        missions: Default::default(),
        news: crate::NewsState::default(),
        pending: crate::PendingWorkState::default(),
        battle_reports: Default::default(),
        continuation: crate::turn_flow::TurnContinuation::None,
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

pub(crate) fn run_diplomacy(world: &mut World) {
    world.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         (provinces, owners, forts): (
            Res<ProvinceEntities>,
            ProvinceOwners,
            Query<&Fortification>,
        ),
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut units: Armies,
         (mut civilians, mut commands): (CivilianPlaces, Commands),
         navy: FightingShips,
         landings: Landings,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            crate::diplomacy_phase::do_diplomacy(
                &mut turn,
                &mut map,
                &provinces,
                &owners,
                &forts,
                &ocean,
                &mut rng,
                &market,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut units,
                &mut civilians,
                &mut commands,
                &navy,
                &landings,
                &mut pending,
                &mut continuation,
            );
        },
    );
}

pub(crate) fn answer_diplomacy(accept: bool, world: &mut World) {
    world.access(
        |mut turn: ResMut<TurnState>,
         mut map: ResMut<MapMgr>,
         (provinces, owners, forts): (
            Res<ProvinceEntities>,
            ProvinceOwners,
            Query<&Fortification>,
        ),
         ocean: Res<Ocean>,
         mut rng: ResMut<RngState>,
         technology: Res<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         mut nations: ResMut<Nations>,
         mut units: Armies,
         (mut civilians, mut commands): (CivilianPlaces, Commands),
         navy: FightingShips,
         landings: Landings,
         mut pending: ResMut<PendingWorkState>,
         mut continuation: ResMut<TurnContinuation>| {
            crate::diplomacy_phase::resolve_diplomacy_prompt(
                accept,
                &mut turn,
                &mut map,
                &provinces,
                &owners,
                &forts,
                &ocean,
                &mut rng,
                &technology,
                &mut diplomacy,
                &mut nations,
                &mut units,
                &mut civilians,
                &mut commands,
                &navy,
                &landings,
                &mut pending,
                &mut continuation,
            );
        },
    );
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
