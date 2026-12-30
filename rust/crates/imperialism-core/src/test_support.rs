//! Shared constructors for `imperialism-core` unit tests.
//!
//! These build a canonical, correlated [`GameState`]/[`MajorNation`]/[`CityState`]
//! so individual tests override only the fields they exercise instead of pasting
//! full struct literals.

use crate::*;
use indexmap::IndexMap;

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

/// A game state with seven valid major nations and an empty world.
pub(crate) fn game_state() -> GameState {
    let mut diplomacy_rng = RetailCrtRng::from_state(1);
    let mut state = GameState {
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
        },
        unit_ids: crate::UnitIdAllocator::default(),
        map: MapMgr::new(
            crate::MapTopology::Bounded,
            vec![crate::TileState::default(); crate::STRATEGIC_TILE_COUNT],
        ),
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
        ships: Default::default(),
        admirals: Default::default(),
        task_forces: Default::default(),
        missions: Default::default(),
        news: crate::NewsState::default(),
        pending: crate::PendingWorkState::default(),
        battle_reports: Vec::new(),
        continuation: crate::turn_flow::TurnContinuation::None,
        data: GameData::default(),
    };
    // Town markers must sit on owned land. The turn loop reaches city/transport
    // on this fixture, and that phase rebuilds yields from those markers.
    state.map[TileId::new(1)].owner_nation = Some(TileOwnerTag::from_nation(NationId::new(0)));
    state
}

pub(crate) fn seed_province(state: &mut GameState, province: u16, owner: u8, adjacency: &[u16]) {
    state.map.provinces[ProvinceId::new(province)] = ProvinceState::new(
        Some(NationId::new(owner)),
        Some(NationId::new(owner)),
        ProvinceDevelopmentStage::None,
        adjacency.iter().copied().map(ProvinceId::new).collect(),
        vec![TileId::new(0); adjacency.len()],
        Some(0),
        FortLevel::None,
        None,
        0,
        None,
        None,
        Vec::new(),
        ResourceTable::default(),
        MajorNationTable::default(),
        0,
        false,
        0,
        String::new(),
    );
}

pub(crate) fn push_unit(
    state: &mut GameState,
    nation: u8,
    province: u16,
    kind: MilitaryUnitKind,
    dest: Option<u16>,
) -> MilitaryUnitId {
    let id = state.unit_ids.next_military();
    let province = ProvinceId::new(province);
    let path = [Some(province); 3];
    let order = match dest {
        Some(dest) => MilitaryOrder::retail(
            MilitaryOrderCode::Redeploy,
            Some(ProvinceId::new(dest)),
            path,
            path,
        ),
        None => MilitaryOrder::idle(path, path),
    };
    state.military_units.insert(
        id,
        MilitaryUnitState::new(
            NationId::new(nation),
            kind,
            Some(province),
            order,
            NationId::new(nation),
            0,
            true,
            String::new(),
            400,
            kind.spawn_era(),
            0,
            0,
        ),
    );
    id
}

pub(crate) fn defend_mission(nation: NationId, province: ProvinceId) -> MissionState {
    MissionState {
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
