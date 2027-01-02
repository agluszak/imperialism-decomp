use super::*;
use crate::ai::AiMinisterProfile;
use imperialism_model::{
    AutoGreatPowerState, CityFacilitySlot, CityState, Consortium, CountryStatus,
    DefenseMinisterPersonality, Difficulty, ForeignMinisterPersonality, GreatPowerState, LaborPool,
    MAJOR_NATION_COUNT, MINOR_NATION_COUNT, MajorNation, MajorNationId, MajorNationTable, MapMgr,
    MinorNation, MinorNationId, MinorTradeState, MinorTradeThresholds, NationCommonState,
    NationRecords, NationTable, ProvinceId, ResourceKind, ResourceTable, TileId, TownState,
};
use indexmap::IndexMap;

pub(super) fn bootstrap_nations(
    world: &MapMgr,
    human_nation: MajorNationId,
    difficulty: Difficulty,
    country_name: &str,
    localized_nation_names: Option<&NationTable<String>>,
) -> NationRecords {
    // Retail appends provinces in table order. The last known region class
    // for each country determines its isolation when assigning AI profiles.
    let mut owned_regions: NationTable<Vec<ProvinceId>> = NationTable::default();
    let mut region_classes = NationTable::default();
    for province in ProvinceId::all() {
        let state = &world.provinces[province];
        let Some(owner) = state.former_owner else {
            continue;
        };
        owned_regions[owner].push(province);
        if state.region_class.is_some() {
            region_classes[owner] = state.region_class;
        }
    }

    let ministers = choose_ministers(region_classes, human_nation);
    let name = |nation| {
        if nation == human_nation.nation() {
            country_name.to_owned()
        } else {
            localized_nation_names
                .map(|names| names[nation].clone())
                .unwrap_or_default()
        }
    };
    let majors = MajorNationId::all()
        .map(|nation| {
            let major = major_nation(
                nation,
                difficulty,
                ministers[nation],
                std::mem::take(&mut owned_regions[nation.nation()]),
                name(nation.nation()),
            );
            (nation, major)
        })
        .collect::<IndexMap<_, _>>();
    let minors = MinorNationId::all()
        .map(|nation| {
            let owned = std::mem::take(&mut owned_regions[nation.nation()]);
            (nation, minor_nation(nation, name(nation.nation()), owned))
        })
        .collect::<IndexMap<_, _>>();
    NationRecords::new(majors, minors)
}

fn major_nation(
    nation: MajorNationId,
    difficulty: Difficulty,
    ministers: Option<AiMinisterProfile>,
    owned_regions: Vec<ProvinceId>,
    display_name: String,
) -> MajorNation {
    let human = ministers.is_none();
    // IAutoGreatPower forces treasury to 10000 and uses the Normal city preset.
    let (treasury, preset) = if human {
        (STARTING_TREASURY_BY_DIFFICULTY[difficulty], difficulty)
    } else {
        (10_000, Difficulty::Normal)
    };
    let mut town = TownState::for_frog_city(nation.nation());
    if human {
        town.name = "Frog City".to_owned();
    }
    MajorNation {
        auto: ministers.map(|profile| AutoGreatPowerState {
            defense_minister: profile.defense,
            ..AutoGreatPowerState::default()
        }),
        city: scenario_city(preset, human, owned_regions.len()),
        common: NationCommonState::from_parts(
            display_name,
            CountryStatus::Independent,
            owned_regions,
            treasury,
            None,
            NationTable::default(),
        ),
        economy: GreatPowerState::for_random_start(
            human,
            difficulty,
            ministers.map_or(ForeignMinisterPersonality::Base, |profile| profile.foreign),
        ),
        towns: [(TileId::new(0), town)].into_iter().collect(),
    }
}

/// `TMapMgr::ChooseNationSetupProfilesForOpenSlots` followed by the minister
/// columns of `g_aDefaultNationSetupPolicyProfiles`.
fn choose_ministers(
    region_classes: NationTable<Option<u8>>,
    human_nation: MajorNationId,
) -> MajorNationTable<Option<AiMinisterProfile>> {
    use DefenseMinisterPersonality::*;
    use ForeignMinisterPersonality::*;

    // Profiles 1, 5, 4, 6, 2, 3 in retail selection order. Each lists its
    // preferred isolation levels, with ties broken by ascending nation slot.
    const PROFILES: [(
        ForeignMinisterPersonality,
        DefenseMinisterPersonality,
        [u8; 3],
    ); MAJOR_NATION_COUNT - 1] = [
        (Ted, Pirate, [2, 1, 0]),
        (Trader, Defender, [1, 2, 0]),
        (Textile, Bully, [1, 2, 0]),
        (Bill, Napoleon, [0, 1, 2]),
        (Bill, Bismarck, [0, 1, 2]),
        (Diplomat, Defender, [0, 1, 2]),
    ];

    let isolation_by_major = MajorNationTable::from_fn(|nation| {
        let class = region_classes[nation.nation()]
            .expect("every starting major nation has a region class");
        if MajorNationId::all()
            .any(|other| other != nation && region_classes[other.nation()] == Some(class))
        {
            0
        } else if MinorNationId::all().any(|other| region_classes[other.nation()] == Some(class)) {
            1
        } else {
            2
        }
    });

    let mut ministers: MajorNationTable<Option<AiMinisterProfile>> = MajorNationTable::default();
    for (foreign, defense, preferences) in PROFILES {
        let nation = preferences
            .into_iter()
            .find_map(|isolation| {
                MajorNationId::all().find(|&nation| {
                    nation != human_nation
                        && ministers[nation].is_none()
                        && isolation_by_major[nation] == isolation
                })
            })
            .expect("each AI profile has an eligible open nation slot");
        ministers[nation] = Some(AiMinisterProfile { foreign, defense });
    }
    ministers
}

pub(super) fn minor_nation(
    nation: MinorNationId,
    display_name: String,
    owned_regions: Vec<ProvinceId>,
) -> MinorNation {
    let first_member = MinorNationId::FIRST + (nation.get() - MinorNationId::FIRST) / 4 * 4;
    MinorNation {
        common: NationCommonState::from_parts(
            display_name,
            CountryStatus::Independent,
            owned_regions,
            5_000,
            None,
            NationTable::default(),
        ),
        consortium_members: Consortium(std::array::from_fn(|offset| {
            MinorNationId::new(first_member + offset as u8)
        })),
        trade: MinorTradeState {
            thresholds: MINOR_TRADE_THRESHOLDS[nation.table_index()],
            ..MinorTradeState::default()
        },
    }
}

pub(super) const MINOR_TRADE_THRESHOLDS: [MinorTradeThresholds; MINOR_NATION_COUNT] = [
    minor_trade_thresholds(0x44c, 0x23a, 0xc3, 0x5a, 0x69, 0x8a, 0x90),
    minor_trade_thresholds(0x47e, 0x249, 0xaf, 0x52, 0x75, 0x72, 0x84),
    minor_trade_thresholds(0x4b0, 0x258, 0x9b, 0x4a, 0x81, 0x7e, 0x78),
    minor_trade_thresholds(0x4e2, 0x267, 0x87, 0x42, 0x8d, 0x90, 0x6f),
    minor_trade_thresholds(0x514, 0x276, 0xbe, 0x58, 0x6c, 0x8d, 0x93),
    minor_trade_thresholds(0x546, 0x285, 0xaa, 0x50, 0x78, 0x69, 0x87),
    minor_trade_thresholds(0x578, 0x294, 0x96, 0x48, 0x84, 0x7b, 0x75),
    minor_trade_thresholds(0x5aa, 0x2a3, 0x82, 0x40, 0x90, 0x81, 0x72),
    minor_trade_thresholds(0x5dc, 0x2b2, 0xb9, 0x56, 0x6f, 0x93, 0x96),
    minor_trade_thresholds(0x60e, 0x2c1, 0xa5, 0x4e, 0x7b, 0x6c, 0x8a),
    minor_trade_thresholds(0x640, 0x2d0, 0x91, 0x46, 0x87, 0x78, 0x7e),
    minor_trade_thresholds(0x672, 0x2df, 0x7d, 0x3e, 0x93, 0x84, 0x69),
    minor_trade_thresholds(0x6a4, 0x2ee, 0xb4, 0x54, 0x72, 0x96, 0x8d),
    minor_trade_thresholds(0x6d6, 0x2fd, 0xa0, 0x4c, 0x7e, 0x6f, 0x81),
    minor_trade_thresholds(0x708, 0x302, 0x8c, 0x44, 0x8a, 0x7b, 0x75),
    minor_trade_thresholds(0x73a, 0x311, 0x78, 0x3c, 0x96, 0x87, 0x6c),
];

pub(super) const fn minor_trade_thresholds(
    primary_manufactured_price: i16,
    secondary_manufactured_price: i16,
    general_offer_price: i16,
    random_offer_price: i16,
    coal_offer_price: i16,
    iron_offer_price: i16,
    oil_offer_price: i16,
) -> MinorTradeThresholds {
    MinorTradeThresholds {
        primary_manufactured_price,
        secondary_manufactured_price,
        general_offer_price,
        random_offer_price,
        coal_offer_price,
        iron_offer_price,
        oil_offer_price,
    }
}

pub(super) fn initialize_minor_trade_state(world: &MapMgr, nations: &mut NationRecords) {
    for minor in nations.minors.values_mut() {
        minor.trade.independent_resource_counts = ResourceTable::default();
    }
    for (owner, tile) in world.minor_resource_tiles() {
        if tile.gate == 0x0f {
            continue;
        }
        let counts = &mut nations.minors[&owner].trade.independent_resource_counts;
        for resource in tile.edge_resources.into_iter().flatten() {
            counts[resource] += 1;
        }
    }
    for minor in nations.minors.values_mut() {
        minor.trade.current_supply = minor.trade.independent_resource_counts;
        minor.trade.current_supply[ResourceKind::Food] = 5;
    }
}

fn scenario_city(difficulty: Difficulty, human: bool, owned_region_count: usize) -> CityState {
    // Intro (preset 0) uses SetPopulation(2, 3, 2); every other level uses (4, 2, 1).
    let labor = if difficulty == Difficulty::Introductory {
        LaborPool::new(2, 3, 2)
    } else {
        LaborPool::new(4, 2, 1)
    };
    let production = if human && difficulty < Difficulty::Normal {
        LOW_DIFFICULTY_HUMAN_PRODUCTION
    } else {
        SCENARIO_FORCED_PRODUCTION
    };
    let mut city = CityState::for_random_start(
        CITY_STOCK_PRESET_BY_DIFFICULTY[difficulty],
        production,
        labor,
    );
    // Fresh `TCity::ICity` derives this capacity after `TCountry` has assembled its
    // ordered owned-region list. Pending action 9 starts below the upgraded threshold,
    // so the initial divisor is four regions per capacity point.
    city.production.production_accum[CityFacilitySlot::RegionalPopulation] =
        (owned_region_count / 4).max(1) as i16;
    city
}
