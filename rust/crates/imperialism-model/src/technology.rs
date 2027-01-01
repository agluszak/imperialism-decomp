use crate::*;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

pub const TECH_ITEM_PURCHASE_COST: TechnologyTable<i32> = TechnologyTable::from_array([
    0, 0, 1000, 1000, 1500, 1500, 1500, 1500, 3000, 3000, 3000, 6000, 7000, 10000, 12000, 12000,
    12000, 12000, 12000, 25000, 20000, 40000, 40000, 40000, 40000, 100000, 120000, 150000, 150000,
]);

const TECH_ITEM_PREREQUISITES: TechnologyTable<(u8, u8)> = TechnologyTable::from_array([
    (0, 0),
    (0, 0),
    (0, 0),
    (0, 0),
    (0, 0),
    (1, 0),
    (1, 0),
    (0, 0),
    (7, 3),
    (0, 0),
    (2, 0),
    (0, 0),
    (6, 0),
    (0, 0),
    (11, 0),
    (0, 0),
    (8, 0),
    (10, 0),
    (10, 0),
    (0, 0),
    (7, 0),
    (15, 0),
    (13, 0),
    (5, 12),
    (9, 10),
    (14, 0),
    (19, 0),
    (24, 0),
    (26, 0),
]);

/// Per-nation University capability state used by city production and recruitment.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct UniversityTechnologyState {
    pub available: CivilianUnitTable<bool>,
    /// Highest unlocked requirement column (0..=3) for each resource.
    pub requirement_levels: ResourceTable<UniversityRequirementLevel>,
}

#[derive(
    Clone, Copy, Debug, Default, Deserialize, Enum, Eq, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum UniversityRequirementLevel {
    #[default]
    None,
    One,
    Two,
    Three,
}

impl UniversityRequirementLevel {
    pub const fn from_retail(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::None),
            1 => Some(Self::One),
            2 => Some(Self::Two),
            3 => Some(Self::Three),
            _ => None,
        }
    }

    pub const fn retail(self) -> u8 {
        self as u8
    }
}

impl Default for UniversityTechnologyState {
    fn default() -> Self {
        Self {
            available: CivilianUnitTable::from_array([
                true, true, true, false, true, false, false, true, false,
            ]),
            requirement_levels: ResourceTable::from_array([
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::One,
                UniversityRequirementLevel::One,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::One,
                UniversityRequirementLevel::One,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::None,
                UniversityRequirementLevel::One,
                UniversityRequirementLevel::One,
            ]),
        }
    }
}

/// The 29 retail technology slots. Numeric discriminants match save/oracle IDs
/// and the retail technology table ordinal.
#[derive(
    Clone, Copy, Debug, Deserialize, Enum, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize,
)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum Technology {
    ScientistsHaveDiscovered = 0,
    HighPressureSteamEngine = 1,
    SeedDrill = 2,
    CottonGin = 3,
    StreamlinedHulls = 4,
    SquareSetTimbering = 5,
    IronRailroadBridge = 6,
    FeedGrasses = 7,
    SpinningJenny = 8,
    Paddlewheels = 9,
    SteelPlows = 10,
    BessemerConverter = 11,
    CompoundSteamEngine = 12,
    RifledArtillery = 13,
    BreechLoadingRifles = 14,
    AdvancedIronWorking = 15,
    PowerLoom = 16,
    MechanicalReaper = 17,
    CommercialFertilizer = 18,
    OilDrilling = 19,
    BarbedWire = 20,
    SteelArmorPlate = 21,
    LargeArtillery = 22,
    Dynamite = 23,
    MarineEngineering = 24,
    MachineGuns = 25,
    Chemistry = 26,
    ImprovedRangeFinding = 27,
    InternalCombustion = 28,
}

impl Technology {
    pub const LENGTH: usize = enum_map::enum_len::<Self>();

    pub const fn retail(self) -> u8 {
        self as u8
    }

    pub fn from_index(index: u8) -> Option<Self> {
        (usize::from(index) < Self::LENGTH).then(|| Self::from_usize(usize::from(index)))
    }

    pub fn all() -> impl DoubleEndedIterator<Item = Self> + ExactSizeIterator {
        (0..Self::LENGTH).map(Self::from_usize)
    }
}

pub type TechnologyTable<T> = EnumMap<Technology, T>;

const RANDOM_START_PRIORITY_RANGES: [(i16, i16); Technology::LENGTH - 3] = [
    (1, 5),
    (6, 10),
    (6, 10),
    (6, 10),
    (6, 10),
    (11, 15),
    (11, 15),
    (16, 20),
    (21, 25),
    (21, 25),
    (26, 30),
    (26, 30),
    (31, 35),
    (31, 35),
    (36, 40),
    (41, 45),
    (41, 45),
    (46, 50),
    (51, 55),
    (56, 60),
    (56, 60),
    (56, 60),
    (61, 65),
    (61, 65),
    (66, 70),
    (66, 70),
];

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TechnologyResearchStatus {
    #[default]
    NotStarted,
    Pending,
    Researched,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TechnologyOffer {
    Researched {
        year_offset: i16,
    },
    Missing {
        first: Technology,
        second: Option<Technology>,
    },
    Available {
        cost: i32,
    },
    Pending,
}

/// Global technology milestones and the city capabilities of every major nation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Resource, Serialize)]
pub struct TechnologyState {
    pub scheduled_unlock_turn_by_technology: TechnologyTable<i16>,
    pub global_unlocks_by_technology: TechnologyTable<bool>,
    /// Retail `marker262`, the most recently applied global capability unlock.
    pub latest_global_unlock: Technology,
    pub research_status_by_nation: MajorNationTable<TechnologyTable<TechnologyResearchStatus>>,
    /// Retail `capRowsE4a6.completionYearOffsetByTechId`, stamped when a nation
    /// receives the technology and consumed by technology-history presentation.
    pub completion_year_by_nation: MajorNationTable<TechnologyTable<i16>>,
    pub industry_enabled_by_slot: IndustryCapabilityTable<bool>,
    pub military_unit_ability_active_by_nation: MajorNationTable<MilitaryUnitTable<bool>>,
    /// Retail `TTechMgr::capRowsB333`: enabled ship resource types by nation.
    pub selected_ship_types_by_nation: MajorNationTable<ShipTypeTable<bool>>,
    /// Retail `TTechMgr::nationCapRows1e8`: the selected ability id in each
    /// tactical group. Generals are spawned by army-growth rewards.
    pub selected_capability_slots: MajorNationTable<ArmyCategoryTable<MilitaryUnitKind>>,
    /// Recruitment and resource requirements have their own saved rows.
    pub university_by_nation: MajorNationTable<UniversityTechnologyState>,
    /// Retail `TTechMgr::activeZoneIndex1d4`: the hull spawned by a navy-growth reward.
    pub navy_growth_ship_type: ShipType,
}

impl Default for TechnologyState {
    fn default() -> Self {
        Self {
            scheduled_unlock_turn_by_technology: TechnologyTable::from_array(
                [0; Technology::LENGTH],
            ),
            global_unlocks_by_technology: TechnologyTable::from_array([
                true, true, true, false, false, false, false, false, false, false, false, false,
                false, false, false, false, false, false, false, false, false, false, false, false,
                false, false, false, false, false,
            ]),
            latest_global_unlock: Technology::SeedDrill,
            research_status_by_nation: MajorNationTable::from_fn(|_| {
                TechnologyTable::from_array(std::array::from_fn(|index| {
                    if index < 3 {
                        TechnologyResearchStatus::Researched
                    } else {
                        TechnologyResearchStatus::NotStarted
                    }
                }))
            }),
            completion_year_by_nation: MajorNationTable::default(),
            industry_enabled_by_slot: IndustryCapabilityTable::from_array([
                true, true, true, true, true, false, false, false, false, false, false, false,
                false, false,
            ]),
            military_unit_ability_active_by_nation: MajorNationTable::from_fn(|_| {
                MilitaryUnitTable::from_array([
                    true, true, true, true, true, true, true, true, false, false, false, false,
                    false, false, false, false, false, false, false, false, false, false, false,
                    false, true, false, false, true, false, false,
                ])
            }),
            selected_ship_types_by_nation: MajorNationTable::from_fn(|_| {
                ShipTypeTable::from_array([
                    true, true, true, true, true, false, false, false, false, false, false, false,
                    false, false,
                ])
            }),
            selected_capability_slots: MajorNationTable::from_fn(|_| {
                default_selected_capability_slots()
            }),
            university_by_nation: MajorNationTable::default(),
            navy_growth_ship_type: ShipType::ShipOfTheLine,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CivilianTerrainAccess {
    pub hills: bool,
    pub mountain: bool,
    pub swamp: bool,
}

impl CivilianTerrainAccess {
    pub fn allows(self, terrain: TerrainKind) -> bool {
        match terrain {
            TerrainKind::Plains
            | TerrainKind::Forest
            | TerrainKind::Desert
            | TerrainKind::Farmland => true,
            TerrainKind::Hills => self.hills,
            TerrainKind::Mountain => self.mountain,
            TerrainKind::Swamp => self.swamp,
            TerrainKind::Water => false,
        }
    }
}

impl TechnologyState {
    pub fn for_random_start(seed: u32) -> Self {
        let mut state = Self::default();
        let mut rng = RetailLcg::from_state(seed);
        for (technology, (start_group, end_group)) in
            Technology::all().skip(3).zip(RANDOM_START_PRIORITY_RANGES)
        {
            let range_start = start_group * 4;
            let range_span = (end_group - start_group) * 4 + 1;
            loop {
                let candidate = (rng.next_sample_15() % range_span as u32) as i16 + range_start;
                if !Technology::all()
                    .take_while(|&prior| prior != technology)
                    .any(|prior| state.scheduled_unlock_turn_by_technology[prior] == candidate)
                {
                    state.scheduled_unlock_turn_by_technology[technology] = candidate;
                    break;
                }
            }
        }
        state
    }

    pub fn researched(&self, nation: MajorNationId, technology: Technology) -> bool {
        self.research_status_by_nation[nation][technology] == TechnologyResearchStatus::Researched
    }

    /// The store shows completed research first, then checks prerequisites
    /// before offering either purchase or cancellation (TTechItemView).
    pub fn store_offer(
        &self,
        nation: MajorNationId,
        technology: Technology,
    ) -> Option<TechnologyOffer> {
        if technology == Technology::ScientistsHaveDiscovered
            || !self.global_unlocks_by_technology[technology]
        {
            return None;
        }
        let status = self.research_status_by_nation[nation][technology];
        if status == TechnologyResearchStatus::Researched {
            return Some(TechnologyOffer::Researched {
                year_offset: self.completion_year_by_nation[nation][technology],
            });
        }
        let (primary, secondary) = TECH_ITEM_PREREQUISITES[technology];
        let mut missing = [primary, secondary]
            .into_iter()
            .map(|index| Technology::from_index(index).expect("retail prerequisite id"))
            .filter(|&required| !self.researched(nation, required));
        if let Some(first) = missing.next() {
            return Some(TechnologyOffer::Missing {
                first,
                second: missing.next(),
            });
        }
        Some(if status == TechnologyResearchStatus::Pending {
            TechnologyOffer::Pending
        } else {
            TechnologyOffer::Available {
                cost: TECH_ITEM_PURCHASE_COST[technology],
            }
        })
    }

    /// TTechMgr::GetBestFort counts a purchase immediately, even while pending.
    pub fn fort_level_cap(&self, nation: MajorNationId) -> FortLevel {
        let status = &self.research_status_by_nation[nation];
        if status[Technology::LargeArtillery] != TechnologyResearchStatus::NotStarted {
            FortLevel::Three
        } else if status[Technology::BessemerConverter] != TechnologyResearchStatus::NotStarted {
            FortLevel::Two
        } else {
            FortLevel::One
        }
    }

    pub fn primary_civilian_distance_terrain(
        &self,
        nation: MajorNationId,
    ) -> CivilianTerrainAccess {
        CivilianTerrainAccess {
            hills: self.researched(nation, Technology::CompoundSteamEngine),
            mountain: self.researched(nation, Technology::Dynamite),
            swamp: self.researched(nation, Technology::IronRailroadBridge),
        }
    }

    pub fn secondary_civilian_distance_terrain(
        &self,
        nation: MajorNationId,
    ) -> CivilianTerrainAccess {
        CivilianTerrainAccess {
            hills: self.researched(nation, Technology::BessemerConverter),
            mountain: self.researched(nation, Technology::OilDrilling),
            swamp: self.researched(nation, Technology::SquareSetTimbering),
        }
    }

    pub fn advanced_production_unlocked(&self) -> bool {
        self.global_unlocks_by_technology[Technology::OilDrilling]
    }

    /// Selects the production-capacity term used by retail's naval-force score.
    pub fn naval_production_capacity(
        &self,
        lumber_mill_capacity: i32,
        steel_mill_capacity: i32,
    ) -> i32 {
        if self.industry_enabled_by_slot[IndustryCapabilitySlot::PowerPlant] {
            steel_mill_capacity
        } else if self.industry_enabled_by_slot[IndustryCapabilitySlot::Armory] {
            (lumber_mill_capacity + steel_mill_capacity) / 2
        } else {
            lumber_mill_capacity
        }
    }
}

pub(crate) const fn default_selected_capability_slots() -> ArmyCategoryTable<MilitaryUnitKind> {
    ArmyCategoryTable::from_array([
        MilitaryUnitKind::Minutemen,
        MilitaryUnitKind::Skirmishers,
        MilitaryUnitKind::Regulars,
        MilitaryUnitKind::Grenadiers,
        MilitaryUnitKind::Hussars,
        MilitaryUnitKind::Cuirassiers,
        MilitaryUnitKind::LightArtillery,
        MilitaryUnitKind::Artillery,
        MilitaryUnitKind::Sappers,
        MilitaryUnitKind::GeneralEra1,
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_start_schedule_matches_the_native_seed_one_table() {
        assert_eq!(
            TechnologyState::for_random_start(1).scheduled_unlock_turn_by_technology,
            TechnologyTable::from_array([
                0, 0, 0, 19, 40, 38, 34, 28, 48, 47, 68, 99, 89, 114, 115, 140, 136, 155, 164, 169,
                192, 210, 228, 237, 240, 252, 249, 273, 279,
            ])
        );
    }

    #[test]
    fn naval_production_capacity_follows_the_technology_priority_order() {
        for (advanced_iron_working, marine_engineering, expected) in [
            (false, false, 7),
            (true, false, 5),
            (false, true, 4),
            (true, true, 4),
        ] {
            let mut technology = TechnologyState::default();
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Armory] =
                advanced_iron_working;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::PowerPlant] =
                marine_engineering;
            assert_eq!(technology.naval_production_capacity(7, 4), expected);
        }
    }

    #[test]
    fn default_global_unlock_marker_matches_retail_initialization() {
        assert_eq!(
            TechnologyState::default().latest_global_unlock,
            Technology::SeedDrill
        );
    }

    #[test]
    fn fort_limit_and_hill_access_for_every_research_status_pair() {
        use FortLevel::{One, Three, Two};
        use TechnologyResearchStatus::{NotStarted, Pending, Researched};

        let mut tech = TechnologyState::default();
        let nation = MajorNationId::new(0);
        let statuses = [NotStarted, Pending, Researched];
        let caps = [
            [One, Three, Three],
            [Two, Three, Three],
            [Two, Three, Three],
        ];
        for (bessemer, row) in statuses.into_iter().zip(caps) {
            tech.research_status_by_nation[nation][Technology::BessemerConverter] = bessemer;
            for (artillery, cap) in statuses.into_iter().zip(row) {
                tech.research_status_by_nation[nation][Technology::LargeArtillery] = artillery;
                assert_eq!(
                    tech.fort_level_cap(nation),
                    cap,
                    "{bessemer:?}, {artillery:?}"
                );
                assert_eq!(
                    tech.secondary_civilian_distance_terrain(nation).hills,
                    bessemer == Researched
                );
            }
        }
    }
}
