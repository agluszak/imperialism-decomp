use crate::components::{Experience, Owner};
use crate::military_phase::nation_is_eligible_for_optional_phase;
use crate::navy_orders::execution::retire_ship_and_reassign_admiral;
use crate::turn_advice::visit_management_screen;
use crate::*;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

const TECH_ITEM_PURCHASE_COST: TechnologyTable<i32> = TechnologyTable::from_array([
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TechnologyResearchRejection {
    Locked,
    MissingPrerequisite,
    AlreadyResearched,
    InsufficientFunds { cost: i32 },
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
    pub(crate) fn allows(self, terrain: TerrainKind) -> bool {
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
    pub(crate) fn for_random_start(seed: u32) -> Self {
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

    pub(crate) fn primary_civilian_distance_terrain(
        &self,
        nation: MajorNationId,
    ) -> CivilianTerrainAccess {
        CivilianTerrainAccess {
            hills: self.researched(nation, Technology::CompoundSteamEngine),
            mountain: self.researched(nation, Technology::Dynamite),
            swamp: self.researched(nation, Technology::IronRailroadBridge),
        }
    }

    pub(crate) fn secondary_civilian_distance_terrain(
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

pub(crate) fn apply_scenario_technology(
    technology: Technology,
    forced_nation: MajorNationId,
    world: &mut World,
) {
    apply_city_order_capability_unlock(&mut world.resource_mut::<TechnologyState>(), technology);
    for nation in MajorNationId::all() {
        if !world.nation::<DiplomacyEligible>(nation).0 || nation == forced_nation {
            world.access(
                |turn: Res<TurnState>, mut technology_state: ResMut<TechnologyState>| {
                    technology_state.completion_year_by_nation[nation][technology] =
                        (turn.economic_turn / 4) as i16
                },
            );
            apply_ability_unlock(technology, nation, world);
        }
    }
}

/// Return the new state of the activated offer. Only a successful purchase
/// or refund changes the treasury, and neither completes research this turn.
pub fn toggle_technology_research(
    nation: MajorNationId,
    technology: Technology,
    turn: &TurnState,
    technology_state: &mut TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
) -> Result<TechnologyOffer, TechnologyResearchRejection> {
    use TechnologyResearchRejection as Reject;
    match technology_state
        .store_offer(nation, technology)
        .ok_or(Reject::Locked)?
    {
        TechnologyOffer::Researched { .. } => Err(Reject::AlreadyResearched),
        TechnologyOffer::Missing { .. } => Err(Reject::MissingPrerequisite),
        TechnologyOffer::Pending => {
            let cost = TECH_ITEM_PURCHASE_COST[technology];
            nations.write(nation, treasuries).0 += cost;
            technology_state.research_status_by_nation[nation][technology] =
                TechnologyResearchStatus::NotStarted;
            technology_state.completion_year_by_nation[nation][technology] = 0;
            Ok(TechnologyOffer::Available { cost })
        }
        TechnologyOffer::Available { cost } => {
            if cost
                > nations
                    .read(nation, credits)
                    .available_diplomacy_budget(nations.read(nation, treasuries).0)
            {
                return Err(Reject::InsufficientFunds { cost });
            }
            purchase_technology(
                nation,
                technology,
                turn,
                technology_state,
                nations,
                treasuries,
            );
            Ok(TechnologyOffer::Pending)
        }
    }
}

fn purchase_technology(
    nation: MajorNationId,
    technology: Technology,
    turn: &TurnState,
    technology_state: &mut TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
) {
    nations.write(nation, treasuries).0 -= TECH_ITEM_PURCHASE_COST[technology];
    technology_state.research_status_by_nation[nation][technology] =
        TechnologyResearchStatus::Pending;
    technology_state.completion_year_by_nation[nation][technology] =
        (turn.economic_turn / 4) as i16;
}

/// Mirrors `TTechMgr::CheckForAdvances`.
pub fn check_technology_advances(
    turn: &TurnState,
    technology: &mut TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    pending: &mut PendingWorkState,
) {
    let economic_turn = turn.economic_turn;
    for tech_id in Technology::all().skip(3) {
        if !technology.global_unlocks_by_technology[tech_id] {
            if i32::from(technology.scheduled_unlock_turn_by_technology[tech_id]) == economic_turn {
                apply_city_order_capability_unlock(technology, tech_id);
                pending.queue_newspaper_event(PendingNewspaperEvent::Miscellaneous {
                    audience: None,
                    story_code: tech_id as i32,
                });
            }
            continue;
        }

        for nation in MajorNationId::all() {
            if !nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses) {
                continue;
            }
            if nations.read(nation, eligible).0 {
                continue;
            }
            if technology.research_status_by_nation[nation][tech_id]
                == TechnologyResearchStatus::Researched
            {
                continue;
            }
            purchase_technology(nation, tech_id, turn, technology, nations, treasuries);
        }
    }
}

pub fn first_pending_technology_unlock(
    nation: NationId,
    technology: &TechnologyState,
) -> Option<Technology> {
    let nation = MajorNationId::from_nation(nation)?;
    Technology::all().find(|&tech| {
        technology.research_status_by_nation[nation][tech] == TechnologyResearchStatus::Pending
    })
}

/// Mirrors `TTechMgr::ConsumeFirstPendingAbilityUnlock` for one nation.
pub fn acknowledge_technology_unlock(
    nation: MajorNationId,
    world: &mut World,
) -> Option<Technology> {
    let tech_id =
        first_pending_technology_unlock(nation.nation(), world.resource::<TechnologyState>())?;
    apply_ability_unlock(tech_id, nation, world);
    Some(tech_id)
}

pub(crate) fn apply_technology_advances_phase(world: &mut World) {
    let marker_before = world.resource::<TechnologyState>().latest_global_unlock;
    world.access(
        |mut turn: ResMut<TurnState>,
         mut technology: ResMut<TechnologyState>,
         mut diplomacy: ResMut<DiplomacyState>,
         nations: Res<NationEntities>,
         statuses: Query<&CountryStatus>,
         mut treasuries: Query<&mut Treasury>,
         eligible: Query<&DiplomacyEligible>,
         mut pending: ResMut<PendingWorkState>| {
            check_technology_advances(
                &turn,
                &mut technology,
                &nations,
                &statuses,
                &mut treasuries,
                &eligible,
                &mut pending,
            );
            if technology.latest_global_unlock == marker_before {
                visit_management_screen(ManagementScreen::Technology, &mut turn, &mut diplomacy);
            }
        },
    );
    consume_non_interactive_technology_unlocks(world);
}

pub(crate) fn consume_interactive_technology_unlock(world: &mut World) -> Option<Technology> {
    let nation = MajorNationId::from_nation(world.resource::<TurnState>().active_nation)?;
    if world.access(
        |turn: Res<TurnState>, nations: Res<NationEntities>, statuses: Query<&CountryStatus>| {
            turn.turn_cooldown_defer_counter < 1
                && nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses)
        },
    ) {
        world
            .resource_mut::<TurnState>()
            .turn_cooldown_defer_counter = 0;
        acknowledge_technology_unlock(nation, world)
    } else {
        None
    }
}

pub(crate) fn consume_non_interactive_technology_unlocks(world: &mut World) {
    let active = MajorNationId::from_nation(world.resource::<TurnState>().active_nation);
    for nation in MajorNationId::all() {
        if !world.resource::<NationEntities>().contains(nation) {
            continue;
        }
        let interactive = world.access(
            |turn: Res<TurnState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>| {
                active == Some(nation)
                    && turn.turn_cooldown_defer_counter < 1
                    && nation_is_eligible_for_optional_phase(nation.nation(), &nations, &statuses)
            },
        );
        if interactive {
            continue;
        }
        while acknowledge_technology_unlock(nation, world).is_some() {}
    }
}

fn apply_ability_unlock(tech_id: Technology, nation: MajorNationId, world: &mut World) {
    if world
        .resource::<TechnologyState>()
        .research_status_by_nation[nation][tech_id]
        == TechnologyResearchStatus::Researched
    {
        return;
    }
    world
        .resource_mut::<TechnologyState>()
        .research_status_by_nation[nation][tech_id] = TechnologyResearchStatus::Researched;

    let difficulty = world.resource::<TurnState>().difficulty.retail();
    let era_offset = if difficulty >= 3 && !world.nation::<DiplomacyEligible>(nation).0 {
        i16::from(difficulty) - 2
    } else {
        0
    };

    match tech_id {
        Technology::StreamlinedHulls => {
            update_naval_capability(ShipType::Clipper, nation, world);
        }
        Technology::CottonGin => set_requirement_level(
            nation,
            ResourceKind::Cotton,
            UniversityRequirementLevel::One,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::SeedDrill => set_requirement_level(
            nation,
            ResourceKind::Grain,
            UniversityRequirementLevel::One,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::SquareSetTimbering => {
            set_requirement_level(
                nation,
                ResourceKind::Coal,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Iron,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Gold,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Gems,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
        }
        Technology::IronRailroadBridge => {
            world.access(|mut technology: ResMut<TechnologyState>| {
                set_requirement_level(
                    nation,
                    ResourceKind::Timber,
                    UniversityRequirementLevel::One,
                    &mut technology,
                );
                set_university_available(nation, CivilianUnitKind::Forester, true, &mut technology);
            });
        }
        Technology::SteelPlows => {
            set_requirement_level(
                nation,
                ResourceKind::Fruit,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Grain,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
        }
        Technology::FeedGrasses => {
            world.access(|mut technology: ResMut<TechnologyState>| {
                set_requirement_level(
                    nation,
                    ResourceKind::Livestock,
                    UniversityRequirementLevel::One,
                    &mut technology,
                );
                set_requirement_level(
                    nation,
                    ResourceKind::Wool,
                    UniversityRequirementLevel::One,
                    &mut technology,
                );
                set_university_available(nation, CivilianUnitKind::Rancher, true, &mut technology);
            });
        }
        Technology::SpinningJenny => {
            set_requirement_level(
                nation,
                ResourceKind::Cotton,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Wool,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
        }
        Technology::Paddlewheels => {
            update_naval_capability(ShipType::Raider, nation, world);
            update_naval_capability(ShipType::Paddlewheeler, nation, world);
        }
        Technology::CompoundSteamEngine => set_requirement_level(
            nation,
            ResourceKind::Timber,
            UniversityRequirementLevel::Two,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::MechanicalReaper => set_requirement_level(
            nation,
            ResourceKind::Grain,
            UniversityRequirementLevel::Three,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::CommercialFertilizer => set_requirement_level(
            nation,
            ResourceKind::Fruit,
            UniversityRequirementLevel::Three,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::BarbedWire => set_requirement_level(
            nation,
            ResourceKind::Livestock,
            UniversityRequirementLevel::Two,
            &mut world.resource_mut::<TechnologyState>(),
        ),
        Technology::BessemerConverter => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Scouts,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Sharpshooters,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::CombatEngineers,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::GeneralEra2,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                },
            );
        }
        Technology::AdvancedIronWorking => {
            update_naval_capability(ShipType::Ironclad, nation, world);
        }
        Technology::PowerLoom => {
            set_requirement_level(
                nation,
                ResourceKind::Cotton,
                UniversityRequirementLevel::Three,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Wool,
                UniversityRequirementLevel::Three,
                &mut world.resource_mut::<TechnologyState>(),
            );
        }
        Technology::RifledArtillery => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::FieldArtillery,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::SiegeArtillery,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    add_era_arms(nation, era_offset, 10, &nations, &mut stockpiles);
                },
            );
        }
        Technology::SteelArmorPlate => {
            update_naval_capability(ShipType::AdvancedIronclad, nation, world);
        }
        Technology::Dynamite => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    set_requirement_level(
                        nation,
                        ResourceKind::Coal,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    set_requirement_level(
                        nation,
                        ResourceKind::Iron,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    set_requirement_level(
                        nation,
                        ResourceKind::Gold,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    set_requirement_level(
                        nation,
                        ResourceKind::Gems,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    set_requirement_level(
                        nation,
                        ResourceKind::Timber,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Saboteurs,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                },
            );
        }
        Technology::OilDrilling => {
            world.access(|mut technology: ResMut<TechnologyState>| {
                set_requirement_level(
                    nation,
                    ResourceKind::Oil,
                    UniversityRequirementLevel::One,
                    &mut technology,
                );
                set_university_available(nation, CivilianUnitKind::Driller, true, &mut technology);
            });
        }
        Technology::BreechLoadingRifles => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Militia,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::CarbineCavalry,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::RifleInfantry,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Guards,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    add_era_arms(nation, era_offset, 10, &nations, &mut stockpiles);
                },
            );
        }
        Technology::Chemistry => {
            set_requirement_level(
                nation,
                ResourceKind::Oil,
                UniversityRequirementLevel::Two,
                &mut world.resource_mut::<TechnologyState>(),
            );
            set_requirement_level(
                nation,
                ResourceKind::Livestock,
                UniversityRequirementLevel::Three,
                &mut world.resource_mut::<TechnologyState>(),
            );
        }
        Technology::LargeArtillery => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::MobileArtillery,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::RailroadGuns,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    add_era_arms(nation, era_offset, 20, &nations, &mut stockpiles);
                },
            );
        }
        Technology::MarineEngineering => {
            update_naval_capability(ShipType::ArmoredCruiser, nation, world);
            update_naval_capability(ShipType::Freighter, nation, world);
        }
        Technology::ImprovedRangeFinding => {
            update_naval_capability(ShipType::Dreadnought, nation, world);
            update_naval_capability(ShipType::Battlecruiser, nation, world);
        }
        Technology::InternalCombustion => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    set_requirement_level(
                        nation,
                        ResourceKind::Oil,
                        UniversityRequirementLevel::Three,
                        &mut technology,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::MechanizedInfantry,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Armor,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                },
            );
        }
        Technology::MachineGuns => {
            world.access(
                |mut technology: ResMut<TechnologyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 credits: Query<&Credit>,
                 mut city_orders: Query<&mut CityOrders>,
                 mut stockpiles: Query<&mut Stockpile>,
                 mut units: UpgradableUnits| {
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Conscripts,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Rangers,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::Infantry,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::MachineGunners,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    activate_military_ability(
                        nation,
                        MilitaryUnitKind::GeneralEra3,
                        &mut technology,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &credits,
                        &mut city_orders,
                        &mut stockpiles,
                        &mut units,
                    );
                    add_era_arms(nation, era_offset, 20, &nations, &mut stockpiles);
                },
            );
        }
        _ => {}
    }
    world.access(
        |mut map: ResMut<MapMgr>, technology: Res<TechnologyState>| {
            upgrade_owned_surface_development(nation, &mut map, &technology)
        },
    );
}

/// Retail `TTechMgr::UpdateSelectionAndRecalculateScores`.
fn update_naval_capability(ship_type: ShipType, nation: MajorNationId, world: &mut World) {
    let group = crate::navy_orders::NAVY_DESCRIPTORS[ship_type].toolbar_class;
    world.access(|mut technology: ResMut<TechnologyState>| {
        for candidate in (0..ShipType::LENGTH).map(ShipType::from_usize) {
            if candidate != ship_type
                && crate::navy_orders::NAVY_DESCRIPTORS[candidate].toolbar_class == group
            {
                technology.selected_ship_types_by_nation[nation][candidate] = false;
            }
        }
        technology.selected_ship_types_by_nation[nation][ship_type] = true;
    });

    const ORDER_SLOT_BY_SHIP_TYPE: [usize; ShipType::LENGTH] =
        [0, 0, 1, 4, 5, 2, 3, 6, 7, 7, 2, 6, 7, 6];
    let slot = ORDER_SLOT_BY_SHIP_TYPE[usize::from(ship_type.retail())];
    world.access(
        |mut technology: ResMut<TechnologyState>,
         nations: Res<NationEntities>,
         mut city_orders: Query<&mut CityOrders>| {
            if slot >= 6 {
                let advanced = ShipOrderSlot::from_usize(slot);
                let advanced_type = nations.city(nation, &city_orders).ships[advanced].ship_type;
                if advanced_type != ShipType::NoShip {
                    let carried = ShipOrderSlot::from_usize(slot - 2);
                    let displaced = nations.city(nation, &city_orders).ships[carried].ship_type;
                    technology.selected_ship_types_by_nation[nation][displaced] = false;
                    nations.city_mut(nation, &mut city_orders).ships[carried].ship_type =
                        advanced_type;
                }
            } else if ship_type == ShipType::Freighter {
                let orders = &mut nations
                    .city_mut(nation, &mut city_orders)
                    .into_inner()
                    .ships;
                orders[ShipOrderSlot::MerchantEarlyPrimary].ship_type = ShipType::Paddlewheeler;
                orders[ShipOrderSlot::MerchantEarlySecondary].ship_type = ShipType::Clipper;
                orders[ShipOrderSlot::MerchantAdvancedSecondary].ship_type = ShipType::NoShip;
            }
            nations.city_mut(nation, &mut city_orders).ships[ShipOrderSlot::from_usize(slot)]
                .ship_type = ship_type;
        },
    );

    let owner = nation.nation();
    let retired = world.access(
        |technology: Res<TechnologyState>,
         roster: Res<FleetRoster>,
         ships: Query<(Entity, &Owner, &ShipType, &Experience)>| {
            let in_production = &technology.selected_ship_types_by_nation[nation];
            ships
                .iter_many(roster.ships().rev())
                .flatten()
                .filter(|&(_, ship_owner, &ship_type, _)| {
                    ship_owner.0 == owner && !in_production[ship_type]
                })
                .map(|(ship, .., experience)| (ship, experience.0 / 100))
                .collect::<Vec<_>>()
        },
    );
    let score = retired
        .iter()
        .map(|(_, score)| i32::from(*score))
        .sum::<i32>();
    for (ship, _) in retired {
        retire_ship_and_reassign_admiral(ship, world);
    }

    world.access(
        |mut ships: Query<(&Owner, &mut Experience), With<ShipType>>| {
            let survivors = ships.iter().filter(|(nation, _)| nation.0 == owner).count();
            if survivors == 0 {
                return;
            }
            let gain = (score / survivors as i32) as i16;
            for (_, mut experience) in ships.iter_mut().filter(|(nation, _)| nation.0 == owner) {
                experience.0 = experience.0.wrapping_add(gain).min(499);
            }
        },
    );
}

fn upgrade_owned_surface_development(
    nation: MajorNationId,
    map: &mut MapMgr,
    technology: &TechnologyState,
) {
    let requirements = technology.university_by_nation[nation].requirement_levels;
    let owner = TileOwnerTag::from_nation(nation.nation());
    for tile in map.tiles.iter_mut() {
        if tile.owner_nation != Some(owner) || !tile.flags.contains(TileFlags::BASE_TRANSPORT) {
            continue;
        }
        let level = tile
            .edge_resources
            .into_iter()
            .flatten()
            .filter(|resource| !resource.is_extractive())
            .map(|resource| requirements[resource])
            .max()
            .unwrap_or(UniversityRequirementLevel::None);
        if tile.development.surface.get() < level.retail() {
            tile.development.surface = DevelopmentLevel::new(level.retail());
        }
    }
}

fn set_requirement_level(
    nation: MajorNationId,
    resource: ResourceKind,
    level: UniversityRequirementLevel,
    technology: &mut TechnologyState,
) {
    technology.university_by_nation[nation].requirement_levels[resource] = level;
}

fn set_university_available(
    nation: MajorNationId,
    kind: CivilianUnitKind,
    available: bool,
    technology: &mut TechnologyState,
) {
    technology.university_by_nation[nation].available[kind] = available;
}

/// Retail `TTechMgr::ActivateSlotAndUpdateUI`.
pub fn activate_slot_and_update_ui(
    nation: MajorNationId,
    kind: MilitaryUnitKind,
    technology: &mut TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    stockpiles: &mut Query<&mut Stockpile>,
    units: &mut UpgradableUnits,
) {
    activate_military_ability(
        nation,
        kind,
        technology,
        nations,
        statuses,
        treasuries,
        eligible,
        credits,
        city_orders,
        stockpiles,
        units,
    );
}

fn activate_military_ability(
    nation: MajorNationId,
    kind: MilitaryUnitKind,
    technology: &mut TechnologyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    city_orders: &mut Query<&mut CityOrders>,
    stockpiles: &mut Query<&mut Stockpile>,
    units: &mut UpgradableUnits,
) {
    technology.military_unit_ability_active_by_nation[nation][kind] = true;
    let group = kind.tactical_category();
    technology.selected_capability_slots[nation][group] = kind;
    if let Some(category) = military_recruitment_category(group) {
        let previous = nations.city(nation, city_orders).military_recruitment[category].unit_kind;
        if previous != kind {
            technology.military_unit_ability_active_by_nation[nation][previous] = false;
        }
        nations.city_mut(nation, city_orders).military_recruitment[category].unit_kind = kind;
    } else if nation_is_eligible_for_optional_phase(nation.nation(), nations, statuses) {
        upgrade_matching_category_units(
            nation, group, technology, nations, treasuries, eligible, credits, stockpiles, units,
        );
    }
}

/// The units that a new weapon can replace.
pub type UpgradableUnits<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static Seniority,
        &'static Owner,
        &'static mut MilitaryUnitKind,
    ),
>;

fn upgrade_matching_category_units(
    nation: MajorNationId,
    group: ArmyUnitCategory,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    stockpiles: &mut Query<&mut Stockpile>,
    units: &mut UpgradableUnits,
) {
    for (_, _, owner, mut kind) in units.iter_mut().sort::<&Seniority>() {
        if owner.0 == nation.nation() && kind.tactical_category() == group {
            upgrade_military_unit(
                nation, &mut kind, technology, nations, treasuries, eligible, credits, stockpiles,
            );
        }
    }
}

/// Pay for the next kind of unit, unless the nation cannot afford it.
pub(crate) fn upgrade_military_unit(
    nation: MajorNationId,
    kind: &mut Mut<MilitaryUnitKind>,
    technology: &TechnologyState,
    nations: &NationEntities,
    treasuries: &mut Query<&mut Treasury>,
    eligible: &Query<&DiplomacyEligible>,
    credits: &Query<&Credit>,
    stockpiles: &mut Query<&mut Stockpile>,
) -> bool {
    let Some(candidate) = upgrade_type(nation, **kind, technology) else {
        return false;
    };
    let (arms_cost, cash_cost, fuel_cost) = upgrade_resource_costs(candidate);

    if arms_cost > nations.city(nation, stockpiles)[ResourceKind::Arms] {
        return false;
    }
    if fuel_cost > nations.city(nation, stockpiles)[ResourceKind::Fuel] {
        return false;
    }
    let diplomacy_eligible = nations.read(nation, eligible).0;
    let treasury = nations.read(nation, treasuries).0;
    if diplomacy_eligible
        && i32::from(cash_cost)
            > nations
                .read(nation, credits)
                .available_diplomacy_budget(treasury)
    {
        return false;
    }
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add_and_verify(ResourceKind::Arms, -arms_cost);
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add_and_verify(ResourceKind::Fuel, -fuel_cost);
    nations.write(nation, treasuries).0 -= i32::from(cash_cost);
    **kind = candidate;
    true
}

pub(crate) fn upgrade_type(
    nation: MajorNationId,
    unit_type: MilitaryUnitKind,
    technology: &TechnologyState,
) -> Option<MilitaryUnitKind> {
    let candidate = unit_type.upgrade_successor()?;
    let active = &technology.military_unit_ability_active_by_nation[nation];
    if !active[candidate] && active[unit_type] {
        return None;
    }
    Some(candidate)
}

fn add_era_arms(
    nation: MajorNationId,
    era_offset: i16,
    scale: i16,
    nations: &NationEntities,
    stockpiles: &mut Query<&mut Stockpile>,
) {
    if era_offset == 0 {
        return;
    }
    nations
        .city_mut(nation, stockpiles)
        .wrapping_add_and_verify(ResourceKind::Arms, era_offset * scale);
}

fn military_recruitment_category(group: ArmyUnitCategory) -> Option<MilitaryRecruitmentCategory> {
    match group {
        ArmyUnitCategory::LightInfantry => Some(MilitaryRecruitmentCategory::LightInfantry),
        ArmyUnitCategory::LineInfantry => Some(MilitaryRecruitmentCategory::RegularInfantry),
        ArmyUnitCategory::EliteInfantry => Some(MilitaryRecruitmentCategory::HeavyInfantry),
        ArmyUnitCategory::LightCavalry => Some(MilitaryRecruitmentCategory::LightCavalry),
        ArmyUnitCategory::HeavyCavalry => Some(MilitaryRecruitmentCategory::HeavyCavalry),
        ArmyUnitCategory::FieldArtillery => Some(MilitaryRecruitmentCategory::LightArtillery),
        ArmyUnitCategory::SiegeArtillery => Some(MilitaryRecruitmentCategory::HeavyArtillery),
        ArmyUnitCategory::Engineers => Some(MilitaryRecruitmentCategory::Demolitionist),
        ArmyUnitCategory::Garrison | ArmyUnitCategory::Generals => None,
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

pub(crate) fn upgrade_resource_costs(kind: MilitaryUnitKind) -> (i16, i16, i16) {
    match military_recruitment_spec(kind) {
        Some(spec) => {
            let fuel = spec
                .secondary
                .filter(|cost| cost.resource == ResourceKind::Fuel)
                .map(|cost| cost.per_unit())
                .unwrap_or(0);
            (spec.primary.per_unit(), spec.cash_per_unit, fuel)
        }
        None => (0, 0, 0),
    }
}

fn apply_city_order_capability_unlock(technology: &mut TechnologyState, tech_id: Technology) {
    technology.latest_global_unlock = tech_id;
    technology.global_unlocks_by_technology[tech_id] = true;
    match tech_id {
        Technology::Paddlewheels => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Shipyard] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::FurnitureFactory] = true;
        }
        Technology::StreamlinedHulls => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::OilRefinery] = true
        }
        Technology::AdvancedIronWorking => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Armory] = true;
            technology.navy_growth_ship_type = ShipType::Ironclad;
        }
        Technology::SteelArmorPlate => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::TradeSchool] = true;
            technology.navy_growth_ship_type = ShipType::AdvancedIronclad;
        }
        Technology::MarineEngineering => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::PowerPlant] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::University] = true;
        }
        Technology::ImprovedRangeFinding => {
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::FoodProcessing] = true;
            technology.industry_enabled_by_slot[IndustryCapabilitySlot::Warehouse] = true;
            technology.navy_growth_ship_type = ShipType::Dreadnought;
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MilitaryOrderRecord;
    use crate::test_support::unit_records;

    fn check_technology_advances(world: &mut World) {
        world.access(
            |turn: Res<TurnState>,
             mut technology: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut pending: ResMut<PendingWorkState>| {
                super::check_technology_advances(
                    &turn,
                    &mut technology,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &mut pending,
                )
            },
        )
    }

    fn toggle_technology_research(
        nation: MajorNationId,
        selected: Technology,
        world: &mut World,
    ) -> Result<TechnologyOffer, TechnologyResearchRejection> {
        world.access(
            |turn: Res<TurnState>,
             mut technology: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>| {
                super::toggle_technology_research(
                    nation,
                    selected,
                    &turn,
                    &mut technology,
                    &nations,
                    &mut treasuries,
                    &credits,
                )
            },
        )
    }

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
    fn check_for_advances_unlocks_a_scheduled_technology_and_queues_news() {
        let mut state = crate::test_support::game_state();
        state.technology.scheduled_unlock_turn_by_technology[Technology::StreamlinedHulls] = 1;
        let world = &mut state.start();
        check_technology_advances(world);

        assert!(
            world
                .resource::<TechnologyState>()
                .global_unlocks_by_technology[Technology::StreamlinedHulls]
        );
        assert!(
            world.resource::<TechnologyState>().industry_enabled_by_slot
                [IndustryCapabilitySlot::OilRefinery]
        );
        assert_eq!(
            world.resource::<PendingWorkState>().newspaper_events,
            [PendingNewspaperEvent::Miscellaneous {
                audience: None,
                story_code: Technology::StreamlinedHulls as i32,
            }]
        );
    }

    #[test]
    fn technology_phase_sets_status_bit_only_when_global_marker_is_unchanged() {
        let unchanged = &mut crate::test_support::game_state().start();
        apply_technology_advances_phase(unchanged);
        assert_eq!(
            unchanged.resource::<TurnState>().turn_flow_status_flags & 0x40,
            0x40
        );

        let mut unlocked = crate::test_support::game_state();
        unlocked.turn.economic_turn = 12;
        unlocked.technology.scheduled_unlock_turn_by_technology[Technology::CottonGin] = 12;
        let world = &mut unlocked.start();
        apply_technology_advances_phase(world);
        assert_eq!(
            world.resource::<TechnologyState>().latest_global_unlock,
            Technology::CottonGin
        );
        assert_eq!(
            world.resource::<TurnState>().turn_flow_status_flags & 0x40,
            0
        );
    }

    #[test]
    fn default_global_unlock_marker_matches_retail_initialization() {
        assert_eq!(
            TechnologyState::default().latest_global_unlock,
            Technology::SeedDrill
        );
    }

    #[test]
    fn technology_store_offers_and_actions_agree_on_missing_prerequisites() {
        use Technology::{CottonGin, FeedGrasses, SpinningJenny};
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let tech = SpinningJenny;
        state.technology.global_unlocks_by_technology[tech] = true;
        state.nations.major_mut(nation).common.treasury.0 = 10_000;
        let world = &mut state.start();
        for (first, second) in [(FeedGrasses, Some(CottonGin)), (CottonGin, None)] {
            assert_eq!(
                world
                    .resource::<TechnologyState>()
                    .store_offer(nation, tech),
                Some(TechnologyOffer::Missing { first, second })
            );
            let before = GameSnapshot::capture(world);
            assert_eq!(
                toggle_technology_research(nation, tech, world),
                Err(TechnologyResearchRejection::MissingPrerequisite)
            );
            assert_eq!(GameSnapshot::capture(world), before);
            world
                .resource_mut::<TechnologyState>()
                .research_status_by_nation[nation][first] = TechnologyResearchStatus::Researched;
        }
        let before = world
            .resource::<TechnologyState>()
            .store_offer(nation, tech)
            .unwrap();
        assert_eq!(before, TechnologyOffer::Available { cost: 3000 });
        assert_eq!(
            toggle_technology_research(nation, tech, world),
            Ok(TechnologyOffer::Pending)
        );
        assert_eq!(toggle_technology_research(nation, tech, world), Ok(before));
    }

    #[test]
    fn technology_store_purchase_and_refund_are_inverse_operations() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let technology = Technology::CottonGin;
        state.technology.global_unlocks_by_technology[technology] = true;
        state.nations.major_mut(nation).common.treasury.0 = 10_000;
        state.turn.economic_turn = 8;

        let world = &mut state.start();
        assert_eq!(
            toggle_technology_research(nation, technology, world),
            Ok(TechnologyOffer::Pending)
        );
        assert_eq!(world.nation::<Treasury>(nation).0, 9_000);
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .research_status_by_nation[nation][technology],
            TechnologyResearchStatus::Pending
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .completion_year_by_nation[nation][technology],
            2
        );

        assert_eq!(
            toggle_technology_research(nation, technology, world),
            Ok(TechnologyOffer::Available { cost: 1_000 })
        );
        assert_eq!(world.nation::<Treasury>(nation).0, 10_000);
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .research_status_by_nation[nation][technology],
            TechnologyResearchStatus::NotStarted
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .completion_year_by_nation[nation][technology],
            0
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

    #[test]
    fn technology_store_changes_fort_limit_on_purchase_and_refund() {
        use Technology::{BessemerConverter, LargeArtillery, RifledArtillery};
        use TechnologyOffer::{Available, Pending};

        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).common.treasury.0 = 100_000;
        state.technology.global_unlocks_by_technology[BessemerConverter] = true;
        state.technology.global_unlocks_by_technology[LargeArtillery] = true;
        state.technology.research_status_by_nation[nation][RifledArtillery] =
            TechnologyResearchStatus::Researched;

        assert_eq!(state.technology.fort_level_cap(nation), FortLevel::One);
        let world = &mut state.start();
        for (tech, toggle, cap) in [
            (BessemerConverter, Pending, FortLevel::Two),
            (LargeArtillery, Pending, FortLevel::Three),
            (LargeArtillery, Available { cost: 40_000 }, FortLevel::Two),
            (BessemerConverter, Available { cost: 6_000 }, FortLevel::One),
        ] {
            assert_eq!(toggle_technology_research(nation, tech, world), Ok(toggle));
            assert_eq!(
                world.resource::<TechnologyState>().fort_level_cap(nation),
                cap
            );
        }
    }

    #[test]
    fn technology_store_rejects_an_unaffordable_purchase() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let technology = Technology::CottonGin;
        state.technology.global_unlocks_by_technology[technology] = true;
        state.nations.major_mut(nation).common.treasury.0 = 999;
        state
            .nations
            .major_mut(nation)
            .economy
            .credit
            .diplomacy_budget_base = 0;

        let world = &mut state.start();
        assert_eq!(
            toggle_technology_research(nation, technology, world),
            Err(TechnologyResearchRejection::InsufficientFunds { cost: 1_000 })
        );
        assert_eq!(world.nation::<Treasury>(nation).0, 999);
    }

    #[test]
    fn check_for_advances_charges_ai_nations_for_already_unlocked_technology() {
        let mut state = crate::test_support::game_state();
        let ai = MajorNationId::new(1);
        state.nations.major_mut(ai).economy.diplomacy_eligible.0 = false;
        state.nations.major_mut(ai).common.treasury.0 = 50_000;
        state.turn.economic_turn = 44;
        state.technology.global_unlocks_by_technology[Technology::CottonGin] = true;
        let world = &mut state.start();
        check_technology_advances(world);

        assert_eq!(world.nation::<Treasury>(ai).0, 49_000);
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .research_status_by_nation[ai][Technology::CottonGin],
            TechnologyResearchStatus::Pending
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .completion_year_by_nation[ai][Technology::CottonGin],
            11
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .research_status_by_nation[MajorNationId::new(0)][Technology::CottonGin],
            TechnologyResearchStatus::NotStarted
        );
    }

    #[test]
    fn active_technology_report_uses_cooldown_not_diplomacy_eligibility() {
        let mut state = crate::test_support::game_state();
        let active = MajorNationId::new(0);
        state.nations.major_mut(active).economy.diplomacy_eligible.0 = false;
        state.technology.research_status_by_nation[active][Technology::CottonGin] =
            TechnologyResearchStatus::Pending;
        state.technology.completion_year_by_nation[active][Technology::CottonGin] = 77;

        let world = &mut state.start();
        consume_non_interactive_technology_unlocks(world);
        assert_eq!(
            first_pending_technology_unlock(active.nation(), world.resource()),
            Some(Technology::CottonGin)
        );
        assert_eq!(
            consume_interactive_technology_unlock(world),
            Some(Technology::CottonGin)
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .completion_year_by_nation[active][Technology::CottonGin],
            77
        );
    }

    #[test]
    fn positive_turn_cooldown_drains_active_unlock_without_a_report() {
        let mut state = crate::test_support::game_state();
        let active = MajorNationId::new(0);
        state.turn.turn_cooldown_defer_counter = 1;
        state.technology.research_status_by_nation[active][Technology::CottonGin] =
            TechnologyResearchStatus::Pending;

        let world = &mut state.start();
        consume_non_interactive_technology_unlocks(world);
        assert_eq!(
            first_pending_technology_unlock(active.nation(), world.resource()),
            None
        );
        assert_eq!(consume_interactive_technology_unlock(world), None);
    }

    #[test]
    fn ironclad_unlock_advances_the_navy_growth_hull() {
        let mut state = crate::test_support::game_state();
        state.technology.scheduled_unlock_turn_by_technology[Technology::AdvancedIronWorking] = 1;
        let world = &mut state.start();
        check_technology_advances(world);
        assert_eq!(
            world.resource::<TechnologyState>().navy_growth_ship_type,
            ShipType::Ironclad
        );
    }

    #[test]
    fn naval_unlocks_replace_retail_shipyard_rows_and_selection_flags() {
        let state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let world = &mut state.start();
        for technology in [
            Technology::Paddlewheels,
            Technology::AdvancedIronWorking,
            Technology::SteelArmorPlate,
            Technology::MarineEngineering,
            Technology::ImprovedRangeFinding,
        ] {
            world
                .resource_mut::<TechnologyState>()
                .research_status_by_nation[nation][technology] = TechnologyResearchStatus::Pending;
            assert_eq!(
                acknowledge_technology_unlock(nation, world),
                Some(technology)
            );
        }

        let selected = &world
            .resource::<TechnologyState>()
            .selected_ship_types_by_nation[nation];
        for ship_type in (0..ShipType::LENGTH).map(ShipType::from_usize) {
            assert_eq!(
                selected[ship_type],
                matches!(
                    ship_type,
                    ShipType::AdvancedIronclad
                        | ShipType::Freighter
                        | ShipType::ArmoredCruiser
                        | ShipType::Dreadnought
                        | ShipType::Battlecruiser
                ),
                "unexpected final selection for {ship_type:?}"
            );
        }
        let orders = &world.city::<CityOrders>(nation).ships;
        assert_eq!(
            orders[ShipOrderSlot::MerchantEarlyPrimary].ship_type,
            ShipType::Paddlewheeler
        );
        assert_eq!(
            orders[ShipOrderSlot::MerchantEarlySecondary].ship_type,
            ShipType::Clipper
        );
        assert_eq!(
            orders[ShipOrderSlot::MerchantAdvancedPrimary].ship_type,
            ShipType::Freighter
        );
        assert_eq!(
            orders[ShipOrderSlot::WarshipEarlyPrimary].ship_type,
            ShipType::ArmoredCruiser
        );
        assert_eq!(
            orders[ShipOrderSlot::WarshipEarlySecondary].ship_type,
            ShipType::AdvancedIronclad
        );
        assert_eq!(
            orders[ShipOrderSlot::WarshipAdvancedPrimary].ship_type,
            ShipType::Battlecruiser
        );
        assert_eq!(
            orders[ShipOrderSlot::WarshipAdvancedSecondary].ship_type,
            ShipType::Dreadnought
        );
    }

    #[test]
    fn activating_a_later_general_writes_the_selected_capability_slot() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        state.technology.research_status_by_nation[nation][Technology::BessemerConverter] =
            TechnologyResearchStatus::Pending;
        let world = &mut state.start();
        assert_eq!(
            acknowledge_technology_unlock(nation, world),
            Some(Technology::BessemerConverter)
        );
        assert_eq!(
            world
                .resource::<TechnologyState>()
                .selected_capability_slots[nation][ArmyUnitCategory::Generals],
            MilitaryUnitKind::GeneralEra2
        );
        assert!(
            world
                .resource::<TechnologyState>()
                .military_unit_ability_active_by_nation[nation][MilitaryUnitKind::GeneralEra2]
        );
    }

    #[test]
    fn activating_a_recruitment_ability_rewrites_the_city_order_unit_kind() {
        let state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        assert_eq!(
            state.nations.major(nation).city.orders.military_recruitment
                [MilitaryRecruitmentCategory::LightInfantry]
                .unit_kind,
            MilitaryUnitKind::Skirmishers
        );
        let world = &mut state.start();
        world.access(
            |mut technology: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut stockpiles: Query<&mut Stockpile>,
             mut units: UpgradableUnits| {
                activate_slot_and_update_ui(
                    nation,
                    MilitaryUnitKind::Sharpshooters,
                    &mut technology,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &credits,
                    &mut city_orders,
                    &mut stockpiles,
                    &mut units,
                )
            },
        );
        assert_eq!(
            world.city::<CityOrders>(nation).military_recruitment
                [MilitaryRecruitmentCategory::LightInfantry]
                .unit_kind,
            MilitaryUnitKind::Sharpshooters
        );
        assert!(
            !world
                .resource::<TechnologyState>()
                .military_unit_ability_active_by_nation[nation][MilitaryUnitKind::Skirmishers]
        );
    }

    #[test]
    fn activating_a_later_general_upgrades_existing_matching_units() {
        let mut state = crate::test_support::game_state();
        let nation = MajorNationId::new(0);
        let province = ProvinceId::new(0);
        state.military_units.insert(
            MilitaryUnitId::new(1),
            MilitaryUnitRecord {
                nation: nation.nation(),
                unit_type: MilitaryUnitKind::GeneralEra1,
                stationed_province: Some(province),
                order: MilitaryOrderRecord::at(MilitaryOrderCode::Idle, Some(province)),
                roster_id: 1,
                registered: true,
                name: String::new(),
                strength: 500,
                era: MilitaryEra::First,
                experience: 0,
                battle_flags: 0,
            },
        );
        let world = &mut state.start();
        world.access(
            |mut technology: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             credits: Query<&Credit>,
             mut city_orders: Query<&mut CityOrders>,
             mut stockpiles: Query<&mut Stockpile>,
             mut units: UpgradableUnits| {
                activate_slot_and_update_ui(
                    nation,
                    MilitaryUnitKind::GeneralEra2,
                    &mut technology,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &credits,
                    &mut city_orders,
                    &mut stockpiles,
                    &mut units,
                )
            },
        );
        assert_eq!(
            unit_records(world)[0].unit_type,
            MilitaryUnitKind::GeneralEra2
        );
    }
}
