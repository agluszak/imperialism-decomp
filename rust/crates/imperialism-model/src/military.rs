use crate::*;
use bevy_ecs::prelude::*;
use enum_map::Enum;
use indexmap::{IndexMap, IndexSet};
use serde::{Deserialize, Serialize};

/// Shared process-local identity allocator for retail pointer-like objects.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Resource, Serialize)]
#[serde(transparent)]
pub struct ObjectIdAllocator(u32);

impl ObjectIdAllocator {
    fn next(&mut self) -> u32 {
        self.0 += 1;
        self.0
    }

    pub fn ship(&mut self) -> ShipId {
        ShipId(self.next())
    }

    pub fn task_force(&mut self) -> TaskForceId {
        TaskForceId(self.next())
    }

    pub fn admiral(&mut self) -> AdmiralId {
        AdmiralId(self.next())
    }

    pub fn mission(&mut self) -> MissionId {
        MissionId(self.next())
    }
}

/// Inserts a ship. Retail newest-first traversal is explicit at its callers.
pub fn insert_ship(ship: ShipRecord, world: &mut World) -> Entity {
    let id = world.resource_mut::<ObjectIdAllocator>().ship();
    crate::navy::insert_ship(id, ship, world)
}

/// Five action-class weights (`requiredEquipageByClass` / `GetAttribute(0..4)`).
/// Classes follow the tactical AI class table: infantry, cavalry, artillery,
/// armor, and support (sappers, engineers, generals).
#[derive(Clone, Copy, Default)]
pub struct ActionClassWeights {
    pub infantry: i16,
    pub cavalry: i16,
    pub artillery: i16,
    pub armor: i16,
    pub support: i16,
}

impl ActionClassWeights {
    const fn new(infantry: i16, cavalry: i16, artillery: i16, armor: i16, support: i16) -> Self {
        Self {
            infantry,
            cavalry,
            artillery,
            armor,
            support,
        }
    }

    pub const fn components(self) -> [i16; 5] {
        [
            self.infantry,
            self.cavalry,
            self.artillery,
            self.armor,
            self.support,
        ]
    }
}

/// Retail `g_awTacticalCompositionReferenceProfiles_00697870` rows 0–3.
pub struct TacticalCompositions {
    pub baseline: ActionClassWeights,
    pub fort_siege: ActionClassWeights,
    pub open_field: ActionClassWeights,
    pub fort_garrison: ActionClassWeights,
}

pub const TACTICAL_COMPOSITION: TacticalCompositions = TacticalCompositions {
    baseline: ActionClassWeights::new(40, 27, 0, 17, 16),
    fort_siege: ActionClassWeights::new(27, 36, 0, 17, 20),
    open_field: ActionClassWeights::new(26, 31, 20, 23, 0),
    fort_garrison: ActionClassWeights::new(40, 22, 0, 38, 0),
};

/// Scaled `GetAttribute` values from `g_UnitTypeStatTable_0066EB88`.
/// The seventh retail short is unused (divisor 0) and omitted.
#[derive(Clone, Copy)]
pub struct UnitTypeStats {
    pub classes: ActionClassWeights,
    pub dampen: i16,
}

impl UnitTypeStats {
    const fn new(
        infantry: i16,
        cavalry: i16,
        artillery: i16,
        armor: i16,
        support: i16,
        dampen: i16,
    ) -> Self {
        // GetAttribute and GetTypeAttribute use signed 32-bit multiplication
        // and division. Several late-game values exceed i16 when scaled by 100.
        const fn scale(raw: i16, divisor: i32) -> i16 {
            (raw as i32 * 100 / divisor) as i16
        }
        Self {
            classes: ActionClassWeights::new(
                scale(infantry, 150),
                scale(cavalry, 150),
                scale(artillery, 65),
                scale(armor, 75),
                scale(support, 100),
            ),
            dampen: scale(dampen, 250),
        }
    }
}

pub const UNIT_TYPE_STATS: MilitaryUnitTable<UnitTypeStats> = MilitaryUnitTable::from_array([
    UnitTypeStats::new(0x0026, 0x0014, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0032, 0x0019, 0x0001, 0x0001, 0x0023, 0x004b),
    UnitTypeStats::new(0x004b, 0x001e, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x005e, 0x002d, 0x0001, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0023, 0x0028, 0x0001, 0x0001, 0x0046, 0x0032),
    UnitTypeStats::new(0x0028, 0x005a, 0x0001, 0x0001, 0x003c, 0x0000),
    UnitTypeStats::new(0x000a, 0x0091, 0x001e, 0x0032, 0x0005, 0x0000),
    UnitTypeStats::new(0x001e, 0x0014, 0x003c, 0x0046, 0x0005, 0x0000),
    UnitTypeStats::new(0x005c, 0x0030, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x0082, 0x0046, 0x0001, 0x0001, 0x006e, 0x0087),
    UnitTypeStats::new(0x00dc, 0x0050, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x00fa, 0x0064, 0x0001, 0x0001, 0x0021, 0x0000),
    UnitTypeStats::new(0x004d, 0x0064, 0x0001, 0x0001, 0x00dc, 0x006e),
    UnitTypeStats::new(0x007d, 0x00c8, 0x0001, 0x0001, 0x00b9, 0x0000),
    UnitTypeStats::new(0x0016, 0x00fa, 0x006e, 0x00f0, 0x000a, 0x0000),
    UnitTypeStats::new(0x006e, 0x0021, 0x00b9, 0x0113, 0x000a, 0x0000),
    UnitTypeStats::new(0x00ff, 0x0082, 0x0001, 0x0001, 0x005f, 0x0000),
    UnitTypeStats::new(0x015e, 0x00be, 0x0001, 0x0001, 0x0140, 0x00f0),
    UnitTypeStats::new(0x0258, 0x00dc, 0x0001, 0x0001, 0x0064, 0x0000),
    UnitTypeStats::new(0x02a3, 0x010e, 0x0001, 0x0001, 0x0064, 0x0000),
    UnitTypeStats::new(0x015e, 0x00fa, 0x0001, 0x0001, 0x02bc, 0x0000),
    UnitTypeStats::new(0x02bc, 0x0352, 0x0001, 0x0001, 0x0226, 0x0000),
    UnitTypeStats::new(0x0064, 0x0226, 0x01f4, 0x028a, 0x0096, 0x0000),
    UnitTypeStats::new(0x0258, 0x00a0, 0x0271, 0x03c0, 0x0028, 0x0000),
    UnitTypeStats::new(0x000d, 0x000a, 0x009b, 0x0001, 0x000a, 0x0000),
    UnitTypeStats::new(0x0030, 0x0020, 0x01c2, 0x0001, 0x001e, 0x0000),
    UnitTypeStats::new(0x00f0, 0x0078, 0x04b0, 0x0001, 0x0050, 0x0000),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
    UnitTypeStats::new(0, 0, 0, 0, 0, 0),
]);

impl MilitaryUnitKind {
    pub fn class_weights(self) -> ActionClassWeights {
        UNIT_TYPE_STATS[self].classes
    }
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq, Serialize)]
pub struct ActionClassScores {
    pub infantry: f32,
    pub cavalry: f32,
    pub artillery: f32,
    pub armor: f32,
    pub support: f32,
}

impl ActionClassScores {
    pub(crate) fn add_assign(&mut self, other: Self) {
        self.infantry += other.infantry;
        self.cavalry += other.cavalry;
        self.artillery += other.artillery;
        self.armor += other.armor;
        self.support += other.support;
    }

    pub(crate) fn subtract_assign(&mut self, other: Self) {
        self.infantry -= other.infantry;
        self.cavalry -= other.cavalry;
        self.artillery -= other.artillery;
        self.armor -= other.armor;
        self.support -= other.support;
    }

    pub fn components(self) -> [f32; 5] {
        [
            self.infantry,
            self.cavalry,
            self.artillery,
            self.armor,
            self.support,
        ]
    }
    pub fn similarity(self, profile: ActionClassWeights) -> f32 {
        let sum = self.infantry + self.cavalry + self.artillery + self.armor + self.support;
        #[allow(clippy::float_cmp)]
        if sum == 0.0 {
            return 0.0;
        }
        let accum = f64::from(class_diff(self.infantry, profile.infantry, sum))
            + f64::from(class_diff(self.cavalry, profile.cavalry, sum))
            + f64::from(class_diff(self.artillery, profile.artillery, sum))
            + f64::from(class_diff(self.armor, profile.armor, sum))
            + f64::from(class_diff(self.support, profile.support, sum));
        (f64::from(sum) * (1.0 - accum * 0.5)) as f32
    }
}

fn class_diff(component: f32, target: i16, sum: f32) -> f32 {
    let diff = (f64::from(component / sum) - f64::from(target) * 0.01) as f32;
    diff.abs()
}

/// Retail's three ship-selection flags: free, one-pass transient, and reserved.
#[derive(
    bevy_ecs::prelude::Component, Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize,
)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum ShipSelection {
    Available,
    Transient,
    Reserved,
}

impl ShipSelection {
    pub const fn retail(self) -> i32 {
        match self {
            Self::Available => 0,
            Self::Transient => 1,
            Self::Reserved => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Available),
            1 => Some(Self::Transient),
            2 => Some(Self::Reserved),
            _ => None,
        }
    }
}

/// The three retail `agr0`–`agr2` navy engagement levels.
#[derive(
    bevy_ecs::prelude::Component, Clone, Copy, Debug, Deserialize, Enum, Eq, PartialEq, Serialize,
)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum NavalAggression {
    Cautious,
    Balanced,
    Aggressive,
}

impl NavalAggression {
    pub const fn retail(self) -> i32 {
        match self {
            Self::Cautious => 0,
            Self::Balanced => 1,
            Self::Aggressive => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::Cautious),
            1 => Some(Self::Balanced),
            2 => Some(Self::Aggressive),
            _ => None,
        }
    }
}

#[derive(
    bevy_ecs::prelude::Component, Clone, Copy, Debug, Deserialize, Eq, Hash, PartialEq, Serialize,
)]
#[serde(tag = "kind", content = "target", rename_all = "snake_case")]
pub enum TaskForceTarget {
    None,
    Zone(OceanZoneId),
    Province(ProvinceId),
}

#[derive(
    bevy_ecs::prelude::Component, Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize,
)]
#[repr(i32)]
#[serde(try_from = "i32", into = "i32")]
pub enum TaskForceOrder {
    None = 0,
    Sail = 1,
    Patrol = 3,
    Transit = 4,
    Marines = 5,
    Blockade = 6,
    Escort = 7,
    Repair = 8,
    Evade = 9,
}

impl TryFrom<i32> for TaskForceOrder {
    type Error = &'static str;

    fn try_from(value: i32) -> Result<Self, Self::Error> {
        Ok(match value {
            0 => Self::None,
            1 => Self::Sail,
            3 => Self::Patrol,
            4 => Self::Transit,
            5 => Self::Marines,
            6 => Self::Blockade,
            7 => Self::Escort,
            8 => Self::Repair,
            9 => Self::Evade,
            _ => return Err("unrecognized naval order"),
        })
    }
}

impl From<TaskForceOrder> for i32 {
    fn from(order: TaskForceOrder) -> Self {
        order as i32
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ArmyMissionState {
    /// Exact IEEE-754 bits retained for deterministic mission scoring.
    pub required_equipage_bits: [u32; 5],
    pub units: IndexSet<MilitaryUnitId>,
}

/// The three target-selection stages used while assigning a navy mission.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[repr(i32)]
#[serde(rename_all = "snake_case")]
pub enum NavyMissionSelection {
    #[default]
    AssembleAtPort,
    EvadeAtTarget,
    ExecuteAtTarget,
}

impl NavyMissionSelection {
    pub const fn retail(self) -> i32 {
        match self {
            Self::AssembleAtPort => 0,
            Self::EvadeAtTarget => 1,
            Self::ExecuteAtTarget => 2,
        }
    }

    pub fn from_retail(value: i32) -> Option<Self> {
        match value {
            0 => Some(Self::AssembleAtPort),
            1 => Some(Self::EvadeAtTarget),
            2 => Some(Self::ExecuteAtTarget),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NavyMissionState {
    pub target_zone: Option<OceanZoneId>,
    pub resolved_port_zone: Option<OceanZoneId>,
    pub selected_ship: Option<ShipId>,
    pub task_force: Option<TaskForceId>,
    pub state: NavyMissionSelection,
    /// Exact IEEE-754 bits retained for deterministic mission scoring.
    pub required_equipage_bits: [u32; 4],
    pub ships: IndexMap<ShipId, bool>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct AttackMissionState {
    pub army: ArmyMissionState,
    pub present_province: Option<ProvinceId>,
    pub target_province: ProvinceId,
    pub amassing_province: Option<ProvinceId>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MissionData {
    AttackProvince(AttackMissionState),
    Invade {
        attack: AttackMissionState,
        beachhead: Option<NavyMissionState>,
    },
    DefendProvince {
        province: ProvinceId,
        army: ArmyMissionState,
    },
    ControlSeaZone(NavyMissionState),
    Escort(NavyMissionState),
    ScatteredShips(NavyMissionState),
    BlockadePort {
        navy: NavyMissionState,
        port_zone: OceanZoneId,
    },
    Beachhead(NavyMissionState),
}

impl MissionData {
    pub fn navy(&self) -> Option<&NavyMissionState> {
        match self {
            Self::ControlSeaZone(navy)
            | Self::Escort(navy)
            | Self::ScatteredShips(navy)
            | Self::Beachhead(navy) => Some(navy),
            Self::BlockadePort { navy, .. } => Some(navy),
            Self::Invade { beachhead, .. } => beachhead.as_ref(),
            Self::AttackProvince(_) | Self::DefendProvince { .. } => None,
        }
    }

    pub fn navy_mut(&mut self) -> Option<&mut NavyMissionState> {
        match self {
            Self::ControlSeaZone(navy)
            | Self::Escort(navy)
            | Self::ScatteredShips(navy)
            | Self::Beachhead(navy) => Some(navy),
            Self::BlockadePort { navy, .. } => Some(navy),
            Self::Invade { beachhead, .. } => beachhead.as_mut(),
            Self::AttackProvince(_) | Self::DefendProvince { .. } => None,
        }
    }

    pub fn army(&self) -> Option<&ArmyMissionState> {
        match self {
            Self::AttackProvince(attack) | Self::Invade { attack, .. } => Some(&attack.army),
            Self::DefendProvince { army, .. } => Some(army),
            Self::ControlSeaZone(_)
            | Self::Escort(_)
            | Self::ScatteredShips(_)
            | Self::BlockadePort { .. }
            | Self::Beachhead(_) => None,
        }
    }

    pub fn army_mut(&mut self) -> Option<&mut ArmyMissionState> {
        match self {
            Self::AttackProvince(attack) | Self::Invade { attack, .. } => Some(&mut attack.army),
            Self::DefendProvince { army, .. } => Some(army),
            Self::ControlSeaZone(_)
            | Self::Escort(_)
            | Self::ScatteredShips(_)
            | Self::BlockadePort { .. }
            | Self::Beachhead(_) => None,
        }
    }
}

/// A mission outside a running game.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MissionRecord {
    pub nation: NationId,
    pub data: MissionData,
    pub path_nation: Option<NationId>,
    /// Open retail lifecycle code; currently produced as 2 and preserved from saves.
    pub state: u8,
    /// Exact IEEE-754 importance-score bits.
    pub importance_bits: u32,
    /// Whether retail's AI assignment pass is currently holding this mission.
    pub held: bool,
    /// Open retail mission-status byte; bit zero is consumed by current retail AI logic.
    pub marker: u8,
}
