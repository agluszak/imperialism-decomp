//! Retail `MapContextActionRecord` / `BattleRecord` (`TArmyMgr.cpp` 0x004a13c0).

use crate::*;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};
use serde::{Deserialize, Serialize};

/// A land report always refers to a province, a naval report to an ocean zone.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BattleReportKind {
    Land(ProvinceId, LandBattleOutcome),
    SeaBattle(OceanZoneId),
    MerchantInterception(OceanZoneId),
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LandBattleOutcome {
    Fought,
    Preempted,
    UncontestedTakeover,
}

/// `MapOrderBattleSideChildRecord` (0x2c). Aliased as the detailed battle-report row.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BattleReportUnit {
    pub kind: BattleReportUnitKind,
    pub stock_or_required: i16,
    pub name: String,
    pub strength_bucket: i16,
    /// `kControlTagArmy` (`'army'`) for land rows; ship type identity for sea rows.
    pub detail_identity: u32,
}

/// The report-row identity domain selected by the containing report kind.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
pub enum BattleReportUnitKind {
    Military(MilitaryUnitKind),
    Ship(ShipType),
    Resource(ResourceKind),
}

impl BattleReportUnitKind {
    /// Index in the military, ship, or resource table selected by this row.
    pub const fn retail(self) -> u8 {
        match self {
            Self::Military(kind) => kind.retail(),
            Self::Ship(kind) => kind.retail(),
            Self::Resource(kind) => kind.retail(),
        }
    }
}

/// Historical strings stored with a participating side in a retail `BattleRecord`.
/// The client supplies localized text once. Reopening a report keeps the names
/// and summaries captured for that engagement.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BattleReportCaption {
    pub name: String,
    pub overlay: String,
}

/// One participating side of a `BattleRecord`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BattleReportSide {
    pub nation: NationId,
    pub children: Vec<BattleReportUnit>,
    /// Task-force order used for snooper overlay text. `None` for land sides.
    pub task_force_order: Option<TaskForceOrder>,
    /// Pending on fresh reports. Even empty captions read from a save are final.
    pub caption: Option<BattleReportCaption>,
}

/// Fixed left/right participant slot in a retail battle report.
#[derive(Clone, Copy, Debug, Deserialize, Enum, Eq, PartialEq, Serialize)]
#[repr(u8)]
#[serde(rename_all = "snake_case")]
pub enum BattleReportSideSlot {
    Left,
    Right,
}

impl BattleReportSideSlot {
    pub const fn retail(self) -> u8 {
        self as u8
    }

    pub const fn from_retail(value: u8) -> Option<Self> {
        match value {
            0 => Some(Self::Left),
            1 => Some(Self::Right),
            _ => None,
        }
    }
}

pub type BattleReportSideTable<T> = EnumMap<BattleReportSideSlot, T>;

/// The reports of the last military phase, in the order the battles ended.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Resource, Serialize)]
#[serde(transparent)]
pub struct BattleReports(Vec<BattleReport>);

impl std::ops::Deref for BattleReports {
    type Target = Vec<BattleReport>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for BattleReports {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl FromIterator<BattleReport> for BattleReports {
    fn from_iter<I: IntoIterator<Item = BattleReport>>(reports: I) -> Self {
        Self(reports.into_iter().collect())
    }
}

/// Authoritative combat/naval report.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BattleReport {
    /// Winning side, or `None` when retail records no decisive participant (`-1`).
    pub participant: Option<BattleReportSideSlot>,
    /// Side presented in the report's friendly/left half, independently of the winner.
    pub displayed_side: BattleReportSideSlot,
    pub kind: BattleReportKind,
    pub sides: BattleReportSideTable<BattleReportSide>,
}

pub const BATTLE_REPORT_NAVY_IDENTITY: u32 = 0x6e61_7679;

pub const BATTLE_REPORT_ITEM_IDENTITY: u32 = 0x6974_656d;

pub const BATTLE_REPORT_RUPT_IDENTITY: u32 = 0x7275_7074;

pub const BATTLE_REPORT_MERC_IDENTITY: u32 = 0x6d65_7263;
