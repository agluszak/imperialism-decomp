//! Retail `MapContextActionRecord` / `BattleRecord` (`TArmyMgr.cpp` 0x004a13c0).

use crate::*;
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

/// One participating side of a `BattleRecord`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BattleReportSide {
    pub nation: NationId,
    pub children: Vec<BattleReportUnit>,
    /// Task-force order used for snooper overlay text. `None` for land sides.
    pub task_force_order: Option<TaskForceOrder>,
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

/// `'army'` (`IMPERIALISM_FOURCC('a','r','m','y')`) written to land detail rows.
pub const BATTLE_REPORT_ARMY_IDENTITY: u32 = 0x6172_6d79;
pub const BATTLE_REPORT_NAVY_IDENTITY: u32 = 0x6e61_7679;

impl GameState {
    pub fn battle_reports(&self) -> &[BattleReport] {
        &self.battle_reports
    }

    pub fn battle_reports_pending(&self) -> bool {
        !self.battle_reports.is_empty()
    }

    /// TArmyMgr::HasBattlesInvolvingGP gates the optional report viewer.
    pub fn has_battles_involving(&self, nation: NationId) -> bool {
        self.battle_reports
            .iter()
            .any(|report| report.sides.values().any(|side| side.nation == nation))
    }

    /// `BuildArmyContextActionRecordsAndDispatchLabel` (0x004a2900).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn append_land_battle_report(
        &mut self,
        outcome: LandBattleOutcome,
        province: ProvinceId,
        attacker: NationId,
        defender: NationId,
        attacker_units: &[MilitaryUnitId],
        defender_units: &[MilitaryUnitId],
        attacker_won: bool,
    ) {
        let attacker_side = self.land_report_side(attacker, attacker_units);
        let defender_side = self.land_report_side(defender, defender_units);
        self.battle_reports.push(BattleReport {
            participant: Some(if attacker_won {
                BattleReportSideSlot::Left
            } else {
                BattleReportSideSlot::Right
            }),
            displayed_side: BattleReportSideSlot::Left,
            kind: BattleReportKind::Land(province, outcome),
            sides: BattleReportSideTable::from_array([attacker_side, defender_side]),
        });
    }

    fn land_report_side(&self, nation: NationId, units: &[MilitaryUnitId]) -> BattleReportSide {
        let mut children = Vec::new();
        for &id in units {
            let Some(unit) = self.military_units.get(&id) else {
                continue;
            };
            let mut stock = unit.strength();
            if stock == -86 {
                stock = 0;
            }
            children.push(BattleReportUnit {
                kind: BattleReportUnitKind::Military(unit.unit_type()),
                stock_or_required: stock,
                name: unit.name().to_string(),
                strength_bucket: unit.experience() / 100,
                detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
            });
        }
        BattleReportSide {
            nation,
            children,
            task_force_order: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;

    #[test]
    fn land_report_rows_follow_unit_strength_and_army_identity() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        let attacker = state.turn.active_nation;
        let defender = NationId::new(1);
        let id = MilitaryUnitId::new(1);
        state.military_units.insert(
            id,
            MilitaryUnitState::new(
                attacker,
                MilitaryUnitKind::Regulars,
                Some(province),
                MilitaryOrder::default(),
                attacker,
                0,
                true,
                "1st Regulars".to_string(),
                0x1f4,
                MilitaryEra::First,
                150,
                0,
            ),
        );
        state.append_land_battle_report(
            LandBattleOutcome::Fought,
            province,
            attacker,
            defender,
            &[id],
            &[],
            true,
        );
        assert!(state.battle_reports_pending());
        let report = &state.battle_reports[0];
        assert_eq!(
            report.kind,
            BattleReportKind::Land(province, LandBattleOutcome::Fought)
        );
        assert_eq!(report.participant, Some(BattleReportSideSlot::Left));
        assert_eq!(
            report.sides[BattleReportSideSlot::Left].children[0].name,
            "1st Regulars"
        );
        assert_eq!(
            report.sides[BattleReportSideSlot::Left].children[0].strength_bucket,
            1
        );
        assert_eq!(
            report.sides[BattleReportSideSlot::Left].children[0].detail_identity,
            BATTLE_REPORT_ARMY_IDENTITY
        );
        assert!(
            report.sides[BattleReportSideSlot::Right]
                .children
                .is_empty()
        );
    }
}
