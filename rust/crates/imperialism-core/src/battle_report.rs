//! Retail `MapContextActionRecord` / `BattleRecord` (`TArmyMgr.cpp` 0x004a13c0).

use crate::*;
use bevy_ecs::prelude::Resource;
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

/// `'army'` (`IMPERIALISM_FOURCC('a','r','m','y')`) written to land detail rows.
pub const BATTLE_REPORT_ARMY_IDENTITY: u32 = 0x6172_6d79;
pub const BATTLE_REPORT_NAVY_IDENTITY: u32 = 0x6e61_7679;
pub const BATTLE_REPORT_ITEM_IDENTITY: u32 = 0x6974_656d;
pub const BATTLE_REPORT_RUPT_IDENTITY: u32 = 0x7275_7074;
pub const BATTLE_REPORT_MERC_IDENTITY: u32 = 0x6d65_7263;

pub fn capture_battle_report_captions(
    mut generate: impl FnMut(&BattleReport, BattleReportSideSlot) -> BattleReportCaption,
    battle_reports: &mut BattleReports,
) {
    for index in 0..battle_reports.len() {
        for slot in [BattleReportSideSlot::Left, BattleReportSideSlot::Right] {
            let report = &battle_reports[index];
            if report.sides[slot].caption.is_none() {
                let caption = generate(report, slot);
                battle_reports[index].sides[slot].caption = Some(caption);
            }
        }
    }
}

pub fn battle_reports_pending(battle_reports: &BattleReports) -> bool {
    !battle_reports.is_empty()
}

/// TArmyMgr::HasBattlesInvolvingGP gates the optional report viewer.
pub fn has_battles_involving(nation: NationId, battle_reports: &BattleReports) -> bool {
    battle_reports
        .iter()
        .any(|report| report.sides.values().any(|side| side.nation == nation))
}

/// `BuildArmyContextActionRecordsAndDispatchLabel` (0x004a2900).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_land_battle_report(
    outcome: LandBattleOutcome,
    province: ProvinceId,
    attacker: NationId,
    defender: NationId,
    attacker_units: &[MilitaryUnitId],
    defender_units: &[MilitaryUnitId],
    attacker_won: bool,
    military_units: &MilitaryUnits,
    battle_reports: &mut BattleReports,
) {
    let attacker_side = land_report_side(attacker, attacker_units, military_units);
    let defender_side = land_report_side(defender, defender_units, military_units);
    battle_reports.push(BattleReport {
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

fn land_report_side(
    nation: NationId,
    units: &[MilitaryUnitId],
    military_units: &MilitaryUnits,
) -> BattleReportSide {
    let mut children = Vec::new();
    for &id in units {
        let Some(unit) = military_units.get(id) else {
            continue;
        };
        let mut stock = unit.strength;
        if stock == -86 {
            stock = 0;
        }
        children.push(BattleReportUnit {
            kind: BattleReportUnitKind::Military(unit.unit_type),
            stock_or_required: stock,
            name: unit.name.to_string(),
            strength_bucket: unit.experience / 100,
            detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
        });
    }
    BattleReportSide {
        nation,
        children,
        task_force_order: None,
        caption: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::game_state;
    use bevy_ecs::prelude::ResMut;

    fn append_report(game: &mut GameSnapshot, province: ProvinceId) {
        {
            let arg0 = game.turn.active_nation;
            game.access(
                |military_units: MilitaryUnits, mut battle_reports: ResMut<BattleReports>| {
                    append_land_battle_report(
                        LandBattleOutcome::Fought,
                        province,
                        arg0,
                        NationId::new(1),
                        &[],
                        &[],
                        true,
                        &military_units,
                        &mut battle_reports,
                    )
                },
            )
        };
    }

    #[test]
    fn capture_preserves_loaded_and_empty_captions_and_only_fills_missing_sides() {
        use BattleReportSideSlot::{Left, Right};
        let mut game = game_state();
        append_report(&mut game, ProvinceId::new(3));
        append_report(&mut game, ProvinceId::new(4));
        let historical = BattleReportCaption {
            name: "Original name".to_owned(),
            overlay: "Original summary".to_owned(),
        };
        game.battle_reports[0].sides[Left].caption = Some(historical.clone());
        game.battle_reports[0].sides[Right].caption = Some(BattleReportCaption::default());
        let mut generated = Vec::new();
        capture_battle_report_captions(
            |report, slot| {
                generated.push((report.kind, slot));
                BattleReportCaption {
                    name: format!("{slot:?}"),
                    overlay: String::new(),
                }
            },
            &mut game.battle_reports,
        );
        let reports = &game.battle_reports;
        assert_eq!(
            generated,
            [(reports[1].kind, Left), (reports[1].kind, Right)]
        );
        assert_eq!(reports[0].sides[Left].caption, Some(historical));
        assert_eq!(
            reports[0].sides[Right].caption,
            Some(BattleReportCaption::default())
        );
        assert_eq!(
            reports[1].sides[Right].caption.as_ref().unwrap().name,
            "Right"
        );
        capture_battle_report_captions(|_, _| panic!("captured twice"), &mut game.battle_reports);
    }

    #[test]
    fn replacing_an_equal_sized_batch_discards_captions_with_old_reports() {
        let mut game = game_state();
        append_report(&mut game, ProvinceId::new(3));
        capture_battle_report_captions(
            |_, _| BattleReportCaption::default(),
            &mut game.battle_reports,
        );
        game.battle_reports.clear();
        append_report(&mut game, ProvinceId::new(3));
        capture_battle_report_captions(
            |_, _| BattleReportCaption {
                name: "Next engagement".to_owned(),
                overlay: String::new(),
            },
            &mut game.battle_reports,
        );
        for side in game.battle_reports[0].sides.values() {
            assert_eq!(side.caption.as_ref().unwrap().name, "Next engagement");
        }
    }

    #[test]
    fn land_report_rows_follow_unit_strength_and_army_identity() {
        let mut state = game_state();
        let province = ProvinceId::new(3);
        let attacker = state.turn.active_nation;
        let defender = NationId::new(1);
        let id = MilitaryUnitId::new(1);
        state.military_units.insert(
            id,
            MilitaryUnitRecord {
                nation: attacker,
                unit_type: MilitaryUnitKind::Regulars,
                stationed_province: Some(province),
                order: MilitaryOrder::default(),
                owner_nation: attacker,
                roster_id: 0,
                registered: true,
                name: "1st Regulars".to_string(),
                strength: 0x1f4,
                era: MilitaryEra::First,
                experience: 150,
                battle_flags: 0,
            },
        );
        state.access(
            |military_units: MilitaryUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    province,
                    attacker,
                    defender,
                    &[id],
                    &[],
                    true,
                    &military_units,
                    &mut battle_reports,
                )
            },
        );
        assert!(battle_reports_pending(&state.battle_reports));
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
