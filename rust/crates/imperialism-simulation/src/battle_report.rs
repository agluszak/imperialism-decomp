use bevy_ecs::prelude::*;
use imperialism_model::*;

/// `'army'` (`IMPERIALISM_FOURCC('a','r','m','y')`) written to land detail rows.
pub const BATTLE_REPORT_ARMY_IDENTITY: u32 = 0x6172_6d79;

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

/// What a land battle report shows of each unit.
type ReportedUnit<'a> = (
    &'a MilitaryUnitKind,
    &'a UnitName,
    &'a Strength,
    &'a Experience,
);
pub(crate) type ReportedUnits<'w, 's> = Query<'w, 's, ReportedUnit<'static>>;

/// `BuildArmyContextActionRecordsAndDispatchLabel` (0x004a2900).
pub(crate) fn land_battle_report(
    outcome: LandBattleOutcome,
    province: ProvinceId,
    attacker_won: bool,
    attacker: BattleReportSide,
    defender: BattleReportSide,
) -> BattleReport {
    BattleReport {
        participant: Some(if attacker_won {
            BattleReportSideSlot::Left
        } else {
            BattleReportSideSlot::Right
        }),
        displayed_side: BattleReportSideSlot::Left,
        kind: BattleReportKind::Land(province, outcome),
        sides: BattleReportSideTable::from_array([attacker, defender]),
    }
}

pub(crate) fn land_report_side<'a>(
    nation: NationId,
    units: impl Iterator<Item = ReportedUnit<'a>>,
) -> BattleReportSide {
    let children = units
        .map(|(&kind, name, strength, experience)| BattleReportUnit {
            kind: BattleReportUnitKind::Military(kind),
            stock_or_required: if strength.0 == -86 { 0 } else { strength.0 },
            name: name.0.clone(),
            strength_bucket: experience.0 / 100,
            detail_identity: BATTLE_REPORT_ARMY_IDENTITY,
        })
        .collect();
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

    fn report(province: u16) -> BattleReport {
        land_battle_report(
            LandBattleOutcome::Fought,
            ProvinceId::new(province),
            true,
            land_report_side(NationId::new(0), std::iter::empty()),
            land_report_side(NationId::new(1), std::iter::empty()),
        )
    }

    #[test]
    fn capture_preserves_loaded_and_empty_captions_and_only_fills_missing_sides() {
        use BattleReportSideSlot::{Left, Right};
        let mut reports = BattleReports::default();
        reports.push(report(3));
        reports.push(report(4));
        let historical = BattleReportCaption {
            name: "Original name".to_owned(),
            overlay: "Original summary".to_owned(),
        };
        reports[0].sides[Left].caption = Some(historical.clone());
        reports[0].sides[Right].caption = Some(BattleReportCaption::default());
        let mut generated = Vec::new();
        capture_battle_report_captions(
            |report, slot| {
                generated.push((report.kind, slot));
                BattleReportCaption {
                    name: format!("{slot:?}"),
                    overlay: String::new(),
                }
            },
            &mut reports,
        );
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
        capture_battle_report_captions(|_, _| panic!("captured twice"), &mut reports);
    }

    #[test]
    fn replacing_an_equal_sized_batch_discards_captions_with_old_reports() {
        let mut reports = BattleReports::default();
        reports.push(report(3));
        capture_battle_report_captions(|_, _| BattleReportCaption::default(), &mut reports);
        reports.clear();
        reports.push(report(3));
        capture_battle_report_captions(
            |_, _| BattleReportCaption {
                name: "Next engagement".to_owned(),
                overlay: String::new(),
            },
            &mut reports,
        );
        for side in reports[0].sides.values() {
            assert_eq!(side.caption.as_ref().unwrap().name, "Next engagement");
        }
    }

    #[test]
    fn land_report_rows_follow_unit_strength_and_army_identity() {
        let province = ProvinceId::new(3);
        let unit = (
            &MilitaryUnitKind::Regulars,
            &UnitName("1st Regulars".into()),
            &Strength(500),
            &Experience(150),
        );
        let report = land_battle_report(
            LandBattleOutcome::Fought,
            province,
            true,
            land_report_side(NationId::new(0), std::iter::once(unit)),
            land_report_side(NationId::new(1), std::iter::empty()),
        );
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
