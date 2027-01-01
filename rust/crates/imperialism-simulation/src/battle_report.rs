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
pub(crate) type ReportedUnits<'w, 's> = Query<
    'w,
    's,
    (
        &'static MilitaryUnitKind,
        &'static UnitName,
        &'static Strength,
        &'static Experience,
    ),
>;

/// `BuildArmyContextActionRecordsAndDispatchLabel` (0x004a2900).
#[allow(clippy::too_many_arguments)]
pub(crate) fn append_land_battle_report(
    outcome: LandBattleOutcome,
    province: ProvinceId,
    attacker: NationId,
    defender: NationId,
    attackers: &[Entity],
    defenders: &[Entity],
    attacker_won: bool,
    units: &ReportedUnits,
    battle_reports: &mut BattleReports,
) {
    let attacker_side = land_report_side(attacker, attackers, units);
    let defender_side = land_report_side(defender, defenders, units);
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

fn land_report_side(nation: NationId, stack: &[Entity], units: &ReportedUnits) -> BattleReportSide {
    let children = units
        .iter_many(stack)
        .flatten()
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
    use crate::StartGame;
    use crate::WorldAccess;
    use crate::test_support::{entity, game_state};
    use imperialism_model::MilitaryOrderRecord;

    fn append_report(world: &mut World, province: ProvinceId) {
        let player = world.resource::<TurnState>().active_nation;
        world.access(
            |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                append_land_battle_report(
                    LandBattleOutcome::Fought,
                    province,
                    player,
                    NationId::new(1),
                    &[],
                    &[],
                    true,
                    &units,
                    &mut battle_reports,
                );
            },
        );
    }

    #[test]
    fn capture_preserves_loaded_and_empty_captions_and_only_fills_missing_sides() {
        use BattleReportSideSlot::{Left, Right};
        let game = &mut game_state().start();
        append_report(game, ProvinceId::new(3));
        append_report(game, ProvinceId::new(4));
        let historical = BattleReportCaption {
            name: "Original name".to_owned(),
            overlay: "Original summary".to_owned(),
        };
        game.resource_mut::<BattleReports>()[0].sides[Left].caption = Some(historical.clone());
        game.resource_mut::<BattleReports>()[0].sides[Right].caption =
            Some(BattleReportCaption::default());
        let mut generated = Vec::new();
        capture_battle_report_captions(
            |report, slot| {
                generated.push((report.kind, slot));
                BattleReportCaption {
                    name: format!("{slot:?}"),
                    overlay: String::new(),
                }
            },
            &mut game.resource_mut(),
        );
        let reports = game.resource::<BattleReports>();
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
        capture_battle_report_captions(|_, _| panic!("captured twice"), &mut game.resource_mut());
    }

    #[test]
    fn replacing_an_equal_sized_batch_discards_captions_with_old_reports() {
        let game = &mut game_state().start();
        append_report(game, ProvinceId::new(3));
        capture_battle_report_captions(
            |_, _| BattleReportCaption::default(),
            &mut game.resource_mut(),
        );
        game.resource_mut::<BattleReports>().clear();
        append_report(game, ProvinceId::new(3));
        capture_battle_report_captions(
            |_, _| BattleReportCaption {
                name: "Next engagement".to_owned(),
                overlay: String::new(),
            },
            &mut game.resource_mut(),
        );
        for side in game.resource::<BattleReports>()[0].sides.values() {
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
                order: MilitaryOrderRecord::default(),
                roster_id: 0,
                registered: true,
                name: "1st Regulars".to_string(),
                strength: 0x1f4,
                era: MilitaryEra::First,
                experience: 150,
                battle_flags: 0,
            },
        );
        let world = &mut state.start();
        {
            let unit = entity(id, world);
            world.access(
                |units: ReportedUnits, mut battle_reports: ResMut<BattleReports>| {
                    append_land_battle_report(
                        LandBattleOutcome::Fought,
                        province,
                        attacker,
                        defender,
                        &[unit],
                        &[],
                        true,
                        &units,
                        &mut battle_reports,
                    );
                },
            );
        };
        assert!(battle_reports_pending(world.resource()));
        let report = &world.resource::<BattleReports>()[0];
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
