//! Native transition differentials for recruitment, maintenance, and civilian work.

use imperialism_core::differential;
use imperialism_core::*;
use imperialism_testkit::{
    assert_game_state_eq, compare_native, load_save_backed_state, run_native,
};
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct NationCase {
    nation: MajorNationId,
}

#[derive(Debug, Deserialize)]
struct AiDevelopmentCase {
    nation: MajorNationId,
    average_allocation: i32,
}

#[derive(Debug, Deserialize)]
struct SpecialistRecruitmentCase {
    nation: MajorNationId,
    unit_kind: MilitaryUnitKind,
    quantity: i16,
}

#[derive(Debug, Deserialize)]
struct ResourceDevelopmentCase {
    extractive_worker: CivilianUnitId,
    surface_worker: CivilianUnitId,
}

#[derive(Debug, Deserialize)]
struct RailConstructionCase {
    civilian: CivilianUnitId,
}

#[derive(Debug, Deserialize)]
struct IssuedRailSectionCase {
    civilian: CivilianUnitId,
    destination: TileId,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct DevelopmentResult {
    tiles: [TouchedTile; 2],
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct TouchedTile {
    tile: TileId,
    owner: i32,
    adjacency: u8,
    dev_nibbles: u8,
    pending: u8,
    rail_flags: u8,
    active_flags: u16,
    province: i32,
}

fn province_index(province: Option<ProvinceId>) -> i32 {
    province.map_or(-1, |id| i32::from(id.get()))
}

fn development_result(state: &GameState, touched: [TileId; 2]) -> DevelopmentResult {
    let tiles = touched.map(|tile| {
        let record = &state.map()[tile];
        let development = &record.development;
        let pending = MajorNationId::all().fold(0, |mask, nation| {
            mask | (u8::from(development.resource_visible_to_majors[nation]) << nation.get())
        });
        TouchedTile {
            tile,
            owner: record
                .owner_nation
                .map_or(-1, |owner| i32::from(owner.get())),
            adjacency: record.transport_links.bits(),
            dev_nibbles: development.surface.get() | (development.extractive.get() << 4),
            pending,
            rail_flags: record.pending_rail_links.bits(),
            active_flags: record.flags.bits(),
            province: province_index(record.province),
        }
    });
    DevelopmentResult { tiles }
}

fn civilian_tile(state: &GameState, worker: CivilianUnitId) -> TileId {
    state
        .civilian_unit(worker)
        .unwrap()
        .location()
        .tile()
        .unwrap()
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn specialist_recruitment() {
    compare_native(
        "specialist_recruitment",
        |state, case: SpecialistRecruitmentCase| {
            state.produce_military_recruits(case.nation, case.unit_kind, case.quantity);
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn military_maintenance() {
    compare_native("military_maintenance", |state, case: NationCase| {
        state.pay_for_military(case.nation);
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn completed_resource_development() {
    compare_native(
        "completed_resource_development",
        |state, case: ResourceDevelopmentCase| {
            let workers = [case.extractive_worker, case.surface_worker];
            let touched = workers.map(|worker| civilian_tile(state, worker));
            for worker in workers {
                state.advance_civilian_work(worker);
            }
            development_result(state, touched)
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn completed_rail_section() {
    compare_native(
        "completed_rail_section",
        |state, case: RailConstructionCase| {
            let CivilianWorkOrder::LayRail { segment, .. } =
                state.civilian_unit(case.civilian).unwrap().order()
            else {
                panic!("engineer must be laying rail");
            };
            let touched = [segment.origin(), segment.destination()];
            state.advance_civilian_work(case.civilian);
            development_result(state, touched)
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn issued_rail_section() {
    compare_native(
        "issued_rail_section",
        |state, case: IssuedRailSectionCase| {
            let origin = civilian_tile(state, case.civilian);
            state
                .order_rail_construction(case.civilian, case.destination)
                .unwrap();
            development_result(state, [origin, case.destination])
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn civilians_phase() {
    compare_native("civilians_phase", |state, (): ()| {
        state.do_civilians();
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn second_turn_civilians_phase() {
    compare_native("second_turn_civilians_phase", |state, (): ()| {
        state.do_civilians();
    })
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct EmptyCase {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InteractiveBattleResult {
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[derive(Debug, Deserialize)]
struct InteractiveMoveResult {
    targets: Vec<i32>,
    actuals: Vec<i32>,
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[derive(Debug, Deserialize)]
struct InteractiveAttackResult {
    kinds: Vec<i32>,
    targets: Vec<i32>,
    actuals: Vec<i32>,
    snapshots: Vec<differential::ArmyBattleSnapshot>,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn military_phase() {
    compare_native("military_phase", |state, _: EmptyCase| state.do_military()).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn second_turn_military_phase() {
    compare_native("second_turn_military_phase", |state, _: EmptyCase| {
        state.do_military()
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn second_turn_military_cleanup() {
    compare_native("second_turn_military_cleanup", |state, (): ()| {
        state.do_military_cleanup();
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn ai_naval_industry_development() {
    compare_native(
        "ai_naval_industry_development",
        |state, case: AiDevelopmentCase| {
            let before = state
                .nations()
                .major(case.nation)
                .economy
                .interior_civilian
                .pending_development_actions()
                .len();
            differential::plan_ai_military_development(state, case.nation, case.average_allocation);
            let actions = state
                .nations()
                .major(case.nation)
                .economy
                .interior_civilian
                .pending_development_actions();
            assert!(actions.len() >= before + 2);
            assert!(
                actions[before..]
                    .iter()
                    .all(|action| matches!(action, PendingDevelopmentAction::Industry { .. }))
            );
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn military_phase_ships_without_orders() {
    compare_native(
        "military_phase_ships_without_orders",
        |state, _: EmptyCase| state.do_military(),
    )
    .unwrap();
}

fn compare_naval_encounter(case_name: &str) -> Option<BattleReportSideSlot> {
    let native = run_native::<EmptyCase, Option<NavyOrdersContinuation>>(case_name).unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    let mut expected = imperialism_testkit::load_save_backed_parts(native.after).unwrap();
    let [report] = expected.battle_reports.as_mut_slice() else {
        panic!("retail strategic naval encounter appends one battle report");
    };
    assert_eq!(report.kind, BattleReportKind::SeaBattle);
    let BattleReportLocation::Zone(zone) = report.location else {
        panic!("sea battle requires a zone");
    };

    // Retail saves the overlay text, not the orders. Each nation has exactly one
    // force in this zone before combat, and either force may sink in the battle.
    for side in report.sides.values_mut() {
        let mut forces = state
            .task_forces()
            .filter(|(_, force)| force.location == zone && force.nation == side.nation);
        let (_, force) = forces.next().expect("missing pre-battle task force");
        assert!(forces.next().is_none(), "ambiguous pre-battle task force");
        side.task_force_order = Some(force.order);
    }

    assert_eq!(state.do_military(), native.result);
    let expected = GameState::from_parts(expected);
    assert_game_state_eq(&expected, &state).unwrap();
    state.battle_reports()[0].participant
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn military_phase_naval_encounter() {
    assert_eq!(
        compare_naval_encounter("military_phase_naval_encounter"),
        None
    );
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn military_phase_naval_escalation() {
    assert_eq!(
        compare_naval_encounter("military_phase_naval_escalation"),
        Some(BattleReportSideSlot::Left)
    );
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn advisory_map_missions_case16() {
    compare_native("advisory_map_missions_case16", |state, _: EmptyCase| {
        differential::select_and_queue_advisory_map_missions(state);
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_movement_give_orders() {
    compare_native("army_movement_give_orders", |state, _: EmptyCase| {
        for index in 0..MajorNationId::COUNT {
            let nation = MajorNationId::new(index);
            if !state.nations().major(nation).is_auto() {
                continue;
            }
            if matches!(
                state.nations().country_status(nation.nation()),
                Some(CountryStatus::ProtectorateOf(_))
            ) {
                continue;
            }
            differential::do_army_movement(state, nation);
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct MilitaryUnitPosition {
    id: MilitaryUnitId,
    tile: i32,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct CombatMovesResult {
    battles: Vec<PendingLandBattle>,
    units: Vec<MilitaryUnitPosition>,
}

fn combat_moves_result(state: &GameState, battles: Vec<PendingLandBattle>) -> CombatMovesResult {
    let units = state
        .military_units()
        .map(|(id, unit)| MilitaryUnitPosition {
            id,
            tile: province_index(unit.stationed_province()),
        })
        .collect();
    CombatMovesResult { battles, units }
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn combat_moves_uncontested() {
    compare_native("combat_moves_uncontested", |state, _: EmptyCase| {
        assert!(differential::combat_moves(state, None).is_none());
        combat_moves_result(state, Vec::new())
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn combat_moves_creates_battle() {
    compare_native("combat_moves_creates_battle", |state, _: EmptyCase| {
        let first =
            differential::combat_moves(state, None).expect("hostile stack creates a battle");
        combat_moves_result(state, vec![first.battle])
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn auto_resolve_land_battle() {
    compare_native("auto_resolve_land_battle", |state, _: EmptyCase| {
        let continuation = state
            .do_combat_moves()
            .expect("hostile stack creates a battle");
        state.enter_land_battle(continuation);
        let _ = state.auto_resolve_land_battle();
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn interactive_army_battle_done() {
    let native =
        run_native::<EmptyCase, InteractiveBattleResult>("interactive_army_battle_done").unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    let expected = load_save_backed_state(native.after).unwrap();
    let continuation = state
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    differential::auto_deploy_army_battle(&mut state);
    let mut snapshots = vec![differential::army_battle_snapshot(&state).unwrap()];
    assert_eq!(
        state.finish_selected_army_unit_action().unwrap().completion,
        None
    );
    snapshots.push(differential::army_battle_snapshot(&state).unwrap());
    let _ = state.auto_resolve_land_battle();

    assert_eq!(snapshots, native.result.snapshots);
    assert_game_state_eq(&expected, &state).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn interactive_army_battle_move() {
    let native =
        run_native::<EmptyCase, InteractiveMoveResult>("interactive_army_battle_move").unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    let expected = load_save_backed_state(native.after).unwrap();
    let continuation = state
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    differential::auto_deploy_army_battle(&mut state);
    let mut snapshots = vec![differential::army_battle_snapshot(&state).unwrap()];
    assert_eq!(native.result.targets.len(), native.result.actuals.len());
    for (&target, &actual) in native.result.targets.iter().zip(&native.result.actuals) {
        let target = TacticalHex::from_index(target).unwrap();
        let (action, _) = state.army_action_at(target).unwrap();
        let ArmyAction::Move(moved) = action else {
            panic!("native move target must classify as Move");
        };
        assert_eq!(moved.to.index(), actual);
        snapshots.push(differential::army_battle_snapshot(&state).unwrap());
    }
    assert_ne!(native.result.targets.last(), native.result.actuals.last());
    let _ = state.auto_resolve_land_battle();

    assert_eq!(snapshots, native.result.snapshots);
    assert_game_state_eq(&expected, &state).unwrap();
}

fn compare_interactive_army_battle_attack(case_name: &str) {
    let native = run_native::<EmptyCase, InteractiveAttackResult>(case_name).unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    let expected = load_save_backed_state(native.after).unwrap();
    let continuation = state
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    differential::auto_deploy_army_battle(&mut state);
    let mut snapshots = vec![differential::army_battle_snapshot(&state).unwrap()];
    assert_eq!(native.result.kinds.len(), native.result.targets.len());
    assert_eq!(native.result.kinds.len(), native.result.actuals.len());
    for ((&kind, &target), &actual) in native
        .result
        .kinds
        .iter()
        .zip(&native.result.targets)
        .zip(&native.result.actuals)
    {
        match kind {
            0 => assert_eq!(
                state.finish_selected_army_unit_action().unwrap().completion,
                None
            ),
            1 => {
                let target = TacticalHex::from_index(target).unwrap();
                let (action, _) = state.army_action_at(target).unwrap();
                let ArmyAction::Move(moved) = action else {
                    panic!("native move target must classify as Move");
                };
                assert_eq!(moved.to.index(), actual);
            }
            2 => {
                let target = TacticalHex::from_index(target).unwrap();
                let action = differential::army_action_before_commit(&mut state, target).unwrap();
                assert!(matches!(action, ArmyAction::Attack { .. }));
            }
            _ => panic!("unknown native tactical input kind {kind}"),
        }
        snapshots.push(differential::army_battle_snapshot(&state).unwrap());
    }
    let _ = state.auto_resolve_land_battle();
    assert_eq!(snapshots, native.result.snapshots);
    assert_game_state_eq(&expected, &state).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn interactive_army_battle_melee() {
    compare_interactive_army_battle_attack("interactive_army_battle_melee");
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn interactive_army_battle_ranged() {
    compare_interactive_army_battle_attack("interactive_army_battle_ranged");
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn interactive_army_battle_retreat() {
    let native =
        run_native::<EmptyCase, InteractiveBattleResult>("interactive_army_battle_retreat")
            .unwrap();
    let mut state = load_save_backed_state(native.before).unwrap();
    let expected = load_save_backed_state(native.after).unwrap();
    let continuation = state
        .do_combat_moves()
        .expect("hostile stack creates a battle");
    state.enter_land_battle(continuation);
    differential::auto_deploy_army_battle(&mut state);
    assert_eq!(
        [differential::army_battle_snapshot(&state).unwrap()],
        native.result.snapshots.as_slice()
    );
    assert!(
        state
            .retreat_from_army_battle()
            .unwrap()
            .completion
            .is_some()
    );
    assert_game_state_eq(&expected, &state).unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn combat_moves_resumes_after_battle() {
    compare_native(
        "combat_moves_resumes_after_battle",
        |state, _: EmptyCase| {
            let first = differential::combat_moves(state, None)
                .expect("first hostile stack creates a battle");
            let first_battle = first.battle.clone();
            let second = differential::combat_moves(state, Some(first))
                .expect("remaining stack creates a second battle");
            combat_moves_result(state, vec![first_battle, second.battle])
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn combat_moves_battle_then_later_movement() {
    compare_native(
        "combat_moves_battle_then_later_movement",
        |state, _: EmptyCase| {
            let continuation =
                differential::combat_moves(state, None).expect("hostile stack creates a battle");
            let mut battles = vec![continuation.battle.clone()];
            if let Some(second) = differential::combat_moves(state, Some(continuation)) {
                battles.push(second.battle);
            }
            combat_moves_result(state, battles)
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn reassess_control_sea_missions() {
    compare_native("reassess_control_sea_missions", |state, _: EmptyCase| {
        differential::reassess_control_sea_missions(state);
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn recompute_nation_order_priority_metrics() {
    compare_native(
        "recompute_nation_order_priority_metrics",
        |state, _: EmptyCase| differential::recompute_nation_order_priority_metrics(state),
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn reassess_control_sea_missions_damaged_ship() {
    compare_native(
        "reassess_control_sea_missions_damaged_ship",
        |state, _: EmptyCase| {
            differential::reassess_control_sea_missions(state);
        },
    )
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct ArmyProvinceCase {
    province: ProvinceId,
}

#[derive(Debug, Deserialize, PartialEq)]
struct ArmyToolbarResult {
    pending_index: i32,
    #[serde(deserialize_with = "deserialize_army_category_table")]
    totals: ArmyCategoryTable<i32>,
    #[serde(deserialize_with = "deserialize_army_category_table")]
    available: ArmyCategoryTable<i32>,
    can_upgrade: bool,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_toolbar_counts() {
    compare_native("army_toolbar_counts", |state, case: ArmyProvinceCase| {
        let counts = state.army_toolbar_counts(case.province);
        ArmyToolbarResult {
            pending_index: province_index(None),
            totals: counts.totals,
            available: counts.available,
            can_upgrade: counts.can_upgrade,
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct ArmyCategoryCase {
    province: ProvinceId,
    #[serde(deserialize_with = "deserialize_army_unit_category")]
    category: ArmyUnitCategory,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ArmyCategoryResult {
    remaining: i16,
    pending_index: i32,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_select_category() {
    compare_native("army_select_category", |state, case: ArmyCategoryCase| {
        ArmyCategoryResult {
            remaining: state.adjust_army_availability(
                case.province,
                case.category,
                ArmyAvailabilityChange::Decrease,
            ),
            pending_index: province_index(None),
        }
    })
    .unwrap();
}

// TArmyMgr retains the selected province between operations. In Rust the
// map session owns that selection and passes it into each core operation.
#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ArmySelectionResult {
    pending_index: ProvinceId,
}

#[derive(Debug, Deserialize)]
struct ArmyOrderModeCase {
    province: ProvinceId,
    mode: i32,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_set_order_mode() {
    compare_native("army_set_order_mode", |state, case: ArmyOrderModeCase| {
        let mode = match case.mode {
            2 => ArmyIdleOrderMode::Sleep,
            3 => ArmyIdleOrderMode::Latr,
            4 => ArmyIdleOrderMode::Done,
            other => panic!("unproven army idle order mode {other}"),
        };
        state.set_idle_unit_orders_on_province(case.province, mode);
        ArmySelectionResult {
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_select_province() {
    compare_native("army_select_province", |state, case: ArmyProvinceCase| {
        state.apply_army_province_selection(Some(case.province));
        ArmySelectionResult {
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct ArmyTileCase {
    province: ProvinceId,
    tile: TileId,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ArmyCursorResult {
    cursor: i32,
    pending_index: ProvinceId,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_click_blocked() {
    compare_native("army_click_blocked", |state, case: ArmyTileCase| {
        let cursor = state
            .army_map_cursor_state(
                state.turn().active_nation,
                Some(case.province),
                case.tile,
                0,
                true,
            )
            .retail();
        ArmyCursorResult {
            cursor,
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct ArmyTargetCase {
    province: ProvinceId,
    target: ProvinceId,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_click_friendly() {
    compare_native("army_click_friendly", |state, case: ArmyTargetCase| {
        assert_eq!(
            state.issue_army_redeploy(case.province, case.target),
            ArmyOrderIssue::Issued
        );
        ArmySelectionResult {
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_click_hostile() {
    compare_native("army_click_hostile", |state, case: ArmyTargetCase| {
        assert_eq!(
            state.issue_army_hostile_order(state.turn().active_nation, case.province, case.target),
            ArmyOrderIssue::Issued
        );
        ArmySelectionResult {
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct ArmyCycleResult {
    next: i32,
    pending_index: ProvinceId,
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn army_selection_cycling() {
    compare_native("army_selection_cycling", |state, case: ArmyProvinceCase| {
        let next = state
            .find_next_selectable_army_province(state.turn().active_nation, Some(case.province));
        ArmyCycleResult {
            next: province_index(next),
            pending_index: case.province,
        }
    })
    .unwrap();
}

#[derive(Debug, Deserialize)]
struct NavyZoneCase {
    zone: OceanZoneId,
}

#[derive(Debug, Deserialize)]
struct NavySelectCase {
    class: i16,
    selecting: bool,
}

#[derive(Debug, Deserialize)]
struct NavyAggressionCase {
    aggression: i32,
}

#[derive(Debug, Deserialize, PartialEq)]
struct NavyToolbarResult {
    available: [i16; 4],
    selected: [i16; 4],
}

#[derive(Debug, Deserialize)]
struct NavyZoneTargetCase {
    zone: OceanZoneId,
    other: OceanZoneId,
}

#[derive(Debug, Deserialize, PartialEq)]
struct NavyZoneTargetResult {
    legal: bool,
    illegal: bool,
}

#[derive(Debug, Deserialize)]
struct NavyProvinceTargetCase {
    province: ProvinceId,
}

fn first_task_force(state: &GameState) -> TaskForceId {
    state
        .task_forces()
        .next()
        .map(|(id, _)| id)
        .expect("native navy case expected a committed task force")
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_create_force() {
    compare_native("navy_create_force", |state, case: NavyZoneCase| {
        let nation = state.turn().active_nation;
        let force = state
            .demand_task_force_for_zone(case.zone, nation)
            .expect("loose ships must create a task force");
        assert!(state.submit_navy_order(force, NavyOrder::Evade));
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_toolbar_counts() {
    compare_native("navy_toolbar_counts", |state, _: NavyZoneCase| {
        let counts = state.navy_toolbar_counts(Some(first_task_force(state)));
        NavyToolbarResult {
            available: counts.available.into_array(),
            selected: counts.selected.into_array(),
        }
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_select_ship() {
    compare_native("navy_select_ship", |state, case: NavySelectCase| {
        state.select_task_force_toolbar_class(
            first_task_force(state),
            NavyToolbarClass::from_retail(case.class)
                .expect("native navy toolbar fixture class is in 0..=3"),
            case.selecting,
        );
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_set_aggression() {
    compare_native("navy_set_aggression", |state, case: NavyAggressionCase| {
        state.set_task_force_aggression(
            first_task_force(state),
            NavalAggression::from_retail(case.aggression)
                .expect("native navy aggression fixture is in 0..=2"),
        );
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_submit_order() {
    compare_native("navy_submit_order", |state, case: NavyZoneCase| {
        let nation = state.turn().active_nation;
        let force = state
            .demand_task_force_for_zone(case.zone, nation)
            .expect("loose ships must create a task force");
        assert!(state.submit_navy_order(force, NavyOrder::Evade));
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_cancel_order() {
    compare_native("navy_cancel_order", |state, _: NavyZoneCase| {
        state.cancel_task_force(first_task_force(state));
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_zone_target() {
    compare_native("navy_zone_target", |state, case: NavyZoneTargetCase| {
        let force = first_task_force(state);
        NavyZoneTargetResult {
            legal: state.navy_zone_is_valid_target(force, case.zone),
            illegal: state.navy_zone_is_valid_target(force, case.other),
        }
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_province_target() {
    compare_native(
        "navy_province_target",
        |state, case: NavyProvinceTargetCase| {
            state.navy_province_is_valid_target(first_task_force(state), case.province)
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_selection_cycling() {
    compare_native("navy_selection_cycling", |state, case: NavyZoneCase| {
        state
            .next_navy_order_zone(state.turn().active_nation, Some(case.zone))
            .map(|zone| i32::from(zone.get()))
            .unwrap_or(-1)
    })
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_empty_toolbar() {
    compare_native("navy_empty_toolbar", |state, _: EmptyCase| {
        let counts = state.navy_toolbar_counts(None);
        NavyToolbarResult {
            available: counts.available.into_array(),
            selected: counts.selected.into_array(),
        }
    })
    .unwrap();
}

fn two_ship_force(state: &GameState, nation: NationId, order: TaskForceOrder) -> TaskForceId {
    state
        .task_forces_in_retail_order()
        .find_map(|(id, force)| {
            (force.nation == nation && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical fixture force")
}

fn other_two_ship_force(state: &GameState, active: NationId, order: TaskForceOrder) -> TaskForceId {
    state
        .task_forces_in_retail_order()
        .find_map(|(id, force)| {
            (force.nation != active && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical opposing force")
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_battle_accepted_deploy_tiles() {
    compare_native(
        "navy_battle_accepted_deploy_tiles",
        |state, _: EmptyCase| {
            let active = state.turn().active_nation;
            let our = two_ship_force(state, active, TaskForceOrder::Patrol);
            let enemy = other_two_ship_force(state, active, TaskForceOrder::Blockade);
            differential::navy_tactical_init_snapshot(state, our, enemy)
        },
    )
    .unwrap();
}

#[test]
#[ignore = "requires the native C++ oracle"]
fn navy_battle_player_as_defender() {
    compare_native("navy_battle_player_as_defender", |state, _: EmptyCase| {
        let active = state.turn().active_nation;
        let our = two_ship_force(state, active, TaskForceOrder::Blockade);
        let enemy = other_two_ship_force(state, active, TaskForceOrder::Patrol);
        differential::navy_tactical_init_snapshot(state, our, enemy)
    })
    .unwrap();
}
