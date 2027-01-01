//! Army toolbar and province orders.

use super::province_index;
use bevy_ecs::prelude::{Res, ResMut};
use imperialism_core::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct ArmyProvinceCase {
    province: ProvinceId,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmyToolbarResult {
    pending_index: i32,
    #[serde(deserialize_with = "deserialize_army_category_table")]
    totals: ArmyCategoryTable<i32>,
    #[serde(deserialize_with = "deserialize_army_category_table")]
    available: ArmyCategoryTable<i32>,
    can_upgrade: bool,
}

native!(army_toolbar_counts, |state, case: ArmyProvinceCase| {
    let counts = imperialism_core::army_toolbar_counts(
        case.province,
        &state.technology,
        &state.military_units,
    );
    ArmyToolbarResult {
        pending_index: province_index(None),
        totals: counts.totals,
        available: counts.available,
        can_upgrade: counts.can_upgrade,
    }
});

#[derive(Debug, Deserialize)]
struct ArmyCategoryCase {
    province: ProvinceId,
    #[serde(deserialize_with = "deserialize_army_unit_category")]
    category: ArmyUnitCategory,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmyCategoryResult {
    remaining: i16,
    pending_index: i32,
}

native!(army_select_category, |state, case: ArmyCategoryCase| {
    ArmyCategoryResult {
        remaining: adjust_army_availability(
            case.province,
            case.category,
            ArmyAvailabilityChange::Decrease,
            &mut state.military_units,
        ),
        pending_index: province_index(None),
    }
});

// TArmyMgr retains the selected province between operations. In Rust the
// map session owns that selection and passes it into each core operation.
#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmySelectionResult {
    pending_index: ProvinceId,
}

#[derive(Debug, Deserialize)]
struct ArmyOrderModeCase {
    province: ProvinceId,
    mode: i32,
}

native!(army_set_order_mode, |state, case: ArmyOrderModeCase| {
    let mode = match case.mode {
        2 => ArmyIdleOrderMode::Sleep,
        3 => ArmyIdleOrderMode::Latr,
        4 => ArmyIdleOrderMode::Done,
        other => panic!("unproven army idle order mode {other}"),
    };
    set_idle_unit_orders_on_province(case.province, mode, &mut state.military_units);
    ArmySelectionResult {
        pending_index: case.province,
    }
});

native!(army_select_province, |state, case: ArmyProvinceCase| {
    apply_army_province_selection(Some(case.province), &mut state.military_units);
    ArmySelectionResult {
        pending_index: case.province,
    }
});

#[derive(Debug, Deserialize)]
struct ArmyTileCase {
    province: ProvinceId,
    tile: TileId,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmyCursorResult {
    cursor: i32,
    pending_index: ProvinceId,
}

native!(army_click_blocked, |state, case: ArmyTileCase| {
    let cursor = army_map_cursor_state(
        state.turn.active_nation,
        Some(case.province),
        case.tile,
        0,
        true,
        &state.map,
        &state.diplomacy,
        &state.nations,
        &state.military_units,
        &state.civilian_units,
    )
    .retail();
    ArmyCursorResult {
        cursor,
        pending_index: case.province,
    }
});

#[derive(Debug, Deserialize)]
struct ArmyTargetCase {
    province: ProvinceId,
    target: ProvinceId,
}

native!(army_click_friendly, |state, case: ArmyTargetCase| {
    assert_eq!(
        issue_army_redeploy(
            case.province,
            case.target,
            &mut state.map,
            &mut state.military_units
        ),
        ArmyOrderIssue::Issued
    );
    ArmySelectionResult {
        pending_index: case.province,
    }
});

native!(army_click_hostile, |state, case: ArmyTargetCase| {
    assert_eq!(
        {
            let arg0 = state.turn.active_nation;
            state.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 diplomacy: Res<DiplomacyState>,
                 mut military_units: ResMut<MilitaryUnits>,
                 landings: Landings,
                 patrols: SeaPatrols| {
                    issue_army_hostile_order(
                        arg0,
                        case.province,
                        case.target,
                        &turn,
                        &mut map,
                        &diplomacy,
                        &mut military_units,
                        &landings,
                        &patrols,
                    )
                },
            )
        },
        ArmyOrderIssue::Issued
    );
    ArmySelectionResult {
        pending_index: case.province,
    }
});

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmyCycleResult {
    next: i32,
    pending_index: ProvinceId,
}

native!(army_selection_cycling, |state, case: ArmyProvinceCase| {
    let next = find_next_selectable_army_province(
        state.turn.active_nation,
        Some(case.province),
        &state.map,
        &state.nations,
        &state.military_units,
    );
    ArmyCycleResult {
        next: province_index(next),
        pending_index: case.province,
    }
});
