//! Army toolbar and province orders.

use super::province_index;
use bevy_ecs::prelude::{Res, World};
use bevy_ecs::system::RunSystemOnce;
use imperialism_model::*;
use imperialism_simulation::*;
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

native!(army_toolbar_counts, |world, case: ArmyProvinceCase| {
    let counts = world
        .run_system_once(
            move |provinces: Res<ProvinceEntities>, toolbar: ArmyToolbar| {
                toolbar.counts(provinces[case.province])
            },
        )
        .unwrap();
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

native!(army_select_category, |world, case: ArmyCategoryCase| {
    ArmyCategoryResult {
        remaining: {
            let province = world.resource::<ProvinceEntities>()[case.province];
            world.trigger(AdjustAvailability {
                province,
                category: case.category,
                change: ArmyAvailabilityChange::Decrease,
            });
            let counts = world
                .run_system_once(move |toolbar: ArmyToolbar| toolbar.counts(province))
                .unwrap();
            counts.available[case.category] as i16
        },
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

native!(army_set_order_mode, |world, case: ArmyOrderModeCase| {
    let mode = match case.mode {
        2 => ArmyIdleOrderMode::Sleep,
        3 => ArmyIdleOrderMode::Latr,
        4 => ArmyIdleOrderMode::Done,
        other => panic!("unproven army idle order mode {other}"),
    };
    world
        .run_system_once(move |mut armies: ArmyCycle| armies.defer(case.province, mode))
        .unwrap();
    ArmySelectionResult {
        pending_index: case.province,
    }
});

native!(army_select_province, |world, case: ArmyProvinceCase| {
    world.trigger(SelectArmy {
        from: StrategicSelection::None,
        province: case.province,
    });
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

native!(army_click_blocked, |world, case: ArmyTileCase| {
    let cursor = world
        .run_system_once(move |cursor: ArmyCursor| cursor.target(case.province, case.tile).retail())
        .unwrap();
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

fn issue_march(world: &mut World, case: ArmyTargetCase, kind: MarchKind) -> ArmySelectionResult {
    world.trigger(MoveArmy {
        from: case.province,
        to: case.target,
        kind,
        tile: None,
    });
    let provinces = world.resource::<ProvinceEntities>();
    let (from, to) = (provinces[case.province], provinces[case.target]);
    assert!(
        world
            .query::<(&StationedIn, &MilitaryOrder)>()
            .iter(world)
            .any(|(station, order)| station.0 == from && *order == MilitaryOrder::march(to))
    );
    ArmySelectionResult {
        pending_index: case.province,
    }
}

native!(army_click_friendly, |world, case: ArmyTargetCase| {
    issue_march(world, case, MarchKind::Redeploy)
});

native!(army_click_hostile, |world, case: ArmyTargetCase| {
    issue_march(world, case, MarchKind::Attack)
});

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ArmyCycleResult {
    next: i32,
    pending_index: ProvinceId,
}

native!(army_selection_cycling, |world, case: ArmyProvinceCase| {
    let next = world
        .run_system_once(move |turn: Res<TurnState>, armies: ArmyCycle| {
            armies.next(turn.active_nation, Some(case.province))
        })
        .unwrap();
    ArmyCycleResult {
        next: province_index(next),
        pending_index: case.province,
    }
});
