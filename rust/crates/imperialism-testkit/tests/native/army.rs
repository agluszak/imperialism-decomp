//! Army toolbar and province orders.

use super::province_index;
use bevy_ecs::prelude::{Query, Res, ResMut};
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
    let counts = world.access(
        |provinces: Res<ProvinceEntities>,
         technology: Res<TechnologyState>,
         units: StandingOrders| {
            imperialism_simulation::army_toolbar_counts(
                provinces[case.province],
                &technology,
                &units,
            )
        },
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

native!(army_select_category, |world, case: ArmyCategoryCase| {
    ArmyCategoryResult {
        remaining: {
            let province = world.resource::<ProvinceEntities>()[case.province];
            world.trigger(AdjustAvailability {
                province,
                category: case.category,
                change: ArmyAvailabilityChange::Decrease,
            });
            let counts = world.access(|technology: Res<TechnologyState>, units: StandingOrders| {
                imperialism_simulation::army_toolbar_counts(province, &technology, &units)
            });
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
    world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
        set_idle_unit_orders_on_province(provinces[case.province], mode, &mut units)
    });
    ArmySelectionResult {
        pending_index: case.province,
    }
});

native!(army_select_province, |world, case: ArmyProvinceCase| {
    world.access(|provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
        apply_army_province_selection(provinces[case.province], &mut units)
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
    let cursor = {
        let nation = world.resource::<TurnState>().active_nation;
        world.access(
            |map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             explored: Query<&ExploredBy>,
             diplomacy: Res<DiplomacyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             units: StandingOrders,
             civilians: StandingCivilians| {
                army_map_cursor_state(
                    nation,
                    Some(case.province),
                    case.tile,
                    0,
                    true,
                    &map,
                    &provinces,
                    &owners,
                    &explored,
                    &diplomacy,
                    &nations,
                    &statuses,
                    &units,
                    &civilians,
                )
            },
        )
    }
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

native!(army_click_friendly, |world, case: ArmyTargetCase| {
    assert_eq!(
        world.access(
            |mut map: ResMut<MapMgr>, provinces: Res<ProvinceEntities>, mut units: ArmyOrders| {
                issue_army_redeploy(case.province, case.target, &mut map, &provinces, &mut units)
            }
        ),
        ArmyOrderIssue::Issued
    );
    ArmySelectionResult {
        pending_index: case.province,
    }
});

native!(army_click_hostile, |world, case: ArmyTargetCase| {
    assert_eq!(
        {
            let nation = world.resource::<TurnState>().active_nation;
            world.access(
                |turn: Res<TurnState>,
                 mut map: ResMut<MapMgr>,
                 provinces: Res<ProvinceEntities>,
                 province_ids: Query<&ProvinceId>,
                 diplomacy: Res<DiplomacyState>,
                 mut units: ArmyOrders,
                 landings: Landings,
                 patrols: SeaPatrols| {
                    issue_army_hostile_order(
                        nation,
                        case.province,
                        case.target,
                        &turn,
                        &mut map,
                        &provinces,
                        &province_ids,
                        &diplomacy,
                        &mut units,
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

native!(army_selection_cycling, |world, case: ArmyProvinceCase| {
    let next = {
        let nation = world.resource::<TurnState>().active_nation;
        world.access(
            |provinces: Res<ProvinceEntities>,
             owners: ProvinceOwners,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             units: StandingOrders| {
                find_next_selectable_army_province(
                    nation,
                    Some(case.province),
                    &provinces,
                    &owners,
                    &nations,
                    &statuses,
                    &units,
                )
            },
        )
    };
    ArmyCycleResult {
        next: province_index(next),
        pending_index: case.province,
    }
});
