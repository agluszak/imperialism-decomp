//! Naval orders, targeting and tactical deployment.

use super::EmptyCase;
use imperialism_core::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct CoastalScoreCase {
    tile: TileId,
    zone: OceanZoneId,
    province: ProvinceId,
}

native!(navy_coastal_score, |state, case: CoastalScoreCase| {
    differential::navy_coastal_score(state, case.tile, case.zone, case.province)
});

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PortOrder {
    newest_first: Vec<TileId>,
    oldest_first: Vec<TileId>,
}

native!(navy_port_order, |state, _: EmptyCase| {
    let tiles = || state.ocean().port_zones().map(|(_, port)| port.port_tile);
    let oldest_first: Vec<_> = tiles().collect();
    assert!(oldest_first.len() > 1, "fixture needs multiple ports");
    PortOrder {
        newest_first: tiles().rev().collect(),
        oldest_first,
    }
});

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

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NavyToolbarResult {
    available: [i16; 4],
    selected: [i16; 4],
}

#[derive(Debug, Deserialize)]
struct NavyZoneTargetCase {
    zone: OceanZoneId,
    other: OceanZoneId,
}

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct NavyZoneTargetResult {
    legal: bool,
    illegal: bool,
    actives: Vec<u8>,
    child_types: Vec<u8>,
    distance: i16,
    zone_ord: OceanZoneId,
    force_loc_ord: OceanZoneId,
    other_ord: OceanZoneId,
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

native!(
    [navy_create_force, navy_submit_order],
    |state, case: NavyZoneCase| {
        let nation = state.turn().active_nation;
        let force = state
            .demand_task_force_for_zone(case.zone, nation)
            .expect("loose ships must create a task force");
        assert!(state.submit_navy_order(force, NavyOrder::Evade));
    }
);

fn toolbar(counts: NavyToolbarCounts) -> NavyToolbarResult {
    NavyToolbarResult {
        available: counts.available.into_array(),
        selected: counts.selected.into_array(),
    }
}

native!(navy_toolbar_counts, |state, _: NavyZoneCase| {
    toolbar(state.navy_toolbar_counts(Some(first_task_force(state))))
});

native!(navy_select_ship, |state, case: NavySelectCase| {
    state.select_task_force_toolbar_class(
        first_task_force(state),
        NavyToolbarClass::from_retail(case.class)
            .expect("native navy toolbar fixture class is in 0..=3"),
        case.selecting,
    );
});

native!(navy_set_aggression, |state, case: NavyAggressionCase| {
    state.set_task_force_aggression(
        first_task_force(state),
        NavalAggression::from_retail(case.aggression)
            .expect("native navy aggression fixture is in 0..=2"),
    );
});

native!(navy_cancel_order, |state, _: NavyZoneCase| {
    state.cancel_task_force(first_task_force(state));
});

native!(navy_zone_target, |state, case: NavyZoneTargetCase| {
    let force = first_task_force(state);
    let group = state.task_force(force).unwrap();
    let (actives, child_types) = group
        .ships()
        .map(|(id, active)| (u8::from(active), state.ship(id).unwrap().ship_type.retail()))
        .unzip();
    NavyZoneTargetResult {
        legal: state.navy_zone_is_valid_target(force, case.zone),
        illegal: case.other != case.zone && state.navy_zone_is_valid_target(force, case.other),
        actives,
        child_types,
        distance: differential::zone_distance(state, case.zone, case.other),
        zone_ord: case.zone,
        force_loc_ord: group.location,
        other_ord: case.other,
    }
});

native!(
    navy_province_target,
    |state, case: NavyProvinceTargetCase| {
        state.navy_province_is_valid_target(first_task_force(state), case.province)
    }
);

native!(navy_selection_cycling, |state, case: NavyZoneCase| {
    state
        .next_navy_order_zone(state.turn().active_nation, Some(case.zone))
        .map(|zone| i32::from(zone.get()))
        .unwrap_or(-1)
});

native!(navy_empty_toolbar, |state, _: EmptyCase| {
    toolbar(state.navy_toolbar_counts(None))
});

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

native!(navy_battle_accepted_deploy_tiles, |state, _: EmptyCase| {
    let active = state.turn().active_nation;
    let our = two_ship_force(state, active, TaskForceOrder::Patrol);
    let enemy = other_two_ship_force(state, active, TaskForceOrder::Blockade);
    differential::navy_tactical_init_snapshot(state, our, enemy)
});

native!(navy_battle_player_as_defender, |state, _: EmptyCase| {
    let active = state.turn().active_nation;
    let our = two_ship_force(state, active, TaskForceOrder::Blockade);
    let enemy = other_two_ship_force(state, active, TaskForceOrder::Patrol);
    differential::navy_tactical_init_snapshot(state, our, enemy)
});
