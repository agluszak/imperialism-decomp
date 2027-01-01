//! Naval orders, targeting and tactical deployment.

use super::EmptyCase;
use bevy_ecs::prelude::*;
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
    let tiles = || state.ocean.port_zones().map(|(_, port)| port.port_tile);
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

fn first_entity(world: &World) -> Entity {
    let mut forces = world.resource::<FleetRoster>().task_forces();
    forces.next().expect("a committed task force")
}

fn first_task_force(state: &GameSnapshot) -> TaskForceId {
    state
        .navy
        .task_forces()
        .next()
        .map(|(id, _)| id)
        .expect("native navy case expected a committed task force")
}

native!(navy_submit_order, |state, case: NavyZoneCase| {
    let nation = state.turn.active_nation;
    assert!(state.run(|world| {
        let force = demand_task_force_for_zone(case.zone, nation, world)
            .expect("loose ships must create a task force");
        submit_navy_order(force, NavyOrder::Evade, world)
    }));
});

fn toolbar(counts: NavyToolbarCounts) -> NavyToolbarResult {
    NavyToolbarResult {
        available: counts.available.into_array(),
        selected: counts.selected.into_array(),
    }
}

native!(navy_toolbar_counts, |state, _: NavyZoneCase| {
    toolbar(state.run(|world| {
        let force = first_entity(world);
        world.access(
            |forces: Query<&FleetMembers>, ships: Query<(&ShipType, &JoinsOrder)>| {
                imperialism_core::navy_toolbar_counts(Some(force), &forces, &ships)
            },
        )
    }))
});

native!(navy_select_ship, |state, case: NavySelectCase| {
    state.run(|world| {
        world.trigger(SelectToolbarClass {
            force: first_entity(world),
            class: NavyToolbarClass::from_retail(case.class)
                .expect("native navy toolbar fixture class is in 0..=3"),
            selected: case.selecting,
        });
    });
});

native!(navy_set_aggression, |state, case: NavyAggressionCase| {
    state.run(|world| {
        world.trigger(SetAggression {
            force: first_entity(world),
            aggression: NavalAggression::from_retail(case.aggression)
                .expect("native navy aggression fixture is in 0..=2"),
        });
    });
});

native!(navy_cancel_order, |state, _: NavyZoneCase| {
    state.run(|world| cancel_task_force(first_entity(world), world));
});

native!(navy_zone_target, |state, case: NavyZoneTargetCase| {
    let force = first_task_force(state);
    let group = &state.navy[force];
    let (actives, child_types) = group
        .ships()
        .map(|(id, active)| (u8::from(active), state.navy[id].ship_type.retail()))
        .unzip();
    NavyZoneTargetResult {
        legal: differential::navy_zone_is_valid_target(state, force, case.zone),
        illegal: case.other != case.zone
            && differential::navy_zone_is_valid_target(state, force, case.other),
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
        let force = first_task_force(state);
        differential::navy_province_is_valid_target(state, force, case.province)
    }
);

native!(navy_selection_cycling, |state, case: NavyZoneCase| {
    let nation = state.turn.active_nation;
    state
        .read(|ocean: Res<Ocean>, loose: LooseShips| {
            next_navy_order_zone(nation, Some(case.zone), &ocean, &loose)
        })
        .map_or(-1, |zone| i32::from(zone.get()))
});

fn two_ship_force(state: &GameSnapshot, nation: NationId, order: TaskForceOrder) -> TaskForceId {
    state
        .navy
        .task_forces()
        .rev()
        .find_map(|(id, force)| {
            (force.nation == nation && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical fixture force")
}

fn other_two_ship_force(
    state: &GameSnapshot,
    active: NationId,
    order: TaskForceOrder,
) -> TaskForceId {
    state
        .navy
        .task_forces()
        .rev()
        .find_map(|(id, force)| {
            (force.nation != active && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical opposing force")
}

native!(navy_battle_accepted_deploy_tiles, |state, _: EmptyCase| {
    let active = state.turn.active_nation;
    let our = two_ship_force(state, active, TaskForceOrder::Patrol);
    let enemy = other_two_ship_force(state, active, TaskForceOrder::Blockade);
    differential::navy_tactical_init_snapshot(state, our, enemy)
});

native!(navy_battle_player_as_defender, |state, _: EmptyCase| {
    let active = state.turn.active_nation;
    let our = two_ship_force(state, active, TaskForceOrder::Blockade);
    let enemy = other_two_ship_force(state, active, TaskForceOrder::Patrol);
    differential::navy_tactical_init_snapshot(state, our, enemy)
});
