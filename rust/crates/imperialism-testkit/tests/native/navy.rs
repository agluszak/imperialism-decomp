//! Naval orders, targeting and tactical deployment.

use super::EmptyCase;
use bevy_ecs::prelude::*;
use imperialism_model::*;
use imperialism_simulation::*;
use serde::{Deserialize, Serialize};

#[derive(Debug, Deserialize)]
struct CoastalScoreCase {
    tile: TileId,
    zone: OceanZoneId,
    province: ProvinceId,
}

native!(navy_coastal_score, |world, case: CoastalScoreCase| {
    differential::navy_coastal_score(world, case.tile, case.zone, case.province)
});

#[derive(Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct PortOrder {
    newest_first: Vec<TileId>,
    oldest_first: Vec<TileId>,
}

native!(navy_port_order, |world, _: EmptyCase| {
    let tiles = || {
        world
            .resource::<Ocean>()
            .port_zones()
            .map(|(_, port)| port.port_tile)
    };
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

fn first_task_force(world: &World) -> TaskForceId {
    GameSnapshot::capture(world)
        .navy
        .task_forces()
        .next()
        .map(|(id, _)| id)
        .expect("native navy case expected a committed task force")
}

native!(navy_submit_order, |world, case: NavyZoneCase| {
    let nation = world.resource::<TurnState>().active_nation;
    let ship = world
        .resource::<FleetRoster>()
        .ships()
        .find(|&ship| {
            world.get::<MemberOf>(ship).is_none()
                && world.get::<Owner>(ship) == Some(&Owner(nation))
                && world.get::<SeaZone>(ship) == Some(&SeaZone(case.zone))
        })
        .expect("loose ship in this zone");
    world.trigger(SelectRosterShip {
        from: StrategicSelection::None,
        ship,
    });
    world.flush();
    let force = world.get::<MemberOf>(ship).unwrap().get();
    world.trigger(OrderFleet::new(force, NavyOrder::Evade));
    world.flush();
    assert_eq!(world.get(force), Some(&TaskForceOrder::Evade));
});

fn toolbar(counts: NavyToolbarCounts) -> NavyToolbarResult {
    NavyToolbarResult {
        available: counts.available.into_array(),
        selected: counts.selected.into_array(),
    }
}

native!(navy_toolbar_counts, |world, _: NavyZoneCase| {
    toolbar(NavyToolbarCounts::for_fleet(
        world.get(first_entity(world)),
        |id| Some((world.get(id)?, world.get(id)?)),
    ))
});

native!(navy_select_ship, |world, case: NavySelectCase| {
    world.trigger(SelectToolbarClass {
        force: first_entity(world),
        class: NavyToolbarClass::from_retail(case.class)
            .expect("native navy toolbar fixture class is in 0..=3"),
        selected: case.selecting,
    });
});

native!(navy_set_aggression, |world, case: NavyAggressionCase| {
    world.trigger(SetAggression {
        force: first_entity(world),
        aggression: NavalAggression::from_retail(case.aggression)
            .expect("native navy aggression fixture is in 0..=2"),
    });
});

native!(navy_cancel_order, |world, _: NavyZoneCase| {
    world.trigger(RecallFleet {
        from: StrategicSelection::None,
        force: first_entity(world),
    });
    world.flush();
});

native!(navy_zone_target, |world, case: NavyZoneTargetCase| {
    let force = first_task_force(world);
    let group = &GameSnapshot::capture(world).navy[force];
    let (actives, child_types) = group
        .ships()
        .map(|(id, active)| {
            (
                u8::from(active),
                GameSnapshot::capture(world).navy[id].ship_type.retail(),
            )
        })
        .unzip();
    NavyZoneTargetResult {
        legal: differential::navy_zone_is_valid_target(world, force, case.zone),
        illegal: case.other != case.zone
            && differential::navy_zone_is_valid_target(world, force, case.other),
        actives,
        child_types,
        distance: differential::zone_distance(world, case.zone, case.other),
        zone_ord: case.zone,
        force_loc_ord: group.location,
        other_ord: case.other,
    }
});

native!(
    navy_province_target,
    |world, case: NavyProvinceTargetCase| {
        let force = first_task_force(world);
        differential::navy_province_is_valid_target(world, force, case.province)
    }
);

native!(navy_selection_cycling, |world, case: NavyZoneCase| {
    let nation = world.resource::<TurnState>().active_nation;
    let mut loose = world.query_filtered::<(Entity, &Owner, &SeaZone, &ShipSelection), (With<ShipId>, Without<MemberOf>)>();
    next_navy_order_zone(nation, Some(case.zone), world.resource(), loose.iter(world))
        .map_or(-1, |zone| i32::from(zone.get()))
});

fn two_ship_force(world: &World, nation: NationId, order: TaskForceOrder) -> TaskForceId {
    GameSnapshot::capture(world)
        .navy
        .task_forces()
        .rev()
        .find_map(|(id, force)| {
            (force.nation == nation && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical fixture force")
}

fn other_two_ship_force(world: &World, active: NationId, order: TaskForceOrder) -> TaskForceId {
    GameSnapshot::capture(world)
        .navy
        .task_forces()
        .rev()
        .find_map(|(id, force)| {
            (force.nation != active && force.order == order && force.ships().len() >= 2)
                .then_some(id)
        })
        .expect("native navy tactical opposing force")
}

native!(navy_battle_accepted_deploy_tiles, |world, _: EmptyCase| {
    let active = world.resource::<TurnState>().active_nation;
    let our = two_ship_force(world, active, TaskForceOrder::Patrol);
    let enemy = other_two_ship_force(world, active, TaskForceOrder::Blockade);
    differential::navy_tactical_init_snapshot(world, our, enemy)
});

native!(navy_battle_player_as_defender, |world, _: EmptyCase| {
    let active = world.resource::<TurnState>().active_nation;
    let our = two_ship_force(world, active, TaskForceOrder::Blockade);
    let enemy = other_two_ship_force(world, active, TaskForceOrder::Patrol);
    differential::navy_tactical_init_snapshot(world, our, enemy)
});
