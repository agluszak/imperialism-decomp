//! Civilians. Each one is an entity that stands on a tile of the map, unless
//! there was no room for it there.

use crate::WorldAccess;
use bevy_ecs::prelude::*;
use imperialism_model::{
    CivilianLocation, CivilianUnitId, CivilianUnitKind, CivilianUnitRecord, CivilianWorkOrder,
    CycleOrder, NationId, Owner, StackDepth, StandingCivilians, TileId, insert_civilian,
};

/// Where the civilians stand, for rules that move them.
pub type CivilianPlaces<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static CycleOrder,
        &'static Owner,
        &'static mut CivilianLocation,
        &'static mut StackDepth,
    ),
>;

/// What the civilians do, for rules that give them work.
pub type CivilianWork<'w, 's> =
    Query<'w, 's, (&'static CivilianUnitKind, &'static mut CivilianWorkOrder)>;

/// Every civilian in cycle order.
pub(crate) fn civilian_roster(civilians: &StandingCivilians) -> Vec<Entity> {
    in_cycle_order(
        civilians
            .iter()
            .map(|(civilian, &place, ..)| (place, civilian)),
    )
}

/// The civilians of a nation in cycle order.
pub fn civilians_of(nation: NationId, civilians: &StandingCivilians) -> Vec<Entity> {
    in_cycle_order(
        civilians
            .iter()
            .filter(|(_, _, owner, ..)| owner.0 == nation)
            .map(|(civilian, &place, ..)| (place, civilian)),
    )
}

fn in_cycle_order(civilians: impl Iterator<Item = (CycleOrder, Entity)>) -> Vec<Entity> {
    let mut roster: Vec<_> = civilians.collect();
    roster.sort_unstable();
    roster.into_iter().map(|(_, civilian)| civilian).collect()
}

/// The civilians on a tile, in no particular order.
pub(crate) fn civilians_on_tile(
    tile: TileId,
    civilians: &StandingCivilians,
) -> impl Iterator<Item = (Entity, Owner, StackDepth)> {
    civilians
        .iter()
        .filter(move |(_, _, _, location, _)| location.tile() == Some(tile))
        .map(|(civilian, _, &owner, _, &depth)| (civilian, owner, depth))
}

/// The civilian in front of the others on a tile.
pub fn front_civilian(tile: TileId, civilians: &StandingCivilians) -> Option<Entity> {
    civilians_on_tile(tile, civilians)
        .min_by_key(|&(_, _, depth)| depth)
        .map(|(civilian, ..)| civilian)
}

/// The civilian in front of the others of its nation on a tile.
pub fn front_civilian_of(
    nation: NationId,
    tile: TileId,
    civilians: &StandingCivilians,
) -> Option<Entity> {
    civilians_on_tile(tile, civilians)
        .filter(|(_, owner, _)| owner.0 == nation)
        .min_by_key(|&(_, _, depth)| depth)
        .map(|(civilian, ..)| civilian)
}

/// The tile a civilian stands on, if it is still in service.
pub fn tile_of(civilian: Entity, civilians: &StandingCivilians) -> Option<TileId> {
    let (_, _, _, location, _) = civilians.get(civilian).ok()?;
    location.tile()
}

pub(crate) fn move_civilian_to(civilian: Entity, tile: TileId, civilians: &mut CivilianPlaces) {
    place_civilian(civilian, CivilianLocation::OnMap(tile), civilians);
}

/// Put a civilian in front of the others at its destination.
pub(crate) fn place_civilian(
    civilian: Entity,
    destination: CivilianLocation,
    civilians: &mut CivilianPlaces,
) {
    let (_, _, _, &source, &depth) = civilians
        .get(civilian)
        .expect("only a civilian in service moves");
    restack(civilian, source, depth, destination, civilians.iter_mut());
}

pub(crate) fn restack<'a>(
    civilian: Entity,
    source: CivilianLocation,
    depth: StackDepth,
    destination: CivilianLocation,
    civilians: impl Iterator<
        Item = (
            Entity,
            &'a CycleOrder,
            &'a Owner,
            Mut<'a, CivilianLocation>,
            Mut<'a, StackDepth>,
        ),
    >,
) {
    if source == destination && depth.0 == 0 {
        return;
    }
    // Moving within a tile only pushes back the peers ahead of this unit.
    // Moving between tiles also closes the gap left in the old stack.
    for (peer, _, _, mut location, mut peer_depth) in civilians {
        if peer == civilian {
            location.set_if_neq(destination);
            peer_depth.set_if_neq(StackDepth(0));
        } else if *location == destination && destination != CivilianLocation::OffMap {
            if source != destination || *peer_depth < depth {
                peer_depth.0 += 1;
            }
        } else if *location == source && *peer_depth > depth {
            peer_depth.0 -= 1;
        }
    }
}

/// End a civilian's service and close the gap it leaves on its tile.
pub(crate) fn dismiss_civilian(
    civilian: Entity,
    civilians: &mut CivilianPlaces,
    commands: &mut Commands,
) {
    place_civilian(civilian, CivilianLocation::OffMap, civilians);
    commands.entity(civilian).despawn();
}

/// Add a civilian at the end of the cycle and in front of the others on its tile.
pub(crate) fn hire_civilian(
    id: CivilianUnitId,
    unit: CivilianUnitRecord,
    world: &mut World,
) -> Entity {
    let destination = unit.location;
    let off_map = CivilianUnitRecord {
        location: CivilianLocation::OffMap,
        ..unit
    };
    let place = world.access(|civilians: Query<&CycleOrder>| {
        CycleOrder(civilians.iter().max().map_or(0, |last| last.0 + 1))
    });
    let civilian = insert_civilian(id, place, off_map, world);
    world.access(|mut civilians: CivilianPlaces| {
        place_civilian(civilian, destination, &mut civilians);
    });
    civilian
}
