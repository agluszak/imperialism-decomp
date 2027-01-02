//! Civilian cycle order is independent of the stack on each tile.
use crate::CivilianCycle;
use bevy_ecs::prelude::*;
use imperialism_model::{CivilianLocation, CivilianWorkOrder, NationId, StackDepth, TileId};

impl CivilianCycle<'_, '_> {
    /// Snapshot membership and cycle order. Returns and dismissals change tile
    /// occupancy during the walk, so consult the live locations at each step.
    pub(crate) fn roster(&self, include: impl Fn(NationId, Option<TileId>) -> bool) -> Vec<Entity> {
        let mut roster: Vec<_> = self
            .units
            .iter()
            .filter(|unit| include(unit.owner.0, unit.location.tile()))
            .map(|unit| (*unit.cycle, unit.id))
            .collect();
        roster.sort_unstable();
        roster.into_iter().map(|(_, unit)| unit).collect()
    }

    pub(crate) fn front(&self, tile: TileId) -> Option<Entity> {
        self.units
            .iter()
            .filter(|unit| unit.location.tile() == Some(tile))
            .min_by_key(|unit| *unit.depth)
            .map(|unit| unit.id)
    }

    pub(crate) fn assign(&mut self, unit: Entity, tile: TileId, order: CivilianWorkOrder) {
        self.move_to(unit, tile);
        *self.units.get_mut(unit).unwrap().work = order;
    }

    pub(crate) fn dismiss(&mut self, id: Entity, commands: &mut Commands) {
        self.place(id, CivilianLocation::OffMap);
        commands.entity(id).despawn();
    }

    pub(crate) fn move_to(&mut self, id: Entity, tile: TileId) {
        self.place(id, CivilianLocation::OnMap(tile));
    }

    /// Moving within a tile pushes back just the peers ahead of this worker.
    /// Moving between tiles also closes the gap left in the old stack.
    pub(crate) fn place(&mut self, id: Entity, destination: CivilianLocation) {
        let unit = self.units.get(id).expect("a civilian in service");
        let (source, depth) = (*unit.location, *unit.depth);
        if source == destination && depth.0 == 0 {
            return;
        }
        for mut peer in &mut self.units {
            if peer.id == id {
                peer.location.set_if_neq(destination);
                peer.depth.set_if_neq(StackDepth(0));
            } else if *peer.location == destination && destination != CivilianLocation::OffMap {
                if source != destination || *peer.depth < depth {
                    peer.depth.0 += 1;
                }
            } else if *peer.location == source && *peer.depth > depth {
                peer.depth.0 -= 1;
            }
        }
    }
}

#[cfg(test)]
pub(crate) fn hire_civilian(
    id: imperialism_model::CivilianUnitId,
    unit: imperialism_model::CivilianUnitRecord,
    world: &mut World,
) -> Entity {
    use imperialism_model::CycleOrder;
    let mut next = 0;
    for (cycle, location, mut depth) in world
        .query::<(&CycleOrder, &CivilianLocation, &mut StackDepth)>()
        .iter_mut(world)
    {
        next = next.max(cycle.0 + 1);
        if unit.location != CivilianLocation::OffMap && *location == unit.location {
            depth.0 += 1;
        }
    }
    imperialism_model::insert_civilian(id, CycleOrder(next), unit, world)
}
