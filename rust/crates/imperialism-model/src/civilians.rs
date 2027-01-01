use crate::civilian_work::CivilianCompletion;
use crate::components::Owner;
use crate::game::GamePart;
use crate::{
    CivilianLocation, CivilianUnitId, CivilianUnitKind, CivilianUnitRecord, CivilianUnitRecords,
    CivilianWorkOrder, RosterNumber,
};
use bevy_ecs::prelude::*;

/// A civilian's turn in the order in which its nation goes through its civilians.
#[derive(Clone, Copy, Component, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CycleOrder(pub u32);

/// How many civilians stand in front of this one on its tile.
#[derive(Clone, Copy, Component, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct StackDepth(pub usize);

/// Work to report when the player next comes to this civilian. Saves omit it.
#[derive(Clone, Copy, Component, Debug, Default, Eq, PartialEq)]
pub struct FinishedWork(pub Option<CivilianCompletion>);

/// A field that no rule reads. Saves keep it.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Registered(pub bool);

/// The same facts for rules that move nobody.
pub type StandingCivilians<'w, 's> = Query<
    'w,
    's,
    (
        Entity,
        &'static CycleOrder,
        &'static Owner,
        &'static CivilianLocation,
        &'static StackDepth,
    ),
>;

/// The same facts for rules that give no work.
pub type CurrentWork<'w, 's> =
    Query<'w, 's, (&'static CivilianUnitKind, &'static CivilianWorkOrder)>;

pub fn insert_civilian(
    id: CivilianUnitId,
    place: CycleOrder,
    unit: CivilianUnitRecord,
    world: &mut World,
) -> Entity {
    world
        .spawn((
            (id, place),
            Owner(unit.nation),
            unit.unit_type,
            (unit.location, StackDepth(unit.stack_depth)),
            unit.order,
            FinishedWork(unit.completion),
            RosterNumber(unit.roster_id),
            Registered(unit.registered),
        ))
        .id()
}

impl GamePart for CivilianUnitRecords {
    fn install(self, world: &mut World) {
        Self::remove(world);
        for (place, (id, unit)) in self.into_iter().enumerate() {
            insert_civilian(id, CycleOrder(place as u32), unit, world);
        }
    }

    fn capture(world: &World) -> Self {
        let mut civilians: Vec<_> = world
            .try_query::<(&CycleOrder, EntityRef)>()
            .map(|mut civilians| civilians.iter(world).collect())
            .unwrap_or_default();
        civilians.sort_unstable_by_key(|&(&place, _)| place);
        civilians
            .into_iter()
            .map(|(_, unit)| record(unit))
            .collect()
    }

    fn remove(world: &mut World) {
        let civilians: Vec<_> = world
            .query_filtered::<Entity, With<CivilianUnitId>>()
            .iter(world)
            .collect();
        for civilian in civilians {
            world.despawn(civilian);
        }
    }
}

fn record(unit: EntityRef) -> (CivilianUnitId, CivilianUnitRecord) {
    let (&id, nation, &unit_type, &location, depth, order, finished, number, registered) = unit
        .get_components::<(
            &CivilianUnitId,
            &Owner,
            &CivilianUnitKind,
            &CivilianLocation,
            &StackDepth,
            &CivilianWorkOrder,
            &FinishedWork,
            &RosterNumber,
            &Registered,
        )>()
        .expect("a civilian has all its components");
    let record = CivilianUnitRecord {
        nation: nation.0,
        unit_type,
        location,
        stack_depth: depth.0,
        order: order.clone(),
        completion: finished.0,
        roster_id: number.0,
        registered: registered.0,
    };
    (id, record)
}
