use crate::WorldAccess;
use crate::navy_orders::roster::free_task_force;
use bevy_ecs::prelude::*;
use imperialism_model::{
    ArmyAssignment, Importance, Links, MissionId, MissionObjective, MissionRecord, MissionRoster,
    MissionStage, NavyAssignment, Owner, spawn_mission,
};

/// What the review of the missions changes, and what it goes by.
pub(crate) type ReviewedMissions<'w, 's> = Query<
    'w,
    's,
    (
        &'static Owner,
        &'static MissionObjective,
        &'static mut MissionStage,
        &'static mut Importance,
        Option<&'static mut ArmyAssignment>,
        Option<&'static mut NavyAssignment>,
    ),
>;

/// Plan a mission after the others of its nation.
pub(crate) fn plan_mission(id: MissionId, mission: MissionRecord, world: &mut World) {
    let nation = mission.nation;
    let position = world.access(|roster: Res<MissionRoster>, nations: Query<&Owner>| {
        let nations: Vec<_> = nations
            .iter_many(roster.iter())
            .flatten()
            .map(|owner| owner.0)
            .collect();
        nations
            .iter()
            .rposition(|&queued| queued == nation)
            .map(|last| last + 1)
            .or_else(|| {
                nations
                    .iter()
                    .position(|queued| queued.get() > nation.get())
            })
            .unwrap_or(nations.len())
    });
    let links = Links::of(world);
    let mission = spawn_mission(id, mission, &links, world);
    world
        .resource_mut::<MissionRoster>()
        .0
        .insert(position, mission);
}

/// TNavyMission::Free also retires its task force. Invasion missions
/// own their naval assignment through the beachhead.
pub(crate) fn remove_mission(mission: Entity, world: &mut World) {
    world
        .resource_mut::<MissionRoster>()
        .0
        .retain(|&other| other != mission);
    let force = world
        .get::<NavyAssignment>(mission)
        .and_then(|navy| navy.task_force);
    world.despawn(mission);
    if let Some(force) = force {
        free_task_force(force, world);
    }
}
