//! Each power has its own planning queue. Orders can change diplomacy or
//! release a task force before the next mission, even within the same queue.
use crate::military_phase::eligible_great_power;
use crate::navy_orders::roster::free_task_force;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::{ScheduleConfigs, SingleThreadedExecutor};
use bevy_ecs::system::ScheduleSystem;
use imperialism_model::*;

#[derive(Resource)]
pub(crate) struct ActingPower {
    pub id: MajorNationId,
    pub entity: Entity,
}

/// Both military phases visit eligible computer players in ascending slot order.
pub(crate) fn for_ai_powers<M>(
    steps: impl IntoScheduleConfigs<ScheduleSystem, M>,
) -> ScheduleConfigs<ScheduleSystem> {
    let mut schedule = Schedule::default();
    schedule
        .set_executor(SingleThreadedExecutor::new())
        .add_systems(steps);
    let active =
        |nations: Res<NationEntities>,
         powers: Query<(Entity, &NationId, &CountryStatus), With<AutoGreatPowerState>>| {
            powers
                .iter_many(nations.in_slot_order())
                .matched()
                .filter(|(.., status)| eligible_great_power(status))
                .map(|(entity, &id, _)| ActingPower {
                    id: MajorNationId::from_nation(id).unwrap(),
                    entity,
                })
                .collect::<Vec<_>>()
        };
    active
        .pipe(move |In(powers): In<Vec<ActingPower>>, world: &mut World| {
            for power in powers {
                world.insert_resource(power);
                schedule.run(world);
            }
            world.remove_resource::<ActingPower>();
        })
        .into_configs()
}

/// TNavyMission::Free also retires its task force, including an invasion's beachhead.
pub(crate) fn retire_mission(
    removed: On<Despawn<MissionObjective>>,
    roster: Option<ResMut<MissionRoster>>,
    missions: Query<(&Owner, Option<&NavyAssignment>)>,
    mut commands: Commands,
) {
    // Unloading a game removes the entire roster and navy separately.
    let Some(mut roster) = roster else { return };
    let (owner, navy) = missions.get(removed.entity).unwrap();
    roster.queues[owner.0].retain(|&mission| mission != removed.entity);
    if let Some(force) = navy.and_then(|assignment| assignment.task_force) {
        commands.queue(move |world: &mut World| free_task_force(force, world));
    }
}

#[cfg(any(test, feature = "oracle"))]
pub(crate) fn run_step<M>(
    nation: MajorNationId,
    world: &mut World,
    step: impl IntoScheduleConfigs<ScheduleSystem, M>,
) {
    let entity = world.resource::<NationEntities>().nation(nation).unwrap();
    world.insert_resource(ActingPower { id: nation, entity });
    Schedule::default()
        .set_executor(SingleThreadedExecutor::new())
        .add_systems(step)
        .run(world);
    world.remove_resource::<ActingPower>();
}
