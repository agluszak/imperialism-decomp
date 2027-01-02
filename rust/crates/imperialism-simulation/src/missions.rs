//! Each power has its own planning queue. Orders can change diplomacy or
//! release a task force before the next mission, even within the same queue.
use crate::military_phase::eligible_great_power;
use bevy_ecs::prelude::*;
use bevy_ecs::system::SystemParam;
use imperialism_model::*;

/// Military decisions consume the shared CRT stream in ascending slot order.
#[derive(SystemParam)]
pub(crate) struct AiPowers<'w, 's> {
    nations: Res<'w, NationEntities>,
    players: Query<
        'w,
        's,
        (Entity, &'static NationId, &'static CountryStatus),
        With<AutoGreatPowerState>,
    >,
}

impl AiPowers<'_, '_> {
    pub fn iter(&self) -> impl Iterator<Item = (Entity, MajorNationId)> + '_ {
        self.players
            .iter_many(self.nations.in_slot_order())
            .matched()
            .filter(|(.., status)| eligible_great_power(status))
            .map(|(entity, &id, _)| (entity, MajorNationId::from_nation(id).unwrap()))
    }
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
        commands.entity(force).try_despawn();
    }
}
