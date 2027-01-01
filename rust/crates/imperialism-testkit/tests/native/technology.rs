//! Native transition differentials for technology advances.

use super::{NationCase, NewspaperCase};
use bevy_ecs::prelude::{Query, Res, ResMut};
use imperialism_model::{
    CountryStatus, DiplomacyEligible, GameData, NationEntities, PendingWorkState, TechnologyState,
    Treasury, TurnState,
};
use imperialism_simulation::{
    WorldAccess, acknowledge_technology_unlock, construct_newspaper_pages,
};

native!(
    [
        check_technology_advances,
        check_technology_advances_ai_purchase
    ],
    |world, (): ()| {
        world.access(
            |turn: Res<TurnState>,
             mut technology: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             statuses: Query<&CountryStatus>,
             mut treasuries: Query<&mut Treasury>,
             eligible: Query<&DiplomacyEligible>,
             mut pending: ResMut<PendingWorkState>| {
                imperialism_simulation::check_technology_advances(
                    &turn,
                    &mut technology,
                    &nations,
                    &statuses,
                    &mut treasuries,
                    &eligible,
                    &mut pending,
                )
            },
        );
    }
);

native!(
    technology_naval_capability_upgrade,
    |world, case: NationCase| {
        acknowledge_technology_unlock(case.nation, world);
    }
);

native!(
    technology_naval_capability_sequence,
    |world, case: NationCase| {
        while acknowledge_technology_unlock(case.nation, world).is_some() {}
    }
);

native!(
    [
        construct_newspaper_page,
        construct_newspaper_page_misc_event
    ],
    |world, case: NewspaperCase| {
        *world.resource_mut::<GameData>() = GameData::from_news_story_ids(case.story_ids);
        world.run_system_cached(construct_newspaper_pages).unwrap();
    }
);
