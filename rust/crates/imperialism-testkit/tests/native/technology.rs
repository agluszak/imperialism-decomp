//! Native transition differentials for technology advances.

use super::{NationCase, NewspaperCase};
use bevy_ecs::system::RunSystemOnce;
use imperialism_model::GameData;
use imperialism_simulation::{FinishResearch, construct_newspaper_pages};

native!(
    [
        check_technology_advances,
        check_technology_advances_ai_purchase
    ],
    |world, (): ()| {
        world
            .run_system_once(imperialism_simulation::check_technology_advances)
            .unwrap();
    }
);

native!(
    technology_naval_capability_upgrade,
    |world, case: NationCase| {
        let first = FinishResearch::first(case.nation, world.resource()).unwrap();
        world.trigger(first);
        world.flush();
    }
);

native!(
    technology_naval_capability_sequence,
    |world, case: NationCase| {
        world.trigger(FinishResearch::All(case.nation));
        world.flush();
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
