//! Native transition differentials for technology advances.

use super::{NationCase, NewspaperCase};
use imperialism_core::{GameData, acknowledge_technology_unlock, construct_newspaper_pages};

native!(
    [
        check_technology_advances,
        check_technology_advances_ai_purchase
    ],
    |state, (): ()| {
        imperialism_core::check_technology_advances(
            &state.turn,
            &mut state.technology,
            &mut state.nations,
            &mut state.pending,
        );
    }
);

native!(
    technology_naval_capability_upgrade,
    |state, case: NationCase| {
        state.run(|world| acknowledge_technology_unlock(case.nation, world));
    }
);

native!(
    technology_naval_capability_sequence,
    |state, case: NationCase| {
        while state
            .run(|world| acknowledge_technology_unlock(case.nation, world))
            .is_some()
        {}
    }
);

native!(
    [
        construct_newspaper_page,
        construct_newspaper_page_misc_event
    ],
    |state, case: NewspaperCase| {
        state.data = GameData::from_news_story_ids(case.story_ids);
        construct_newspaper_pages(
            &state.turn,
            &mut state.rng,
            &state.nations,
            &mut state.news,
            &mut state.pending,
            &state.battle_reports,
            &state.data,
        );
    }
);
