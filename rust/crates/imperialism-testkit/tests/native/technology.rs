//! Native transition differentials for technology advances.

use super::{NationCase, NewspaperCase};
use imperialism_core::GameData;

native!(
    [
        check_technology_advances,
        check_technology_advances_ai_purchase
    ],
    |state, (): ()| {
        state.check_technology_advances();
    }
);

native!(
    technology_naval_capability_upgrade,
    |state, case: NationCase| {
        state.acknowledge_technology_unlock(case.nation);
    }
);

native!(
    technology_naval_capability_sequence,
    |state, case: NationCase| {
        while state.acknowledge_technology_unlock(case.nation).is_some() {}
    }
);

native!(
    [
        construct_newspaper_page,
        construct_newspaper_page_misc_event
    ],
    |state, case: NewspaperCase| {
        state.set_game_data(GameData::from_news_story_ids(case.story_ids));
        state.construct_newspaper_pages();
    }
);
