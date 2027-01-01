//! Native transition differentials for technology advances.

use super::{NationCase, NewspaperCase};
use bevy_ecs::prelude::{Res, ResMut};
use imperialism_core::{
    BattleReports, GameData, Nations, NewsState, PendingWorkState, RngState, TechnologyState,
    TurnState, WorldAccess, acknowledge_technology_unlock, construct_newspaper_pages,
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
             mut nations: ResMut<Nations>,
             mut pending: ResMut<PendingWorkState>| {
                imperialism_core::check_technology_advances(
                    &turn,
                    &mut technology,
                    &mut nations,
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
        world.access(
            |turn: Res<TurnState>,
             nations: Res<Nations>,
             mut pending: ResMut<PendingWorkState>,
             mut news: ResMut<NewsState>,
             mut rng: ResMut<RngState>,
             battle_reports: Res<BattleReports>,
             data: Res<GameData>| {
                construct_newspaper_pages(
                    &turn,
                    &mut rng,
                    &nations,
                    &mut news,
                    &mut pending,
                    &battle_reports,
                    &data,
                )
            },
        );
    }
);
