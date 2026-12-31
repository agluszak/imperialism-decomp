//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;
use bevy_ecs::prelude::{Res, ResMut};
use imperialism_core::{
    DiplomacyState, MapMgr, Nations, Navy, TurnState, rebuild_nation_resource_yields,
};

native!(
    [
        nation_resource_yield_rebuild,
        ai_nation_resource_yield_rebuild_clamps_targets,
        nation_resource_yield_rebuild_multiple_towns
    ],
    |state, case: NationCase| {
        state.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             diplomacy: Res<DiplomacyState>,
             mut nations: ResMut<Nations>,
             navy: Navy| {
                rebuild_nation_resource_yields(
                    case.nation,
                    &turn,
                    &map,
                    &diplomacy,
                    &mut nations,
                    &navy,
                )
            },
        );
    }
);
