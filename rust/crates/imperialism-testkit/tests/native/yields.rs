//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;
use bevy_ecs::prelude::{Query, Res, ResMut};
use imperialism_core::{
    Development, DiplomacyState, MapMgr, Nations, ProvinceEntities, SeaPatrols, TurnState,
    WorldAccess, rebuild_nation_resource_yields,
};

native!(
    [
        nation_resource_yield_rebuild,
        ai_nation_resource_yield_rebuild_clamps_targets,
        nation_resource_yield_rebuild_multiple_towns
    ],
    |world, case: NationCase| {
        world.access(
            |turn: Res<TurnState>,
             map: Res<MapMgr>,
             provinces: Res<ProvinceEntities>,
             development: Query<&Development>,
             diplomacy: Res<DiplomacyState>,
             mut nations: ResMut<Nations>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    case.nation,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &mut nations,
                    &patrols,
                )
            },
        );
    }
);
