//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;
use bevy_ecs::prelude::{Query, Res};
use imperialism_model::{
    AutoGreatPowerState, Development, DiplomacyState, HomeTile, MapMgr, NationCapacities,
    NationEntities, ProvinceEntities, TownState, TownTile, Towns, TransportNeeds, TurnState,
};
use imperialism_simulation::{SeaPatrols, WorldAccess, rebuild_nation_resource_yields};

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
             nations: Res<NationEntities>,
             homes: Query<&HomeTile>,
             mut capacities: Query<&mut NationCapacities>,
             mut needs: Query<&mut TransportNeeds>,
             autos: Query<&AutoGreatPowerState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut town_states: Query<&mut TownState>,
             patrols: SeaPatrols| {
                rebuild_nation_resource_yields(
                    case.nation,
                    &turn,
                    &map,
                    &provinces,
                    &development,
                    &diplomacy,
                    &nations,
                    &homes,
                    &mut capacities,
                    &mut needs,
                    &autos,
                    &towns,
                    &town_tiles,
                    &mut town_states,
                    &patrols,
                )
            },
        );
    }
);
