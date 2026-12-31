//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;
use imperialism_core::rebuild_nation_resource_yields;

native!(
    [
        nation_resource_yield_rebuild,
        ai_nation_resource_yield_rebuild_clamps_targets,
        nation_resource_yield_rebuild_multiple_towns
    ],
    |state, case: NationCase| {
        rebuild_nation_resource_yields(
            case.nation,
            &state.turn,
            &state.map,
            &state.diplomacy,
            &mut state.nations,
            &state.navy,
        );
    }
);
