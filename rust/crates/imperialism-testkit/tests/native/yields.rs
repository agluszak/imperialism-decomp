//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;

native!(
    [
        nation_resource_yield_rebuild,
        ai_nation_resource_yield_rebuild_clamps_targets,
        nation_resource_yield_rebuild_multiple_towns
    ],
    |state, case: NationCase| {
        state.rebuild_nation_resource_yields(case.nation);
    }
);
