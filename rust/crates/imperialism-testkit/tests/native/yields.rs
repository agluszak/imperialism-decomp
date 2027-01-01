//! Native transition differentials for nation resource yield rebuild.

use super::NationCase;
use imperialism_simulation::CountResourceYields;

native!(
    [
        nation_resource_yield_rebuild,
        ai_nation_resource_yield_rebuild_clamps_targets,
        nation_resource_yield_rebuild_multiple_towns
    ],
    |world, case: NationCase| {
        world.trigger(CountResourceYields(case.nation));
    }
);
