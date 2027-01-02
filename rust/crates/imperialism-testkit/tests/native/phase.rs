//! Native transition differentials for ownership phase boundaries.

use imperialism_model::*;
use imperialism_simulation::*;
use serde::Deserialize;

#[derive(Debug, Deserialize)]
struct ProvinceOwnerCase {
    province: ProvinceId,
    new_owner: NationId,
}

native!(
    [
        province_loss_with_stationed_unit,
        province_owner_ocean_context
    ],
    |world, case: ProvinceOwnerCase| {
        world.trigger(ChangeProvinceOwner {
            province: case.province,
            new_owner: case.new_owner,
        });
        world.flush();
    }
);
