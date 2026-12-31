//! Native transition differentials for ownership phase boundaries.

use imperialism_core::*;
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
    |state, case: ProvinceOwnerCase| {
        state.run(|world| change_province_owner(case.province, case.new_owner, world));
    }
);
