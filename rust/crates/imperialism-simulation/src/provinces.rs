use bevy_ecs::prelude::*;
use imperialism_model::{MapMgr, NationId, ProvinceEntities, ProvinceId, ProvinceOwner};

pub type ProvinceOwners<'w, 's> = Query<'w, 's, &'static ProvinceOwner>;

pub(crate) fn has_nation_neighbor(
    province: ProvinceId,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
) -> bool {
    map.provinces[province]
        .adjacency
        .iter()
        .any(|&neighbor| provinces.read(neighbor, owners).0 == Some(nation))
}

/// `TMapMgr::CollectSecondaryLinks` (0x00517f80) checks ownership of the
/// original province and whether any neighbor has an onward link.
pub(crate) fn has_second_degree_link(
    province: ProvinceId,
    nation: NationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
) -> bool {
    provinces.read(province, owners).0 == Some(nation)
        && map.provinces[province]
            .adjacency
            .iter()
            .any(|&neighbor| !map.provinces[neighbor].adjacency.is_empty())
}
