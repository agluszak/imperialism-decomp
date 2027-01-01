//! AI civilian assignment (`TCityInteriorMinister::ProcessUnitOrders`).

use crate::civilian_phase::{
    apply_town_transport_links, can_build_port_at_tile,
    has_reachable_sea_outside_beginning_turn_mask,
};
use crate::civilian_work::{
    civilian_gate_qualifies, civilian_resource_always_qualifies, continue_civilian_orders,
    developer_tile_purchase_cost, development_specialist, fort_cost, order_of,
};
use crate::civilians::{civilians_of, civilians_on_tile, move_civilian_to, tile_of};
use crate::map_geometry::civilian_sea_scan_neighbor;
use crate::military::cross_nation_support_score;
use crate::*;
use bevy_ecs::prelude::*;
use enum_map::Enum;

const WORK_ORDER_COST_BY_CLASS: [i32; 3] = [100, 1_000, 5_000];

impl InteriorCivilianState {
    fn next_railhead_resource(&self) -> Option<ResourceKind> {
        if self.railhead_target.is_some() {
            return None;
        }
        let priorities = &self.railhead_priority_by_resource;
        // The first resource wins equal priorities. Only zero is skipped.
        all_resources()
            .filter(|&resource| is_map_resource(resource) && priorities[resource] != 0)
            .min_by_key(|&resource| std::cmp::Reverse(priorities[resource]))
    }
}

#[allow(clippy::too_many_lines)]
pub(crate) fn process_ai_civilian_orders(nation: MajorNationId, world: &mut World) {
    continue_civilian_orders(nation, world);

    let owned_tiles: Vec<TileId> = (0..STRATEGIC_TILE_COUNT)
        .map(|index| TileId::new(index as u16))
        .filter(|&tile| tile_owned_by(tile, nation, world.resource::<MapMgr>()))
        .collect();

    let primary = world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         homes: Query<&HomeTile>,
         towns: Query<&Towns>,
         town_tiles: Query<&TownTile>,
         mut town_states: Query<&mut TownState>,
         patrols: SeaPatrols| {
            create_sea_distance_map(
                nation,
                &owned_tiles,
                &turn,
                &map,
                &technology,
                &diplomacy,
                &nations,
                &homes,
                &towns,
                &town_tiles,
                &mut town_states,
                &patrols,
            )
        },
    );
    let secondary = world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         patrols: SeaPatrols| {
            build_frog_city_distance_map(
                nation,
                &owned_tiles,
                &turn,
                &map,
                &technology,
                &diplomacy,
                &patrols,
            )
        },
    );
    world.access(
        |turn: Res<TurnState>,
         map: Res<MapMgr>,
         (provinces, owners, forts, development, scores): (
            Res<ProvinceEntities>,
            ProvinceOwners,
            Query<&Fortification>,
            Query<&Development>,
            Query<&CityScore>,
        ),
         mut rng: ResMut<RngState>,
         market: Res<TradeMarketState>,
         technology: Res<TechnologyState>,
         diplomacy: Res<DiplomacyState>,
         nations: Res<NationEntities>,
         (towns, town_tiles, town_states): (Query<&Towns>, Query<&TownTile>, Query<&TownState>),
         (statuses, holdings, mut treasuries, homes): (
            Query<&CountryStatus>,
            Query<&Holdings>,
            Query<&mut Treasury>,
            Query<&HomeTile>,
        ),
         (credits, mut interior, city_orders): (
            Query<&Credit>,
            Query<&mut InteriorCivilianState>,
            Query<&CityOrders>,
        ),
         (mut workforces, city_phases, eligible, needs): (
            Query<&mut Workforce>,
            Query<&CityPhase>,
            Query<&DiplomacyEligible>,
            Query<&TransportNeeds>,
        ),
         units: FightingUnits,
         (mut civilians, mut work): (CivilianPlaces, CivilianWork),
         landings: Landings| {
            seek_resources(
                nation,
                &owned_tiles,
                &primary,
                &map,
                &technology,
                &nations,
                &mut interior,
            );
            if nations.read(nation, &interior).railhead_target.is_none() {
                seek_lost_towns(
                    nation,
                    &primary,
                    &secondary,
                    &nations,
                    &towns,
                    &town_tiles,
                    &town_states,
                    &mut interior,
                );
            }

            while let Some(resource) = nations.read(nation, &interior).next_railhead_resource() {
                start_railhead_project(
                    nation,
                    resource,
                    &owned_tiles,
                    &primary,
                    &secondary,
                    &map,
                    &provinces,
                    &development,
                    &nations,
                    &needs,
                    &mut interior,
                    &city_orders,
                    &mut workforces,
                    &city_phases,
                );
                let interior = nations.write(nation, &mut interior).into_inner();
                if interior.railhead_target.is_none() {
                    interior.railhead_priority_by_resource[resource] = 0;
                }
            }

            match nations.read(nation, &interior).railhead_target {
                None => dispatch_builders(
                    nation,
                    &map,
                    &provinces,
                    &owners,
                    &forts,
                    &scores,
                    &technology,
                    &diplomacy,
                    &nations,
                    &holdings,
                    &treasuries.as_readonly(),
                    &homes,
                    &eligible,
                    &units,
                    &mut civilians,
                    &mut work,
                    &landings,
                ),
                Some(target) if !tile_owned_by(target, nation, &map) => {
                    nations.write(nation, &mut interior).railhead_target = None;
                }
                Some(_) => {
                    let mut has_engineer = false;
                    let mut idle_engineer = None;
                    for unit in civilians_of(nation.nation(), &civilians.as_readonly()) {
                        let (&kind, order) = work.get(unit).expect("civilian work");
                        if kind != CivilianUnitKind::Engineer {
                            continue;
                        }
                        has_engineer = true;
                        if *order == CivilianWorkOrder::Idle {
                            idle_engineer = Some(unit);
                            break;
                        }
                    }
                    if !has_engineer {
                        nations.write(nation, &mut interior).pending_recruitment =
                            Some(CivilianUnitKind::Engineer);
                    }
                    if let Some(engineer) = idle_engineer {
                        continue_railhead_project(
                            nation,
                            engineer,
                            &primary,
                            &secondary,
                            &map,
                            &provinces,
                            &development,
                            &nations,
                            &mut interior,
                            &mut civilians,
                            &mut work,
                        );
                    }
                }
            }

            rebuild_map_tile_neighbor_buckets(
                nation,
                &map,
                &technology,
                &nations,
                &towns,
                &town_tiles,
                &mut treasuries,
                &mut interior,
                &mut civilians,
                &mut work,
            );
            auto_assign_prospecting(
                nation,
                &turn,
                &map,
                &mut rng,
                &market,
                &technology,
                &diplomacy,
                &nations,
                &statuses,
                &mut treasuries,
                &credits,
                &interior.as_readonly(),
                &mut civilians,
                &mut work,
            );
        },
    );
}

fn tile_owned_by(tile: TileId, nation: MajorNationId, map: &MapMgr) -> bool {
    map[tile].owner_nation == Some(TileOwnerTag::from_nation(nation.nation()))
}

fn create_sea_distance_map(
    nation: MajorNationId,
    owned_tiles: &[TileId],
    turn: &TurnState,
    map: &MapMgr,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &mut Query<&mut TownState>,
    patrols: &SeaPatrols,
) -> Vec<i8> {
    let access = technology.primary_civilian_distance_terrain(nation);
    let transport = apply_town_transport_links(
        nation,
        turn,
        map,
        diplomacy,
        nations,
        towns,
        town_tiles,
        town_states,
        homes,
        patrols,
    )
    .unwrap_or_else(|| vec![0; STRATEGIC_TILE_COUNT]);
    expand_distance_map(
        owned_tiles,
        access,
        |tile| transport[tile_index(tile)] != 0,
        map,
    )
}

fn build_frog_city_distance_map(
    nation: MajorNationId,
    owned_tiles: &[TileId],
    turn: &TurnState,
    map: &MapMgr,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    patrols: &SeaPatrols,
) -> Vec<i8> {
    let access = technology.secondary_civilian_distance_terrain(nation);
    expand_distance_map(
        owned_tiles,
        access,
        |tile| {
            map[tile].region.is_none()
                && access.allows(map[tile].terrain)
                && has_reachable_sea_outside_beginning_turn_mask(
                    tile, turn, map, diplomacy, patrols,
                )
        },
        map,
    )
}

fn seek_resources(
    nation: MajorNationId,
    owned_tiles: &[TileId],
    primary: &[i8],
    map: &MapMgr,
    technology: &TechnologyState,
    nations: &NationEntities,
    interior: &mut Query<&mut InteriorCivilianState>,
) {
    let mut unclaimed = ResourceTable::<i16>::default();
    let mut work_delta = ResourceTable::<i16>::default();
    {
        let interior = nations.write(nation, interior).into_inner();
        for resource in all_resources() {
            interior.civilian_order_demand_by_resource[resource] = 0;
            interior.exterior_need_by_resource[resource] = 0;
        }
    }

    for &tile in owned_tiles {
        if map[tile].region.is_some() {
            let developed_capability = max_resource_capability(tile, true, nation, map, technology);
            let developed_cost = i16::from(map[tile].development.extractive.get());
            let current_capability = max_resource_capability(tile, false, nation, map, technology);
            let current_cost = i16::from(map[tile].development.surface.get());
            for resource in map[tile].edge_resources.into_iter().flatten() {
                let gain = if resource.is_extractive() {
                    developed_capability - developed_cost
                } else {
                    current_capability - current_cost
                };
                work_delta[resource] = work_delta[resource].wrapping_add(gain << 2);
            }
        } else {
            let distance = primary[tile_index(tile)];
            let mut reachable = true;
            if distance == 0 || distance < 9 || !can_build_port_at_tile(tile, map) {
                reachable = false;
                for direction in HexDirection::ALL {
                    let neighbor = civilian_sea_scan_neighbor(tile, direction);
                    let neighbor_distance = primary[tile_index(neighbor)];
                    if (neighbor_distance > 0 && neighbor_distance < 9)
                        || can_build_port_at_tile(neighbor, map)
                    {
                        reachable = true;
                        break;
                    }
                }
            }
            if reachable {
                for resource in map[tile].edge_resources.into_iter().flatten() {
                    unclaimed[resource] = unclaimed[resource].wrapping_add(1);
                }
            }
        }
    }

    let interior = nations.write(nation, interior).into_inner();
    for resource in all_resources() {
        if is_map_resource(resource) && interior.resource_order_metrics[resource] != 0 {
            let demand = work_delta[resource];
            interior.civilian_order_demand_by_resource[resource] = demand;
            let need = interior.resource_order_metrics[resource];
            if need - demand > 2 {
                if unclaimed[resource] == 0 {
                    interior.exterior_need_by_resource[resource] =
                        interior.exterior_need_by_resource[resource].wrapping_add(need);
                } else {
                    interior.railhead_priority_by_resource[resource] = interior
                        .railhead_priority_by_resource[resource]
                        .wrapping_add(need - demand);
                }
            }
            interior.resource_order_metrics[resource] = 0;
        }
        if interior.exterior_need_by_resource[resource] == 0 {
            interior.historical_need_by_resource[resource] = 0;
        } else {
            interior.historical_need_by_resource[resource] =
                interior.historical_need_by_resource[resource].wrapping_add(1);
        }
    }
    interior.railhead_priority_by_resource[ResourceKind::Gold] = 2;
}

fn seek_lost_towns(
    nation: MajorNationId,
    primary: &[i8],
    secondary: &[i8],
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    town_states: &Query<&TownState>,
    interior: &mut Query<&mut InteriorCivilianState>,
) {
    let target = towns_of(nation, nations, towns, town_tiles)
        .into_iter()
        .find_map(|(tile, town)| {
            let town = town_states.get(town).expect("a town has its state");
            let primary_distance = primary[tile_index(tile)];
            let secondary_distance = secondary[tile_index(tile)];
            (!town.transport_linked
                && (primary_distance < 12 || (secondary_distance < 8 && secondary_distance > 2)))
                .then_some(tile)
        });
    nations.write(nation, interior).railhead_target = target;
}

fn start_railhead_project(
    nation: MajorNationId,
    resource: ResourceKind,
    owned_tiles: &[TileId],
    primary: &[i8],
    secondary: &[i8],
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    nations: &NationEntities,
    needs: &Query<&TransportNeeds>,
    interior: &mut Query<&mut InteriorCivilianState>,
    city_orders: &Query<&CityOrders>,
    workforces: &mut Query<&mut Workforce>,
    city_phases: &Query<&CityPhase>,
) {
    let mut candidates = Vec::new();
    for &tile in owned_tiles {
        if map[tile].region.is_some() {
            continue;
        }
        let primary_distance = primary[tile_index(tile)];
        let secondary_distance = secondary[tile_index(tile)];
        if !((primary_distance > 0 && primary_distance < 9)
            || can_build_port_at_tile(tile, map)
            || (secondary_distance > 2 && secondary_distance < 6))
        {
            continue;
        }
        if neighbor_has_depot(tile, map) {
            continue;
        }
        let (yields, _) = projected_town_yield(nation, tile, map, provinces, development);
        if yields[resource] != 0 {
            candidates.push(tile);
        }
    }
    let mut best_score = -1_i16;
    let mut best_tile = None;
    for tile in candidates {
        let score = evaluate_resources(
            nation,
            tile,
            map,
            provinces,
            development,
            nations,
            needs,
            &interior.as_readonly(),
            city_orders,
            workforces,
            city_phases,
        );
        if score > best_score {
            best_score = score;
            best_tile = Some(tile);
        }
    }
    if let Some(tile) = best_tile {
        nations.write(nation, interior).railhead_target = Some(tile);
    }
}

fn evaluate_resources(
    nation: MajorNationId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    nations: &NationEntities,
    needs: &Query<&TransportNeeds>,
    interior: &Query<&InteriorCivilianState>,
    city_orders: &Query<&CityOrders>,
    workforces: &mut Query<&mut Workforce>,
    city_phases: &Query<&CityPhase>,
) -> i16 {
    let (yields, has_adjacent_city) =
        projected_town_yield(nation, tile, map, provinces, development);

    let mut workforce = nations.city_mut(nation, workforces);
    let summary = workforce.refresh_unreserved_needs(
        nations.city(nation, city_orders),
        nations.city(nation, city_phases),
    );
    let interior = nations.read(nation, interior);
    let need_current = &nations.read(nation, needs).need_current_by_type;
    let mut score = 0_i16;
    for resource in [
        ResourceKind::Cotton,
        ResourceKind::Wool,
        ResourceKind::Timber,
        ResourceKind::Coal,
        ResourceKind::Iron,
        ResourceKind::Horses,
        ResourceKind::Oil,
    ] {
        score = score.wrapping_add(
            yields[resource].wrapping_mul(interior.railhead_priority_by_resource[resource]),
        );
    }
    let grain_shortage = summary[ResourceKind::Grain] - need_current[ResourceKind::Grain];
    if grain_shortage > 0 {
        score = score.wrapping_add(yields[ResourceKind::Grain].wrapping_mul(grain_shortage));
    }
    let fruit_shortage = summary[ResourceKind::Fruit] - need_current[ResourceKind::Fruit];
    if fruit_shortage > 0 {
        score = score.wrapping_add(yields[ResourceKind::Fruit].wrapping_mul(fruit_shortage));
    }
    let livestock_shortage = summary[ResourceKind::Livestock]
        - need_current[ResourceKind::Livestock]
        - need_current[ResourceKind::Fish];
    if livestock_shortage > 0 {
        score = score.wrapping_add(
            yields[ResourceKind::Fish]
                .wrapping_add(yields[ResourceKind::Livestock])
                .wrapping_mul(livestock_shortage),
        );
    }
    if has_adjacent_city {
        score = (i32::from(score) * 3 / 2) as i16;
    }
    score
}

fn projected_town_yield(
    nation: MajorNationId,
    tile: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
) -> (ResourceTable<i16>, bool) {
    let town_region = map[tile].region;
    let mut yields = ResourceTable::<i16>::default();
    let mut has_adjacent_city = false;
    let harvest = HexDirection::ALL
        .into_iter()
        .map(|direction| civilian_sea_scan_neighbor(tile, direction))
        .chain([tile]);
    for harvest_tile in harvest {
        if !tile_owned_by(harvest_tile, nation, map) {
            continue;
        }
        let record = &map[harvest_tile];
        if record.region != town_region && record.region.is_some() {
            continue;
        }
        for resource in record.edge_resources.into_iter().flatten() {
            let mut development = record.development;
            if resource.is_extractive() && development.extractive == DevelopmentLevel::ZERO {
                development.extractive = DevelopmentLevel::new(1);
            }
            yields[resource] = yields[resource].wrapping_add(development.developed_yield(resource));
        }
        if let Some(province) = record.province
            && map.provinces[province].city_tile == Some(harvest_tile)
        {
            has_adjacent_city = true;
            for resource in ResourceKind::CITY_PRODUCTION {
                yields[resource] = yields[resource]
                    .wrapping_add(provinces.read(province, development).by_resource[resource]);
            }
        }
    }
    (yields, has_adjacent_city)
}

fn continue_railhead_project(
    nation: MajorNationId,
    engineer: Entity,
    primary: &[i8],
    secondary: &[i8],
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    nations: &NationEntities,
    interior: &mut Query<&mut InteriorCivilianState>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) {
    let target = nations
        .read(nation, interior)
        .railhead_target
        .expect("railhead continuation requires a target");
    let primary_distance = primary[tile_index(target)];
    if (primary_distance == 0 || primary_distance > 9) && !can_build_port_at_tile(target, map) {
        if secondary[tile_index(target)] < 3 {
            nations.write(nation, interior).railhead_target = None;
            return;
        }
        let (source, _) = trace_descending(target, secondary);
        if front_civilian_of(nation.nation(), source, &civilians.as_readonly()).is_none() {
            move_civilian_to(engineer, source, civilians);
            *order_of(engineer, work) = CivilianWorkOrder::BuildPort { source, turns: 3 };
        }
        return;
    }

    if primary_distance != 1
        && (!can_build_port_at_tile(target, map)
            || (primary_distance != 0 && primary_distance <= 6))
    {
        let (source, previous) = trace_descending(target, primary);
        let flags = map[source].flags;
        if flags.contains(TileFlags::PORT) && !flags.contains(TileFlags::DEPOT) {
            move_civilian_to(engineer, source, civilians);
            *order_of(engineer, work) = CivilianWorkOrder::BuildDepot { source, turns: 3 };
        } else {
            move_civilian_to(engineer, previous, civilians);
            if let Some(segment) = RailSegment::between(MapTopology::Wrapping, source, previous) {
                *order_of(engineer, work) = CivilianWorkOrder::LayRail { segment, turns: 1 };
            }
        }
        return;
    }

    move_civilian_to(engineer, target, civilians);
    if primary_distance == 1 {
        *order_of(engineer, work) = CivilianWorkOrder::BuildDepot {
            source: target,
            turns: 3,
        };
    } else {
        *order_of(engineer, work) = CivilianWorkOrder::BuildPort {
            source: target,
            turns: 3,
        };
    }
    let (yields, _) = projected_town_yield(nation, target, map, provinces, development);
    let interior = nations.write(nation, interior).into_inner();
    for resource in all_resources() {
        if is_map_resource(resource) && yields[resource] != 0 {
            interior.railhead_priority_by_resource[resource] = 0;
        }
    }
    interior.railhead_target = None;
}

fn dispatch_builders(
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    scores: &Query<&CityScore>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    treasuries: &Query<&Treasury>,
    homes: &Query<&HomeTile>,
    eligible: &Query<&DiplomacyEligible>,
    units: &FightingUnits,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
    landings: &Landings,
) {
    let engineer = idle_civilians(nation, &civilians.as_readonly(), &work.as_readonly())
        .into_iter()
        .find(|&(_, kind)| kind == CivilianUnitKind::Engineer);
    let Some((engineer, _)) = engineer else {
        return;
    };
    let Some(province) = best_fort_province(
        nation, map, provinces, owners, forts, scores, technology, diplomacy, nations, holdings,
        homes, eligible, units, landings,
    ) else {
        return;
    };
    let Some(city_tile) = map.provinces[province].city_tile else {
        return;
    };
    let occupant = front_civilian(city_tile, &civilians.as_readonly());
    if occupant.is_some_and(|id| id != engineer) {
        return;
    }
    let fort_level = provinces.read(province, forts).0;
    let cost = fort_cost(fort_level);
    if cost > nations.read(nation, treasuries).0 {
        return;
    }
    move_civilian_to(engineer, city_tile, civilians);
    *order_of(engineer, work) = CivilianWorkOrder::BuildFort {
        source: city_tile,
        turns: 4,
    };
}

fn best_fort_province(
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    forts: &Query<&Fortification>,
    scores: &Query<&CityScore>,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    holdings: &Query<&Holdings>,
    homes: &Query<&HomeTile>,
    eligible: &Query<&DiplomacyEligible>,
    units: &FightingUnits,
    landings: &Landings,
) -> Option<ProvinceId> {
    if nations.read(nation, eligible).0 {
        return None;
    }
    let average = 1.0_f32;
    let expansion = 0.0_f32;
    let at_war = nation_has_war(nation.nation(), diplomacy);
    let cap = technology.fort_level_cap(nation);
    let mut best_region = None;
    let mut best_score = -1.0_f32;
    for &province in &nations.read(nation, holdings).0 {
        let record = &map.provinces[province];
        if provinces.read(province, forts).0 >= cap {
            continue;
        }
        let mut development_pressure = average;
        if province_is_compatible(province, nation, map, provinces, owners, nations, homes) {
            development_pressure = expansion + average;
            if at_war {
                development_pressure += cross_nation_support_score(
                    province, map, provinces, owners, forts, diplomacy, units, landings,
                ) * 0.8;
            }
        }
        let mut city_score = provinces.read(province, scores).0 as f32;
        if !record.adjacency.is_empty() {
            let same_owner = record
                .adjacency
                .iter()
                .filter(|&&adjacent| provinces.read(adjacent, owners).0 == Some(nation.nation()))
                .count();
            city_score *= (same_owner as f32) / (record.adjacency.len() as f32) - -1.0;
        }
        let score = city_score / 5000.0 * development_pressure;
        if score > best_score || best_region.is_none() {
            best_score = score;
            best_region = Some(province);
        }
    }
    best_region
}

fn province_is_compatible(
    province: ProvinceId,
    nation: MajorNationId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    nations: &NationEntities,
    homes: &Query<&HomeTile>,
) -> bool {
    if let Some(home) = nations.read(nation, homes).0
        && map[home].province == Some(province)
    {
        return true;
    }
    let owner = provinces.read(province, owners).0;
    map.provinces[province].adjacency.iter().any(|&adjacent| {
        let neighbor_owner = provinces.read(adjacent, owners).0;
        neighbor_owner.is_some_and(|candidate| {
            MajorNationId::from_nation(candidate).is_some() && neighbor_owner != owner
        })
    })
}

#[allow(clippy::too_many_lines)]
fn rebuild_map_tile_neighbor_buckets(
    nation: MajorNationId,
    map: &MapMgr,
    technology: &TechnologyState,
    nations: &NationEntities,
    towns: &Query<&Towns>,
    town_tiles: &Query<&TownTile>,
    treasuries: &mut Query<&mut Treasury>,
    interior: &mut Query<&mut InteriorCivilianState>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) {
    request_missing_civilian_order_types(
        nation,
        technology,
        nations,
        interior,
        &civilians.as_readonly(),
        &work.as_readonly(),
    );

    let mut candidates = Vec::new();
    for (town_tile, _) in towns_of(nation, nations, towns, town_tiles) {
        candidates.push(town_tile);
        let region = map[town_tile].region;
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(town_tile, direction);
            if map[neighbor].region == region && tile_owned_by(neighbor, nation, map) {
                candidates.push(neighbor);
            }
        }
    }
    if let Some(railhead) = nations.read(nation, interior).railhead_target {
        candidates.push(railhead);
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(railhead, direction);
            if tile_owned_by(neighbor, nation, map) {
                candidates.push(neighbor);
            }
        }
    }
    for index in 0..STRATEGIC_TILE_COUNT {
        let tile = TileId::new(index as u16);
        if map[tile].secondary_owner_nation == Some(nation) {
            candidates.push(tile);
        }
    }

    let idle = idle_civilians(nation, &civilians.as_readonly(), &work.as_readonly());
    for (unit, kind) in idle {
        if kind == CivilianUnitKind::Engineer {
            continue;
        }
        let extractive = matches!(kind, CivilianUnitKind::Miner | CivilianUnitKind::Driller);
        for &tile in &candidates {
            if has_kind_with_develop(tile, kind, &civilians.as_readonly(), &work.as_readonly()) {
                continue;
            }
            if !civilian_gate_qualifies(map[tile].gate) {
                continue;
            }
            let mut assigned = false;
            for resource in map[tile].edge_resources.into_iter().flatten() {
                if development_specialist(resource) != Some(kind) {
                    continue;
                }
                if !civilian_resource_always_qualifies(resource)
                    && !tile_owned_by(tile, nation, map)
                {
                    continue;
                }
                let available = max_resource_capability(tile, extractive, nation, map, technology);
                let current = if extractive {
                    i16::from(map[tile].development.extractive.get())
                } else {
                    i16::from(map[tile].development.surface.get())
                };
                if available > current {
                    move_civilian_to(unit, tile, civilians);
                    *order_of(unit, work) = CivilianWorkOrder::DevelopResource {
                        source: tile,
                        turns: 3,
                    };
                    let cost = if current == 0 {
                        0
                    } else {
                        WORK_ORDER_COST_BY_CLASS
                            .get(usize::try_from(current - 1).unwrap_or(usize::MAX))
                            .copied()
                            .unwrap_or(0)
                    };
                    nations.write(nation, treasuries).0 -= cost;
                    assigned = true;
                    break;
                }
            }
            if assigned {
                break;
            }
        }
    }
}

fn request_missing_civilian_order_types(
    nation: MajorNationId,
    technology: &TechnologyState,
    nations: &NationEntities,
    interior: &mut Query<&mut InteriorCivilianState>,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) {
    let mut has_kind = CivilianUnitTable::default();
    for (unit, _, owner, ..) in civilians {
        if owner.0 == nation.nation()
            && let Ok((&kind, _)) = work.get(unit)
        {
            has_kind[kind] = true;
        }
    }
    has_kind[CivilianUnitKind::Prospector] = true;
    has_kind[CivilianUnitKind::Developer] = true;
    for kind in (0..CivilianUnitKind::LENGTH)
        .rev()
        .map(CivilianUnitKind::from_usize)
    {
        if !technology.university_by_nation[nation].available[kind] || has_kind[kind] {
            continue;
        }
        let needed = all_resources().any(|resource| {
            development_specialist(resource) == Some(kind)
                && nations
                    .read(nation, interior)
                    .civilian_order_demand_by_resource[resource]
                    != 0
        });
        if needed {
            nations.write(nation, interior).pending_recruitment = Some(kind);
        }
    }
}

#[allow(clippy::too_many_lines)]
#[allow(clippy::float_cmp)]
fn auto_assign_prospecting(
    nation: MajorNationId,
    turn: &TurnState,
    map: &MapMgr,
    rng: &mut RngState,
    market: &TradeMarketState,
    technology: &TechnologyState,
    diplomacy: &DiplomacyState,
    nations: &NationEntities,
    statuses: &Query<&CountryStatus>,
    treasuries: &mut Query<&mut Treasury>,
    credits: &Query<&Credit>,
    interior: &Query<&InteriorCivilianState>,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) {
    if turn.economic_turn < 4 {
        return;
    }

    let mut relation_scale = [0.0_f32; NATION_COUNT];
    for minor_nation in MinorNationId::all().map(MinorNationId::nation) {
        if nation_has_war(minor_nation, diplomacy) {
            continue;
        }
        let mut strongest = 0.1_f32;
        for major in MajorNationId::all() {
            if major == nation {
                continue;
            }
            let standing = f32::from(diplomacy.standings[major.nation()][minor_nation]);
            if standing > strongest {
                strongest = standing;
            }
        }
        relation_scale[usize::from(minor_nation.get())] =
            f32::from(diplomacy.standings[nation.nation()][minor_nation]) / strongest;
    }

    let idle = idle_civilians(nation, &civilians.as_readonly(), &work.as_readonly());
    let count = |wanted| idle.iter().filter(|&&(_, kind)| kind == wanted).count();
    let prospector_count = count(CivilianUnitKind::Prospector);
    let mut developer_count = count(CivilianUnitKind::Developer);

    let mut prospecting_tiles = vec![-1_i16; prospector_count];
    let mut prospecting_scores = vec![0.0_f32; prospector_count];
    let mut affordable = nations
        .read(nation, credits)
        .available_diplomacy_budget(nations.read(nation, treasuries).0)
        / 2_000;
    if affordable < 0 {
        affordable = 0;
    }
    if affordable < developer_count as i32 {
        developer_count = affordable as usize;
    }
    let mut developer_tiles = vec![-1_i16; developer_count];
    let mut developer_scores = vec![0.0_f32; developer_count];

    let oil = technology.researched(nation, Technology::OilDrilling);
    let mut resource_weights = ResourceTable::<i32>::default();
    {
        let exterior = &nations.read(nation, interior).exterior_need_by_resource;
        resource_weights[ResourceKind::Cotton] = i32::from(exterior[ResourceKind::Cotton]) + 1;
        resource_weights[ResourceKind::Wool] = i32::from(exterior[ResourceKind::Wool]) + 1;
        resource_weights[ResourceKind::Timber] = i32::from(exterior[ResourceKind::Timber]);
        resource_weights[ResourceKind::Coal] = i32::from(exterior[ResourceKind::Coal]) + 5;
        resource_weights[ResourceKind::Iron] = i32::from(exterior[ResourceKind::Iron]) + 5;
        if oil {
            resource_weights[ResourceKind::Oil] = i32::from(exterior[ResourceKind::Oil]) + 10;
        }
    }

    for index in 0..STRATEGIC_TILE_COUNT {
        let tile = TileId::new(index as u16);
        let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
            continue;
        };
        let Some(minor_id) =
            (owner.get() >= MinorNationId::FIRST).then(|| MinorNationId::new(owner.get()))
        else {
            continue;
        };
        if !nations.contains(minor_id) {
            continue;
        }
        if !matches!(
            *nations.read(minor_id, statuses),
            CountryStatus::Independent
        ) && !(*nations.read(minor_id, statuses)).is_colony_of(nation.nation())
        {
            continue;
        }
        if !civilian_gate_qualifies(map[tile].gate)
            || diplomacy.mission_levels[nation.nation()][owner] != DiplomaticMissionLevel::Embassy
            || map[tile].secondary_owner_nation.is_some()
        {
            continue;
        }

        if prospectable_terrain(map[tile].terrain, oil) {
            let has_active_prospecting =
                civilians_on_tile(tile, &civilians.as_readonly()).any(|(unit, ..)| {
                    matches!(
                        work.get(unit),
                        Ok((_, CivilianWorkOrder::PurchaseLand { turns: 8, .. }))
                    )
                });
            let visible = map[tile].development.resource_visible_to_majors[nation];
            if !has_active_prospecting
                && !visible
                && prospector_count != 0
                && relation_scale[usize::from(owner.get())] != 0.0
            {
                insert_scored_candidate(
                    relation_scale[usize::from(owner.get())],
                    tile.get() as i16,
                    &mut prospecting_scores,
                    &mut prospecting_tiles,
                    rng,
                );
            }
        }

        if developer_count != 0 {
            let mut score = 0.0_f32;
            for resource in map[tile].edge_resources.into_iter().flatten() {
                score += resource_weights[resource] as f32;
            }
            score *= relation_scale[usize::from(owner.get())];
            if score != 0.0 {
                insert_scored_candidate(
                    score,
                    tile.get() as i16,
                    &mut developer_scores,
                    &mut developer_tiles,
                    rng,
                );
            }
        }
    }

    let mut prospecting_index = 0;
    let mut developer_index = 0;
    for (unit, kind) in idle {
        match kind {
            CivilianUnitKind::Prospector
                if prospecting_index < prospector_count
                    && prospecting_scores[prospecting_index] != 0.0 =>
            {
                let tile = TileId::new(prospecting_tiles[prospecting_index] as u16);
                prospecting_index += 1;
                let source = tile_of(unit, &civilians.as_readonly())
                    .expect("assigned prospector is on the strategic map");
                *order_of(unit, work) = CivilianWorkOrder::Prospect { source, turns: 1 };
                move_civilian_to(unit, tile, civilians);
            }
            CivilianUnitKind::Developer
                if developer_index < developer_count
                    && developer_scores[developer_index] != 0.0 =>
            {
                let tile = TileId::new(developer_tiles[developer_index] as u16);
                developer_index += 1;
                let source = tile_of(unit, &civilians.as_readonly())
                    .expect("assigned developer is on the strategic map");
                *order_of(unit, work) = CivilianWorkOrder::PurchaseLand { source, turns: 1 };
                move_civilian_to(unit, tile, civilians);
                let cost = developer_tile_purchase_cost(tile, map, market);
                nations.write(nation, treasuries).0 -= cost;
            }
            _ => {}
        }
    }
}

fn max_resource_capability(
    tile: TileId,
    extractive: bool,
    nation: MajorNationId,
    map: &MapMgr,
    technology: &TechnologyState,
) -> i16 {
    let mut max_value = 0_i16;
    for resource in map[tile].edge_resources.into_iter().flatten() {
        if resource.is_extractive() != extractive {
            continue;
        }
        let value = i16::from(
            technology.university_by_nation[nation].requirement_levels[resource].retail(),
        );
        if value > max_value {
            max_value = value;
        }
    }
    max_value
}

fn neighbor_has_depot(tile: TileId, map: &MapMgr) -> bool {
    map.geometry()
        .neighbors(tile)
        .into_iter()
        .flatten()
        .any(|neighbor| map[neighbor].flags.contains(TileFlags::DEPOT))
}

/// The civilians that a nation can give work, in cycle order.
fn idle_civilians(
    nation: MajorNationId,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> Vec<(Entity, CivilianUnitKind)> {
    civilians_of(nation.nation(), civilians)
        .into_iter()
        .filter_map(|unit| {
            let (&kind, order) = work.get(unit).ok()?;
            (*order == CivilianWorkOrder::Idle).then_some((unit, kind))
        })
        .collect()
}

fn has_kind_with_develop(
    tile: TileId,
    kind: CivilianUnitKind,
    civilians: &StandingCivilians,
    work: &CurrentWork,
) -> bool {
    civilians_on_tile(tile, civilians).any(|(unit, ..)| {
        work.get(unit).is_ok_and(|(&other, order)| {
            other == kind && matches!(order, CivilianWorkOrder::DevelopResource { .. })
        })
    })
}

fn nation_has_war(nation: NationId, diplomacy: &DiplomacyState) -> bool {
    NationId::all()
        .any(|other| diplomacy.relationships[nation][other] == DiplomaticRelationship::War)
}

fn expand_distance_map(
    owned_tiles: &[TileId],
    access: CivilianTerrainAccess,
    mut seed: impl FnMut(TileId) -> bool,
    map: &MapMgr,
) -> Vec<i8> {
    let mut distance = vec![0_i8; STRATEGIC_TILE_COUNT];
    let mut remaining = owned_tiles.len() as i32;
    for &tile in owned_tiles {
        if seed(tile) {
            distance[tile_index(tile)] = 1;
            remaining -= 1;
        }
    }
    while remaining != 0 {
        let previous = remaining as i16;
        for &tile in owned_tiles {
            if distance[tile_index(tile)] != 0 || !access.allows(map[tile].terrain) {
                continue;
            }
            let mut best = 0_i8;
            for neighbor in map.geometry().neighbors(tile).into_iter().flatten() {
                let neighbor_distance = distance[tile_index(neighbor)];
                if neighbor_distance != 0 && (best == 0 || neighbor_distance < best) {
                    best = neighbor_distance;
                }
            }
            if best != 0 {
                distance[tile_index(tile)] = best.wrapping_add(1);
                remaining -= 1;
            }
        }
        if previous == remaining as i16 {
            remaining = 0;
        }
    }
    distance
}

fn trace_descending(start: TileId, scores: &[i8]) -> (TileId, TileId) {
    let mut current = start;
    let mut previous = start;
    let mut score = scores[tile_index(current)];
    while score != 1 {
        let desired = score.wrapping_sub(1);
        let mut chosen = HexDirection::NorthWest;
        for direction in HexDirection::ALL {
            chosen = direction;
            score = scores[tile_index(civilian_sea_scan_neighbor(current, direction))];
            if score == desired {
                break;
            }
        }
        previous = current;
        current = civilian_sea_scan_neighbor(current, chosen);
    }
    (current, previous)
}

fn insert_scored_candidate(
    score: f32,
    tile: i16,
    scores: &mut [f32],
    tiles: &mut [i16],
    rng: &mut RngState,
) {
    let mut insertion = None;
    for (index, &current) in scores.iter().enumerate() {
        if score > current || (score == current && rng.next_crt_rand() & 1 != 0) {
            insertion = Some(index);
            break;
        }
    }
    let Some(insertion) = insertion else {
        return;
    };
    for shift in (insertion + 1..scores.len()).rev() {
        scores[shift] = scores[shift - 1];
        tiles[shift] = tiles[shift - 1];
    }
    scores[insertion] = score;
    tiles[insertion] = tile;
}

fn tile_index(tile: TileId) -> usize {
    usize::from(tile.get())
}

fn is_map_resource(resource: ResourceKind) -> bool {
    !ResourceKind::CITY_PRODUCTION.contains(&resource)
}

fn prospectable_terrain(terrain: TerrainKind, oil: bool) -> bool {
    match terrain {
        TerrainKind::Hills | TerrainKind::Mountain => true,
        TerrainKind::Swamp | TerrainKind::Desert => oil,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::recruitment::insert_idle_civilian;
    use crate::test_support::{civilian_records, game_state};

    #[test]
    fn minister_requests_miners_and_drillers_but_no_fishermen() {
        let nation = MajorNationId::new(0);
        for (resource, kind, requested) in [
            (ResourceKind::Coal, CivilianUnitKind::Miner, true),
            (ResourceKind::Iron, CivilianUnitKind::Miner, true),
            (ResourceKind::Gems, CivilianUnitKind::Miner, true),
            (ResourceKind::Gold, CivilianUnitKind::Miner, true),
            (ResourceKind::Oil, CivilianUnitKind::Driller, true),
            (ResourceKind::Fish, CivilianUnitKind::Fisherman, false),
        ] {
            let mut state = game_state();
            state.technology.university_by_nation[nation].available[kind] = true;
            let minister = &mut state.nations.major_mut(nation).economy.interior_civilian;
            minister.civilian_order_demand_by_resource[resource] = 4;
            let world = &mut state.start();
            world.access(
                |technology: Res<TechnologyState>,
                 nations: Res<NationEntities>,
                 mut interior: Query<&mut InteriorCivilianState>,
                 civilians: StandingCivilians,
                 work: CurrentWork| {
                    request_missing_civilian_order_types(
                        nation,
                        &technology,
                        &nations,
                        &mut interior,
                        &civilians,
                        &work,
                    );
                },
            );
            let minister = world.nation::<InteriorCivilianState>(nation);
            assert_eq!(minister.pending_recruitment, requested.then_some(kind));
        }
    }

    #[test]
    fn two_minerals_on_one_tile_cost_one_miner_order() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let tile = TileId::new(1);
        state.map[tile].gate = 8;
        state.map[tile].edge_resources = [Some(ResourceKind::Coal), Some(ResourceKind::Gold)];
        state.map[tile].development.extractive = DevelopmentLevel::new(1);
        for resource in [ResourceKind::Coal, ResourceKind::Gold] {
            state.technology.university_by_nation[nation].requirement_levels[resource] =
                UniversityRequirementLevel::Two;
        }
        let world = &mut state.start();
        insert_idle_civilian(
            nation.nation(),
            CivilianUnitKind::Miner,
            CivilianLocation::OnMap(TileId::new(2)),
            world,
        );
        let treasury = world.nation::<Treasury>(nation).0;
        world.access(
            |map: Res<MapMgr>,
             technology: Res<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             mut interior: Query<&mut InteriorCivilianState>,
             towns: Query<&Towns>,
             town_tiles: Query<&TownTile>,
             mut civilians: CivilianPlaces,
             mut work: CivilianWork| {
                rebuild_map_tile_neighbor_buckets(
                    nation,
                    &map,
                    &technology,
                    &nations,
                    &towns,
                    &town_tiles,
                    &mut treasuries,
                    &mut interior,
                    &mut civilians,
                    &mut work,
                );
            },
        );
        let units = civilian_records(world);
        let unit = units.values().next().unwrap();
        assert_eq!(unit.location.tile(), Some(tile));
        assert_eq!(
            unit.order,
            CivilianWorkOrder::DevelopResource {
                source: tile,
                turns: 3
            }
        );
        assert_eq!(world.nation::<Treasury>(nation).0, treasury - 100);
    }

    #[test]
    fn railhead_values_fish_toward_livestock_needs_and_rewards_city_access() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        let tile = TileId::new(300);
        let province = ProvinceId::new(4);
        let major = state.nations.major_mut(nation);
        major.economy.needs.need_current_by_type[ResourceKind::Livestock] =
            major.city.population.unreserved_need(
                ResourceKind::Livestock,
                &major.city.orders,
                &major.city.phase,
            ) - 2;
        state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(nation.nation()));
        state.map[tile].edge_resources = [Some(ResourceKind::Gems), None];
        let world = &mut state.start();
        assert_eq!(
            world.access(
                |provinces: Res<ProvinceEntities>,
                 development: Query<&Development>,
                 map: Res<MapMgr>,
                 nations: Res<NationEntities>,
                 needs: Query<&TransportNeeds>,
                 interior: Query<&InteriorCivilianState>,
                 city_orders: Query<&CityOrders>,
                 mut workforces: Query<&mut Workforce>,
                 city_phases: Query<&CityPhase>| evaluate_resources(
                    nation,
                    tile,
                    &map,
                    &provinces,
                    &development,
                    &nations,
                    &needs,
                    &interior,
                    &city_orders,
                    &mut workforces,
                    &city_phases
                )
            ),
            0
        );
        world.resource_mut::<MapMgr>()[tile].edge_resources = [Some(ResourceKind::Fish), None];
        assert_eq!(
            world.access(
                |provinces: Res<ProvinceEntities>,
                 development: Query<&Development>,
                 map: Res<MapMgr>,
                 nations: Res<NationEntities>,
                 needs: Query<&TransportNeeds>,
                 interior: Query<&InteriorCivilianState>,
                 city_orders: Query<&CityOrders>,
                 mut workforces: Query<&mut Workforce>,
                 city_phases: Query<&CityPhase>| evaluate_resources(
                    nation,
                    tile,
                    &map,
                    &provinces,
                    &development,
                    &nations,
                    &needs,
                    &interior,
                    &city_orders,
                    &mut workforces,
                    &city_phases
                )
            ),
            2
        );

        world.resource_mut::<MapMgr>()[tile].province = Some(province);
        world.resource_mut::<MapMgr>().provinces[province] = ProvinceLand {
            former_owner: Some(nation.nation()),
            region_class: Some(0),
            city_tile: Some(tile),
            ..ProvinceLand::default()
        };
        let entity = world.resource::<ProvinceEntities>()[province];
        world
            .entity_mut(entity)
            .insert(ProvinceOwner(Some(nation.nation())));
        world.get_mut::<Development>(entity).unwrap().last_turn_tick = 0;
        assert_eq!(
            world.access(
                |provinces: Res<ProvinceEntities>,
                 development: Query<&Development>,
                 map: Res<MapMgr>,
                 nations: Res<NationEntities>,
                 needs: Query<&TransportNeeds>,
                 interior: Query<&InteriorCivilianState>,
                 city_orders: Query<&CityOrders>,
                 mut workforces: Query<&mut Workforce>,
                 city_phases: Query<&CityPhase>| evaluate_resources(
                    nation,
                    tile,
                    &map,
                    &provinces,
                    &development,
                    &nations,
                    &needs,
                    &interior,
                    &city_orders,
                    &mut workforces,
                    &city_phases
                )
            ),
            3
        );
    }

    #[test]
    fn railhead_selection_skips_city_goods_and_preserves_resource_order_on_ties() {
        let mut interior = InteriorCivilianState::default();
        interior.railhead_priority_by_resource[ResourceKind::Steel] = 10;
        assert_eq!(interior.next_railhead_resource(), None);
        interior.railhead_priority_by_resource[ResourceKind::Gold] = -1;
        assert_eq!(interior.next_railhead_resource(), Some(ResourceKind::Gold));
        interior.railhead_priority_by_resource[ResourceKind::Fish] = 2;
        interior.railhead_priority_by_resource[ResourceKind::Horses] = 2;
        assert_eq!(
            interior.next_railhead_resource(),
            Some(ResourceKind::Horses)
        );
        interior.railhead_target = Some(TileId::new(1));
        assert_eq!(interior.next_railhead_resource(), None);
    }
}
