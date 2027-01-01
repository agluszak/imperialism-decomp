//! AI civilian assignment (`TCityInteriorMinister::ProcessUnitOrders`).

use crate::civilian_phase::{
    apply_town_transport_links, can_build_port_at_tile,
    has_reachable_sea_outside_beginning_turn_mask,
};
use crate::civilian_work::{
    CivilianRosters, civilian_gate_qualifies, civilian_resource_always_qualifies,
    developer_tile_purchase_cost, development_specialist, fort_cost, order_of,
};
use crate::civilians::{move_civilian_to, tile_of};
use crate::map_geometry::civilian_sea_scan_neighbor;
use crate::military::cross_nation_support_score;
use crate::*;
use bevy_ecs::prelude::*;
use bevy_ecs::schedule::ScheduleConfigs;
use bevy_ecs::system::ScheduleSystem;
use enum_map::Enum;
use imperialism_model::*;
use std::collections::HashSet;

const WORK_ORDER_COST_BY_CLASS: [i32; 3] = [100, 1_000, 5_000];

/// Each assignment sees the workers and funds left by the preceding one.
pub(crate) fn plan_civilian_orders(nation: MajorNationId) -> ScheduleConfigs<ScheduleSystem> {
    let slot = move || nation;
    (
        slot.pipe(railhead_routes)
            .pipe(plan_railheads)
            .pipe(dispatch_fort_builder),
        slot.pipe(assign_development),
        slot.pipe(auto_assign_prospecting),
    )
        .chain()
}

struct RailheadRoutes {
    nation: MajorNationId,
    owned_tiles: Vec<TileId>,
    primary: [i8; STRATEGIC_TILE_COUNT],
    secondary: [i8; STRATEGIC_TILE_COUNT],
    lost_town: Option<TileId>,
}

fn tile_owned_by(tile: TileId, nation: MajorNationId, map: &MapMgr) -> bool {
    map[tile].owner_nation == Some(TileOwnerTag::from_nation(nation.nation()))
}

fn railhead_routes(
    In(nation): In<MajorNationId>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    towns: Query<&Towns>,
    town_tiles: Query<&TownTile>,
    mut town_states: Query<&mut TownState>,
    patrols: SeaPatrols,
) -> RailheadRoutes {
    let owned_tiles: Vec<_> = TileId::all()
        .filter(|&tile| tile_owned_by(tile, nation, &map))
        .collect();
    let transport = apply_town_transport_links(
        nation,
        &turn,
        &map,
        &diplomacy,
        &nations,
        &towns,
        &town_tiles,
        &mut town_states,
        &homes,
        &patrols,
    );
    let primary = expand_distance_map(
        &owned_tiles,
        technology.primary_civilian_distance_terrain(nation),
        |tile| {
            transport
                .as_ref()
                .is_some_and(|routes| routes[tile_index(tile)] != 0)
        },
        &map,
    );
    let access = technology.secondary_civilian_distance_terrain(nation);
    let secondary = expand_distance_map(
        &owned_tiles,
        access,
        |tile| {
            map[tile].region.is_none()
                && access.allows(map[tile].terrain)
                && has_reachable_sea_outside_beginning_turn_mask(
                    tile, &turn, &map, &diplomacy, &patrols,
                )
        },
        &map,
    );
    let lost_town = nations
        .get(nation, &towns)
        .into_iter()
        .flat_map(|towns| towns.iter())
        .find_map(|town| {
            let tile = town_tiles.get(town).expect("a town stands on a tile").0;
            let linked = town_states
                .get(town)
                .expect("a town has its state")
                .transport_linked;
            let index = tile_index(tile);
            (!linked && (primary[index] < 12 || (3..8).contains(&secondary[index]))).then_some(tile)
        });
    RailheadRoutes {
        nation,
        owned_tiles,
        primary,
        secondary,
        lost_town,
    }
}

/// A fort may use an idle engineer only if there was no railhead project to pursue.
fn plan_railheads(
    In(routes): In<RailheadRoutes>,
    map: Res<MapMgr>,
    technology: Res<TechnologyState>,
    provinces: Res<ProvinceEntities>,
    development: Query<&Development>,
    nations: Res<NationEntities>,
    mut powers: Query<(
        &mut InteriorCivilianState,
        &TransportNeeds,
        &CityOrders,
        &CityPhase,
        &mut Workforce,
    )>,
    rosters: Res<CivilianRosters>,
    mut civilians: CivilianPlaces,
    mut work: CivilianWork,
) -> Option<(MajorNationId, Entity)> {
    let nation = routes.nation;
    let (mut minister, needs, orders, phase, mut workforce) =
        powers.get_mut(nations.nation(nation).unwrap()).unwrap();
    seek_resources(
        nation,
        &routes.owned_tiles,
        &routes.primary,
        &map,
        &technology,
        &mut minister,
    );
    if minister.railhead_target.is_none() {
        minister.railhead_target = routes.lost_town;
    }
    while let Some(resource) = minister.next_railhead_resource() {
        let mut best = -1;
        for &tile in &routes.owned_tiles {
            let index = tile_index(tile);
            if map[tile].region.is_some()
                || !((1..9).contains(&routes.primary[index])
                    || can_build_port_at_tile(tile, &map)
                    || (3..6).contains(&routes.secondary[index]))
                || neighbor_has_depot(tile, &map)
            {
                continue;
            }
            let (yields, adjacent) =
                projected_town_yield(nation, tile, &map, &provinces, &development);
            if yields[resource] == 0 {
                continue;
            }
            let score = evaluate_resources(
                &yields,
                adjacent,
                &minister,
                workforce.refresh_unreserved_needs(orders, phase),
                needs,
            );
            if score > best {
                best = score;
                minister.railhead_target = Some(tile);
            }
        }
        if minister.railhead_target.is_none() {
            minister.railhead_priority_by_resource[resource] = 0;
        }
    }

    let mut has_engineer = false;
    let engineer = rosters.units(nation).find_map(|(unit, kind)| {
        if kind != CivilianUnitKind::Engineer {
            return None;
        }
        has_engineer = true;
        idle(unit, &work).then_some(unit)
    });
    let Some(target) = minister.railhead_target else {
        return engineer.map(|unit| (nation, unit));
    };
    if !tile_owned_by(target, nation, &map) {
        minister.railhead_target = None;
    } else if !has_engineer {
        minister.pending_recruitment = Some(CivilianUnitKind::Engineer);
    } else if let Some(engineer) = engineer {
        continue_railhead_project(
            &routes,
            engineer,
            target,
            &map,
            &provinces,
            &development,
            &mut minister,
            &mut civilians,
            &mut work,
        );
    }
    None
}

fn seek_resources(
    nation: MajorNationId,
    owned_tiles: &[TileId],
    primary: &[i8],
    map: &MapMgr,
    technology: &TechnologyState,
    interior: &mut InteriorCivilianState,
) {
    let mut unclaimed = ResourceTable::<i16>::default();
    let mut work_delta = ResourceTable::<i16>::default();
    interior.civilian_order_demand_by_resource = ResourceTable::default();
    interior.exterior_need_by_resource = ResourceTable::default();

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

fn evaluate_resources(
    yields: &ResourceTable<i16>,
    has_adjacent_city: bool,
    interior: &InteriorCivilianState,
    summary: &ResourceTable<i16>,
    needs: &TransportNeeds,
) -> i16 {
    let need_current = &needs.need_current_by_type;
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
    routes: &RailheadRoutes,
    engineer: Entity,
    target: TileId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    development: &Query<&Development>,
    interior: &mut InteriorCivilianState,
    civilians: &mut CivilianPlaces,
    work: &mut CivilianWork,
) {
    let nation = routes.nation;
    let (primary, secondary) = (&routes.primary, &routes.secondary);
    let primary_distance = primary[tile_index(target)];
    if (primary_distance == 0 || primary_distance > 9) && !can_build_port_at_tile(target, map) {
        if secondary[tile_index(target)] < 3 {
            interior.railhead_target = None;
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
    for resource in all_resources() {
        if is_map_resource(resource) && yields[resource] != 0 {
            interior.railhead_priority_by_resource[resource] = 0;
        }
    }
    interior.railhead_target = None;
}

fn dispatch_fort_builder(
    In(builder): In<Option<(MajorNationId, Entity)>>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    forts: Query<&Fortification>,
    scores: Query<&CityScore>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    powers: Query<(&Holdings, &Treasury, &HomeTile, &DiplomacyEligible)>,
    units: FightingUnits,
    mut civilians: CivilianPlaces,
    mut work: CivilianWork,
    landings: Landings,
) {
    let Some((nation, engineer)) = builder else {
        return;
    };
    let (holdings, treasury, home, eligible) = nations.read(nation, &powers);
    if eligible.0 {
        return;
    }
    let at_war = nation_has_war(nation.nation(), &diplomacy);
    let cap = technology.fort_level_cap(nation);
    let mut best_region = None;
    let mut best_score = -1.0_f32;
    for &province in &holdings.0 {
        let record = &map.provinces[province];
        if provinces.read(province, &forts).0 >= cap {
            continue;
        }
        let mut development_pressure = 1.0;
        if at_war && province_is_compatible(province, &map, &provinces, &owners, home.0) {
            development_pressure += cross_nation_support_score(
                province, &map, &provinces, &owners, &forts, &diplomacy, &units, &landings,
            ) * 0.8;
        }
        let mut city_score = provinces.read(province, &scores).0 as f32;
        if !record.adjacency.is_empty() {
            let same_owner = record
                .adjacency
                .iter()
                .filter(|&&adjacent| provinces.read(adjacent, &owners).0 == Some(nation.nation()))
                .count();
            city_score *= (same_owner as f32) / (record.adjacency.len() as f32) - -1.0;
        }
        let score = city_score / 5000.0 * development_pressure;
        if score > best_score || best_region.is_none() {
            best_score = score;
            best_region = Some(province);
        }
    }
    let Some(province) = best_region else { return };
    let Some(tile) = map.provinces[province].city_tile else {
        return;
    };
    if front_civilian(tile, &civilians.as_readonly()).is_some_and(|id| id != engineer)
        || fort_cost(provinces.read(province, &forts).0) > treasury.0
    {
        return;
    }
    move_civilian_to(engineer, tile, &mut civilians);
    *order_of(engineer, &mut work) = CivilianWorkOrder::BuildFort {
        source: tile,
        turns: 4,
    };
}

fn province_is_compatible(
    province: ProvinceId,
    map: &MapMgr,
    provinces: &ProvinceEntities,
    owners: &ProvinceOwners,
    home: Option<TileId>,
) -> bool {
    if let Some(home) = home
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

fn assign_development(
    In(nation): In<MajorNationId>,
    map: Res<MapMgr>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    mut powers: Query<(&mut Treasury, &mut InteriorCivilianState, Option<&Towns>)>,
    town_tiles: Query<&TownTile>,
    rosters: Res<CivilianRosters>,
    mut civilians: CivilianPlaces,
    mut work: CivilianWork,
    mut candidates: Local<Vec<TileId>>,
    mut developing: Local<HashSet<(TileId, CivilianUnitKind)>>,
) {
    let (mut treasury, mut interior, towns) =
        powers.get_mut(nations.nation(nation).unwrap()).unwrap();
    request_missing_civilian_order_types(
        nation,
        &technology,
        &mut interior,
        rosters.units(nation).map(|(_, kind)| kind),
    );

    // Every owner's active work blocks the same specialty on that tile.
    // Index it once for this minister, then reserve new sites as we assign them.
    developing.clear();
    for (unit, _, _, location, _) in &civilians {
        if let Some(tile) = location.tile()
            && let Ok((&kind, CivilianWorkOrder::DevelopResource { .. })) = work.get(unit)
        {
            developing.insert((tile, kind));
        }
    }

    candidates.clear();
    for town in towns.into_iter().flat_map(|towns| towns.iter()) {
        let town_tile = town_tiles.get(town).expect("a town stands on a tile").0;
        candidates.push(town_tile);
        let region = map[town_tile].region;
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(town_tile, direction);
            if map[neighbor].region == region && tile_owned_by(neighbor, nation, &map) {
                candidates.push(neighbor);
            }
        }
    }
    if let Some(railhead) = interior.railhead_target {
        candidates.push(railhead);
        for direction in HexDirection::ALL {
            let neighbor = civilian_sea_scan_neighbor(railhead, direction);
            if tile_owned_by(neighbor, nation, &map) {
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

    for (unit, kind) in rosters.units(nation) {
        if kind == CivilianUnitKind::Engineer || !idle(unit, &work) {
            continue;
        }
        let extractive = matches!(kind, CivilianUnitKind::Miner | CivilianUnitKind::Driller);
        for &tile in candidates.iter() {
            if developing.contains(&(tile, kind)) {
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
                    && !tile_owned_by(tile, nation, &map)
                {
                    continue;
                }
                let available =
                    max_resource_capability(tile, extractive, nation, &map, &technology);
                let current = if extractive {
                    i16::from(map[tile].development.extractive.get())
                } else {
                    i16::from(map[tile].development.surface.get())
                };
                if available > current {
                    move_civilian_to(unit, tile, &mut civilians);
                    *order_of(unit, &mut work) = CivilianWorkOrder::DevelopResource {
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
                    treasury.0 -= cost;
                    developing.insert((tile, kind));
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
    interior: &mut InteriorCivilianState,
    kinds: impl Iterator<Item = CivilianUnitKind>,
) {
    let mut has_kind = CivilianUnitTable::default();
    for kind in kinds {
        has_kind[kind] = true;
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
                && interior.civilian_order_demand_by_resource[resource] != 0
        });
        if needed {
            interior.pending_recruitment = Some(kind);
        }
    }
}

fn auto_assign_prospecting(
    In(nation): In<MajorNationId>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    mut rng: ResMut<SimulationRng>,
    market: Res<TradeMarket>,
    technology: Res<TechnologyState>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    minors: Query<(&NationId, &CountryStatus), With<Consortium>>,
    mut powers: Query<(&mut Treasury, &Credit, &InteriorCivilianState)>,
    rosters: Res<CivilianRosters>,
    mut civilians: CivilianPlaces,
    mut work: CivilianWork,
    mut blocked: Local<HashSet<TileId>>,
) {
    if turn.economic_turn < 4 {
        return;
    }
    let (mut treasury, credit, interior) = powers.get_mut(nations.nation(nation).unwrap()).unwrap();
    let mut prospectors = 0;
    let mut developers = 0;
    for (unit, kind) in rosters.units(nation) {
        if idle(unit, &work) {
            match kind {
                CivilianUnitKind::Prospector => prospectors += 1,
                CivilianUnitKind::Developer => developers += 1,
                _ => {}
            }
        }
    }
    let affordable = credit.available_diplomacy_budget(treasury.0).max(0) / 2_000;
    developers = developers.min(affordable as usize);
    if prospectors == 0 && developers == 0 {
        return;
    }

    blocked.clear();
    if prospectors != 0 {
        for (unit, _, _, location, _) in &civilians {
            if let Some(tile) = location.tile()
                && matches!(
                    work.get(unit),
                    Ok((_, CivilianWorkOrder::PurchaseLand { turns: 8, .. }))
                )
            {
                blocked.insert(tile);
            }
        }
    }

    let mut relation_scale = NationTable::<f32>::default();
    for (&minor, status) in &minors {
        if (!matches!(status, CountryStatus::Independent) && !status.is_colony_of(nation.nation()))
            || diplomacy.mission_levels[nation.nation()][minor] != DiplomaticMissionLevel::Embassy
            || nation_has_war(minor, &diplomacy)
        {
            continue;
        }
        let strongest = MajorNationId::all()
            .filter(|&other| other != nation)
            .map(|other| f32::from(diplomacy.standings[other.nation()][minor]))
            .fold(0.1_f32, f32::max);
        relation_scale[minor] = f32::from(diplomacy.standings[nation.nation()][minor]) / strongest;
    }

    let oil = technology.researched(nation, Technology::OilDrilling);
    let exterior = &interior.exterior_need_by_resource;
    let mut weights = ResourceTable::<i32>::default();
    weights[ResourceKind::Cotton] = i32::from(exterior[ResourceKind::Cotton]) + 1;
    weights[ResourceKind::Wool] = i32::from(exterior[ResourceKind::Wool]) + 1;
    weights[ResourceKind::Timber] = i32::from(exterior[ResourceKind::Timber]);
    weights[ResourceKind::Coal] = i32::from(exterior[ResourceKind::Coal]) + 5;
    weights[ResourceKind::Iron] = i32::from(exterior[ResourceKind::Iron]) + 5;
    if oil {
        weights[ResourceKind::Oil] = i32::from(exterior[ResourceKind::Oil]) + 10;
    }

    // The two rankings share random tie breaks in ascending tile order.
    let mut surveys = vec![(0.0, TileId::new(0)); prospectors];
    let mut purchases = vec![(0.0, TileId::new(0)); developers];
    for tile in TileId::all() {
        let Some(owner) = map[tile].owner_nation.and_then(TileOwnerTag::nation) else {
            continue;
        };
        let scale = relation_scale[owner];
        if scale == 0.0
            || !civilian_gate_qualifies(map[tile].gate)
            || map[tile].secondary_owner_nation.is_some()
        {
            continue;
        }
        if prospectors != 0
            && prospectable_terrain(map[tile].terrain, oil)
            && !map[tile].development.resource_visible_to_majors[nation]
            && !blocked.contains(&tile)
        {
            insert_scored_candidate(scale, tile, &mut surveys, &mut rng);
        }
        if developers != 0 {
            let score = map[tile]
                .edge_resources
                .into_iter()
                .flatten()
                .map(|resource| weights[resource] as f32)
                .sum::<f32>()
                * scale;
            if score != 0.0 {
                insert_scored_candidate(score, tile, &mut purchases, &mut rng);
            }
        }
    }

    let mut surveys = surveys.into_iter();
    let mut purchases = purchases.into_iter();
    for (unit, kind) in rosters.units(nation) {
        if !idle(unit, &work) {
            continue;
        }
        let candidate = match kind {
            CivilianUnitKind::Prospector => surveys.next(),
            CivilianUnitKind::Developer => purchases.next(),
            _ => continue,
        };
        let Some((score, tile)) = candidate else {
            continue;
        };
        if score == 0.0 {
            continue;
        }
        let source =
            tile_of(unit, &civilians.as_readonly()).expect("assigned civilian is on the map");
        *order_of(unit, &mut work) = if kind == CivilianUnitKind::Prospector {
            CivilianWorkOrder::Prospect { source, turns: 1 }
        } else {
            treasury.0 -= developer_tile_purchase_cost(tile, &map, &market);
            CivilianWorkOrder::PurchaseLand { source, turns: 1 }
        };
        move_civilian_to(unit, tile, &mut civilians);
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

fn idle(unit: Entity, work: &CivilianWork) -> bool {
    matches!(work.get(unit), Ok((_, CivilianWorkOrder::Idle)))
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
) -> [i8; STRATEGIC_TILE_COUNT] {
    let mut distance = [0_i8; STRATEGIC_TILE_COUNT];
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
    tile: TileId,
    candidates: &mut [(f32, TileId)],
    rng: &mut SimulationRng,
) {
    if let Some(index) = candidates.iter().position(|&(current, _)| {
        score > current || (score == current && rng.next_crt_rand() & 1 != 0)
    }) {
        candidates[index..].rotate_right(1);
        candidates[index] = (score, tile);
    }
}

fn tile_index(tile: TileId) -> usize {
    usize::from(tile.get())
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
    use bevy_ecs::system::RunSystemOnce;

    use crate::test_support::{civilian_records, game_state};

    fn prospecting_game(ai: MajorNationId, home: TileId, tiles: &[TileId]) -> GameSnapshot {
        let minor = MinorNationId::new(7);
        let mut state = game_state();
        state.turn.economic_turn = 4;
        state.nations.major_mut(ai).auto = Some(AutoGreatPowerState::default());
        let common = state.nations.major(ai).common.clone();
        state.nations.minors.insert(
            minor,
            MinorNation {
                common,
                consortium_members: Consortium([minor; 4]),
                trade: Default::default(),
            },
        );
        state.diplomacy.mission_levels[ai.nation()][minor.nation()] =
            DiplomaticMissionLevel::Embassy;
        state.map[home].owner_nation = Some(TileOwnerTag::from_nation(ai.nation()));
        for &tile in tiles {
            state.map[tile].owner_nation = Some(TileOwnerTag::from_nation(minor.nation()));
            state.map[tile].terrain = TerrainKind::Hills;
            state.map[tile].gate = 2;
        }
        state
    }

    #[test]
    fn prospectors_see_only_earlier_nation_slots_advance_land_purchases() {
        let ai = MajorNationId::new(1);
        let home = TileId::new(1);
        let target = TileId::new(300);
        let survey = CivilianWorkOrder::Prospect {
            source: home,
            turns: 1,
        };
        // A completed purchase blocks a survey. So does an in-flight purchase
        // with exactly eight turns left, until its buyer counts it down to seven.
        for (slot, turns, expected) in [
            (0, 1, CivilianWorkOrder::Idle),
            (2, 1, survey.clone()),
            (0, 8, survey),
            (2, 8, CivilianWorkOrder::Idle),
        ] {
            let buyer = MajorNationId::new(slot);
            let mut state = prospecting_game(ai, home, &[target]);
            let prospector = state.unit_ids.next_civilian();
            state.civilian_units.insert(
                prospector,
                CivilianUnitRecord::idle(
                    ai.nation(),
                    CivilianUnitKind::Prospector,
                    CivilianLocation::OnMap(home),
                ),
            );
            let developer = state.unit_ids.next_civilian();
            state.civilian_units.insert(
                developer,
                CivilianUnitRecord {
                    order: CivilianWorkOrder::PurchaseLand {
                        source: home,
                        turns,
                    },
                    ..CivilianUnitRecord::idle(
                        buyer.nation(),
                        CivilianUnitKind::Developer,
                        CivilianLocation::OnMap(target),
                    )
                },
            );

            let mut world = state.start();
            crate::civilian_work::run_civilian_phase(&mut world);

            let units = civilian_records(&world);
            assert_eq!(
                world.resource::<MapMgr>()[target].secondary_owner_nation,
                (turns == 1).then_some(buyer)
            );
            if turns == 8 {
                assert_eq!(
                    units[&developer].order,
                    CivilianWorkOrder::PurchaseLand {
                        source: home,
                        turns: 7
                    }
                );
            }
            assert_eq!(
                units[&prospector].order, expected,
                "buyer slot {slot}, {turns} turns"
            );
        }
    }

    #[test]
    fn survey_and_purchase_ties_use_the_same_random_stream_in_tile_order() {
        let ai = MajorNationId::new(1);
        let home = TileId::new(1);
        let tiles = [TileId::new(300), TileId::new(301)];
        let mut state = prospecting_game(ai, home, &tiles);
        state.nations.major_mut(ai).common.treasury.0 = 10_000;
        for tile in tiles {
            state.map[tile].edge_resources = [Some(ResourceKind::Coal), None];
        }
        let developer = state.unit_ids.next_civilian();
        let prospector = state.unit_ids.next_civilian();
        for (unit, kind) in [
            (developer, CivilianUnitKind::Developer),
            (prospector, CivilianUnitKind::Prospector),
        ] {
            state.civilian_units.insert(
                unit,
                CivilianUnitRecord::idle(ai.nation(), kind, CivilianLocation::OnMap(home)),
            );
        }
        // On the second tile, the survey draws 45 (replace) and the purchase
        // draws 29216 (keep), even with the developer first in cycle order.
        state.rng.seed_crt(2);
        let mut expected = state.rng;
        assert_eq!(expected.next_crt_rand(), 45);
        assert_eq!(expected.next_crt_rand(), 29_216);

        let mut world = state.start();
        crate::civilian_work::run_civilian_phase(&mut world);

        let units = civilian_records(&world);
        assert_eq!(units[&prospector].location.tile(), Some(tiles[1]));
        assert_eq!(units[&developer].location.tile(), Some(tiles[0]));
        assert_eq!(*world.resource::<SimulationRng>(), expected);
    }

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
            request_missing_civilian_order_types(
                nation,
                &state.technology,
                minister,
                std::iter::empty(),
            );
            assert_eq!(minister.pending_recruitment, requested.then_some(kind));
        }
    }

    #[test]
    fn two_minerals_on_one_tile_cost_one_miner_order() {
        let mut state = game_state();
        let nation = MajorNationId::new(0);
        state.nations.major_mut(nation).auto = Some(AutoGreatPowerState::default());
        let tile = TileId::new(1);
        state.map[tile].gate = 8;
        state.map[tile].edge_resources = [Some(ResourceKind::Coal), Some(ResourceKind::Gold)];
        state.map[tile].development.extractive = DevelopmentLevel::new(1);
        for resource in [ResourceKind::Coal, ResourceKind::Gold] {
            state.technology.university_by_nation[nation].requirement_levels[resource] =
                UniversityRequirementLevel::Two;
        }
        let world = &mut state.start();
        for source in [TileId::new(2), TileId::new(3)] {
            insert_idle_civilian(
                nation.nation(),
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(source),
                world,
            );
        }
        let treasury = world.nation::<Treasury>(nation).0;
        crate::civilian_work::run_civilian_phase(world);
        let units = civilian_records(world);
        let mut miners = units.values();
        let unit = miners.next().unwrap();
        let second = miners.next().unwrap();
        assert_eq!(second.order, CivilianWorkOrder::Idle);
        assert_eq!(second.location.tile(), Some(TileId::new(3)));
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
        let score = |world: &mut World| {
            world
                .run_system_once(
                    move |map: Res<MapMgr>,
                          provinces: Res<ProvinceEntities>,
                          development: Query<&Development>,
                          nations: Res<NationEntities>,
                          mut powers: Query<(
                        &InteriorCivilianState,
                        &TransportNeeds,
                        &CityOrders,
                        &CityPhase,
                        &mut Workforce,
                    )>| {
                        let (yields, adjacent) =
                            projected_town_yield(nation, tile, &map, &provinces, &development);
                        let (minister, needs, orders, phase, mut workforce) =
                            powers.get_mut(nations.nation(nation).unwrap()).unwrap();
                        evaluate_resources(
                            &yields,
                            adjacent,
                            minister,
                            workforce.refresh_unreserved_needs(orders, phase),
                            needs,
                        )
                    },
                )
                .unwrap()
        };
        assert_eq!(score(world), 0);
        world.resource_mut::<MapMgr>()[tile].edge_resources = [Some(ResourceKind::Fish), None];
        assert_eq!(score(world), 2);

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
        assert_eq!(score(world), 3);
    }
}
