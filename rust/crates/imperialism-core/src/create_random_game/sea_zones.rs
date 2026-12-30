use super::*;
use crate::ocean::{PORT_ZONE_MARKER, select_port_sea_tile};

fn sea_zone_count(world: &MapMgr) -> u16 {
    world
        .tiles
        .iter()
        .filter(|tile| tile.terrain == TerrainKind::Water)
        .filter_map(|tile| tile.owner_nation)
        .filter_map(TileOwnerTag::ocean_zone)
        .map(|id| id.get() + 1)
        .max()
        .unwrap_or(0)
}

/// Fresh-map `TOcean::InitializeMapActionContextsForNationCountUsingCostField`.
///
/// Map construction consumes the current CRT stream to break equal-score sea-zone seed ties,
/// stamps three negative overlay frames per zone, then reseeds CRT before setup continues.
pub(super) fn initialize_sea_zone_map_markers(
    world: &mut MapMgr,
    mut map_build_crt: RetailCrtRng,
) -> Vec<ZoneKind> {
    let geometry = world.geometry();
    let costs = build_sea_zone_cost_field(world, geometry);
    let count = sea_zone_count(world);
    let mut zones = Vec::with_capacity(usize::from(count));

    for zone in 0..count {
        let owner = TileOwnerTag::from_ocean_zone(OceanZoneId::new(zone));
        let center = select_sea_zone_seed_tile(world, geometry, &costs, owner, &mut map_build_crt);
        world[center].action = TileAction::try_from_retail(ACTION_STATE_ZONE_CENTER);

        let north_west = geometry
            .neighbor(center, HexDirection::NorthWest)
            .expect("fresh-map sea-zone seed is below the north map edge");
        world[north_west].action = TileAction::try_from_retail(ACTION_STATE_ZONE_NORTH_WEST);

        let north_east = geometry
            .neighbor(north_west, HexDirection::NorthEast)
            .expect("fresh-map sea-zone marker is below the north map edge");
        world[north_east].action = TileAction::try_from_retail(ACTION_STATE_ZONE_NORTH_EAST);
        zones.push(ZoneKind::Zone(Zone {
            target_tile: Some(center),
            seed_owner: Some(owner),
            active_tile: Some(north_east),
            ..Zone::default()
        }));
    }
    zones
}

pub(super) fn initialize_sea_zone_neighbors(
    zones: &mut [ZoneKind],
    world: &MapMgr,
    links: &[[OceanZoneId; 2]],
) {
    for &[left, right] in links {
        for (source, neighbor) in [(left, right), (right, left)] {
            let ZoneKind::Zone(zone) = &mut zones[usize::from(source.get())] else {
                unreachable!("water-region links only name base zones")
            };
            zone.add_primary_neighbor(neighbor);
        }
    }

    let geometry = world.geometry();
    for tile in TileId::all() {
        let Some(id) = world[tile].owner_nation.and_then(TileOwnerTag::ocean_zone) else {
            continue;
        };
        let ordinal = usize::from(id.get());
        let ZoneKind::Zone(zone) = &mut zones[ordinal] else {
            unreachable!("water owner tags name base zones")
        };
        for neighbor in geometry.neighbors(tile).into_iter().flatten() {
            if let Some(province) = world[neighbor].province {
                zone.add_secondary_neighbor(province);
            }
        }
    }
}

/// Fresh-map `RegenerateAllMapActionContextStatusCodes` status and RNG work.
///
/// Contexts are walked newest-first. This first map-construction pass consumes the shared-LCG
/// localized-name cursor draws too because setup has not committed Historical/Random yet; they
/// determine every following zone's status code. A later final pass rebuilds display names after
/// province names exist.
pub(super) fn generate_base_zone_status_codes(
    zones: &mut [ZoneKind],
    scenario_tag: &[u8],
    runtime_seed: u32,
) {
    let tag_seed = hash_retail_scenario_tag(scenario_tag);
    let mut rng = RetailLcg::from_state(if tag_seed == 0 {
        runtime_seed
    } else {
        tag_seed as u32
    });
    let mut used_cities = [false; PROVINCE_COUNT];
    let mut localized_name_cursor_initialized = false;

    for ordinal in (0..zones.len()).rev() {
        let category = base_zone_status_category(zones, ordinal);
        let status_code = i16::try_from((rng.next_sample_15() & 3) + category * 4)
            .expect("zone status code fits in a short");

        let ZoneKind::Zone(zone) = &zones[ordinal] else {
            unreachable!("base-zone status generation runs before ports exist")
        };
        let selected_city = if zone.secondary_neighbors.is_empty() {
            None
        } else {
            let index =
                usize::try_from(rng.next_sample_15() % zone.secondary_neighbors.len() as u32)
                    .expect("zone secondary-neighbor index fits usize");
            Some(zone.secondary_neighbors[index])
        };
        let needs_fallback_name = match selected_city {
            Some(city) if !used_cities[usize::from(city.get())] => {
                used_cities[usize::from(city.get())] = true;
                false
            }
            _ => true,
        };

        if needs_fallback_name && !localized_name_cursor_initialized {
            rng.advance();
            rng.advance();
            localized_name_cursor_initialized = true;
        }

        let ZoneKind::Zone(zone) = &mut zones[ordinal] else {
            unreachable!("base-zone status generation runs before ports exist")
        };
        zone.status_code = Some(status_code);
    }
}

/// `TMapMgr::GenerateProvinceNames` assignment in fixed province-table order.
pub(super) fn generate_province_names(
    provinces: &mut ProvinceTable<ProvinceState>,
    scenario_tag: &[u8],
    runtime_seed: u32,
    localized_names: bool,
    names: &RandomGameNames,
) {
    let mut next_ordinal = [0_usize; NATION_COUNT];
    let tag_seed = hash_retail_scenario_tag(scenario_tag);
    let mut rng = RetailLcg::from_state(if tag_seed == 0 {
        runtime_seed
    } else {
        tag_seed as u32
    });
    for province_id in ProvinceId::all() {
        let province = &mut provinces[province_id];
        if province.linked_tiles.is_empty() {
            continue;
        }
        let owner = province
            .owner()
            .expect("a populated fresh-map province has an owner");
        if localized_names {
            let ordinal = &mut next_ordinal[usize::from(owner.get())];
            province.name = names.province_names_by_nation[owner]
                .get(*ordinal)
                .expect("retail province-name table covers every generated province")
                .clone();
            *ordinal += 1;
        } else {
            province.name = crate::mapped_flavor_text::generate_ethnic_name(&mut rng, owner);
        }
    }
}

/// Final `RegenerateAllMapActionContextStatusCodes` display-name pass.
///
/// Every status is already set at this point: base-zone statuses were created with the map,
/// while port statuses were created with their port. Retail nevertheless reseeds from the
/// scenario tag, resets the used-city and fallback-name cursors, and rebuilds every headline.
pub(super) fn generate_zone_display_names(
    zones: &mut [ZoneKind],
    world: &MapMgr,
    scenario_tag: &[u8],
    runtime_seed: u32,
    localized_names: bool,
    names: &RandomGameNames,
) {
    let tag_seed = hash_retail_scenario_tag(scenario_tag);
    let mut rng = RetailLcg::from_state(if tag_seed == 0 {
        runtime_seed
    } else {
        tag_seed as u32
    });
    let mut used_cities = [false; PROVINCE_COUNT];
    let mut fallback_cursor = None;
    let mut fallback_step = 0;

    for ordinal in (0..zones.len()).rev() {
        let raw_name = match &zones[ordinal] {
            ZoneKind::PortZone(port) => {
                let province = world[port.port_tile]
                    .province
                    .expect("a fresh port zone belongs to one province");
                world.provinces[province].name.clone()
            }
            ZoneKind::Zone(zone) => {
                let selected_city = if zone.secondary_neighbors.is_empty() {
                    None
                } else {
                    let index = usize::try_from(
                        rng.next_sample_15() % zone.secondary_neighbors.len() as u32,
                    )
                    .expect("zone secondary-neighbor index fits usize");
                    Some(zone.secondary_neighbors[index])
                };
                match selected_city {
                    Some(province) if !used_cities[usize::from(province.get())] => {
                        used_cities[usize::from(province.get())] = true;
                        world.provinces[province].name.clone()
                    }
                    _ if !localized_names => {
                        crate::mapped_flavor_text::generate_ethnic_name(&mut rng, names.name_nation)
                    }
                    _ => {
                        let cursor = *fallback_cursor.get_or_insert_with(|| {
                            let cursor = usize::try_from(rng.next_sample_15() % 0x25)
                                .expect("fallback ocean-name cursor fits usize");
                            const STEPS: [usize; 4] = [1, 7, 0xb, 0x17];
                            fallback_step = STEPS[usize::try_from(rng.next_sample_15() % 4)
                                .expect("fallback ocean-name step index fits usize")];
                            cursor
                        });
                        let name = names
                            .fallback_ocean_names
                            .get(cursor)
                            .expect("retail fallback ocean-name table has 37 entries")
                            .clone();
                        fallback_cursor = Some((cursor + fallback_step) % 0x25);
                        name
                    }
                }
            }
        };

        let zone = zones[ordinal].zone_mut();
        let status = usize::try_from(
            zone.status_code
                .expect("fresh map-action context has a status code"),
        )
        .expect("fresh map-action context status is nonnegative");
        let template = names
            .zone_headline_templates
            .get(status)
            .expect("retail zone-headline table covers every status code");
        zone.display_name = template.replace("[1]", &raw_name);
    }
}

fn base_zone_status_category(zones: &[ZoneKind], ordinal: usize) -> u32 {
    let ZoneKind::Zone(zone) = &zones[ordinal] else {
        unreachable!("base-zone status generation runs before ports exist")
    };
    let mut category = zone.primary_neighbors.len() as u32;
    if category == 2 {
        let first = usize::from(zone.primary_neighbors[0].get());
        let second = zone.primary_neighbors[1];
        let ZoneKind::Zone(first) = &zones[first] else {
            unreachable!("base-zone links name base zones before ports exist")
        };
        if first.primary_neighbors.contains(&second) {
            category = 1;
        }
    }
    if category > 5 {
        category = 4;
    } else if category > 3 {
        category = 3;
    }
    if zone.secondary_neighbors.is_empty() {
        4
    } else if category == 4 {
        3
    } else {
        category
    }
}

/// `RelaxMapTileCostFieldByNeighborTerrain` to its fixed point.
pub(super) fn build_sea_zone_cost_field(world: &MapMgr, geometry: MapGeometry) -> Vec<i16> {
    let mut costs = vec![0_i16; STRATEGIC_TILE_COUNT];
    loop {
        let mut changed = 0;
        for index in 0..STRATEGIC_TILE_COUNT {
            if costs[index] != 0 {
                continue;
            }
            let tile = TileId::new(index as u16);
            for neighbor in geometry.neighbors(tile) {
                let current = costs[index];
                let Some(neighbor) = neighbor else {
                    if current == 0 {
                        costs[index] = -1;
                        changed += 1;
                    }
                    continue;
                };
                let neighbor_index = usize::from(neighbor.get());
                if current == 0 && world[neighbor].owner_nation != world[tile].owner_nation {
                    costs[index] = -1;
                    changed += 1;
                    continue;
                }
                let neighbor_cost = costs[neighbor_index];
                if neighbor_cost > 0 && (current == 0 || neighbor_cost < -current) {
                    costs[index] = -1 - neighbor_cost;
                    changed += 1;
                }
            }
        }
        for cost in &mut costs {
            if *cost < 0 {
                *cost = -*cost;
            }
        }
        if changed == 0 {
            return costs;
        }
    }
}
/// `SelectBestSeedTileForNationFromCostField`.
pub(super) fn select_sea_zone_seed_tile(
    world: &MapMgr,
    geometry: MapGeometry,
    costs: &[i16],
    owner: TileOwnerTag,
    crt: &mut RetailCrtRng,
) -> TileId {
    let mut best_tile = -1_i32;
    let mut best_score = -1_i32;
    let mut equal_best_count = 0_i16;

    // Retail deliberately excludes the final two map rows from seed selection.
    for index in 0..0x1878_usize {
        let tile = TileId::new(index as u16);
        if world[tile].owner_nation != Some(owner) {
            continue;
        }

        let mut score = i32::from(costs[index]) * 12;
        for (direction, neighbor) in HexDirection::ALL.into_iter().zip(geometry.neighbors(tile)) {
            let Some(neighbor) = neighbor else {
                continue;
            };
            if world[neighbor].owner_nation != Some(owner) {
                continue;
            }
            let neighbor_cost = i32::from(costs[usize::from(neighbor.get())]);
            score += neighbor_cost * 2;
            if matches!(direction, HexDirection::East | HexDirection::West) {
                score += neighbor_cost;
            }
        }

        if best_tile == -1 || best_score < score {
            best_tile = index as i32;
            best_score = score;
            equal_best_count = 1;
        } else if best_score == score {
            equal_best_count += 1;
            if crt.next_rand() % i32::from(equal_best_count) == 0 || best_tile < 0xd8 {
                best_tile = index as i32;
                best_score = score;
            }
        } else if best_tile < 0xd8 {
            best_tile = index as i32;
            best_score = score;
        }
    }

    TileId::new(u16::try_from(best_tile).expect("fresh-map sea zone has one seed tile"))
}
/// `TOcean::EnsurePortZoneForTile` side effects needed for Accept missions / tile action state.
pub(super) fn ensure_port_zone_for_tile(
    world: &mut MapMgr,
    ocean: &mut Ocean,
    tile: TileId,
    zone_status_rng: &mut RetailLcg,
) {
    if !world[tile].flags.has_base_transport() {
        return;
    }
    if ocean.port_zone_for_tile(tile).is_some() {
        return;
    }
    let Some(owner) = world[tile].owner_nation.and_then(TileOwnerTag::nation) else {
        return;
    };

    // TPortZone first resolves its inherited TZone target from the owning
    // nation's home-region class and leaves this overlay marker in place even
    // after EnsurePortZoneForTile replaces the zone's target with a sea tile.
    let representative = world
        .representative_tile_index_for_nation(owner, Some(tile), false)
        .expect("port owner has representative home-region territory");
    world[representative].action = PORT_ZONE_MARKER;

    let geometry = world.geometry();
    let best_sea = select_port_sea_tile(world, tile, |sea| geometry.neighbors(sea))
        .expect("port zone requires a reachable sea tile");
    ocean.add_port(world, tile, best_sea, zone_status_rng);
}
