use super::*;
use crate::civilian_work::civilian_gate_qualifies;
use imperialism_model::{
    DevelopmentLevel, Difficulty, HexDirection, MajorNationId, MapMgr, MinorNationId, NationId,
    NationRecords, Ocean, ResourceKind, ResourceTable, RetailCrtRng, RetailLcg,
    STRATEGIC_MAP_WIDTH, STRATEGIC_TILE_COUNT, SimulationRng, TechnologyState, TerrainKind,
    TileFlags, TileId, TileOwnerTag, UniversityTechnologyState,
};

/// Accept-time `CreateFrogCityAtHomeRegionAndAttach` placement.
pub(super) fn place_initial_frog_cities(
    world: &mut MapMgr,
    nations: &mut NationRecords,
    technology: &TechnologyState,
    ocean: &mut Ocean,
    difficulty: Difficulty,
    localized_names: bool,
    zone_status_rng: &mut RetailLcg,
) {
    for nation in MajorNationId::all().rev() {
        let auto = nations.major(nation).auto.is_some();
        if !localized_names {
            let generated = generate_random_nation_name(zone_status_rng, nation.nation());
            if auto {
                nations.major_mut(nation).common.display_name.0 = generated;
            }
        }
        if !auto && requires_capital_site_selection(difficulty) {
            continue;
        }
        let Some(home) = select_best_secondary_home_tile(
            world,
            nation,
            &technology.university_by_nation[nation],
        ) else {
            continue;
        };
        place_ai_capital(world, home, nation);
        ensure_fresh_port_zone(world, ocean, home, zone_status_rng);
        bind_home_city_tile(nation, home, nations);
    }
}

pub(super) fn bind_home_city_tile(
    nation: MajorNationId,
    tile: TileId,
    nations: &mut NationRecords,
) {
    let major = nations.major_mut(nation);
    major.common.home_tile.0 = Some(tile);
    let (_, mut home_town) = major
        .towns
        .shift_remove_index(0)
        .expect("great power capital placement requires its FrogCity marker");
    home_town.name = "FrogCity".to_owned();
    home_town.owner_nation = nation.nation();
    major.towns.insert(tile, home_town);
}

/// `RebuildSecondaryNationStateForSlot` places the minor homes in slot order.
pub(super) fn place_minor_homes(
    world: &mut MapMgr,
    nations: &mut NationRecords,
    ocean: &mut Ocean,
    localized_names: bool,
    rng: &mut SimulationRng,
) {
    for minor_id in MinorNationId::all() {
        let minor = &mut nations.minors[&minor_id];
        if !localized_names {
            minor.common.display_name.0 =
                generate_random_nation_name(&mut rng.zone_status, minor_id.nation());
        }
        let owner = TileOwnerTag::from_nation(minor_id.nation());
        let Some(home) = select_minor_home_tile(world, owner, &mut rng.crt_rand) else {
            continue;
        };
        reset_tile_to_base_transport_flag(world, home);
        ensure_fresh_port_zone(world, ocean, home, &mut rng.zone_status);
        minor.common.home_tile.0 = Some(home);
    }
}

fn generate_random_nation_name(rng: &mut RetailLcg, nation: NationId) -> String {
    loop {
        let name = crate::mapped_flavor_text::generate_ethnic_name(rng, nation);
        if name.chars().count() <= 12 {
            return name;
        }
    }
}

fn select_minor_home_tile(
    world: &MapMgr,
    owner: TileOwnerTag,
    crt: &mut RetailCrtRng,
) -> Option<TileId> {
    let mut selected = None;
    let mut candidates = Vec::new();
    for tile in TileId::all() {
        if world[tile].owner_nation != Some(owner) {
            continue;
        }
        if world[tile].flags.has_base_transport() {
            selected = Some(tile);
        }
        if is_valid_secondary_nation_home_tile_candidate(world, tile) {
            candidates.push(tile);
        }
    }
    if selected.is_some() || candidates.is_empty() {
        return selected;
    }
    // `At(rand() % count + 1)` on a 1-based list ≡ zero-based `rand() % count`.
    let pick = (crt.next_rand() as usize) % candidates.len();
    Some(candidates[pick])
}

/// `TMapMgr::ResetTileToBaseTransportFlag` (0x00518990).
pub(super) fn reset_tile_to_base_transport_flag(world: &mut MapMgr, tile: TileId) {
    set_region_tile_subtype_and_refresh_neighbor_flags(world, tile);
    world[tile].flags = TileFlags::MINOR_HOME_STATE;
    initialize_tile_neighbor_connection_mask_if_needed(world, tile);
}

/// `TCityInteriorMinister::SelectBestSecondaryHomeTileByFrogCityScore` (0x004c11c0).
fn select_best_secondary_home_tile(
    world: &MapMgr,
    nation: MajorNationId,
    university: &UniversityTechnologyState,
) -> Option<TileId> {
    let owner = TileOwnerTag::from_nation(nation.nation());
    let mut best_score: i32 = -1;
    let mut best_tile: Option<TileId> = None;
    for tile in TileId::all() {
        let state = &world[tile];
        if state.owner_nation != Some(owner) {
            continue;
        }
        if !is_valid_secondary_nation_home_tile_candidate(world, tile) {
            continue;
        }
        if !supports_city_site_terrain(state.terrain) {
            continue;
        }
        let yields = calculate_city_resources(world, tile, nation, university);
        let mut score = frog_city_score(&yields);
        if state.flags.has_base_transport() {
            score = 32_000;
        }
        if (best_score as i16) < (score as i16) {
            best_score = score;
            best_tile = Some(tile);
        }
    }
    best_tile
}

fn frog_city_score(yields: &ResourceTable<i16>) -> i32 {
    let grain = yields[ResourceKind::Grain];
    let fruit = yields[ResourceKind::Fruit];
    let clamped_grain = grain.clamp(0, 6);
    let clamped_fruit = fruit.clamp(0, 2);
    let grain_surplus = (grain - 6).clamp(0, 3);
    let fruit_surplus = (fruit * 2 - 4).clamp(0, 4);
    let food_bonus =
        ((yields[ResourceKind::Fish] + yields[ResourceKind::Livestock]) * 2).clamp(0, 4);
    let raw_material = (yields[ResourceKind::Timber] * 2).clamp(0, 12);
    let soft = i32::from(yields[ResourceKind::Cotton])
        + i32::from(yields[ResourceKind::Wool])
        + i32::from(yields[ResourceKind::Gold]);
    soft * 3
        + i32::from(yields[ResourceKind::Coal])
        + i32::from(yields[ResourceKind::Iron])
        + i32::from(raw_material)
        + i32::from(clamped_grain) * 1000
        + i32::from(clamped_fruit) * 1000
        + i32::from(grain_surplus)
        + i32::from(fruit_surplus)
        + i32::from(food_bonus)
}

/// `TTown::CalculateCityResources` (0x005b73e0) for an enabled Frog City marker.
pub(crate) fn calculate_city_resources(
    world: &MapMgr,
    home: TileId,
    nation: MajorNationId,
    university: &UniversityTechnologyState,
) -> ResourceTable<i16> {
    let geometry = world.geometry();
    let owner = TileOwnerTag::from_nation(nation.nation());
    let mut yields = ResourceTable::default();
    // Directions 0..5 are hex neighbors; 6 is the home tile itself (`TownNeighborTile`).
    for tile in geometry
        .neighbors(home)
        .into_iter()
        .chain(std::iter::once(Some(home)))
        .flatten()
    {
        let state = &world[tile];
        if state.owner_nation != Some(owner) && state.terrain != TerrainKind::Water {
            continue;
        }
        // The university override is keyed by the tile gate, even when the
        // resource on that edge belongs to a different development channel.
        let use_university = civilian_gate_qualifies(state.gate);
        // Cities count a resource at most once per tile. Trade and towns count both edges.
        let [first, second] = state.edge_resources;
        for resource in [first, second.filter(|&value| Some(value) != first)]
            .into_iter()
            .flatten()
        {
            let mut amount = state.development.developed_yield(resource);
            if amount != 0 && use_university {
                let capability = university.requirement_levels[resource];
                amount = resource_development_yield(resource, capability.retail());
            }
            yields[resource] += amount;
        }
        if state.river().is_some() {
            yields[ResourceKind::Fish] += 1;
        }
    }
    yields
}

/// Accept-time AI `PlaceCity`: province capital rewrite, flags, flood-fill, farmland nibble.
fn place_ai_capital(world: &mut MapMgr, tile: TileId, nation: MajorNationId) {
    let index = usize::from(tile.get());
    set_region_tile_subtype_and_refresh_neighbor_flags(world, tile);
    let owner = TileOwnerTag::from_nation(nation.nation());
    place_city(world, tile, owner);

    let origin_marker = world[tile].region;
    for neighbor in place_city_harvest_tiles(index).into_iter().flatten() {
        let neighbor = TileId::new(neighbor as u16);
        if world[neighbor].region != origin_marker {
            continue;
        }
        let gate = world[neighbor].gate;
        let qualifies = civilian_gate_qualifies(gate);
        if !qualifies {
            continue;
        }
        let eligible = world[neighbor]
            .edge_resources
            .iter()
            .any(|edge| matches!(edge, Some(ResourceKind::Grain) | Some(ResourceKind::Fruit)));
        if eligible {
            world[neighbor].development.surface = DevelopmentLevel::new(1);
        }
    }
    world[tile].gate = resolve_region_tile_subtype_code(&world[tile], index);
}

/// `TMapMgr::SetRegionTileSubtypeAndRefreshNeighborFlags` (0x00515f80) tile mutations.
pub(super) fn set_region_tile_subtype_and_refresh_neighbor_flags(
    world: &mut MapMgr,
    new_tile: TileId,
) {
    let Some(province) = world[new_tile].province else {
        return;
    };
    if let Some(old_tile) = world.provinces[province].city_tile.replace(new_tile) {
        let old_index = usize::from(old_tile.get());
        world[old_tile].flags = TileFlags::empty();
        world[old_tile].edge_resources[0] = Some(ResourceKind::Grain);
        world[old_tile].gate = resolve_region_tile_subtype_code(&world[old_tile], old_index);
    }
    let new_index = usize::from(new_tile.get());
    world[new_tile].flags = TileFlags::PROVINCE_ANCHOR_STATE;
    world[new_tile].gate = resolve_region_tile_subtype_code(&world[new_tile], new_index);

    for &tile in &world.provinces[province].linked_tiles {
        if tile != new_tile {
            world.tiles[usize::from(tile.get())]
                .flags
                .clear_city_marker();
        }
    }
}

/// `TMapMgr::InitializeTileNeighborConnectionMaskIfNeeded` (0x005107e0).
pub(super) fn initialize_tile_neighbor_connection_mask_if_needed(world: &mut MapMgr, tile: TileId) {
    let index = usize::from(tile.get());
    if world[tile].gate == 1 {
        return;
    }
    world[tile].terrain = TerrainKind::Plains;
    world[tile].edge_resources = [Some(ResourceKind::Grain), None];
    world[tile].gate = resolve_region_tile_subtype_code(&world[tile], index);

    let geometry = world.geometry();
    for (direction, neighbor) in HexDirection::ALL.into_iter().zip(geometry.neighbors(tile)) {
        let Some(neighbor) = neighbor else {
            continue;
        };
        world[neighbor].rendering.transition_mask &= !(1_u8 << direction.opposite() as u8);
    }
}

/// Harvest ring from `TMapMgr::PlaceCity` (directions 0..5 via hex-area deltas, 6 = self).
fn place_city_harvest_tiles(tile_index: usize) -> [Option<usize>; 7] {
    const COL_DELTA: [i32; 6] = [1, 2, 1, -1, -2, -1];
    const ROW_DELTA: [i32; 6] = [-1, 0, 1, 1, 0, -1];
    let mut out = [None; 7];
    let width = i32::from(STRATEGIC_MAP_WIDTH);
    let row = (tile_index as i32) / width;
    let col = (tile_index as i32) % width;
    for direction in 0..6 {
        let mut scaled = row % 2 + col * 2 + COL_DELTA[direction];
        let mut neighbor_row = row + ROW_DELTA[direction];
        if scaled < 0 {
            scaled += 0xd8;
        } else if scaled >= 0xd8 {
            scaled -= 0xd9;
        }
        neighbor_row = neighbor_row.clamp(0, 0x3b);
        let neighbor = scaled / 2 + neighbor_row * width;
        if neighbor >= 0 && (neighbor as usize) < STRATEGIC_TILE_COUNT {
            out[direction] = Some(neighbor as usize);
        }
    }
    out[6] = Some(tile_index);
    out
}
