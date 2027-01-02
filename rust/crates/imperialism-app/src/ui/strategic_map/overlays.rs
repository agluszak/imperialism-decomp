use bevy::prelude::{IRect, IVec2, Query, Res};
use imperialism_formats::*;
use imperialism_model::*;

use crate::ui::retail::raster::IndexedRasterExt;

use super::{RIVER_MASK_TRANSPARENT_INDEX, StrategicTerrainArt, TILE_SIZE};

pub(super) const RESOURCE_ICON_WIDTH: i32 = 0x14;
pub(super) const RESOURCE_ICON_HEIGHT: i32 = 0x18;
pub(super) const RESOURCE_OVERLAY_WIDTH: i32 = 0x26;
pub(super) const RESOURCE_OVERLAY_HEIGHT: i32 = 0x1a;
pub(super) const ACTIVITY_OVERLAY_WIDTH: i32 = 0x26;
pub(super) const ACTIVITY_OVERLAY_HEIGHT: i32 = 0x1a;
pub(super) const ACTIVITY_OVERLAY_DESTINATION: IVec2 = IVec2::new(0x1e, 0x12);
pub(super) const SURVEY_FEEDBACK_SOURCE_X: i32 = 0x190;
pub(super) const SURVEY_FEEDBACK_DESTINATION: IVec2 = IVec2::new(5, 0x0c);
const RESOURCE_OVERLAY_SOURCE_X: [i16; 28] = [
    0, 798, 114, 228, 342, -114, 684, -114, -114, -114, -114, -114, -114, -114, -114, -114, -114,
    0, 0, -114, 798, 570, 456, 0, 0, 0, 0, 0,
];
const IMPROVEMENT_ATLAS_BASE_OFFSET: u16 = 0x6c0;
pub(super) const IMPROVEMENT_PICTURE_IDS: [PictureId; 15] = [
    PictureId::new(550),
    PictureId::new(551),
    PictureId::new(552),
    PictureId::new(553),
    PictureId::new(554),
    PictureId::new(555),
    PictureId::new(556),
    PictureId::new(557),
    PictureId::new(560),
    PictureId::new(561),
    PictureId::new(562),
    PictureId::new(10_104),
    PictureId::new(10_105),
    PictureId::new(578),
    PictureId::new(579),
];
pub(super) fn compose_strategic_railways(
    tile_state: &TileState,
    river_masks: &[IndexedPicture],
    surface: &mut IndexedPicture,
) {
    if tile_state.transport_links.is_empty() && tile_state.pending_rail_links.is_empty() {
        return;
    }
    const COMPLETED_MASK: HexDirectionTable<usize> =
        HexDirectionTable::from_array([0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d]);
    const PENDING_MASK: HexDirectionTable<usize> =
        HexDirectionTable::from_array([0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23]);
    for direction in HexDirection::ALL {
        let direction_bit = direction.bit();
        let mask = if tile_state.transport_links.bits() & direction_bit != 0 {
            COMPLETED_MASK[direction]
        } else if tile_state.pending_rail_links.bits() & direction_bit != 0 {
            PENDING_MASK[direction]
        } else {
            continue;
        };
        surface.blit_keyed_at(
            &river_masks[mask],
            IVec2::ZERO,
            RIVER_MASK_TRANSPARENT_INDEX,
        );
    }
}

pub(super) fn compose_strategic_improvements(
    tile: TileId,
    city_overlay_visible: bool,
    sprites: &StrategicTerrainArt,
    surface: &mut IndexedPicture,
    turn: &TurnState,
    map: &MapMgr,
    improvements: &Improvements,
) {
    let tile_state = map[tile];
    let (stage, fort_level) = tile_state
        .province
        .map(|id| improvements.provinces[id])
        .unwrap_or_default();
    let flags = tile_state.flags.bits();
    let city_or_town = flags & 3 != 0 && tile_state.gate != 0;

    if city_or_town
        && city_overlay_visible
        && let Some(offset) = city_marker_offset(&map[tile], stage)
    {
        blit_improvement_sprite(&sprites.improvements, offset, surface);
    }

    if flags & 0x14 != 0
        && flags & 1 == 0
        && let Some(offset) = transport_marker_offset(flags, !improvements.unlinked.contains(&tile))
    {
        blit_improvement_sprite(&sprites.improvements, offset, surface);
    }

    if !city_or_town {
        compose_strategic_resource_indicators(tile, sprites, surface, turn, map);
    } else if let Some(offset) = fort_marker_offset(fort_level) {
        blit_improvement_sprite(&sprites.improvements, offset, surface);
    }
}

pub(super) fn compose_strategic_activity_overlay(
    tile: TileId,
    atlas: &IndexedPicture,
    surface: &mut IndexedPicture,
    map: &MapMgr,
) {
    let tile = map[tile];
    if tile.flags.bits() & 3 != 0 && tile.gate != 0 {
        return;
    }
    let owner_is_major = tile
        .owner_nation
        .and_then(TileOwnerTag::nation)
        .and_then(MajorNationId::from_nation)
        .is_some();
    if owner_is_major {
        return;
    }
    let Some(secondary_owner) = tile.secondary_owner_nation else {
        return;
    };
    let source_x = (i32::from(secondary_owner.get()) + 0x1b) * ACTIVITY_OVERLAY_WIDTH;
    surface.blit_keyed(
        atlas,
        IRect::new(
            source_x,
            0,
            source_x + ACTIVITY_OVERLAY_WIDTH,
            ACTIVITY_OVERLAY_HEIGHT,
        ),
        ACTIVITY_OVERLAY_DESTINATION,
        RIVER_MASK_TRANSPARENT_INDEX,
    );
}

pub(super) fn compose_strategic_order_overlay(
    tile: TileId,
    sprites: &StrategicTerrainArt,
    surface: &mut IndexedPicture,
    map: &MapMgr,
) {
    let tile_state = map[tile];
    if tile_state.per_tile_visited > 0 {
        let source_x = (i32::from(tile_state.per_tile_visited) - 1) * TILE_SIZE;
        surface.blit_keyed(
            &sprites.order_markers,
            IRect::new(source_x, 0, source_x + TILE_SIZE, TILE_SIZE),
            IVec2::ZERO,
            RIVER_MASK_TRANSPARENT_INDEX,
        );
    } else if map.pending_river_mouth_tile == Some(tile) && tile_state.terrain == TerrainKind::Water
    {
        surface.put(IVec2::splat(TILE_SIZE / 2), 3);
    }
}

pub(super) fn compose_strategic_survey_feedback(
    tile: TileId,
    selected: Option<CivilianUnitKind>,
    atlas: &IndexedPicture,
    surface: &mut IndexedPicture,
    turn: &TurnState,
    map: &MapMgr,
) {
    use CivilianUnitKind::{Developer, Miner, Prospector};
    if !matches!(selected, Some(Prospector | Miner | Developer)) {
        return;
    }
    let Some(active) = MajorNationId::from_nation(turn.active_nation) else {
        return;
    };
    let tile = map[tile];
    let city_or_town = tile.flags.bits() & 3 != 0 && tile.gate != 0;
    if city_or_town
        || tile.edge_resources[0].is_some_and(|resource| resource_is_prospectable(&resource))
        || !tile.development.resource_visible_to_majors[active]
    {
        return;
    }
    surface.blit_keyed(
        atlas,
        IRect::new(
            SURVEY_FEEDBACK_SOURCE_X,
            0,
            SURVEY_FEEDBACK_SOURCE_X + 0x14,
            0x14,
        ),
        SURVEY_FEEDBACK_DESTINATION,
        RIVER_MASK_TRANSPARENT_INDEX,
    );
}

pub(super) fn city_marker_offset(
    tile_state: &TileState,
    stage: ProvinceDevelopmentStage,
) -> Option<u16> {
    let flags = tile_state.flags.bits();
    let minor_sprites = tile_state
        .former_owner_nation
        .is_some_and(|owner| owner.get() >= MajorNationId::COUNT);
    if !minor_sprites {
        if flags & 1 != 0 {
            return Some(0x6c0);
        }
        if flags & 2 != 0 {
            return match stage {
                ProvinceDevelopmentStage::None => Some(0x700),
                ProvinceDevelopmentStage::Village => Some(0x740),
                ProvinceDevelopmentStage::Town => Some(0x780),
            };
        }
        return None;
    }
    if flags & 1 != 0 {
        Some(0x9c0)
    } else if flags & 2 != 0 {
        Some(0x980)
    } else {
        None
    }
}

pub(super) fn transport_marker_offset(flags: u16, linked: bool) -> Option<u16> {
    if flags & 4 != 0 {
        if flags & 0x10 != 0 {
            Some(if linked { 0x840 } else { 0xa40 })
        } else {
            Some(if linked { 0x880 } else { 0xa00 })
        }
    } else if flags & 0x10 != 0 {
        Some(if linked { 0x7c0 } else { 0x800 })
    } else {
        None
    }
}

fn fort_marker_offset(fort_level: FortLevel) -> Option<u16> {
    let picture = match fort_level {
        FortLevel::None => return None,
        FortLevel::One => 0x23,
        FortLevel::Two => 0x24,
        FortLevel::Three => 0x25,
    };
    Some(picture << 6)
}

/// Shared by the map and terrain help. A province can contribute to
/// several visible tiles.
#[derive(Default)]
pub(super) struct Improvements {
    provinces: ProvinceTable<(ProvinceDevelopmentStage, FortLevel)>,
    unlinked: std::collections::HashSet<TileId>,
}

pub(super) fn terrain_improvements(
    map: Res<MapMgr>,
    provinces: Query<(&ProvinceId, &Development, &Fortification)>,
    towns: Query<(&TownTile, &TownState)>,
) -> Improvements {
    let mut improvements = Improvements::default();
    for (&id, development, fort) in &provinces {
        improvements.provinces[id] = (development.stage, fort.0);
    }
    // TMapMgr::GetTown uses the linked sprite for an absent owner.
    for (tile, town) in &towns {
        if !town.transport_linked
            && map[tile.0].owner_nation == Some(TileOwnerTag::from_nation(town.owner_nation))
        {
            improvements.unlinked.insert(tile.0);
        }
    }
    improvements
}

fn blit_improvement_sprite(pictures: &[IndexedPicture], offset: u16, surface: &mut IndexedPicture) {
    let index = usize::from((offset - IMPROVEMENT_ATLAS_BASE_OFFSET) / TILE_SIZE as u16);
    surface.blit_keyed_at(&pictures[index], IVec2::ZERO, RIVER_MASK_TRANSPARENT_INDEX);
}

fn compose_strategic_resource_indicators(
    tile: TileId,
    sprites: &StrategicTerrainArt,
    surface: &mut IndexedPicture,
    turn: &TurnState,
    map: &MapMgr,
) {
    let tile_state = map[tile];
    let surface_level = tile_state.development.surface.get();
    let extractive = tile_state.development.extractive.get();
    let first = tile_state.edge_resources[0];
    let second = tile_state.edge_resources[1];

    if let Some(resource) = first.filter(resource_is_prospectable) {
        if extractive != 0 {
            blit_resource_overlay(
                &sprites.resource_overlays,
                resource,
                extractive,
                2,
                2,
                surface,
            );
        } else if resource_visible_to_active_nation(tile, turn, map) {
            blit_resource_icon(&sprites.resource_icons, resource, 0, 0, surface);
        }
    } else if surface_level != 0
        && let Some(resource) = first
    {
        blit_resource_overlay(
            &sprites.resource_overlays,
            resource,
            surface_level,
            0x1b,
            2,
            surface,
        );
    }

    if let Some(resource) = second.filter(resource_is_prospectable) {
        if extractive != 0 {
            blit_resource_overlay(
                &sprites.resource_overlays,
                resource,
                extractive,
                2,
                0x1c,
                surface,
            );
        } else if resource_visible_to_active_nation(tile, turn, map) {
            blit_resource_icon(&sprites.resource_icons, resource, 0, 0x1c, surface);
        }
    }

    if second == Some(ResourceKind::Livestock)
        && matches!(first, Some(ResourceKind::Coal | ResourceKind::Iron))
        && surface_level != 0
    {
        blit_resource_overlay(
            &sprites.resource_overlays,
            ResourceKind::Livestock,
            surface_level,
            0x1b,
            0x1c,
            surface,
        );
    }
}

fn resource_is_prospectable(resource: &ResourceKind) -> bool {
    matches!(
        resource,
        ResourceKind::Coal
            | ResourceKind::Iron
            | ResourceKind::Oil
            | ResourceKind::Gems
            | ResourceKind::Gold
    )
}

fn resource_visible_to_active_nation(tile: TileId, turn: &TurnState, map: &MapMgr) -> bool {
    MajorNationId::from_nation(turn.active_nation)
        .is_some_and(|nation| map[tile].development.resource_visible_to_majors[nation])
}

fn blit_resource_icon(
    atlas: &IndexedPicture,
    resource: ResourceKind,
    dest_x: i32,
    dest_y: i32,
    surface: &mut IndexedPicture,
) {
    let source_x = i32::from(resource.retail()) * RESOURCE_ICON_WIDTH;
    surface.blit_keyed(
        atlas,
        IRect::new(
            source_x,
            0,
            source_x + RESOURCE_ICON_WIDTH,
            RESOURCE_ICON_HEIGHT,
        ),
        IVec2::new(dest_x, dest_y),
        RIVER_MASK_TRANSPARENT_INDEX,
    );
}

fn blit_resource_overlay(
    atlas: &IndexedPicture,
    resource: ResourceKind,
    level: u8,
    dest_x: i32,
    dest_y: i32,
    surface: &mut IndexedPicture,
) {
    if level == 0 {
        return;
    }
    let source_base = RESOURCE_OVERLAY_SOURCE_X[usize::from(resource.retail())];
    if source_base < 0 {
        return;
    }
    let source_x =
        i32::from(source_base) - RESOURCE_OVERLAY_WIDTH + i32::from(level) * RESOURCE_OVERLAY_WIDTH;
    surface.blit_keyed(
        atlas,
        IRect::new(
            source_x,
            0,
            source_x + RESOURCE_OVERLAY_WIDTH,
            RESOURCE_OVERLAY_HEIGHT,
        ),
        IVec2::new(dest_x, dest_y),
        RIVER_MASK_TRANSPARENT_INDEX,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::ecs::system::RunSystemOnce;
    use imperialism_simulation::StartGame;

    #[test]
    fn transport_marker_uses_the_no_town_fallback_after_owner_elimination() {
        let mut parts = crate::ui::test_support::beginning_of_game_parts();
        let live = MajorNationId::new(4);
        let removed = MajorNationId::new(1);
        let mut major = parts.nations.major(live).clone();
        let (&disconnected, town) = major.towns.first_mut().unwrap();
        town.transport_linked = false;
        let stale = *parts.nations.major(removed).towns.keys().next().unwrap();
        parts.map[disconnected].owner_nation = Some(TileOwnerTag::from_nation(live.nation()));
        parts.map[stale].owner_nation = Some(TileOwnerTag::from_nation(removed.nation()));
        parts.nations = NationRecords::new(
            indexmap::indexmap! { live => major },
            indexmap::IndexMap::new(),
        );
        let game = parts.with_loaded_stacks();
        let unlinked = game
            .start()
            .run_system_once(terrain_improvements)
            .unwrap()
            .unlinked;
        assert!(unlinked.contains(&disconnected));
        assert!(!unlinked.contains(&stale));
    }
}
