//! Projection and animation of authoritative units on the strategic map.
//!
//! Retail `TMapDialog::DrawOneTile` blits civilians, army-count badges, and ocean
//! action frames into the tile cache. Keep live sprites over the terrain bitmap
//! so scrolling can move an animation without restarting it.

use super::super::{ANIMATOR_TICK, GameSession};
use super::RetailUiAssets;
use super::map_projection::DetailedMapProjection;
use super::{StrategicMapSession, StrategicView};
use super::{TILE_SIZE, VIEWPORT_HEIGHT, VIEWPORT_WIDTH};
use crate::RetailAssetsResource;
use crate::ui::retail::raster::{IndexedRasterExt, indexed_picture};
use crate::ui::retail::resources::CivilianUnitKindRetailResources;
use bevy::prelude::*;
use enum_map::Enum;
use imperialism_core::*;
use imperialism_formats::*;
use std::collections::HashMap;
use std::time::Duration;

const UNIT_TRANSPARENT_INDEX: u8 = 0x10;
const FOREIGN_CIVILIAN_FRAME_INDEX: u8 = 0x13;
const STRATEGIC_NAVAL_FRAME_COUNT: i16 = 18;
const OCEAN_ATLAS_FRAME_COUNT: i16 = 19;
const CIVILIAN_IDLE_PICTURE_BASE: PictureId = PictureId::new(400);
const CIVILIAN_WORKING_PICTURE_BASE: PictureId = PictureId::new(418);
const ARMY_COUNT_PICTURE_IDS: [PictureId; 4] = [
    PictureId::new(570),
    PictureId::new(572),
    PictureId::new(574),
    PictureId::new(576),
];
const SELECTED_ARMY_COUNT_PICTURE_IDS: [PictureId; 4] = [
    PictureId::new(571),
    PictureId::new(573),
    PictureId::new(575),
    PictureId::new(577),
];
const OWNER_FLAG_PICTURE_ID: PictureId = PictureId::new(580);
const FORT_PICTURE_IDS: [PictureId; 3] = [
    PictureId::new(560),
    PictureId::new(561),
    PictureId::new(562),
];
const ORDER_MARKER_PICTURE_ID: PictureId = PictureId::new(806);
const FLEET_ATLAS_PICTURE_BASE: PictureId = PictureId::new(1_380);
// TCivAnimation2: each logical step selects a picture relative to the first one.
struct WorkSequence {
    first: PictureId,
    ticks: u32,
    frames: &'static [u8],
}

impl WorkSequence {
    fn last_frame(&self) -> u8 {
        *self.frames.iter().max().expect("nonempty work sequence")
    }

    const fn new(first: i16, ticks: u32, frames: &'static [u8]) -> Self {
        Self {
            first: PictureId::new(first),
            ticks,
            frames,
        }
    }
}

const WORK_SEQUENCES: CivilianUnitTable<WorkSequence> = CivilianUnitTable::from_array([
    WorkSequence::new(14_000, 5, &[0, 1, 2, 3, 4, 0, 0, 0, 0]),
    WorkSequence::new(14_005, 15, &[0, 1, 2, 3, 1, 1, 1]),
    WorkSequence::new(14_011, 10, &[0, 1]),
    WorkSequence::new(14_015, 7, &[0, 1, 2, 3, 0]),
    WorkSequence::new(14_021, 15, &[0, 1, 2, 1, 1, 1]),
    WorkSequence::new(14_026, 15, &[0, 1]),
    WorkSequence::new(14_030, 7, &[0, 1, 2, 1, 0]),
    WorkSequence::new(14_035, 10, &[0, 0, 0, 1, 0, 0, 1, 2, 0]),
    WorkSequence::new(14_040, 10, &[0, 1, 0, 1, 0]),
]);

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum CivilianPose {
    Idle,
    Selected,
    Working,
    Animated,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum StrategicUnitIdentity {
    Civilian(CivilianUnitId),
    Army(ProvinceId),
    Naval(TileId),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum StrategicUnitSprite {
    Civilian {
        kind: CivilianUnitKind,
        pose: CivilianPose,
        frame: u8,
        owner_badge: Option<u8>,
        framed: bool,
    },
    Army {
        bucket: u8,
        owner_slot: u8,
        fort_level: u8,
        order_marker: u8,
        selected: bool,
    },
    Naval {
        frame: u16,
        selected: bool,
    },
}

#[derive(Component)]
pub(super) struct CivilianWorkAnimation {
    kind: CivilianUnitKind,
    frames: Box<[Handle<Image>]>,
    step: usize,
    timer: Timer,
}

impl CivilianWorkAnimation {
    fn new(kind: CivilianUnitKind, image: impl FnMut(u8) -> Handle<Image>) -> Self {
        Self {
            kind,
            frames: (0..=WORK_SEQUENCES[kind].last_frame()).map(image).collect(),
            step: 0,
            timer: Timer::new(
                ANIMATOR_TICK * WORK_SEQUENCES[kind].ticks,
                TimerMode::Repeating,
            ),
        }
    }

    fn advance(&mut self, delta: Duration, mut draw: impl FnMut() -> i32) -> Option<u8> {
        if !self.timer.tick(delta).just_finished() {
            return None;
        }
        let frames = WORK_SEQUENCES[self.kind].frames;
        let old = frames[self.step];
        for _ in 0..self.timer.times_finished_this_tick() {
            self.step += 1;
            // A rancher draws only when attempting to leave the first frame.
            if self.step == frames.len()
                || (self.kind == CivilianUnitKind::Rancher && draw() % 100 < 50)
            {
                self.step = 0;
            }
        }
        let frame = frames[self.step];
        (frame != old).then_some(frame)
    }
}

#[derive(Component)]
pub(super) struct StrategicSelectionAnimation {
    normal: Handle<Image>,
    alternate: Handle<Image>,
}

pub(super) struct StrategicSelectionPulse {
    timer: Timer,
    phase: bool,
}

impl Default for StrategicSelectionPulse {
    fn default() -> Self {
        Self {
            timer: Timer::new(ANIMATOR_TICK * 15, TimerMode::Repeating),
            phase: false,
        }
    }
}

impl StrategicSelectionPulse {
    fn tick(&mut self, delta: Duration) -> Option<bool> {
        self.timer.tick(delta);
        self.timer.just_finished().then(|| {
            let rendered_phase = self.phase;
            self.phase = !self.phase;
            rendered_phase
        })
    }
}

#[derive(Component)]
pub(super) struct StrategicUnitLayer;

/// Indexed frames and the images composed from them outlive the viewport.
/// The current ship technology determines which fleet atlas is valid.
#[derive(Resource)]
pub(in crate::ui) struct StrategicUnitSprites {
    civilians: HashMap<(CivilianUnitKind, CivilianPose), Vec<IndexedPicture>>,
    army_counts: [IndexedPicture; 4],
    selected_army_counts: [IndexedPicture; 4],
    owner_flags: IndexedPicture,
    forts: [IndexedPicture; 3],
    order_markers: IndexedPicture,
    fleet_frames: Vec<IndexedPicture>,
    fleet_atlas_id: PictureId,
    composed: HashMap<StrategicUnitSprite, Handle<Image>>,
}

pub(super) fn bind_strategic_units(commands: &mut Commands, map: Entity) {
    commands.spawn((
        StrategicUnitLayer,
        Node {
            position_type: PositionType::Absolute,
            left: Val::Px(0.0),
            top: Val::Px(0.0),
            width: Val::Px(VIEWPORT_WIDTH as f32),
            height: Val::Px(VIEWPORT_HEIGHT as f32),
            overflow: Overflow::clip(),
            ..default()
        },
        Pickable::IGNORE,
        ChildOf(map),
    ));
}

pub(super) fn sync_strategic_units(
    mut commands: Commands,
    session: Res<GameSession>,
    map: Res<StrategicMapSession>,
    mut assets: RetailUiAssets,
    mut sprites: ResMut<StrategicUnitSprites>,
    layers: Query<(Entity, Option<&Children>), With<StrategicUnitLayer>>,
    mut units: Query<(&ProjectedUnit, &mut Node)>,
) {
    let state = &session.game;
    let atlas = fleet_atlas_picture_id(state);
    let fleet_changed = sprites.fleet_atlas_id != atlas;
    if fleet_changed {
        sprites.replace_fleet(&assets, atlas);
    }
    for (layer, children) in &layers {
        let StrategicView::Detailed { origin } = map.view else {
            // CommitModeChange frees all animations, including their future RNG draws.
            if children.is_some() {
                commands.entity(layer).despawn_children();
            }
            continue;
        };
        let mut visible = visible_strategic_units(state, origin, map.selection);
        // Keep the animator's registration order. New arrivals are appended
        // in tile order after all surviving sprites, as in TAnimator::AddAnimation.
        if let Some(children) = children {
            let projection = DetailedMapProjection::new(state.map().geometry(), origin);
            for &child in children {
                let Ok((unit, mut node)) = units.get_mut(child) else {
                    continue;
                };
                if fleet_changed && matches!(unit.sprite, StrategicUnitSprite::Naval { .. }) {
                    commands.entity(child).despawn();
                    continue;
                }
                let position = visible
                    .iter()
                    .position(|(next, _)| next == unit)
                    .map(|i| visible.remove(i).1)
                    .or_else(|| unit.retained_animation_position(state, &projection));
                if let Some(position) = position {
                    node.set_if_neq(unit.node(position));
                } else {
                    commands.entity(child).despawn();
                }
            }
        }
        if !visible.is_empty() {
            spawn_units(&mut commands, layer, &mut sprites, &mut assets, visible);
        }
    }
}

fn spawn_units(
    commands: &mut Commands,
    layer: Entity,
    sprites: &mut StrategicUnitSprites,
    assets: &mut RetailUiAssets,
    units: Vec<(ProjectedUnit, IVec2)>,
) {
    let palette = *assets.default_dib_palette();
    for (unit, position) in units {
        let selection = match unit.sprite {
            StrategicUnitSprite::Civilian {
                kind,
                pose: CivilianPose::Selected,
                ..
            } => Some((
                civilian_selection_sprite(kind, false),
                civilian_selection_sprite(kind, true),
            )),
            StrategicUnitSprite::Army { selected: true, .. } => Some((
                army_selection_sprite(unit.sprite, false),
                army_selection_sprite(unit.sprite, true),
            )),
            StrategicUnitSprite::Naval { selected: true, .. } => Some((
                naval_selection_sprite(unit.sprite, false),
                naval_selection_sprite(unit.sprite, true),
            )),
            _ => None,
        };
        let rendered_sprite = selection.map(|(normal, _)| normal).unwrap_or(unit.sprite);
        let Some(image) = unit_sprite_image(sprites, assets, &palette, rendered_sprite) else {
            continue;
        };
        let selection = selection.and_then(|(_, alternate)| {
            Some(StrategicSelectionAnimation {
                normal: image.clone(),
                alternate: unit_sprite_image(sprites, assets, &palette, alternate)?,
            })
        });
        let z = if matches!(unit.sprite, StrategicUnitSprite::Civilian { .. }) {
            2
        } else {
            1
        };
        let mut entity = commands.spawn((
            unit,
            unit.node(position),
            ImageNode::new(image),
            ZIndex(z),
            Pickable::IGNORE,
            ChildOf(layer),
        ));
        if let StrategicUnitSprite::Civilian {
            kind,
            pose: CivilianPose::Animated,
            ..
        } = unit.sprite
        {
            // Bind the short sequence once. Ticks only swap handles and never
            // borrow the image store or the shared sprite cache for writing.
            entity.insert(CivilianWorkAnimation::new(kind, |frame| {
                let sprite = StrategicUnitSprite::Civilian {
                    kind,
                    pose: CivilianPose::Animated,
                    frame,
                    owner_badge: None,
                    framed: false,
                };
                unit_sprite_image(sprites, assets, &palette, sprite)
                    .expect("animation pictures load as a complete sequence")
            }));
        }
        if let Some(selection) = selection {
            entity.insert(selection);
        }
    }
}

pub(super) fn animate_strategic_selection(
    time: Res<Time>,
    mut pulse: Local<StrategicSelectionPulse>,
    mut units: Query<(&StrategicSelectionAnimation, &mut ImageNode)>,
) {
    let Some(outlined) = pulse.tick(time.delta()) else {
        return;
    };
    for (selection, mut image) in &mut units {
        let handle = if outlined {
            &selection.alternate
        } else {
            &selection.normal
        };
        if image.image != *handle {
            image.image.clone_from(handle);
        }
    }
}

pub(super) fn animate_civilian_work(
    time: Res<Time>,
    mut session: ResMut<GameSession>,
    layers: Query<&Children, With<StrategicUnitLayer>>,
    mut units: Query<(&mut CivilianWorkAnimation, &mut ImageNode)>,
) {
    // Visit workers in registration order to preserve their shared RNG draws.
    for children in &layers {
        for child in children {
            let Ok((mut animation, mut image)) = units.get_mut(*child) else {
                continue;
            };
            let Some(frame) = animation.advance(time.delta(), || {
                // A draw changes the shared CRT stream but no displayed game fact.
                // Keep any earlier gameplay change marked for the map renderers.
                session
                    .bypass_change_detection()
                    .game
                    .next_civilian_animation_rand()
            }) else {
                continue;
            };
            image
                .image
                .clone_from(&animation.frames[usize::from(frame)]);
        }
    }
}

impl FromWorld for StrategicUnitSprites {
    fn from_world(world: &mut World) -> Self {
        let assets = world.resource::<RetailAssetsResource>();
        let mut civilians = HashMap::new();
        for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
            for pose in [
                CivilianPose::Idle,
                CivilianPose::Selected,
                CivilianPose::Working,
                CivilianPose::Animated,
            ] {
                if let Some(pictures) = load_civilian_pictures(assets, kind, pose) {
                    civilians.insert((kind, pose), pictures);
                }
            }
        }
        let fleet_atlas_id = fleet_atlas_picture_id(&world.resource::<GameSession>().game);
        Self {
            civilians,
            army_counts: ARMY_COUNT_PICTURE_IDS.map(|id| assets.indexed_picture(id)),
            selected_army_counts: SELECTED_ARMY_COUNT_PICTURE_IDS
                .map(|id| assets.indexed_picture(id)),
            owner_flags: assets.indexed_picture(OWNER_FLAG_PICTURE_ID),
            forts: FORT_PICTURE_IDS.map(|id| assets.indexed_picture(id)),
            order_markers: assets.indexed_picture(ORDER_MARKER_PICTURE_ID),
            fleet_frames: load_fleet_frames(assets, fleet_atlas_id),
            fleet_atlas_id,
            composed: HashMap::new(),
        }
    }
}

impl StrategicUnitSprites {
    fn replace_fleet(&mut self, assets: &RetailAssetsResource, fleet_id: PictureId) {
        self.fleet_frames = load_fleet_frames(assets, fleet_id);
        self.fleet_atlas_id = fleet_id;
        self.composed
            .retain(|sprite, _| !matches!(sprite, StrategicUnitSprite::Naval { .. }));
    }
}

fn load_civilian_pictures(
    assets: &RetailAssetsResource,
    kind: CivilianUnitKind,
    pose: CivilianPose,
) -> Option<Vec<IndexedPicture>> {
    let picture_id = civilian_picture_id(kind, pose);
    if pose == CivilianPose::Animated {
        let last = WORK_SEQUENCES[kind].last_frame();
        return (0..=last)
            .map(|frame| {
                assets
                    .try_indexed_picture(picture_id.offset(i16::from(frame)))
                    .ok()
                    .map(first_tile_frame)
            })
            .collect();
    }
    if let Ok(picture) = assets.try_indexed_picture(picture_id) {
        return Some(vec![first_tile_frame(picture)]);
    }
    assets
        .try_indexed_picture(civilian_picture_id(kind, CivilianPose::Animated))
        .ok()
        .map(|picture| vec![first_tile_frame(picture)])
}

/// TMapMgr::GetUnitOffset selects a static 64-pixel frame for the ledger.
pub(super) fn civilian_ledger_picture(unit: &CivilianUnitState) -> Option<PictureId> {
    if unit.registered() {
        return Some(PictureId::new(0x226));
    }
    // TMacViewMgr skips the fisherman slot in each atlas group.
    if unit.unit_type() == CivilianUnitKind::Fisherman {
        return None;
    }
    let pose = if unit.order().is_selectable() {
        CivilianPose::Idle
    } else {
        CivilianPose::Working
    };
    Some(civilian_picture_id(unit.unit_type(), pose))
}

fn civilian_picture_id(kind: CivilianUnitKind, pose: CivilianPose) -> PictureId {
    match pose {
        CivilianPose::Idle => CIVILIAN_IDLE_PICTURE_BASE.offset(i16::from(kind.sprite_class())),
        CivilianPose::Selected => {
            CIVILIAN_IDLE_PICTURE_BASE.offset(9 + i16::from(kind.sprite_class()))
        }
        CivilianPose::Working => {
            CIVILIAN_WORKING_PICTURE_BASE.offset(i16::from(kind.sprite_class()))
        }
        CivilianPose::Animated => WORK_SEQUENCES[kind].first,
    }
}

fn load_fleet_frames(assets: &RetailAssetsResource, atlas_id: PictureId) -> Vec<IndexedPicture> {
    let atlas = assets.indexed_picture(atlas_id);
    (0..OCEAN_ATLAS_FRAME_COUNT as u32)
        .filter_map(|frame| {
            let x = frame * TILE_SIZE as u32;
            (x + TILE_SIZE as u32 <= atlas.width)
                .then(|| atlas.crop(IRect::new(x as i32, 0, x as i32 + TILE_SIZE, TILE_SIZE)))
        })
        .collect()
}

fn first_tile_frame(picture: IndexedPicture) -> IndexedPicture {
    let width = picture.width.min(TILE_SIZE as u32);
    let height = picture.height.min(TILE_SIZE as u32);
    if picture.width == width && picture.height == height {
        picture
    } else {
        picture.crop(IRect::new(0, 0, width as i32, height as i32))
    }
}

fn unit_sprite_image(
    sprites: &mut StrategicUnitSprites,
    assets: &mut RetailUiAssets,
    palette: &DibPalette,
    sprite: StrategicUnitSprite,
) -> Option<Handle<Image>> {
    if let Some(handle) = sprites.composed.get(&sprite) {
        return Some(handle.clone());
    }
    let picture = compose_unit_sprite(sprites, sprite)?;
    let handle = assets.add_image(picture.to_keyed_image(palette, UNIT_TRANSPARENT_INDEX));
    sprites.composed.insert(sprite, handle.clone());
    Some(handle)
}

fn compose_unit_sprite(
    sprites: &StrategicUnitSprites,
    sprite: StrategicUnitSprite,
) -> Option<IndexedPicture> {
    match sprite {
        StrategicUnitSprite::Civilian {
            kind,
            pose,
            frame,
            owner_badge,
            framed,
        } => {
            let mut picture = sprites
                .civilians
                .get(&(kind, pose))?
                .get(usize::from(frame))?
                .clone();
            if let Some(slot) = owner_badge {
                let source_x = i32::from(slot) * 9;
                picture.blit_keyed(
                    &sprites.owner_flags,
                    IRect::new(source_x, 0, source_x + 9, 6),
                    IVec2::new(28, 2),
                    UNIT_TRANSPARENT_INDEX,
                );
            }
            if framed {
                let mut framed = indexed_picture(
                    picture.width as i32 + 2,
                    picture.height as i32 + 2,
                    UNIT_TRANSPARENT_INDEX,
                );
                framed.blit_keyed_at(&picture, IVec2::ONE, UNIT_TRANSPARENT_INDEX);
                framed.frame_rect(
                    IRect::new(0, 0, framed.width as i32, framed.height as i32),
                    FOREIGN_CIVILIAN_FRAME_INDEX,
                );
                picture = framed;
            }
            Some(picture)
        }
        StrategicUnitSprite::Army {
            bucket,
            owner_slot,
            fort_level,
            order_marker,
            selected,
        } => {
            let counts = if selected {
                &sprites.selected_army_counts
            } else {
                &sprites.army_counts
            };
            let count = counts.get(usize::from(bucket))?;
            let mut picture = indexed_picture(TILE_SIZE, TILE_SIZE, UNIT_TRANSPARENT_INDEX);
            picture.blit_keyed_at(count, IVec2::ZERO, UNIT_TRANSPARENT_INDEX);
            let source_x = i32::from(owner_slot) * 9;
            picture.blit_keyed(
                &sprites.owner_flags,
                IRect::new(source_x, 0, source_x + 9, 6),
                IVec2::new(7, 2),
                UNIT_TRANSPARENT_INDEX,
            );
            if fort_level > 0 {
                picture.blit_keyed_at(
                    sprites.forts.get(usize::from(fort_level - 1))?,
                    IVec2::ZERO,
                    UNIT_TRANSPARENT_INDEX,
                );
            }
            if order_marker > 0 {
                let source_x = (i32::from(order_marker) - 1) * TILE_SIZE;
                picture.blit_keyed(
                    &sprites.order_markers,
                    IRect::new(source_x, 0, source_x + TILE_SIZE, TILE_SIZE),
                    IVec2::ZERO,
                    UNIT_TRANSPARENT_INDEX,
                );
            }
            Some(picture)
        }
        StrategicUnitSprite::Naval { frame, .. } => {
            sprites.fleet_frames.get(usize::from(frame)).cloned()
        }
    }
}

pub(super) fn fleet_atlas_picture_id(state: &GameState) -> PictureId {
    let nation = MajorNationId::from_nation(state.turn().active_nation)
        .expect("strategic map requires an active major nation");
    let status = &state.technology().research_status_by_nation[nation];
    let variant = fleet_atlas_variant(
        status[Technology::AdvancedIronWorking],
        status[Technology::MarineEngineering],
    );
    FLEET_ATLAS_PICTURE_BASE.offset(i16::from(nation.get()) + variant * 7)
}

fn fleet_atlas_variant(
    advanced_iron_working: TechnologyResearchStatus,
    marine_engineering: TechnologyResearchStatus,
) -> i16 {
    if marine_engineering != TechnologyResearchStatus::NotStarted {
        2
    } else if advanced_iron_working != TechnologyResearchStatus::NotStarted {
        1
    } else {
        0
    }
}

fn visible_strategic_units(
    state: &GameState,
    view_origin: TileId,
    selection: StrategicSelection,
) -> Vec<(ProjectedUnit, IVec2)> {
    let mut units = Vec::new();
    let selected_navy_tile = selection.navy().and_then(|focus| {
        let zone = focus.zone(state)?;
        state
            .ocean()
            .zones
            .get(usize::from(zone.get()))?
            .zone()
            .active_tile
    });
    let projection = DetailedMapProjection::new(state.map().geometry(), view_origin);
    // Gather candidates in one roster pass. Only the core resolves a stack.
    // Always emit in tile order, which determines the animation RNG order.
    let mut civilians = HashMap::new();
    for (id, unit) in state.civilian_units() {
        let Some(tile) = unit.location().tile() else {
            continue;
        };
        if projection.tile_origin(tile).is_some() {
            civilians
                .entry(tile)
                .and_modify(|single| *single = None)
                .or_insert(Some((id, unit)));
        }
    }
    let mut armies = None;
    for projected in projection.visible_tiles() {
        let tile = projected.tile;
        let sprites = [
            army_badge_on_tile(state, tile, selection.army(), &mut armies),
            naval_marker_on_tile(state, tile, selected_navy_tile),
            civilians
                .get(&tile)
                .and_then(|&single| civilian_on_tile(state, tile, selection.civilian(), single)),
        ];
        units.extend(
            sprites
                .into_iter()
                .flatten()
                .map(|unit| (unit, projected.origin)),
        );
    }
    units
}

#[derive(Component, Clone, Copy, Eq, PartialEq)]
pub(super) struct ProjectedUnit {
    identity: StrategicUnitIdentity,
    sprite: StrategicUnitSprite,
}

impl ProjectedUnit {
    fn retained_animation_position(
        self,
        state: &GameState,
        projection: &DetailedMapProjection,
    ) -> Option<IVec2> {
        let StrategicUnitIdentity::Civilian(id) = self.identity else {
            return None;
        };
        if !matches!(
            self.sprite,
            StrategicUnitSprite::Civilian {
                pose: CivilianPose::Animated,
                ..
            }
        ) {
            return None;
        }
        let tile = state.civilian_unit(id)?.location().tile()?;
        let position = projection.animation_origin(tile)?;
        (civilian_on_tile(state, tile, None, None)? == self).then_some(position)
    }

    fn node(self, position: IVec2) -> Node {
        let margin = i32::from(matches!(
            self.sprite,
            StrategicUnitSprite::Civilian { framed: true, .. }
        ));
        let size = px(TILE_SIZE + 2 * margin);
        Node {
            position_type: PositionType::Absolute,
            left: px(position.x - margin),
            top: px(position.y - margin),
            width: size,
            height: size,
            ..default()
        }
    }
}

fn civilian_on_tile(
    state: &GameState,
    tile: TileId,
    selected: Option<CivilianUnitId>,
    single: Option<(CivilianUnitId, &CivilianUnitState)>,
) -> Option<ProjectedUnit> {
    if state.map()[tile].terrain == TerrainKind::Water {
        return None;
    }
    if !civilian_tile_is_visible(state.map()[tile].owner_nation, state.turn().active_nation) {
        return None;
    }
    let (id, unit) =
        single.or_else(|| chained_civilian_on_tile(state, tile, state.turn().active_nation))?;
    if unit.registered() {
        return None;
    }
    Some(ProjectedUnit {
        identity: StrategicUnitIdentity::Civilian(id),
        sprite: civilian_sprite(unit, state.turn().active_nation, selected == Some(id)),
    })
}

fn army_badge_on_tile(
    state: &GameState,
    tile: TileId,
    selected: Option<ProvinceId>,
    armies: &mut Option<ProvinceTable<Option<u16>>>,
) -> Option<ProjectedUnit> {
    let tile_state = state.map()[tile];
    if tile_state.flags.bits() & 3 == 0 || tile_state.gate == 0 {
        return None;
    }
    let province = tile_state.province?;
    // A sea-only viewport never needs army counts. Distinguish an empty
    // province from one containing only garrison fillers (badge zero).
    let displayed = armies.get_or_insert_with(|| {
        let mut counts = ProvinceTable::<Option<u16>>::default();
        for (_, unit) in state.military_units() {
            if let Some(province) = unit.stationed_province() {
                let total = counts[province].get_or_insert(0);
                if !garrison_filler(unit.unit_type()) {
                    *total += 1;
                }
            }
        }
        counts
    })[province]?;
    Some(ProjectedUnit {
        identity: StrategicUnitIdentity::Army(province),
        sprite: StrategicUnitSprite::Army {
            bucket: army_count_bucket(displayed),
            owner_slot: owner_flag_slot(tile_state.owner_nation),
            fort_level: state.map().provinces[province].fort_level().retail() as u8,
            order_marker: u8::try_from(tile_state.per_tile_visited).unwrap_or(0),
            selected: selected == Some(province),
        },
    })
}

fn army_selection_sprite(sprite: StrategicUnitSprite, selected: bool) -> StrategicUnitSprite {
    let StrategicUnitSprite::Army {
        bucket,
        owner_slot,
        fort_level,
        order_marker,
        ..
    } = sprite
    else {
        unreachable!("army selection animation requires an army sprite")
    };
    StrategicUnitSprite::Army {
        bucket,
        owner_slot,
        fort_level,
        order_marker,
        selected,
    }
}

fn naval_selection_sprite(sprite: StrategicUnitSprite, alternate: bool) -> StrategicUnitSprite {
    let StrategicUnitSprite::Naval { frame, .. } = sprite else {
        unreachable!("navy selection animation requires a naval sprite")
    };
    StrategicUnitSprite::Naval {
        frame: frame + u16::from(alternate),
        selected: alternate,
    }
}

fn naval_marker_on_tile(
    state: &GameState,
    tile: TileId,
    selected: Option<TileId>,
) -> Option<ProjectedUnit> {
    if state.map()[tile].terrain != TerrainKind::Water {
        return None;
    }
    let frame = naval_action_frame(state.map()[tile].action)?;
    Some(ProjectedUnit {
        identity: StrategicUnitIdentity::Naval(tile),
        sprite: StrategicUnitSprite::Naval {
            frame,
            selected: selected == Some(tile),
        },
    })
}

fn chained_civilian_on_tile(
    state: &GameState,
    tile: TileId,
    active: NationId,
) -> Option<(CivilianUnitId, &CivilianUnitState)> {
    let selected = state
        .civilian_on_tile_for_nation(tile, active)
        .or_else(|| {
            let id = state.civilian_chain_head_on_tile(tile)?;
            Some((id, state.civilian_unit(id)?))
        })?;
    (!selected.1.registered()).then_some(selected)
}

fn civilian_sprite(
    unit: &CivilianUnitState,
    active: NationId,
    selected: bool,
) -> StrategicUnitSprite {
    let foreign = unit.owner_nation() != active;
    StrategicUnitSprite::Civilian {
        kind: unit.unit_type(),
        pose: civilian_pose(unit.order(), foreign, selected),
        frame: 0,
        owner_badge: foreign
            .then(|| owner_flag_slot(Some(TileOwnerTag::from_nation(unit.owner_nation())))),
        framed: foreign,
    }
}

fn civilian_selection_sprite(kind: CivilianUnitKind, outlined: bool) -> StrategicUnitSprite {
    StrategicUnitSprite::Civilian {
        kind,
        pose: if outlined {
            CivilianPose::Selected
        } else {
            CivilianPose::Idle
        },
        frame: 0,
        owner_badge: None,
        framed: false,
    }
}

fn civilian_pose(order: &CivilianWorkOrder, foreign: bool, selected: bool) -> CivilianPose {
    if selected && order.is_selectable() && !foreign {
        CivilianPose::Selected
    } else if civilian_uses_work_animation(order) && !foreign {
        CivilianPose::Animated
    } else if order.is_selectable() {
        CivilianPose::Idle
    } else {
        CivilianPose::Working
    }
}

fn civilian_uses_work_animation(order: &CivilianWorkOrder) -> bool {
    !order.is_selectable()
        && !matches!(
            order,
            CivilianWorkOrder::Done | CivilianWorkOrder::Redeploy { .. }
        )
}

fn civilian_tile_is_visible(owner: Option<TileOwnerTag>, active: NationId) -> bool {
    match owner {
        Some(owner) if owner.get() >= MajorNationId::COUNT => true,
        Some(owner) => owner.nation() == Some(active),
        None => false,
    }
}

fn garrison_filler(kind: MilitaryUnitKind) -> bool {
    matches!(
        kind,
        MilitaryUnitKind::Minutemen | MilitaryUnitKind::Militia | MilitaryUnitKind::Conscripts
    )
}

fn army_count_bucket(displayed: u16) -> u8 {
    match displayed {
        0 => 0,
        1..=5 => 1,
        6..=10 => 2,
        _ => 3,
    }
}

fn owner_flag_slot(owner: Option<TileOwnerTag>) -> u8 {
    match owner {
        Some(owner) if owner.get() < MajorNationId::COUNT => owner.get(),
        _ => MajorNationId::COUNT,
    }
}

fn naval_action_frame(action: Option<TileAction>) -> Option<u16> {
    let frame = action?.retail();
    (0..STRATEGIC_NAVAL_FRAME_COUNT)
        .contains(&frame)
        .then_some(frame as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::{
        beginning_map_view_origin, beginning_of_game_parts_with, beginning_of_game_with,
        strategic_map_beginning_context,
    };

    fn fixture_state() -> GameState {
        beginning_of_game_with(strategic_map_beginning_context())
    }

    fn civilian(
        id: i32,
        kind: CivilianUnitKind,
        owner: NationId,
        tile: TileId,
        order: CivilianWorkOrder,
        registered: bool,
    ) -> (CivilianUnitId, CivilianUnitState) {
        let id = CivilianUnitId::from_serialized(id);
        let state = CivilianUnitState::new(
            owner,
            kind,
            CivilianLocation::OnMap(tile),
            order,
            owner,
            0,
            registered,
        )
        .expect("test civilian is internally consistent");
        (id, state)
    }

    #[test]
    fn idle_and_sleeping_civilians_use_the_idle_atlas_class() {
        assert_eq!(
            civilian_pose(&CivilianWorkOrder::Idle, false, false),
            CivilianPose::Idle
        );
        assert_eq!(
            civilian_pose(&CivilianWorkOrder::Sleep, false, false),
            CivilianPose::Idle
        );
        assert_eq!(
            civilian_pose(
                &CivilianWorkOrder::Redeploy {
                    source: TileId::new(1),
                    turns: 1,
                },
                false,
                false,
            ),
            CivilianPose::Working
        );
        assert_eq!(
            civilian_pose(
                &CivilianWorkOrder::Prospect {
                    source: TileId::new(1),
                    turns: 1,
                },
                false,
                false,
            ),
            CivilianPose::Animated
        );
        assert_eq!(
            civilian_pose(
                &CivilianWorkOrder::Prospect {
                    source: TileId::new(1),
                    turns: 1,
                },
                true,
                false,
            ),
            CivilianPose::Working
        );
    }

    #[test]
    fn selected_idle_civilian_uses_the_white_outline_atlas_group() {
        assert_eq!(
            civilian_pose(&CivilianWorkOrder::Idle, false, true),
            CivilianPose::Selected
        );
        assert_eq!(
            civilian_picture_id(CivilianUnitKind::Engineer, CivilianPose::Selected),
            PictureId::new(409)
        );
    }

    #[test]
    fn selected_civilian_projection_uses_the_white_outline_sprite() {
        let state = fixture_state();
        let active = state.turn().active_nation;
        let (selected, tile) = state
            .civilian_units()
            .find_map(|(id, unit)| {
                (unit.owner_nation() == active
                    && unit.order().is_selectable()
                    && !unit.registered())
                .then(|| unit.location().tile().map(|tile| (id, tile)))
                .flatten()
            })
            .expect("opening save has an idle field civilian");
        let view_origin = state.map().viewport_origin_centered_on(tile);

        let (projected, _) = visible_strategic_units(
            &state,
            view_origin,
            StrategicSelection::Civilian(Some(selected)),
        )
        .into_iter()
        .find(|(unit, _)| unit.identity == StrategicUnitIdentity::Civilian(selected))
        .expect("selected civilian is visible");
        assert!(matches!(
            projected.sprite,
            StrategicUnitSprite::Civilian {
                pose: CivilianPose::Selected,
                ..
            }
        ));
    }

    #[test]
    fn rancher_draws_from_the_shared_crt_stream_only_on_attempts_to_leave_frame_zero() {
        let mut game = fixture_state();
        let mut animation = CivilianWorkAnimation::new(CivilianUnitKind::Rancher, |_| default());
        // TCivAnimation2::Tick with srand(1). The third interval returns from
        // frame one without consuming the next gameplay draw.
        for (frame, state) in [
            (0, 2_745_024),
            (1, 3_357_800_067),
            (0, 3_357_800_067),
            (0, 415_139_642),
            (0, 3_884_216_597),
            (1, 3_403_800_452),
            (0, 3_403_800_452),
            (0, 1_030_492_215),
            (1, 752_224_798),
            (0, 752_224_798),
            (1, 1_924_036_713),
            (0, 1_924_036_713),
        ] {
            let before = *game.rng();
            assert_eq!(
                animation.advance(Duration::from_millis(479), || game
                    .next_civilian_animation_rand()),
                None
            );
            assert_eq!(*game.rng(), before);
            animation.advance(Duration::from_millis(1), || {
                game.next_civilian_animation_rand()
            });
            assert_eq!(animation.step, frame);
            assert_eq!(game.rng().crt_rand.state(), state);
        }
    }

    #[test]
    fn every_work_sequence_loops_through_only_its_own_atlas_frames() {
        for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
            let sequence = &WORK_SEQUENCES[kind];
            let mut animation = CivilianWorkAnimation::new(kind, |_| default());
            let mut image = 0;
            let mut draws = 0;
            for expected in sequence
                .frames
                .iter()
                .cycle()
                .skip(1)
                .take(sequence.frames.len())
            {
                if let Some(frame) = animation.advance(ANIMATOR_TICK * sequence.ticks, || {
                    draws += 1;
                    50
                }) {
                    image = frame;
                }
                assert_eq!(image, *expected, "{kind:?}");
            }
            assert_eq!(animation.step, 0);
            assert_eq!(draws, i32::from(kind == CivilianUnitKind::Rancher));
        }
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn capital_site_minimap_moves_terrain_and_stationed_army_together() -> anyhow::Result<()> {
        use super::super::{
            MiniMap, StrategicBaseTerrainCanvas, StrategicTerrainArt,
            compose_strategic_map_picture_with_city_overlay,
        };
        use crate::{AppState, ui};
        use bevy::camera::NormalizedRenderTarget;
        use bevy::picking::backend::HitData;
        use bevy::picking::events::{Pointer, PointerClick, PointerPress};
        use bevy::picking::pointer::{Location, PointerButton, PointerId};
        use bevy::ui::RelativeCursorPosition;

        let game = fixture_state();
        // Keep the viewport away from the minimap's clipped ends.
        let (province, tile) = game
            .military_units()
            .find_map(|(_, unit)| {
                let province = unit.stationed_province()?;
                let tile = game.map().provinces[province].city_tile()?;
                let (row, column) = game.map().geometry().row_column(tile);
                ((18..=41).contains(&row) && (10..=97).contains(&column))
                    .then_some((province, tile))
            })
            .expect("fixture contains an inland army");
        let origin = game.map().viewport_origin_centered_on(tile);
        let target = game.map().scrolled_viewport_origin(origin, 0, 1);
        let mut app = ui::test_support::retail_app(AppState::CitySite)?;
        ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicMapSession::from_origin(origin))
            .add_plugins(ui::CitySitePlugin);
        app.update();

        let canvas = app
            .world_mut()
            .query_filtered::<Entity, With<StrategicBaseTerrainCanvas>>()
            .single(app.world())?;
        let image = app.world().get::<ImageNode>(canvas).unwrap().image.clone();
        let verify_terrain = |world: &World, origin| {
            let expected = compose_strategic_map_picture_with_city_overlay(
                &world.resource::<GameSession>().game,
                origin,
                None,
                false,
                world.resource::<StrategicTerrainArt>().sprites(),
            )
            .to_image(
                world
                    .resource::<RetailAssetsResource>()
                    .default_dib_palette(),
            );
            assert!(world.resource::<Assets<Image>>().get(&image).unwrap().data == expected.data);
        };
        verify_terrain(app.world(), origin);
        let mut army = app.world_mut().query::<(Entity, &ProjectedUnit, &Node)>();
        let (badge, _, node) = army
            .iter(app.world())
            .find(|(_, unit, _)| unit.identity == StrategicUnitIdentity::Army(province))
            .expect("stationed army is visible");
        let Val::Px(left) = node.left else {
            panic!("pixel-positioned army badge")
        };
        let intro = app
            .world_mut()
            .query_filtered::<Entity, With<ui::window::ModalWindow>>()
            .single(app.world())?;
        app.world_mut().despawn(intro);
        app.update();

        // One cell east of the interior marker center in the 113x65 minimap.
        let entity = app
            .world_mut()
            .query_filtered::<Entity, With<MiniMap>>()
            .single(app.world())?;
        let position = Vec2::new(58.5, 34.5);
        app.world_mut()
            .entity_mut(entity)
            .insert(RelativeCursorPosition {
                normalized: Some(position / Vec2::new(113., 65.) - Vec2::splat(0.5)),
                cursor_over: true,
            });
        let pointer = || {
            Pointer::new(
                PointerId::Mouse,
                Location {
                    target: NormalizedRenderTarget::None {
                        width: 113,
                        height: 65,
                    },
                    position,
                },
            )
        };
        let hit = || HitData::new(Entity::PLACEHOLDER, 0., None, None);
        app.world_mut().trigger(PointerPress {
            entity,
            pointer: pointer(),
            button: PointerButton::Primary,
            hit: hit(),
            count: 1,
        });
        app.world_mut().trigger(PointerClick {
            entity,
            pointer: pointer(),
            button: PointerButton::Primary,
            hit: hit(),
            count: 1,
            duration: Duration::ZERO,
        });
        app.update();
        assert_eq!(
            app.world().resource::<StrategicMapSession>().view,
            StrategicView::Detailed { origin: target }
        );
        verify_terrain(app.world(), target);
        assert_eq!(
            app.world().get::<Node>(badge).unwrap().left,
            px(left - TILE_SIZE as f32)
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn map_pan_preserves_rancher_timing_and_overview_frees_the_animation() -> anyhow::Result<()> {
        use crate::{AppState, ui};
        use bevy::time::TimeUpdateStrategy;
        use bevy::window::PrimaryWindow;

        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let nation = parts.turn.active_nation;
        let tile = parts
            .civilian_units
            .values()
            .find(|unit| unit.nation() == nation)
            .and_then(|unit| unit.location().tile())
            .unwrap();
        let (id, unit) = civilian(
            1,
            CivilianUnitKind::Rancher,
            nation,
            tile,
            CivilianWorkOrder::DevelopResource {
                source: tile,
                turns: 2,
            },
            false,
        );
        parts.civilian_units.clear();
        parts.civilian_units.insert(id, unit);
        let game = GameState::from_parts(parts);
        let origin = game.map().viewport_origin_centered_on(tile);
        let mut app = ui::test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicMapSession::from_origin(origin))
            .insert_resource(TimeUpdateStrategy::ManualDuration(Duration::from_millis(
                160,
            )))
            .init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(super::super::StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();
        let mut workers = app
            .world_mut()
            .query_filtered::<Entity, With<CivilianWorkAnimation>>();
        let worker = workers.single(app.world())?;
        let left = app.world().get::<Node>(worker).unwrap().left;
        let rng = |app: &App| {
            app.world()
                .resource::<GameSession>()
                .game
                .rng()
                .crt_rand
                .state()
        };
        let initial_tick = app.world().resource_ref::<GameSession>().last_changed();
        assert_eq!(rng(&app), 1);
        app.update();
        let mut view = app.world().resource::<StrategicMapSession>().view;
        view.scroll(
            &app.world().resource::<GameSession>().game,
            super::super::MapEdges::RIGHT,
        );
        app.world_mut().resource_mut::<StrategicMapSession>().view = view;
        app.update();
        assert_ne!(app.world().get::<Node>(worker).unwrap().left, left);
        assert_eq!(rng(&app), 1);
        let frame_zero = app.world().get::<ImageNode>(worker).unwrap().image.clone();
        let bound_images = app.world().resource_ref::<Assets<Image>>().last_changed();
        app.update();
        assert_eq!(rng(&app), 2_745_024);
        for _ in 0..3 {
            app.update();
        }
        assert_eq!(workers.single(app.world())?, worker);
        assert_eq!(
            app.world()
                .get::<CivilianWorkAnimation>(worker)
                .unwrap()
                .step,
            1
        );
        assert_eq!(rng(&app), 3_357_800_067);
        assert_ne!(
            app.world().get::<ImageNode>(worker).unwrap().image,
            frame_zero
        );
        assert_eq!(
            app.world().resource_ref::<Assets<Image>>().last_changed(),
            bound_images
        );
        assert_eq!(
            app.world().resource_ref::<GameSession>().last_changed(),
            initial_tick
        );

        view.toggle_zoom(&app.world().resource::<GameSession>().game);
        app.world_mut().resource_mut::<StrategicMapSession>().view = view;
        for _ in 0..6 {
            app.update();
        }
        assert_eq!(workers.iter(app.world()).count(), 0);
        assert_eq!(rng(&app), 3_357_800_067);
        Ok(())
    }

    #[test]
    fn selection_pulse_only_writes_a_changed_frame_and_needs_no_asset_store() {
        let mut images = Assets::<Image>::default();
        let normal = images.add(Image::default());
        let alternate = images.add(Image::default());
        let mut app = App::new();
        app.init_resource::<Time>()
            .add_systems(Update, animate_strategic_selection);
        let unit = app
            .world_mut()
            .spawn((
                ImageNode::new(normal.clone()),
                StrategicSelectionAnimation {
                    normal,
                    alternate: alternate.clone(),
                },
            ))
            .id();
        let initial = app
            .world()
            .entity(unit)
            .get_ref::<ImageNode>()
            .unwrap()
            .last_changed();
        app.world_mut()
            .resource_mut::<Time>()
            .advance_by(Duration::from_millis(480));
        app.update();
        assert_eq!(
            app.world()
                .entity(unit)
                .get_ref::<ImageNode>()
                .unwrap()
                .last_changed(),
            initial
        );
        app.update();
        assert_eq!(app.world().get::<ImageNode>(unit).unwrap().image, alternate);
    }

    #[test]
    fn selected_civilian_pulse_matches_the_retail_thirty_tick_phase_flip() {
        let mut pulse = StrategicSelectionPulse::default();
        assert_eq!(pulse.tick(Duration::from_millis(479)), None);
        assert_eq!(pulse.tick(Duration::from_millis(1)), Some(false));
        assert_eq!(pulse.tick(Duration::from_millis(480)), Some(true));
        assert_eq!(
            civilian_selection_sprite(CivilianUnitKind::Engineer, false),
            StrategicUnitSprite::Civilian {
                kind: CivilianUnitKind::Engineer,
                pose: CivilianPose::Idle,
                frame: 0,
                owner_badge: None,
                framed: false,
            }
        );
        assert_eq!(
            civilian_selection_sprite(CivilianUnitKind::Engineer, true),
            StrategicUnitSprite::Civilian {
                kind: CivilianUnitKind::Engineer,
                pose: CivilianPose::Selected,
                frame: 0,
                owner_badge: None,
                framed: false,
            }
        );
    }

    #[test]
    fn selected_army_projection_uses_the_alternate_count_phase() {
        let state = fixture_state();
        let (province, tile) = state
            .military_units()
            .find_map(|(_, unit)| {
                unit.stationed_province().and_then(|province| {
                    state.map().provinces[province]
                        .city_tile()
                        .map(|tile| (province, tile))
                })
            })
            .expect("opening save has a stationed army");
        let view_origin = state.map().viewport_origin_centered_on(tile);

        let (projected, _) =
            visible_strategic_units(&state, view_origin, StrategicSelection::Army(province))
                .into_iter()
                .find(|(unit, _)| unit.identity == StrategicUnitIdentity::Army(province))
                .expect("selected army is visible");
        assert!(matches!(
            projected.sprite,
            StrategicUnitSprite::Army { selected: true, .. }
        ));
    }

    #[test]
    fn civilian_sprite_classes_match_the_retail_order_type_table() {
        assert_eq!(CivilianUnitKind::Engineer.sprite_class(), 0);
        assert_eq!(CivilianUnitKind::Farmer.sprite_class(), 1);
        assert_eq!(CivilianUnitKind::Miner.sprite_class(), 2);
        assert_eq!(CivilianUnitKind::Prospector.sprite_class(), 3);
        assert_eq!(CivilianUnitKind::Developer.sprite_class(), 4);
        assert_eq!(CivilianUnitKind::Fisherman.sprite_class(), 5);
        assert_eq!(CivilianUnitKind::Forester.sprite_class(), 6);
        assert_eq!(CivilianUnitKind::Rancher.sprite_class(), 7);
        assert_eq!(CivilianUnitKind::Driller.sprite_class(), 8);
    }

    #[test]
    fn civilian_projection_uses_tile_order_and_resolves_only_the_displayed_stack_entry() {
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let active = parts.turn.active_nation;
        let foreign = NationId::new((active.get() + 1) % MajorNationId::COUNT);
        let origin = parts.map.geometry().tile(12, 12).unwrap();
        let [first, second, third] =
            [13, 14, 15].map(|column| parts.map.geometry().tile(12, column).unwrap());
        parts.civilian_units.clear();
        // Registration order opposes viewport order. A foreign unit is on
        // top of the first stack and the final civilian is off duty.
        for (serial, tile, owner, registered) in [
            (1, second, active, false),
            (2, first, active, false),
            (3, first, foreign, false),
            (4, third, active, true),
        ] {
            parts.map[tile].terrain = TerrainKind::Plains;
            parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(active));
            let (id, unit) = civilian(
                serial,
                CivilianUnitKind::Rancher,
                owner,
                tile,
                CivilianWorkOrder::Idle,
                registered,
            );
            parts.civilian_units.insert(id, unit);
        }
        let game = GameState::from_parts(parts);
        let displayed = visible_strategic_units(&game, origin, StrategicSelection::None)
            .into_iter()
            .filter_map(|(unit, _)| match unit.identity {
                StrategicUnitIdentity::Civilian(id) => Some(id),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            displayed,
            [
                CivilianUnitId::from_serialized(2),
                CivilianUnitId::from_serialized(1)
            ]
        );
    }

    #[test]
    fn loader_stack_prefers_the_active_nation_below_a_foreign_head() {
        let tile = TileId::new(10);
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let active = parts.turn.active_nation;
        let foreign = NationId::new((active.get() + 1) % MajorNationId::COUNT);
        let active_unit = civilian(
            1,
            CivilianUnitKind::Engineer,
            active,
            tile,
            CivilianWorkOrder::Idle,
            false,
        );
        let foreign_head = civilian(
            2,
            CivilianUnitKind::Miner,
            foreign,
            tile,
            CivilianWorkOrder::Idle,
            false,
        );
        parts.civilian_units.clear();
        parts.civilian_units.insert(active_unit.0, active_unit.1);
        parts.civilian_units.insert(foreign_head.0, foreign_head.1);
        let state = GameState::from_parts(parts);

        assert_eq!(
            state.civilian_chain_head_on_tile(tile),
            Some(foreign_head.0)
        );
        let (id, selected) = chained_civilian_on_tile(&state, tile, active).unwrap();
        assert_eq!(id, active_unit.0);
        assert_eq!(selected.unit_type(), CivilianUnitKind::Engineer);
    }

    #[test]
    fn registered_civilians_are_not_drawn_as_field_units() {
        let tile = TileId::new(10);
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let active = parts.turn.active_nation;
        let unit = civilian(
            1,
            CivilianUnitKind::Miner,
            active,
            tile,
            CivilianWorkOrder::Idle,
            true,
        );
        parts.civilian_units.clear();
        parts.civilian_units.insert(unit.0, unit.1);
        let state = GameState::from_parts(parts);
        assert!(chained_civilian_on_tile(&state, tile, active).is_none());
    }

    #[test]
    fn stacking_falls_back_to_the_foreign_chain_head() {
        let tile = TileId::new(10);
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let active = parts.turn.active_nation;
        let foreign = NationId::new((active.get() + 1) % MajorNationId::COUNT);
        let unit = civilian(
            1,
            CivilianUnitKind::Miner,
            foreign,
            tile,
            CivilianWorkOrder::Idle,
            false,
        );
        parts.civilian_units.clear();
        parts.civilian_units.insert(unit.0, unit.1);
        let state = GameState::from_parts(parts);

        assert_eq!(
            chained_civilian_on_tile(&state, tile, active).unwrap().0,
            unit.0
        );
    }

    #[test]
    fn civilians_are_hidden_on_foreign_great_power_land() {
        let active = NationId::new(6);
        assert!(civilian_tile_is_visible(
            Some(TileOwnerTag::from_nation(active)),
            active
        ));
        assert!(!civilian_tile_is_visible(
            Some(TileOwnerTag::from_nation(NationId::new(0))),
            active
        ));
        assert!(civilian_tile_is_visible(Some(TileOwnerTag::new(8)), active));
        assert!(!civilian_tile_is_visible(None, active));
    }

    #[test]
    fn army_count_buckets_match_retail_thresholds() {
        assert_eq!(army_count_bucket(0), 0);
        assert_eq!(army_count_bucket(1), 1);
        assert_eq!(army_count_bucket(5), 1);
        assert_eq!(army_count_bucket(6), 2);
        assert_eq!(army_count_bucket(10), 2);
        assert_eq!(army_count_bucket(11), 3);
        assert!(garrison_filler(MilitaryUnitKind::Minutemen));
        assert!(garrison_filler(MilitaryUnitKind::Militia));
        assert!(garrison_filler(MilitaryUnitKind::Conscripts));
        assert!(!garrison_filler(MilitaryUnitKind::Regulars));
    }

    #[test]
    fn army_badge_uses_the_displayed_top_down_coordinates() {
        let count = IndexedPicture {
            width: 18,
            height: 38,
            pixels: vec![2; 18 * 38],
        };
        let flags = IndexedPicture {
            width: 9 * 8,
            height: 6,
            pixels: vec![3; 9 * 8 * 6],
        };
        let sprites = StrategicUnitSprites {
            civilians: HashMap::new(),
            army_counts: std::array::from_fn(|_| count.clone()),
            selected_army_counts: std::array::from_fn(|_| count.clone()),
            owner_flags: flags,
            forts: std::array::from_fn(|_| indexed_picture(TILE_SIZE, TILE_SIZE, 0x10)),
            order_markers: indexed_picture(TILE_SIZE, TILE_SIZE, 0x10),
            fleet_frames: Vec::new(),
            fleet_atlas_id: PictureId::new(0),
            composed: HashMap::new(),
        };

        let picture = compose_unit_sprite(
            &sprites,
            StrategicUnitSprite::Army {
                bucket: 0,
                owner_slot: 0,
                fort_level: 0,
                order_marker: 0,
                selected: false,
            },
        )
        .unwrap();
        assert_eq!(picture.pixels[0], 2);
        assert_eq!(picture.pixels[2 * TILE_SIZE as usize + 7], 3);
        assert_eq!(
            picture.pixels[56 * TILE_SIZE as usize + 7],
            UNIT_TRANSPARENT_INDEX
        );
    }

    #[test]
    fn fort_and_order_marker_reapply_above_the_army_badge_in_retail_order() {
        let count = IndexedPicture {
            width: 18,
            height: 38,
            pixels: vec![2; 18 * 38],
        };
        let mut fort = indexed_picture(TILE_SIZE, TILE_SIZE, UNIT_TRANSPARENT_INDEX);
        fort.pixels[0] = 4;
        let mut marker = indexed_picture(TILE_SIZE, TILE_SIZE, UNIT_TRANSPARENT_INDEX);
        marker.pixels[0] = 5;
        let sprites = StrategicUnitSprites {
            civilians: HashMap::new(),
            army_counts: std::array::from_fn(|_| count.clone()),
            selected_army_counts: std::array::from_fn(|_| count.clone()),
            owner_flags: indexed_picture(9, 6, UNIT_TRANSPARENT_INDEX),
            forts: std::array::from_fn(|_| fort.clone()),
            order_markers: marker,
            fleet_frames: Vec::new(),
            fleet_atlas_id: PictureId::new(0),
            composed: HashMap::new(),
        };

        let fort_only = compose_unit_sprite(
            &sprites,
            StrategicUnitSprite::Army {
                bucket: 0,
                owner_slot: 0,
                fort_level: 1,
                order_marker: 0,
                selected: false,
            },
        )
        .unwrap();
        let marked = compose_unit_sprite(
            &sprites,
            StrategicUnitSprite::Army {
                bucket: 0,
                owner_slot: 0,
                fort_level: 1,
                order_marker: 1,
                selected: false,
            },
        )
        .unwrap();

        assert_eq!(fort_only.pixels[0], 4);
        assert_eq!(marked.pixels[0], 5);
        assert_eq!(marked.pixels[1], 2);
    }

    #[test]
    fn selected_army_uses_paired_count_art_below_retail_foregrounds() {
        let normal = IndexedPicture {
            width: 18,
            height: 38,
            pixels: vec![2; 18 * 38],
        };
        let selected = IndexedPicture {
            width: 18,
            height: 38,
            pixels: vec![6; 18 * 38],
        };
        let mut fort = indexed_picture(TILE_SIZE, TILE_SIZE, UNIT_TRANSPARENT_INDEX);
        fort.pixels[1] = 4;
        let mut marker = indexed_picture(TILE_SIZE, TILE_SIZE, UNIT_TRANSPARENT_INDEX);
        marker.pixels[0] = 5;
        let sprites = StrategicUnitSprites {
            civilians: HashMap::new(),
            army_counts: std::array::from_fn(|_| normal.clone()),
            selected_army_counts: std::array::from_fn(|_| selected.clone()),
            owner_flags: indexed_picture(9, 6, UNIT_TRANSPARENT_INDEX),
            forts: std::array::from_fn(|_| fort.clone()),
            order_markers: marker,
            fleet_frames: Vec::new(),
            fleet_atlas_id: PictureId::new(0),
            composed: HashMap::new(),
        };
        let sprite = StrategicUnitSprite::Army {
            bucket: 0,
            owner_slot: 0,
            fort_level: 1,
            order_marker: 1,
            selected: true,
        };

        let picture = compose_unit_sprite(&sprites, sprite).unwrap();

        assert_eq!(picture.pixels[0], 5);
        assert_eq!(picture.pixels[1], 4);
        assert_eq!(picture.pixels[2], 6);
        assert!(matches!(
            army_selection_sprite(sprite, false),
            StrategicUnitSprite::Army {
                selected: false,
                ..
            }
        ));
    }

    #[test]
    fn owner_flag_slots_collapse_minor_nations() {
        assert_eq!(
            owner_flag_slot(Some(TileOwnerTag::from_nation(NationId::new(3)))),
            3
        );
        assert_eq!(owner_flag_slot(Some(TileOwnerTag::new(8))), 7);
        assert_eq!(owner_flag_slot(None), 7);
    }

    #[test]
    fn foreign_civilian_frame_surrounds_instead_of_overwriting_the_tile_sprite() {
        let civilian = IndexedPicture {
            width: TILE_SIZE as u32,
            height: TILE_SIZE as u32,
            pixels: vec![5; (TILE_SIZE * TILE_SIZE) as usize],
        };
        let mut civilians = HashMap::new();
        civilians.insert(
            (CivilianUnitKind::Engineer, CivilianPose::Idle),
            vec![civilian],
        );
        let sprites = StrategicUnitSprites {
            civilians,
            army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            selected_army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            owner_flags: indexed_picture(1, 1, 0),
            forts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            order_markers: indexed_picture(1, 1, 0),
            fleet_frames: Vec::new(),
            fleet_atlas_id: PictureId::new(0),
            composed: HashMap::new(),
        };

        let picture = compose_unit_sprite(
            &sprites,
            StrategicUnitSprite::Civilian {
                kind: CivilianUnitKind::Engineer,
                pose: CivilianPose::Idle,
                frame: 0,
                owner_badge: None,
                framed: true,
            },
        )
        .unwrap();

        assert_eq!((picture.width, picture.height), (66, 66));
        assert_eq!(picture.pixels[0], FOREIGN_CIVILIAN_FRAME_INDEX);
        assert_eq!(picture.pixels[66 + 1], 5);
        assert_eq!(picture.pixels[64 * 66 + 64], 5);
        assert_eq!(picture.pixels[65 * 66 + 65], FOREIGN_CIVILIAN_FRAME_INDEX);
    }

    #[test]
    fn naval_frames_are_the_non_negative_strategic_atlas_slots() {
        assert_eq!(naval_action_frame(TileAction::try_from_retail(2)), Some(2));
        assert_eq!(naval_action_frame(TileAction::try_from_retail(3)), Some(3));
        assert_eq!(
            naval_action_frame(TileAction::try_from_retail(17)),
            Some(17)
        );
        assert_eq!(naval_action_frame(TileAction::try_from_retail(18)), None);
        assert_eq!(naval_action_frame(TileAction::try_from_retail(-14)), None);
        assert_eq!(naval_action_frame(None), None);
    }

    #[test]
    fn selected_navy_uses_the_zone_active_tile_and_adjacent_atlas_frame() {
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let (zone, tile) = parts
            .ocean
            .zones
            .iter()
            .enumerate()
            .find_map(|(ordinal, zone)| {
                let tile = zone.zone().active_tile?;
                Some((
                    OceanZoneId::new(u16::try_from(ordinal).expect("zone ordinal fits")),
                    tile,
                ))
            })
            .expect("opening save has an active navy-zone tile");
        parts.map[tile].action = TileAction::try_from_retail(17);
        let state = GameState::from_parts(parts);
        let view_origin = state.map().viewport_origin_centered_on(tile);

        let (projected, _) = visible_strategic_units(
            &state,
            view_origin,
            StrategicSelection::Navy(Some(NavyFocus::Zone(zone))),
        )
        .into_iter()
        .find(|(unit, _)| unit.identity == StrategicUnitIdentity::Naval(tile))
        .expect("selected navy-zone marker is visible");
        assert_eq!(
            projected.sprite,
            StrategicUnitSprite::Naval {
                frame: 17,
                selected: true,
            }
        );
        assert_eq!(
            naval_selection_sprite(projected.sprite, true),
            StrategicUnitSprite::Naval {
                frame: 18,
                selected: true,
            }
        );
    }

    #[test]
    fn selected_navy_can_render_the_nineteenth_ocean_atlas_frame() {
        let sprites = StrategicUnitSprites {
            civilians: HashMap::new(),
            army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            selected_army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            owner_flags: indexed_picture(1, 1, 0),
            forts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            order_markers: indexed_picture(1, 1, 0),
            fleet_frames: (0..OCEAN_ATLAS_FRAME_COUNT)
                .map(|frame| indexed_picture(1, 1, frame as u8))
                .collect(),
            fleet_atlas_id: PictureId::new(0),
            composed: HashMap::new(),
        };
        let selected = naval_selection_sprite(
            StrategicUnitSprite::Naval {
                frame: 17,
                selected: true,
            },
            true,
        );

        assert_eq!(
            compose_unit_sprite(&sprites, selected).unwrap().pixels,
            [18]
        );
    }

    #[test]
    fn pending_ship_technologies_select_the_retail_fleet_atlas_variants() {
        use TechnologyResearchStatus::{NotStarted, Pending, Researched};

        assert_eq!(fleet_atlas_variant(NotStarted, NotStarted), 0);
        assert_eq!(fleet_atlas_variant(Pending, NotStarted), 1);
        assert_eq!(fleet_atlas_variant(Researched, NotStarted), 1);
        assert_eq!(fleet_atlas_variant(NotStarted, Pending), 2);
        assert_eq!(fleet_atlas_variant(Pending, Pending), 2);
        assert_eq!(fleet_atlas_variant(Researched, Researched), 2);
    }

    #[test]
    fn viewport_iterator_matches_tile_screen_origins_and_clips_offscreen_rows() {
        let state = fixture_state();
        let view_origin = beginning_map_view_origin();
        let projection = DetailedMapProjection::new(state.map().geometry(), view_origin);
        let seen = projection.visible_tiles().collect::<Vec<_>>();
        for projected in &seen {
            assert_eq!(
                projection.tile_origin(projected.tile),
                Some(projected.origin)
            );
            assert!(projected.origin.x < VIEWPORT_WIDTH as i32);
            assert!(projected.origin.x + TILE_SIZE > 0);
        }
        assert!(!seen.is_empty());
        let (origin_row, _) = state.map().geometry().row_column(view_origin);
        let outside = state
            .map()
            .geometry()
            .tile(origin_row.saturating_add(8), 0)
            .or_else(|| state.map().geometry().tile(origin_row.saturating_sub(1), 0));
        if let Some(outside) = outside {
            assert!(seen.iter().all(|projected| projected.tile != outside));
        }
    }

    #[test]
    fn beginning_of_game_projects_civilians_armies_and_fleets() {
        let state = fixture_state();
        assert!(
            state
                .first_idle_civilian_tile(state.turn().active_nation)
                .is_some(),
            "opening save has an idle civilian"
        );
        let civilian_tile = state
            .first_idle_civilian_tile(state.turn().active_nation)
            .unwrap();
        let civilian_origin = state.map().viewport_origin_centered_on(civilian_tile);
        assert!(
            visible_strategic_units(&state, civilian_origin, StrategicSelection::None)
                .iter()
                .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Civilian(_))),
            "opening save should show field civilians"
        );

        let army_tile = state
            .military_units()
            .find_map(|(_, unit)| {
                unit.stationed_province()
                    .and_then(|province| state.map().provinces[province].city_tile())
            })
            .expect("opening save has a stationed army");
        let army_origin = state.map().viewport_origin_centered_on(army_tile);
        assert!(
            visible_strategic_units(&state, army_origin, StrategicSelection::None)
                .iter()
                .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Army(_))),
            "opening save should show capital army badges"
        );

        let naval_tile = TileId::all()
            .find(|&tile| {
                state.map()[tile].terrain == TerrainKind::Water
                    && naval_action_frame(state.map()[tile].action).is_some()
            })
            .expect("opening save has an ocean action marker");
        let naval_origin = state.map().viewport_origin_centered_on(naval_tile);
        assert!(
            visible_strategic_units(&state, naval_origin, StrategicSelection::None)
                .iter()
                .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Naval(_))),
            "opening save should show ocean action fleet markers"
        );
    }
}
