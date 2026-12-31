//! Projection and animation of authoritative units on the strategic map.
//!
//! Retail `TMapDialog::DrawOneTile` blits civilians, army-count badges, and ocean
//! action frames into the tile cache. Keep live sprites over the terrain bitmap
//! so scrolling can move an animation without restarting it.

use super::super::ANIMATOR_TICK;
use super::map_projection::DetailedMapProjection;
use super::{MapSelection, StrategicView, TILE_SIZE, VIEWPORT_HEIGHT, VIEWPORT_WIDTH};
use crate::RetailAssetsResource;
use crate::ui::RetailUiAssets;
use crate::ui::retail::absolute_node;
use crate::ui::retail::raster::{IndexedRasterExt, indexed_picture};
use crate::ui::retail::resources::CivilianUnitKindRetailResources;
use bevy::prelude::*;
use enum_map::Enum;
use imperialism_core::*;
use imperialism_formats::*;
use std::borrow::Cow;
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
        owner_badge: Option<u8>,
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

#[derive(Component, Default)]
pub(super) struct CivilianWorkAnimation {
    step: usize,
    ticks: u32,
}

impl CivilianWorkAnimation {
    /// `TCivAnimation2::Tick`.
    fn tick(&mut self, kind: CivilianUnitKind, draw: impl FnOnce() -> i32) {
        self.ticks += 1;
        if self.ticks < WORK_SEQUENCES[kind].ticks {
            return;
        }
        self.ticks = 0;
        self.step += 1;
        // A rancher draws only when attempting to leave the first frame.
        if self.step == WORK_SEQUENCES[kind].frames.len()
            || (kind == CivilianUnitKind::Rancher && draw() % 100 < 50)
        {
            self.step = 0;
        }
    }
}

/// The one clock of `TAnimator::DoIdle`. All animations advance together on
/// each of its ticks, however many ticks a rendered frame spans.
pub(super) struct AnimatorClock(Timer);

impl Default for AnimatorClock {
    fn default() -> Self {
        Self(Timer::new(ANIMATOR_TICK, TimerMode::Repeating))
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
    civilians: HashMap<(CivilianUnitKind, CivilianPose), IndexedPicture>,
    work_frames: HashMap<CivilianUnitKind, Box<[Handle<Image>]>>,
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
            overflow: Overflow::clip(),
            ..absolute_node(0, 0, VIEWPORT_WIDTH, VIEWPORT_HEIGHT)
        },
        Pickable::IGNORE,
        ChildOf(map),
    ));
}

pub(super) fn sync_strategic_units(
    mut commands: Commands,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    ocean: Res<Ocean>,
    technology: Res<TechnologyState>,
    military_units: Res<MilitaryUnits>,
    civilian_units: Res<CivilianUnits>,
    navy: Res<Navy>,
    camera: Res<StrategicView>,
    selection: Option<Single<&MapSelection>>,
    mut assets: RetailUiAssets,
    mut sprites: ResMut<StrategicUnitSprites>,
    layers: Query<(Entity, Option<&Children>), With<StrategicUnitLayer>>,
    mut units: Query<(&ProjectedUnit, &mut Node)>,
) {
    let selection = selection.map_or(StrategicSelection::None, |selection| selection.0);
    let atlas = fleet_atlas_picture_id(&turn, &technology);
    let fleet_changed = sprites.fleet_atlas_id != atlas;
    if fleet_changed {
        sprites.replace_fleet(&assets, atlas);
    }
    for (layer, children) in &layers {
        let StrategicView::Detailed { origin } = *camera else {
            // CommitModeChange frees all animations, including their future RNG draws.
            if children.is_some() {
                commands.entity(layer).despawn_children();
            }
            continue;
        };
        let projection = UnitProjection::new(origin, selection, &turn, &map, &civilian_units);
        // Keep surviving children in TAnimator registration order. Identical
        // army badges can occupy multiple tiles, so match them FIFO as well.
        let mut existing = HashMap::<ProjectedUnit, Vec<Entity>>::with_capacity(
            children.map_or(0, |children| children.len()),
        );
        if let Some(children) = children {
            for child in children.iter().rev() {
                let Ok((&unit, _)) = units.get(child) else {
                    continue;
                };
                if fleet_changed && matches!(unit.sprite, StrategicUnitSprite::Naval { .. }) {
                    commands.entity(child).despawn();
                } else {
                    existing.entry(unit).or_default().push(child);
                }
            }
        }
        // Only new sprites are appended, always in tile order. A hash table's
        // iteration order must never determine civilian animation RNG draws.
        for (unit, position) in projection.visible(&turn, &map, &ocean, &military_units, &navy) {
            if let Some(child) = existing.get_mut(&unit).and_then(Vec::pop) {
                let (_, mut node) = units.get_mut(child).expect("live map sprite");
                node.set_if_neq(unit.node(position));
            } else {
                spawn_unit(
                    &mut commands,
                    layer,
                    &mut sprites,
                    &mut assets,
                    unit,
                    position,
                );
            }
        }
        for (unit, children) in existing {
            for child in children {
                if let Some(position) =
                    projection.retained_animation_position(unit, &turn, &map, &civilian_units)
                {
                    let (_, mut node) = units.get_mut(child).expect("live worker");
                    node.set_if_neq(unit.node(position));
                } else {
                    commands.entity(child).despawn();
                }
            }
        }
    }
}

fn spawn_unit(
    commands: &mut Commands,
    layer: Entity,
    sprites: &mut StrategicUnitSprites,
    assets: &mut RetailUiAssets,
    unit: ProjectedUnit,
    position: IVec2,
) {
    let (normal, alternate) = unit.sprite.frames();
    let Some(image) = unit_sprite_image(sprites, assets, normal) else {
        return;
    };
    let selection = alternate.and_then(|alternate| {
        Some(StrategicSelectionAnimation {
            normal: image.clone(),
            alternate: unit_sprite_image(sprites, assets, alternate)?,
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
        pose: CivilianPose::Animated,
        ..
    } = unit.sprite
    {
        entity.insert(CivilianWorkAnimation::default());
    }
    if let Some(selection) = selection {
        entity.insert(selection);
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

/// Workers draw from the random stream that they share with the simulation, so
/// their order must not depend on how the elapsed time falls into frames. Each
/// tick visits every worker in registration order, like `TAnimator::DoIdle`.
pub(super) fn animate_civilian_work(
    time: Res<Time>,
    mut clock: Local<AnimatorClock>,
    mut rng: ResMut<RngState>,
    layers: Query<&Children, With<StrategicUnitLayer>>,
    mut units: Query<(&ProjectedUnit, &mut CivilianWorkAnimation)>,
) {
    clock.0.tick(time.delta());
    for _ in 0..clock.0.times_finished_this_tick() {
        for &child in layers.iter().flatten() {
            if let Ok((unit, mut animation)) = units.get_mut(child)
                && let StrategicUnitSprite::Civilian { kind, .. } = unit.sprite
            {
                animation.tick(kind, || rng.next_crt_rand());
            }
        }
    }
}

pub(super) fn show_civilian_work(
    sprites: Res<StrategicUnitSprites>,
    mut units: Query<
        (&ProjectedUnit, &CivilianWorkAnimation, &mut ImageNode),
        Changed<CivilianWorkAnimation>,
    >,
) {
    for (unit, animation, mut image) in &mut units {
        let StrategicUnitSprite::Civilian { kind, .. } = unit.sprite else {
            continue;
        };
        let frame = WORK_SEQUENCES[kind].frames[animation.step];
        let handle = &sprites.work_frames[&kind][usize::from(frame)];
        if image.image != *handle {
            image.image.clone_from(handle);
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
            ] {
                if let Ok(picture) = assets
                    .try_indexed_picture(civilian_picture_id(kind, pose))
                    .or_else(|_| assets.try_indexed_picture(WORK_SEQUENCES[kind].first))
                {
                    civilians.insert((kind, pose), first_tile_frame(picture));
                }
            }
        }
        let fleet_atlas_id = fleet_atlas_picture_id(
            world.resource::<TurnState>(),
            world.resource::<TechnologyState>(),
        );
        Self {
            civilians,
            work_frames: HashMap::new(),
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

/// Decode work art only when this profession starts animating. All its
/// workers share the images but retain independent timers and RNG draws.
fn load_work_frames(assets: &mut RetailUiAssets, kind: CivilianUnitKind) -> Box<[Handle<Image>]> {
    let sequence = &WORK_SEQUENCES[kind];
    (0..=sequence.last_frame())
        .map(|frame| {
            let picture = assets
                .try_indexed_picture(sequence.first.offset(i16::from(frame)))
                .ok()?;
            let image = first_tile_frame(picture)
                .to_keyed_image(assets.default_dib_palette(), UNIT_TRANSPARENT_INDEX);
            Some(assets.add_image(image))
        })
        .collect::<Option<Box<[_]>>>()
        .unwrap_or_default()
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
    sprite: StrategicUnitSprite,
) -> Option<Handle<Image>> {
    if let StrategicUnitSprite::Civilian {
        kind,
        pose: CivilianPose::Animated,
        ..
    } = sprite
    {
        return sprites
            .work_frames
            .entry(kind)
            .or_insert_with(|| load_work_frames(assets, kind))
            .first()
            .cloned();
    }
    if let Some(handle) = sprites.composed.get(&sprite) {
        return Some(handle.clone());
    }
    let picture = compose_unit_sprite(sprites, sprite)?;
    let image = picture.to_keyed_image(assets.default_dib_palette(), UNIT_TRANSPARENT_INDEX);
    let handle = assets.add_image(image);
    sprites.composed.insert(sprite, handle.clone());
    Some(handle)
}

fn compose_unit_sprite(
    sprites: &StrategicUnitSprites,
    sprite: StrategicUnitSprite,
) -> Option<Cow<'_, IndexedPicture>> {
    match sprite {
        StrategicUnitSprite::Civilian {
            kind,
            pose,
            owner_badge,
        } => {
            let picture = sprites.civilians.get(&(kind, pose))?;
            let Some(slot) = owner_badge else {
                return Some(Cow::Borrowed(picture));
            };
            let mut framed = indexed_picture(
                picture.width as i32 + 2,
                picture.height as i32 + 2,
                UNIT_TRANSPARENT_INDEX,
            );
            framed.blit_keyed_at(picture, IVec2::ONE, UNIT_TRANSPARENT_INDEX);
            let source_x = i32::from(slot) * 9;
            framed.blit_keyed(
                &sprites.owner_flags,
                IRect::new(source_x, 0, source_x + 9, 6),
                IVec2::new(29, 3),
                UNIT_TRANSPARENT_INDEX,
            );
            framed.frame_rect(
                IRect::new(0, 0, framed.width as i32, framed.height as i32),
                FOREIGN_CIVILIAN_FRAME_INDEX,
            );
            Some(Cow::Owned(framed))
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
            Some(Cow::Owned(picture))
        }
        StrategicUnitSprite::Naval { frame, .. } => sprites
            .fleet_frames
            .get(usize::from(frame))
            .map(Cow::Borrowed),
    }
}

pub(super) fn fleet_atlas_picture_id(turn: &TurnState, technology: &TechnologyState) -> PictureId {
    let nation = MajorNationId::from_nation(turn.active_nation)
        .expect("strategic map requires an active major nation");
    let status = &technology.research_status_by_nation[nation];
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

/// A short-lived view of a single map update. Resolve each stack once,
/// including the one-tile margin where an existing worker can keep animating.
struct UnitProjection<'a> {
    map: DetailedMapProjection,
    selection: StrategicSelection,
    civilians: HashMap<TileId, (CivilianUnitId, &'a CivilianUnitState)>,
}

impl<'a> UnitProjection<'a> {
    fn new(
        origin: TileId,
        selection: StrategicSelection,
        turn: &'a TurnState,
        map_state: &'a MapMgr,
        civilian_units: &'a CivilianUnits,
    ) -> Self {
        let map = DetailedMapProjection::new(map_state.geometry(), origin);
        let active = turn.active_nation;
        let mut civilians = HashMap::new();
        for (id, unit) in civilian_units.entries() {
            let Some(tile) = unit.location().tile() else {
                continue;
            };
            if map.animation_origin(tile).is_none() {
                continue;
            }
            let front = civilians.entry(tile).or_insert((id, unit));
            if unit.stack_priority_for(active) < front.1.stack_priority_for(active) {
                *front = (id, unit);
            }
        }
        Self {
            map,
            selection,
            civilians,
        }
    }

    fn visible<'s>(
        &'s self,
        turn: &'s TurnState,
        map: &'s MapMgr,
        ocean: &'s Ocean,
        military_units: &'s MilitaryUnits,
        navy: &'s Navy,
    ) -> impl Iterator<Item = (ProjectedUnit, IVec2)> + 's {
        let selected_navy_tile = self.selection.navy().and_then(|focus| {
            let zone = focus.zone(navy)?;
            ocean.zones.get(usize::from(zone.get()))?.zone().active_tile
        });
        let mut armies = None;
        self.map.visible_tiles().flat_map(move |projected| {
            let tile = projected.tile;
            [
                army_badge_on_tile(
                    tile,
                    self.selection.army(),
                    &mut armies,
                    map,
                    military_units,
                ),
                naval_marker_on_tile(tile, selected_navy_tile, map),
                self.civilian_on_tile(tile, turn, map),
            ]
            .into_iter()
            .flatten()
            .map(move |unit| (unit, projected.origin))
        })
    }

    fn civilian_on_tile(
        &self,
        tile: TileId,
        turn: &TurnState,
        map: &MapMgr,
    ) -> Option<ProjectedUnit> {
        let &(id, unit) = self.civilians.get(&tile)?;
        let terrain = &map[tile];
        let active = turn.active_nation;
        // A registered unit at the front hides the rest of the stack.
        if unit.registered()
            || terrain.terrain == TerrainKind::Water
            || !civilian_tile_is_visible(terrain.owner_nation, active)
        {
            return None;
        }
        Some(ProjectedUnit {
            identity: StrategicUnitIdentity::Civilian(id),
            sprite: civilian_sprite(unit, active, self.selection.civilian() == Some(id)),
        })
    }

    fn retained_animation_position(
        &self,
        unit: ProjectedUnit,
        turn: &TurnState,
        map: &MapMgr,
        civilian_units: &CivilianUnits,
    ) -> Option<IVec2> {
        let StrategicUnitIdentity::Civilian(id) = unit.identity else {
            return None;
        };
        if !matches!(
            unit.sprite,
            StrategicUnitSprite::Civilian {
                pose: CivilianPose::Animated,
                ..
            }
        ) {
            return None;
        }
        let tile = civilian_units.get(&id)?.location().tile()?;
        if self.civilian_on_tile(tile, turn, map)? != unit {
            return None;
        }
        self.map.animation_origin(tile)
    }
}

#[derive(Component, Clone, Copy, Eq, Hash, PartialEq)]
pub(super) struct ProjectedUnit {
    identity: StrategicUnitIdentity,
    sprite: StrategicUnitSprite,
}

impl ProjectedUnit {
    fn node(self, position: IVec2) -> Node {
        let margin = i32::from(matches!(
            self.sprite,
            StrategicUnitSprite::Civilian {
                owner_badge: Some(_),
                ..
            }
        ));
        let size = TILE_SIZE + 2 * margin;
        absolute_node(position.x - margin, position.y - margin, size, size)
    }
}

fn army_badge_on_tile(
    tile: TileId,
    selected: Option<ProvinceId>,
    armies: &mut Option<ProvinceTable<Option<u16>>>,
    map: &MapMgr,
    military_units: &MilitaryUnits,
) -> Option<ProjectedUnit> {
    let tile_state = map[tile];
    if tile_state.gate == 0
        || !tile_state
            .flags
            .intersects(TileFlags::BASE_TRANSPORT | TileFlags::RECRUITMENT_RESERVED)
    {
        return None;
    }
    let province = tile_state.province?;
    // A sea-only viewport never needs army counts. Distinguish an empty
    // province from one containing only garrison fillers (badge zero).
    let displayed = armies.get_or_insert_with(|| {
        let mut counts = ProvinceTable::<Option<u16>>::default();
        for (_, unit) in military_units.entries() {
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
            fort_level: map.provinces[province].fort_level().retail() as u8,
            order_marker: u8::try_from(tile_state.per_tile_visited).unwrap_or(0),
            selected: selected == Some(province),
        },
    })
}

impl StrategicUnitSprite {
    /// Resolve the two selection phases once, before looking up image handles.
    /// Fleet highlights are adjacent atlas frames, shared with normal markers.
    fn frames(self) -> (Self, Option<Self>) {
        let mut normal = self;
        match &mut normal {
            Self::Civilian { pose, .. } if *pose == CivilianPose::Selected => {
                *pose = CivilianPose::Idle
            }
            Self::Army { selected, .. } if *selected => *selected = false,
            Self::Naval { frame, selected } if *selected => {
                *selected = false;
                let alternate = Self::Naval {
                    frame: *frame + 1,
                    selected: false,
                };
                return (normal, Some(alternate));
            }
            _ => return (self, None),
        }
        (normal, Some(self))
    }
}

fn naval_marker_on_tile(
    tile: TileId,
    selected: Option<TileId>,
    map: &MapMgr,
) -> Option<ProjectedUnit> {
    if map[tile].terrain != TerrainKind::Water {
        return None;
    }
    let frame = naval_action_frame(map[tile].action)?;
    Some(ProjectedUnit {
        identity: StrategicUnitIdentity::Naval(tile),
        sprite: StrategicUnitSprite::Naval {
            frame,
            selected: selected == Some(tile),
        },
    })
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
        owner_badge: foreign
            .then(|| owner_flag_slot(Some(TileOwnerTag::from_nation(unit.owner_nation())))),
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

    fn fixture_state() -> GameSnapshot {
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
        let active = state.turn.active_nation;
        let (selected, tile) = state
            .civilian_units
            .entries()
            .find_map(|(id, unit)| {
                (unit.owner_nation() == active
                    && unit.order().is_selectable()
                    && !unit.registered())
                .then(|| unit.location().tile().map(|tile| (id, tile)))
                .flatten()
            })
            .expect("opening save has an idle field civilian");
        let view_origin = state.map.viewport_origin_centered_on(tile);

        let (projected, _) = UnitProjection::new(
            view_origin,
            StrategicSelection::Civilian(Some(selected)),
            &state.turn,
            &state.map,
            &state.civilian_units,
        )
        .visible(
            &state.turn,
            &state.map,
            &state.ocean,
            &state.military_units,
            &state.navy,
        )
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
    fn workers_share_one_clock_whatever_the_frame_rate() {
        // Two ranchers at frame zero, four and two ticks before their next step.
        // TCivAnimation2::Tick with srand(1).
        let play = |frames: &[u64]| {
            let mut world = World::new();
            fixture_state().install(&mut world);
            world.init_resource::<Time>();
            let layer = world.spawn(StrategicUnitLayer).id();
            let unit = fixture_state().civilian_units.entries().next().unwrap().0;
            let workers = [11, 13].map(|ticks| {
                let sprite = StrategicUnitSprite::Civilian {
                    kind: CivilianUnitKind::Rancher,
                    pose: CivilianPose::Animated,
                    owner_badge: None,
                };
                let identity = StrategicUnitIdentity::Civilian(unit);
                world
                    .spawn((
                        ProjectedUnit { identity, sprite },
                        CivilianWorkAnimation { step: 0, ticks },
                        ChildOf(layer),
                    ))
                    .id()
            });
            for &millis in frames {
                world
                    .resource_mut::<Time>()
                    .advance_by(Duration::from_millis(millis));
                world.run_system_cached(animate_civilian_work).unwrap();
            }
            let steps = workers.map(|worker| {
                let animation = world.get::<CivilianWorkAnimation>(worker).unwrap();
                (animation.step, animation.ticks)
            });
            let rng = world.resource::<RngState>();
            (steps, rng.crt_rand.state())
        };
        let expected = play(&[16; 36]);
        assert_eq!(expected.1, 415_139_642);
        for frames in [&[160, 224, 192][..], &[96, 64, 224, 192], &[576]] {
            assert_eq!(play(frames), expected);
        }
    }

    #[test]
    fn every_work_sequence_loops_through_only_its_own_atlas_frames() {
        for kind in (0..CivilianUnitKind::LENGTH).map(CivilianUnitKind::from_usize) {
            let sequence = &WORK_SEQUENCES[kind];
            let mut animation = CivilianWorkAnimation::default();
            let mut draws = 0;
            for expected in (0..sequence.frames.len())
                .cycle()
                .skip(1)
                .take(sequence.frames.len())
            {
                for _ in 0..sequence.ticks {
                    animation.tick(kind, || {
                        draws += 1;
                        50
                    });
                }
                assert_eq!(animation.step, expected, "{kind:?}");
            }
            assert_eq!(draws, i32::from(kind == CivilianUnitKind::Rancher));
        }
    }

    #[test]
    fn rancher_draws_from_the_shared_crt_stream_only_on_attempts_to_leave_frame_zero() {
        let mut game = fixture_state();
        let kind = CivilianUnitKind::Rancher;
        let mut animation = CivilianWorkAnimation::default();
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
            let before = game.rng;
            for _ in 0..14 {
                animation.tick(kind, || game.rng.next_crt_rand());
            }
            assert_eq!(game.rng, before);
            animation.tick(kind, || game.rng.next_crt_rand());
            assert_eq!(animation.step, frame);
            assert_eq!(game.rng.crt_rand.state(), state);
        }
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn capital_site_minimap_moves_terrain_and_stationed_army_together() -> anyhow::Result<()> {
        use super::super::{
            MiniMap, StrategicBaseTerrainCanvas, StrategicTerrainArt, tests::render_terrain,
        };
        use crate::{AppState, ui};
        use bevy::picking::events::PointerPress;

        let game = fixture_state();
        // Keep the viewport away from the minimap's clipped ends.
        let (province, tile) = game
            .military_units
            .entries()
            .find_map(|(_, unit)| {
                let province = unit.stationed_province()?;
                let tile = game.map.provinces[province].city_tile()?;
                let (row, column) = game.map.geometry().row_column(tile);
                ((18..=41).contains(&row) && (10..=97).contains(&column))
                    .then_some((province, tile))
            })
            .expect("fixture contains an inland army");
        let origin = game.map.viewport_origin_centered_on(tile);
        let target = game.map.scrolled_viewport_origin(origin, 0, 1);
        let mut app = ui::test_support::retail_app(AppState::CitySite)?;
        ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicView::Detailed { origin })
            .add_plugins(ui::CitySitePlugin);
        app.update();

        let canvas = app
            .world_mut()
            .query_filtered::<Entity, With<StrategicBaseTerrainCanvas>>()
            .single(app.world())?;
        let image = app.world().get::<ImageNode>(canvas).unwrap().image.clone();
        let verify_terrain = |world: &World, origin| {
            let expected = render_terrain(
                &GameSnapshot::capture(world),
                origin,
                false,
                world.resource::<StrategicTerrainArt>(),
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
        let click = ui::test_support::primary_click(
            entity,
            position / Vec2::new(113., 65.) - Vec2::splat(0.5),
        );
        app.world_mut().trigger(PointerPress {
            entity,
            pointer: click.pointer.clone(),
            button: click.button,
            hit: click.hit.clone(),
            count: 1,
        });
        app.world_mut().trigger(click);
        app.update();
        assert_eq!(
            *app.world().resource::<StrategicView>(),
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
        let game = parts.with_loaded_stacks();
        let origin = game.map.viewport_origin_centered_on(tile);
        let mut app = ui::test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), game);
        app.insert_resource(StrategicView::Detailed { origin })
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
        let rng = |app: &App| GameSnapshot::capture(app.world()).rng.crt_rand.state();
        let initial_tick = crate::ui::test_support::game_ticks(app.world());
        assert_eq!(rng(&app), 1);
        app.update();
        let mut view = *app.world().resource::<StrategicView>();
        view.scroll(super::super::MapEdges::RIGHT, app.world().resource());
        *app.world_mut().resource_mut::<StrategicView>() = view;
        app.update();
        assert_ne!(app.world().get::<Node>(worker).unwrap().left, left);
        assert_eq!(rng(&app), 1);
        let frame_zero = app.world().get::<ImageNode>(worker).unwrap().image.clone();
        let sprites = app.world().resource::<StrategicUnitSprites>();
        assert_eq!(sprites.work_frames.len(), 1);
        assert_eq!(
            sprites.work_frames[&CivilianUnitKind::Rancher][0],
            frame_zero
        );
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
            crate::ui::test_support::game_ticks(app.world()),
            initial_tick
        );

        view.toggle_zoom(app.world().resource());
        *app.world_mut().resource_mut::<StrategicView>() = view;
        for _ in 0..6 {
            app.update();
        }
        assert_eq!(workers.iter(app.world()).count(), 0);
        assert_eq!(rng(&app), 3_357_800_067);

        // A fresh worker timer reuses the same decoded sequence after zooming in.
        app.insert_resource(StrategicView::Detailed { origin });
        app.update();
        let restarted = workers.single(app.world())?;
        assert_ne!(restarted, worker);
        assert_eq!(
            app.world().get::<ImageNode>(restarted).unwrap().image,
            frame_zero
        );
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
        let outlined = StrategicUnitSprite::Civilian {
            kind: CivilianUnitKind::Engineer,
            pose: CivilianPose::Selected,
            owner_badge: None,
        };
        assert_eq!(
            outlined.frames(),
            (
                StrategicUnitSprite::Civilian {
                    kind: CivilianUnitKind::Engineer,
                    pose: CivilianPose::Idle,
                    owner_badge: None,
                },
                Some(outlined),
            )
        );
    }

    #[test]
    fn selected_army_projection_uses_the_alternate_count_phase() {
        let state = fixture_state();
        let (province, tile) = state
            .military_units
            .entries()
            .find_map(|(_, unit)| {
                unit.stationed_province().and_then(|province| {
                    state.map.provinces[province]
                        .city_tile()
                        .map(|tile| (province, tile))
                })
            })
            .expect("opening save has a stationed army");
        let view_origin = state.map.viewport_origin_centered_on(tile);

        let (projected, _) = UnitProjection::new(
            view_origin,
            StrategicSelection::Army(province),
            &state.turn,
            &state.map,
            &state.civilian_units,
        )
        .visible(
            &state.turn,
            &state.map,
            &state.ocean,
            &state.military_units,
            &state.navy,
        )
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
        let game = parts.with_loaded_stacks();
        let displayed = UnitProjection::new(
            origin,
            StrategicSelection::None,
            &game.turn,
            &game.map,
            &game.civilian_units,
        )
        .visible(
            &game.turn,
            &game.map,
            &game.ocean,
            &game.military_units,
            &game.navy,
        )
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
    fn only_a_surviving_front_worker_can_animate_in_the_clip_margin() {
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let active = parts.turn.active_nation;
        let [tile, fringe, outside] =
            [12, 13, 14].map(|column| parts.map.geometry().tile(12, column).unwrap());
        parts.map[tile].terrain = TerrainKind::Plains;
        parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(active));
        parts.civilian_units.clear();
        let [back, front] = [1, 2].map(|serial| {
            let (id, unit) = civilian(
                serial,
                CivilianUnitKind::Rancher,
                active,
                tile,
                CivilianWorkOrder::DevelopResource {
                    source: tile,
                    turns: 2,
                },
                false,
            );
            parts.civilian_units.insert(id, unit);
            id
        });
        let mut state = parts.with_loaded_stacks();
        let visible = UnitProjection::new(
            tile,
            StrategicSelection::None,
            &state.turn,
            &state.map,
            &state.civilian_units,
        );
        let worker = visible
            .civilian_on_tile(tile, &state.turn, &state.map)
            .unwrap();
        assert_eq!(worker.identity, StrategicUnitIdentity::Civilian(front));
        let margin = UnitProjection::new(
            fringe,
            StrategicSelection::None,
            &state.turn,
            &state.map,
            &state.civilian_units,
        );
        assert!(
            margin
                .visible(
                    &state.turn,
                    &state.map,
                    &state.ocean,
                    &state.military_units,
                    &state.navy
                )
                .all(|(unit, _)| unit != worker)
        );
        assert_eq!(
            margin.retained_animation_position(
                worker,
                &state.turn,
                &state.map,
                &state.civilian_units
            ),
            Some(IVec2::new(-TILE_SIZE, 0))
        );
        assert_eq!(
            UnitProjection::new(
                outside,
                StrategicSelection::None,
                &state.turn,
                &state.map,
                &state.civilian_units
            )
            .retained_animation_position(
                worker,
                &state.turn,
                &state.map,
                &state.civilian_units
            ),
            None
        );

        // A same-tile move changes the stack independently of roster order.
        activate_civilian_selection(back, &mut state.civilian_units);
        let margin = UnitProjection::new(
            fringe,
            StrategicSelection::None,
            &state.turn,
            &state.map,
            &state.civilian_units,
        );
        assert_eq!(
            margin.retained_animation_position(
                worker,
                &state.turn,
                &state.map,
                &state.civilian_units
            ),
            None
        );
        assert_eq!(
            margin
                .civilian_on_tile(tile, &state.turn, &state.map)
                .unwrap()
                .identity,
            StrategicUnitIdentity::Civilian(back)
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_province_badges_keep_distinct_entities_in_tile_order() -> anyhow::Result<()> {
        use crate::{AppState, ui};
        let mut parts = beginning_of_game_parts_with(strategic_map_beginning_context());
        let province = parts
            .military_units
            .values()
            .find_map(|unit| unit.stationed_province())
            .unwrap();
        let [origin, next, first, second] =
            [10, 11, 12, 13].map(|column| parts.map.geometry().tile(12, column).unwrap());
        for tile in TileId::all() {
            if parts.map[tile].province == Some(province) {
                parts.map[tile].gate = 0;
            }
        }
        for tile in [first, second] {
            parts.map[tile] = TileState {
                flags: TileFlags::BASE_TRANSPORT,
                province: Some(province),
                gate: 1,
                ..default()
            };
        }
        let mut app = ui::test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), parts.with_loaded_stacks());
        app.init_resource::<StrategicUnitSprites>()
            .insert_resource(StrategicView::Detailed { origin })
            .add_systems(Update, sync_strategic_units);
        let layer = app.world_mut().spawn(StrategicUnitLayer).id();
        app.update();
        let badges = |world: &World| {
            world
                .get::<Children>(layer)
                .unwrap()
                .iter()
                .filter_map(|entity| {
                    let unit = world.get::<ProjectedUnit>(entity)?;
                    (unit.identity == StrategicUnitIdentity::Army(province))
                        .then(|| (entity, world.get::<Node>(entity).unwrap().left))
                })
                .collect::<Vec<_>>()
        };
        let before = badges(app.world());
        assert_eq!(before.len(), 2);
        assert_ne!(before[0].0, before[1].0);
        app.insert_resource(StrategicView::Detailed { origin: next });
        app.update();
        assert_eq!(
            badges(app.world()),
            [(before[0].0, px(64)), (before[1].0, px(128))]
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn badges_follow_the_army_without_another_input() -> anyhow::Result<()> {
        use crate::{AppState, ui};
        let parts = fixture_state();
        let tile = parts
            .military_units
            .values()
            .find_map(|unit| parts.map.provinces[unit.stationed_province()?].city_tile())
            .expect("fixture contains a garrison");
        let origin = parts.map.viewport_origin_centered_on(tile);
        let mut app = ui::test_support::retail_app(AppState::StrategicMap)?;
        ui::insert_game_session_world(app.world_mut(), parts);
        app.init_resource::<super::super::StrategicTerrainArt>()
            .init_resource::<StrategicUnitSprites>()
            .insert_resource(StrategicView::Detailed { origin })
            .add_systems(Update, super::super::project_map_layers());
        app.world_mut().spawn(StrategicUnitLayer);
        let shows_an_army = |app: &mut App| {
            app.update();
            app.world_mut()
                .query::<&ProjectedUnit>()
                .iter(app.world())
                .any(|unit| matches!(unit.identity, StrategicUnitIdentity::Army(_)))
        };
        assert!(shows_an_army(&mut app));
        app.world_mut().insert_resource(MilitaryUnits::default());
        assert!(!shows_an_army(&mut app));
        Ok(())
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
        parts.map[tile].terrain = TerrainKind::Plains;
        parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(active));
        let state = parts.with_loaded_stacks();

        assert_eq!(
            civilian_chain_head_on_tile(tile, &state.civilian_units),
            Some(foreign_head.0)
        );
        let projection = UnitProjection::new(
            tile,
            StrategicSelection::None,
            &state.turn,
            &state.map,
            &state.civilian_units,
        );
        let selected = projection
            .civilian_on_tile(tile, &state.turn, &state.map)
            .unwrap();
        assert_eq!(
            selected.identity,
            StrategicUnitIdentity::Civilian(active_unit.0)
        );
        assert!(matches!(
            selected.sprite,
            StrategicUnitSprite::Civilian {
                kind: CivilianUnitKind::Engineer,
                ..
            }
        ));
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
        parts.map[tile].terrain = TerrainKind::Plains;
        parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(active));
        let state = parts.with_loaded_stacks();
        let projection = UnitProjection::new(
            tile,
            StrategicSelection::None,
            &state.turn,
            &state.map,
            &state.civilian_units,
        );
        assert!(
            projection
                .civilian_on_tile(tile, &state.turn, &state.map)
                .is_none()
        );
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
        parts.map[tile].terrain = TerrainKind::Plains;
        parts.map[tile].owner_nation = Some(TileOwnerTag::from_nation(active));
        let state = parts.with_loaded_stacks();

        assert_eq!(
            UnitProjection::new(
                tile,
                StrategicSelection::None,
                &state.turn,
                &state.map,
                &state.civilian_units
            )
            .civilian_on_tile(tile, &state.turn, &state.map)
            .unwrap()
            .identity,
            StrategicUnitIdentity::Civilian(unit.0)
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
            work_frames: HashMap::new(),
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
            work_frames: HashMap::new(),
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
            work_frames: HashMap::new(),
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
            sprite.frames().0,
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
        civilians.insert((CivilianUnitKind::Engineer, CivilianPose::Idle), civilian);
        let sprites = StrategicUnitSprites {
            civilians,
            work_frames: HashMap::new(),
            army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            selected_army_counts: std::array::from_fn(|_| indexed_picture(1, 1, 0)),
            owner_flags: indexed_picture(9, 6, 6),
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
                owner_badge: Some(0),
            },
        )
        .unwrap();

        assert_eq!((picture.width, picture.height), (66, 66));
        assert_eq!(picture.pixels[0], FOREIGN_CIVILIAN_FRAME_INDEX);
        assert_eq!(picture.pixels[66 + 1], 5);
        assert_eq!(picture.pixels[3 * 66 + 29], 6);
        assert_eq!(picture.pixels[3 * 66 + 28], 5);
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
        let state = parts.with_loaded_stacks();
        let view_origin = state.map.viewport_origin_centered_on(tile);

        let (projected, _) = UnitProjection::new(
            view_origin,
            StrategicSelection::Navy(Some(NavyFocus::Zone(zone))),
            &state.turn,
            &state.map,
            &state.civilian_units,
        )
        .visible(
            &state.turn,
            &state.map,
            &state.ocean,
            &state.military_units,
            &state.navy,
        )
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
            projected.sprite.frames(),
            (
                StrategicUnitSprite::Naval {
                    frame: 17,
                    selected: false
                },
                Some(StrategicUnitSprite::Naval {
                    frame: 18,
                    selected: false
                })
            )
        );
    }

    #[test]
    fn selected_navy_can_render_the_nineteenth_ocean_atlas_frame() {
        let sprites = StrategicUnitSprites {
            civilians: HashMap::new(),
            work_frames: HashMap::new(),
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
        let selected = StrategicUnitSprite::Naval {
            frame: 17,
            selected: true,
        }
        .frames()
        .1
        .unwrap();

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
        let projection = DetailedMapProjection::new(state.map.geometry(), view_origin);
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
        let (origin_row, _) = state.map.geometry().row_column(view_origin);
        let outside = state
            .map
            .geometry()
            .tile(origin_row.saturating_add(8), 0)
            .or_else(|| state.map.geometry().tile(origin_row.saturating_sub(1), 0));
        if let Some(outside) = outside {
            assert!(seen.iter().all(|projected| projected.tile != outside));
        }
    }

    #[test]
    fn beginning_of_game_projects_civilians_armies_and_fleets() {
        let state = fixture_state();
        assert!(
            first_idle_civilian_tile(state.turn.active_nation, &state.civilian_units).is_some(),
            "opening save has an idle civilian"
        );
        let civilian_tile =
            first_idle_civilian_tile(state.turn.active_nation, &state.civilian_units).unwrap();
        let civilian_origin = state.map.viewport_origin_centered_on(civilian_tile);
        assert!(
            UnitProjection::new(
                civilian_origin,
                StrategicSelection::None,
                &state.turn,
                &state.map,
                &state.civilian_units
            )
            .visible(
                &state.turn,
                &state.map,
                &state.ocean,
                &state.military_units,
                &state.navy
            )
            .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Civilian(_))),
            "opening save should show field civilians"
        );

        let army_tile = state
            .military_units
            .entries()
            .find_map(|(_, unit)| {
                unit.stationed_province()
                    .and_then(|province| state.map.provinces[province].city_tile())
            })
            .expect("opening save has a stationed army");
        let army_origin = state.map.viewport_origin_centered_on(army_tile);
        assert!(
            UnitProjection::new(
                army_origin,
                StrategicSelection::None,
                &state.turn,
                &state.map,
                &state.civilian_units
            )
            .visible(
                &state.turn,
                &state.map,
                &state.ocean,
                &state.military_units,
                &state.navy
            )
            .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Army(_))),
            "opening save should show capital army badges"
        );

        let naval_tile = TileId::all()
            .find(|&tile| {
                state.map[tile].terrain == TerrainKind::Water
                    && naval_action_frame(state.map[tile].action).is_some()
            })
            .expect("opening save has an ocean action marker");
        let naval_origin = state.map.viewport_origin_centered_on(naval_tile);
        assert!(
            UnitProjection::new(
                naval_origin,
                StrategicSelection::None,
                &state.turn,
                &state.map,
                &state.civilian_units
            )
            .visible(
                &state.turn,
                &state.map,
                &state.ocean,
                &state.military_units,
                &state.navy
            )
            .any(|(unit, _)| matches!(unit.identity, StrategicUnitIdentity::Naval(_))),
            "opening save should show ocean action fleet markers"
        );
    }
}
