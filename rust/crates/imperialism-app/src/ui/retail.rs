use super::retail_raster::IndexedRasterExt;
use crate::{RetailAssetsResource, RetailFont, RetailFonts};
use bevy::asset::RenderAssetUsages;
use bevy::ecs::event::EventPattern;
use bevy::ecs::system::SystemParam;
use bevy::ecs::template::TemplateContext;
use bevy::image::{CompressedImageFormats, ImageSampler, ImageType, TextureError};
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::reflect::Is;
use bevy::text::{
    ComputedTextBlock, EditableText, EditableTextFilter, LineHeight, TextCursorStyle,
};
use bevy::ui::{Checked, InteractionDisabled, Pressed};
use bevy::ui_widgets::TextInput;
use imperialism_formats::*;
use std::collections::HashMap;
use std::panic::Location;

pub use super::retail_amount_bar::{
    AmountBarParts, retail_production_amount_bar, retail_trade_amount_bar,
};
pub use super::retail_numbered_arrow::{NumberedArrowParts, retail_numbered_arrow};
pub use super::retail_placard::{
    PlacardParts, placard_text_layout, retail_army_placard, retail_placard, retail_ship_placard,
};
pub use super::retail_sideways_arrow::Step;
pub use super::retail_slider::{RetailTwoPicSliderParts, retail_two_pic_slider};
pub use super::retail_transport_gauge::{
    TransportGaugeParts, transport_allocation_gauge, transport_capacity_gauge,
    transport_gauge_width,
};

/// Provenance tag recovered from the retail View resource.
#[derive(Component, Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetailTag(pub FourCc);

/// Generated resource that owns a recovered retail hierarchy.
#[derive(Component, FromTemplate, Clone, Copy, Debug, Eq, PartialEq)]
pub struct RetailScene(pub &'static str);

/// `TPictureButton::HiliteState` paints the highlight only while pressed.
#[derive(Component, Clone, Copy, Debug, Default, Reflect)]
#[reflect(Component)]
pub struct RetailPictureButtonOverlay;

/// Images displayed by a retail picture control in its resting and active states.
#[derive(Component, Clone, Debug)]
pub struct RetailPictureSwap {
    pub idle: Handle<Image>,
    pub active: Handle<Image>,
}

/// `TMadnessButton::CheckTheLook` bitmap frames: base+0..=4 from checked/pressed/disabled.
#[derive(Component, Clone, Debug)]
pub struct RetailMadnessPicture {
    pub frames: [Handle<Image>; 5],
}

pub fn retail_view(name: &'static str) -> impl Scene {
    // TView clips each child's paint rectangle to its parent content bounds.
    bsn! {
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(0),
            width: px(640),
            height: px(480),
            overflow: Overflow::clip(),
        }
        Name(name)
        RetailScene(name)
        Pickable
    }
}

/// Runtime artwork positioned in the parent view's pixel coordinates.
pub(super) fn absolute_node(left: i32, top: i32, width: i32, height: i32) -> Node {
    Node {
        position_type: PositionType::Absolute,
        left: px(left),
        top: px(top),
        width: px(width),
        height: px(height),
        ..default()
    }
}

pub fn retail_node(tag: FourCc, x: i32, y: i32, width: i32, height: i32) -> impl Scene {
    bsn! {
        Node {
            position_type: PositionType::Absolute,
            left: px(x),
            top: px(y),
            width: px(width),
            height: px(height),
            overflow: Overflow::clip(),
        }
        template(move |_context| Ok(RetailTag(tag)))
    }
}

pub fn retail_picture(id: i16) -> impl Scene {
    bsn! {
        template(move |context| {
            Ok(ImageNode::new(load_template_picture(
                context,
                PictureId::new(id),
            )?))
        })
    }
}

pub fn retail_picture_swap(idle: i16, active: i16) -> impl Scene {
    bsn! {
        template(move |context| {
            Ok(ImageNode::new(load_template_picture(
                context,
                PictureId::new(idle),
            )?))
        })
        template(move |context| {
            let idle = load_template_picture(context, PictureId::new(idle))?;
            let active = load_template_picture(context, PictureId::new(active))?;
            Ok(RetailPictureSwap { idle, active })
        })
    }
}

/// `TMadnessButton` multi-offset CzechBox skin over stock `Checkbox`.
pub fn retail_madness_picture(base: i16) -> impl Scene {
    bsn! {
        template(move |context| {
            Ok(ImageNode::new(
                load_madness_frames(context, base)[0].clone(),
            ))
        })
        template(move |context| {
            Ok(RetailMadnessPicture {
                frames: load_madness_frames(context, base),
            })
        })
    }
}

pub fn retail_text_style(
    font_family: i32,
    face_flags: i32,
    point_size: i32,
    alignment: i32,
) -> impl Scene {
    retail_text_style_preset(RetailTextStylePreset::explicit(
        font_family,
        face_flags,
        point_size,
        alignment,
    ))
}

/// `BuildUiTextStyleDescriptor`: family derives from point size (Book Antiqua below 12pt).
pub fn retail_built_text_style(point_size: i32, alignment: i32) -> impl Scene {
    retail_text_style_preset(RetailTextStylePreset::built(point_size, alignment))
}

fn retail_text_style_preset(preset: RetailTextStylePreset) -> impl Scene {
    let style =
        resolve_retail_text_style(preset).expect("generated retail text style must resolve");
    let underline = style.underline.then_some(bsn! { Underline });
    let line_height = LineHeight::Px(style.logical_pixel_height as f32);
    bsn! {
        template(move |context| {
            Ok(context.entity.world_scope(|world| {
                retail_text_components(style, world.resource::<RetailFonts>().get(style.face)).0
            }))
        })
        line_height
        TextLayout::justify(match style.alignment {
            RetailTextAlignment::Left => Justify::Left,
            RetailTextAlignment::Center => Justify::Center,
            RetailTextAlignment::Right => Justify::Right,
        })
        @{underline}
    }
}

pub fn retail_text_color(index: u8) -> impl Scene {
    bsn! {
        template(move |context| Ok(TextColor(template_palette_color(context, index))))
    }
}

pub fn retail_background_color(index: u8) -> impl Scene {
    bsn! {
        template(move |context| Ok(BackgroundColor(template_palette_color(context, index))))
    }
}

pub fn retail_text_shadow(index: u8, x: i32, y: i32) -> impl Scene {
    bsn! {
        template(move |context| Ok(TextShadow {
            offset: Vec2::new(x as f32, y as f32),
            color: template_palette_color(context, index),
        }))
    }
}

pub fn retail_editable_text(value: &'static str, max_characters: Option<usize>) -> impl Scene {
    bsn! {
        TextInput
        TabIndex(0)
        template(move |_| Ok(EditableText {
            max_characters,
            allow_newlines: false,
            ..EditableText::new(value)
        }))
        TextCursorStyle
        EditableTextFilter::new(|character| !character.is_control())
    }
}

/// Windows `TEditText::Open` hosts a `CEdit` with `WS_BORDER | WS_EX_CLIENTEDGE`.
/// Palette `0x13` is recovered white (`COLOR_WINDOW`); index 0 is black.
pub fn retail_edit_field() -> impl Scene {
    bsn! {
        Node {
            border: UiRect::all(px(2)),
        }
        template(move |context| Ok(BackgroundColor(template_palette_color(context, 0x13))))
        template(move |context| Ok(BorderColor::all(template_palette_color(context, 0))))
    }
}

/// `TRadioTextCluster` constructor defaults: selected theme `0x49`, pressed `0x4b`.
/// `TViewMgr::GetColor` maps those to palettes `0xfa` and `0x66`.
pub const RADIO_TEXT_SELECTED_PALETTE: u8 = 0xfa;
pub const RADIO_TEXT_PRESSED_PALETTE: u8 = 0x66;

/// `TSetupRandomMapPicture::DoPostCreate` sets `frameThemeCode90 = 0x2b6b` on
/// the difficulty and names clusters; `GetColor` maps that theme to palette `0xd2`.
pub const RADIO_CLUSTER_FRAME_PALETTE: u8 = 0xd2;

/// Headless `TRadioText` selection fill. `TRadioText::Draw` fills the option
/// when selected or pressed; picture radios keep their art swap instead.
#[derive(Component, Clone, Copy, Debug)]
pub struct RetailRadioTextFill {
    pub selected: Color,
    pub pressed: Color,
}

pub fn retail_radio_text_fill() -> impl Scene {
    bsn! {
        BackgroundColor(Color::NONE)
        template(move |context| {
            Ok(RetailRadioTextFill {
                selected: template_palette_color(context, RADIO_TEXT_SELECTED_PALETTE),
                pressed: template_palette_color(context, RADIO_TEXT_PRESSED_PALETTE),
            })
        })
    }
}

/// Vertically center a caption inside recovered control bounds.
pub fn retail_centered_text_padding(
    font_family: i32,
    face_flags: i32,
    point_size: i32,
    height: i32,
    top: i32,
) -> impl Scene {
    let text_height = resolve_retail_text_style(RetailTextStylePreset::explicit(
        font_family,
        face_flags,
        point_size,
        0,
    ))
    .expect("generated retail text style must resolve")
    .logical_pixel_height;
    bsn! {
        Node {
            padding: UiRect {
                top: px(top + (height - text_height).max(0) / 2),
            },
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum RetailPictureError {
    #[error(transparent)]
    Assets(#[from] RetailAssetError),
    #[error("could not decode retail picture {picture_id}: {source}")]
    BmpDecode {
        picture_id: PictureId,
        #[source]
        source: TextureError,
    },
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum RetailImageKey {
    Opaque(PictureId),
    Transparent(PictureId, u8),
}

#[derive(Resource, Default)]
struct RetailPictureHandles(HashMap<RetailImageKey, Handle<Image>>);

/// Swap the third retail picture library before constructing the next scene.
/// Existing image handles in the outgoing screen remain valid until despawn.
pub(super) fn select_map_art(world: &mut World, slot: i16) {
    let Some(mut assets) = world.get_resource_mut::<RetailAssetsResource>() else {
        return;
    };
    match assets.0.select_map_art(slot) {
        Ok(true) => {
            // Owner flags and fleet frames are decoded separately from the
            // picture cache. The next map entry builds them for this session.
            world.remove_resource::<super::strategic_map::StrategicUnitSprites>();
            if let Some(mut handles) = world.get_resource_mut::<RetailPictureHandles>() {
                handles.0.clear();
            }
        }
        Ok(false) => {}
        Err(error) => warn!("Unable to load retail map art set {slot}: {error}"),
    }
}

/// Text binding only needs the immutable retail catalog and loaded fonts.
#[derive(SystemParam, Deref)]
pub(crate) struct RetailTextAssets<'w> {
    #[deref]
    retail_assets: Res<'w, RetailAssetsResource>,
    retail_fonts: Res<'w, RetailFonts>,
}

/// Reserve write access to the image store and cache for picture producers.
#[derive(SystemParam, Deref)]
pub(crate) struct RetailUiAssets<'w> {
    #[deref]
    text: RetailTextAssets<'w>,
    images: ResMut<'w, Assets<Image>>,
    handles: ResMut<'w, RetailPictureHandles>,
}

pub fn apply_index_transparency(image: &mut Image, indexed: &IndexedPicture, index: u8) -> bool {
    let width = image.width() as usize;
    let height = image.height() as usize;
    let Some(pixels) = image.data.as_mut() else {
        return false;
    };
    if width == 0
        || height == 0
        || indexed.width as usize != width
        || indexed.height as usize != height
        || pixels.len() != width * height * 4
        || indexed.pixels.len() != width * height
    {
        return false;
    }
    let (rgba, _) = pixels.as_chunks_mut::<4>();
    for (pixel, &palette_index) in rgba.iter_mut().zip(&indexed.pixels) {
        if palette_index == index {
            pixel[3] = 0;
        }
    }
    true
}

impl RetailAssetsResource {
    pub(crate) fn fill_brackets(&self, template: &str, args: &[&str]) -> String {
        self.assets().language().fill_brackets(template, args)
    }

    pub fn default_dib_palette(&self) -> &DibPalette {
        self.assets().default_dib_palette()
    }

    pub fn palette_color(&self, index: u8) -> Color {
        let [red, green, blue] = self.default_dib_palette()[index].to_array();
        Color::srgb_u8(red, green, blue)
    }

    pub fn try_indexed_picture(
        &self,
        picture_id: PictureId,
    ) -> Result<IndexedPicture, RetailAssetError> {
        self.assets().indexed_picture(picture_id)
    }

    pub fn indexed_picture(&self, picture_id: PictureId) -> IndexedPicture {
        self.try_indexed_picture(picture_id)
            .unwrap_or_else(|error| panic!("retail picture {picture_id} must load: {error}"))
    }
}

impl RetailTextAssets<'_> {
    pub fn text_style(
        &self,
        preset: RetailTextStylePreset,
    ) -> (TextFont, TextLayout, LineHeight, bool) {
        let style = resolve_retail_text_style(preset)
            .unwrap_or_else(|error| panic!("retail text style {preset:?} must resolve: {error}"));
        retail_text_components(style, self.retail_fonts.get(style.face))
    }
}

impl RetailUiAssets<'_> {
    pub fn add_image(&mut self, image: Image) -> Handle<Image> {
        self.images.add(image)
    }

    pub fn replace_image(&mut self, handle: &Handle<Image>, image: Image) {
        *self
            .images
            .get_mut(handle)
            .expect("application-owned image handle remains loaded") = image;
    }

    /// Soft-fail picture load for cases where retail itself tolerates a missing bitmap.
    fn try_picture(&mut self, picture_id: PictureId) -> Result<Handle<Image>, RetailPictureError> {
        load_retail_image(
            RetailImageKey::Opaque(picture_id),
            &self.text.retail_assets,
            &mut self.images,
            &mut self.handles,
        )
    }

    pub fn picture(&mut self, picture_id: PictureId) -> Handle<Image> {
        self.try_picture(picture_id)
            .unwrap_or_else(|error| panic!("retail picture {picture_id} must load: {error}"))
    }

    pub fn transformed_picture(
        &mut self,
        picture_id: PictureId,
        transform: impl FnOnce(&mut Image),
    ) -> Handle<Image> {
        let handle = self.picture(picture_id);
        let mut image = self
            .images
            .get(&handle)
            .expect("picture handle was just resolved")
            .clone();
        transform(&mut image);
        self.images.add(image)
    }

    pub fn keyed_picture(
        &mut self,
        picture_id: PictureId,
        transparent_palette_index: u8,
    ) -> Handle<Image> {
        load_retail_image(
            RetailImageKey::Transparent(picture_id, transparent_palette_index),
            &self.text.retail_assets,
            &mut self.images,
            &mut self.handles,
        )
        .unwrap_or_else(|error| {
            panic!(
                "retail keyed picture {picture_id}/{transparent_palette_index} must load: {error}"
            )
        })
    }
}

#[derive(Component)]
pub(super) struct RetailBaseline(pub f32);

// QuickDraw uses TA_BASELINE. Position the shaped text by its measured ascent.
type BaselineInputs = Or<(
    Changed<RetailBaseline>,
    Changed<ComputedTextBlock>,
    Changed<ComputedNode>,
)>;

fn align_baselines(
    mut cells: Query<
        (
            &RetailBaseline,
            &ComputedTextBlock,
            &ComputedNode,
            &mut Node,
        ),
        BaselineInputs,
    >,
) {
    for (baseline, text, computed, mut node) in &mut cells {
        if let Some(line) = text.buffer().lines().next() {
            let top = px(baseline.0 - line.metrics().baseline * computed.inverse_scale_factor());
            if node.top != top {
                node.top = top;
            }
        }
    }
}

pub struct RetailUiPlugin;

impl Plugin for RetailUiPlugin {
    fn build(&self, app: &mut App) {
        super::linger::register(app);
        app.init_resource::<RetailPictureHandles>()
            .add_systems(Update, align_baselines)
            .add_observer(
                on_retail_picture_button_overlay::<Add<(RetailPictureButtonOverlay, Pressed)>>,
            )
            .add_observer(on_retail_picture_button_overlay::<Remove<Pressed>>)
            .add_observer(
                on_retail_picture_swap_state::<Add<(RetailPictureSwap, Pressed, Checked)>>,
            )
            .add_observer(on_retail_picture_swap_state::<Remove<Pressed>>)
            .add_observer(on_retail_picture_swap_state::<Remove<Checked>>)
            .add_observer(
                on_retail_madness_picture_state::<
                    Add<(RetailMadnessPicture, Pressed, Checked, InteractionDisabled)>,
                >,
            )
            .add_observer(on_retail_madness_picture_state::<Remove<Pressed>>)
            .add_observer(on_retail_madness_picture_state::<Remove<Checked>>)
            .add_observer(on_retail_madness_picture_state::<Remove<InteractionDisabled>>)
            .add_observer(on_radio_text_fill_state::<Add<(RetailRadioTextFill, Pressed, Checked)>>)
            .add_observer(on_radio_text_fill_state::<Remove<Pressed>>)
            .add_observer(on_radio_text_fill_state::<Remove<Checked>>);
        super::retail_slider::register_slider(app);
        super::retail_numbered_arrow::register_numbered_arrow(app);
        super::retail_sideways_arrow::register_sideways_arrow(app);
        super::retail_page_corner::register_page_corner(app);
        super::hover_help::register_hover_help(app);
    }
}

fn load_madness_frames(context: &mut TemplateContext, base: i16) -> [Handle<Image>; 5] {
    std::array::from_fn(|index| {
        let id = base + index as i16;
        load_template_picture(context, PictureId::new(id))
            .unwrap_or_else(|error| panic!("retail madness picture {id} must load: {error}"))
    })
}

fn madness_frame_index(checked: bool, pressed: bool, disabled: bool) -> usize {
    // `TMadnessButton::CheckTheLook`: disabled => +4; else (!on => +2) + (pressed => +1).
    if disabled {
        4
    } else {
        usize::from(!checked) * 2 + usize::from(pressed)
    }
}

fn on_retail_madness_picture_state<E: EventPattern<Event: EntityEvent>>(
    event: On<E>,
    mut nodes: Query<MadnessPictureQuery>,
) {
    let Ok((skin, mut image, pressed, checked, disabled)) = nodes.get_mut(event.event_target())
    else {
        return;
    };
    let pressed = pressed && !E::is::<Remove<Pressed>>();
    let checked = checked && !E::is::<Remove<Checked>>();
    let disabled = disabled && !E::is::<Remove<InteractionDisabled>>();
    image.image = skin.frames[madness_frame_index(checked, pressed, disabled)].clone();
}

type MadnessPictureQuery = (
    &'static RetailMadnessPicture,
    &'static mut ImageNode,
    Has<Pressed>,
    Has<Checked>,
    Has<InteractionDisabled>,
);

fn on_retail_picture_button_overlay<E: EventPattern<Event: EntityEvent>>(
    event: On<E>,
    mut overlays: Query<(&mut ImageNode, Has<Pressed>), With<RetailPictureButtonOverlay>>,
) {
    let Ok((mut image, pressed)) = overlays.get_mut(event.event_target()) else {
        return;
    };
    // Hiding the button itself would also remove its idle hit area from UI picking.
    let pressed = pressed && !E::is::<Remove<Pressed>>();
    image.color.set_alpha(if pressed { 1.0 } else { 0.0 });
}

fn on_retail_picture_swap_state<E: EventPattern<Event: EntityEvent>>(
    event: On<E>,
    mut nodes: Query<(
        &RetailPictureSwap,
        &mut ImageNode,
        Has<Pressed>,
        Has<Checked>,
    )>,
) {
    let Ok((swap, mut image, pressed, checked)) = nodes.get_mut(event.event_target()) else {
        return;
    };
    // `Remove` fires before the component is gone, so it still matches `Has<Pressed>`/`Has<Checked>`.
    let pressed = pressed && !E::is::<Remove<Pressed>>();
    let checked = checked && !E::is::<Remove<Checked>>();
    image.image = if pressed || checked {
        swap.active.clone()
    } else {
        swap.idle.clone()
    };
}

fn on_radio_text_fill_state<E: EventPattern<Event: EntityEvent>>(
    event: On<E>,
    mut fills: Query<(
        &RetailRadioTextFill,
        &mut BackgroundColor,
        Has<Pressed>,
        Has<Checked>,
    )>,
) {
    let Ok((fill, mut background, pressed, checked)) = fills.get_mut(event.event_target()) else {
        return;
    };
    let pressed = pressed && !E::is::<Remove<Pressed>>();
    let checked = checked && !E::is::<Remove<Checked>>();
    background.0 = if pressed {
        fill.pressed
    } else if checked {
        fill.selected
    } else {
        Color::NONE
    };
}

fn load_retail_image(
    key: RetailImageKey,
    retail_assets: &RetailAssetsResource,
    images: &mut Assets<Image>,
    picture_handles: &mut RetailPictureHandles,
) -> Result<Handle<Image>, RetailPictureError> {
    if let Some(handle) = picture_handles.0.get(&key) {
        return Ok(handle.clone());
    }
    let image = match key {
        RetailImageKey::Opaque(picture_id) => {
            let bytes = retail_assets.assets().picture(picture_id)?;
            decode_retail_picture(picture_id, &bytes)?
        }
        RetailImageKey::Transparent(picture_id, palette_index) => {
            // Decode the indexed DIB once into the UI image instead of applying an
            // alpha mask to Bevy's BMP decoder output. The latter has a distinct
            // scanline layout for some retail DIBs, so its index rows can diverge
            // from the visible RGBA rows (notably atlas 0xee2).
            let indexed = retail_assets.assets().indexed_picture(picture_id)?;
            indexed.to_keyed_image(retail_assets.assets().default_dib_palette(), palette_index)
        }
    };
    let handle = images.add(image);
    picture_handles.0.insert(key, handle.clone());
    Ok(handle)
}

fn decode_retail_picture(picture_id: PictureId, bytes: &[u8]) -> Result<Image, RetailPictureError> {
    Image::from_buffer(
        bytes,
        ImageType::Format(ImageFormat::Bmp),
        CompressedImageFormats::NONE,
        true,
        ImageSampler::nearest(),
        RenderAssetUsages::default(),
    )
    .map_err(|source| RetailPictureError::BmpDecode { picture_id, source })
}

pub(super) fn load_template_picture(
    context: &mut TemplateContext,
    picture_id: PictureId,
) -> bevy::ecs::error::Result<Handle<Image>> {
    load_template_image(context, RetailImageKey::Opaque(picture_id))
}

/// Load a palette-keyed transparent picture, cached by `(picture_id, key)`.
pub(super) fn load_template_transparent_picture(
    context: &mut TemplateContext,
    picture_id: PictureId,
    palette_index: u8,
) -> bevy::ecs::error::Result<Handle<Image>> {
    load_template_image(
        context,
        RetailImageKey::Transparent(picture_id, palette_index),
    )
}

fn load_template_image(
    context: &mut TemplateContext,
    key: RetailImageKey,
) -> bevy::ecs::error::Result<Handle<Image>> {
    Ok(context.entity.world_scope(|world| {
        world.resource_scope(|world, mut handles: Mut<RetailPictureHandles>| {
            world.resource_scope(|world, mut images: Mut<Assets<Image>>| {
                load_retail_image(
                    key,
                    world.resource::<RetailAssetsResource>(),
                    &mut images,
                    &mut handles,
                )
            })
        })
    })?)
}

pub(super) fn retail_text_components(
    style: ResolvedRetailTextStyle,
    font: &RetailFont,
) -> (TextFont, TextLayout, LineHeight, bool) {
    let mut text_font =
        TextFont::from_font_size(font.size_for_cell_height(style.logical_pixel_height) as f32)
            .with_font(font.handle().clone())
            .with_font_smoothing(match style.face {
                RetailFontFace::System => FontSmoothing::None,
                _ => FontSmoothing::AntiAliased,
            });
    if style.italic {
        text_font.style = FontStyle::Italic;
    }
    let justify = match style.alignment {
        RetailTextAlignment::Left => Justify::Left,
        RetailTextAlignment::Center => Justify::Center,
        RetailTextAlignment::Right => Justify::Right,
    };
    (
        text_font,
        TextLayout::justify(justify),
        LineHeight::Px(style.logical_pixel_height as f32),
        style.underline,
    )
}

fn template_palette_color(context: &TemplateContext, index: u8) -> Color {
    context
        .resource::<RetailAssetsResource>()
        .palette_color(index)
}

/// Hierarchy lookup for recovered View tags. The same FourCc can appear in
/// different subtrees, so searches stay scoped to a root rather than a global index.
#[derive(SystemParam)]
pub struct RetailTree<'w, 's> {
    pub children: Query<'w, 's, &'static Children>,
    tags: Query<'w, 's, &'static RetailTag>,
    parents: Query<'w, 's, &'static ChildOf>,
    scenes: Query<'w, 's, &'static RetailScene>,
}

impl<'w, 's> RetailTree<'w, 's> {
    #[track_caller]
    pub fn view<'a>(&'a self, root: Entity) -> RetailView<'a, 'w, 's> {
        RetailView {
            tree: self,
            root,
            binding: Location::caller(),
        }
    }

    #[track_caller]
    pub fn try_find(&self, root: Entity, tag: FourCc) -> Option<Entity> {
        self.try_find_for(root, tag, Location::caller())
    }

    fn try_find_for(
        &self,
        root: Entity,
        tag: FourCc,
        binding: &'static Location<'static>,
    ) -> Option<Entity> {
        let matches = self
            .children
            .iter_descendants_depth_first(root)
            .filter(|&entity| {
                self.tags
                    .get(entity)
                    .is_ok_and(|candidate| candidate.0 == tag)
            })
            .collect::<Vec<_>>();
        assert!(
            matches.len() <= 1,
            "retail tag `{tag}` is ambiguous ({} matches) while binding at {binding}; scope {}; matches: {}",
            matches.len(),
            self.describe_scope(root),
            matches
                .iter()
                .map(|&entity| self.describe_entity(entity))
                .collect::<Vec<_>>()
                .join(", ")
        );
        matches.first().copied()
    }

    #[track_caller]
    pub fn find(&self, root: Entity, tag: FourCc) -> Entity {
        self.find_for(root, tag, Location::caller())
    }

    fn find_for(&self, root: Entity, tag: FourCc, binding: &'static Location<'static>) -> Entity {
        self.try_find_for(root, tag, binding).unwrap_or_else(|| {
            panic!(
                "retail tag `{tag}` is missing while binding at {binding}; scope {}",
                self.describe_scope(root)
            )
        })
    }

    #[track_caller]
    pub fn child(&self, parent: Entity, tag: FourCc) -> Entity {
        self.child_for(parent, tag, Location::caller())
    }

    fn child_for(
        &self,
        parent: Entity,
        tag: FourCc,
        binding: &'static Location<'static>,
    ) -> Entity {
        let matches = self
            .children
            .get(parent)
            .into_iter()
            .flatten()
            .copied()
            .filter(|&entity| {
                self.tags
                    .get(entity)
                    .is_ok_and(|candidate| candidate.0 == tag)
            })
            .collect::<Vec<_>>();
        assert!(
            matches.len() <= 1,
            "retail tag `{tag}` is ambiguous directly below {} ({} matches) while binding at {binding}; matches: {}",
            self.describe_entity(parent),
            matches.len(),
            matches
                .iter()
                .map(|&entity| self.describe_entity(entity))
                .collect::<Vec<_>>()
                .join(", ")
        );
        matches.first().copied().unwrap_or_else(|| {
            panic!(
                "retail tag `{tag}` is missing directly below {} while binding at {binding}",
                self.describe_entity(parent)
            )
        })
    }

    fn describe_scope(&self, root: Entity) -> String {
        if let Some((scene_root, scene)) = self.ancestor_scene(root) {
            return format!(
                "resource `{}` path `{}`",
                scene.0,
                self.local_path(scene_root, root)
            );
        }

        let scenes = self
            .children
            .iter_descendants_depth_first(root)
            .filter_map(|entity| self.scenes.get(entity).ok())
            .collect::<Vec<_>>();
        match scenes.as_slice() {
            [scene] => format!("resource `{}` path `<scene-root>`", scene.0),
            [] => format!("entity {root:?} outside a generated retail resource"),
            _ => format!(
                "entity {root:?} containing resources [{}]",
                scenes
                    .iter()
                    .map(|scene| format!("`{}`", scene.0))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
    }

    fn describe_entity(&self, entity: Entity) -> String {
        let Some((scene_root, scene)) = self.ancestor_scene(entity) else {
            return format!("entity {entity:?} outside a generated retail resource");
        };
        format!(
            "resource `{}` path `{}`",
            scene.0,
            self.local_path(scene_root, entity)
        )
    }

    fn ancestor_scene(&self, mut entity: Entity) -> Option<(Entity, &RetailScene)> {
        loop {
            if let Ok(scene) = self.scenes.get(entity) {
                return Some((entity, scene));
            }
            entity = self.parents.get(entity).ok()?.parent();
        }
    }

    fn local_path(&self, scene_root: Entity, mut entity: Entity) -> String {
        let mut tags = Vec::new();
        loop {
            if let Ok(tag) = self.tags.get(entity) {
                tags.push(tag.0.to_string());
            }
            if entity == scene_root {
                break;
            }
            let Ok(parent) = self.parents.get(entity) else {
                break;
            };
            entity = parent.parent();
        }
        tags.reverse();
        if tags.is_empty() {
            "<scene-root>".to_owned()
        } else {
            tags.join("/")
        }
    }
}

pub struct RetailView<'a, 'w, 's> {
    tree: &'a RetailTree<'w, 's>,
    root: Entity,
    binding: &'static Location<'static>,
}

impl RetailView<'_, '_, '_> {
    pub fn find(&self, tag: FourCc) -> Entity {
        self.tree.find_for(self.root, tag, self.binding)
    }

    pub fn child(&self, tag: FourCc) -> Entity {
        self.tree.child_for(self.root, tag, self.binding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use bevy::ecs::system::SystemState;
    use bevy::render::render_resource::{Extent3d, TextureDimension, TextureFormat};
    use bevy::text::{FontSize, FontSource};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn switching_scenarios_refreshes_owner_flags_and_fleet_sprites() -> anyhow::Result<()> {
        use crate::ui::strategic_map::StrategicUnitSprites;
        use crate::ui::{insert_game_session_world, test_support};
        let mut app = test_support::retail_app(crate::AppState::StrategicMap)?;
        let world = app.world_mut();
        let mut assets = SystemState::<RetailUiAssets>::new(world);
        let mut start = |slot| {
            let mut parts = test_support::beginning_of_game_parts();
            parts.turn.selected_asset_set = slot;
            insert_game_session_world(world, imperialism_core::GameState::from_parts(parts));
            let stale = world.contains_resource::<StrategicUnitSprites>();
            world.init_resource::<StrategicUnitSprites>();
            let flags = assets.get_mut(world).unwrap().picture(PictureId::new(580));
            (flags, stale)
        };
        let (original, _) = start(0);
        let (historical, stale) = start(1);
        assert!(!stale);
        assert_ne!(original, historical);
        assert_eq!(start(1), (historical.clone(), true));
        let images = world.resource::<Assets<Image>>();
        assert!(images.get(&original).unwrap().data != images.get(&historical).unwrap().data);
        Ok(())
    }

    #[test]
    fn index_transparency_does_not_key_an_equal_rgb_entry() {
        let indexed = IndexedPicture {
            width: 2,
            height: 1,
            pixels: vec![0x10, 0x11],
        };
        let mut image = Image::new(
            Extent3d {
                width: 2,
                height: 1,
                depth_or_array_layers: 1,
            },
            TextureDimension::D2,
            vec![0xff, 0, 0xff, 0xff, 0xff, 0, 0xff, 0xff],
            TextureFormat::Rgba8UnormSrgb,
            RenderAssetUsages::default(),
        );

        assert!(apply_index_transparency(&mut image, &indexed, 0x10));
        assert_eq!(image.data.as_ref().unwrap()[3], 0);
        assert_eq!(image.data.as_ref().unwrap()[7], 0xff);
    }

    fn scene_app() -> App {
        let mut app = App::new();
        app.init_resource::<Assets<Image>>()
            .add_plugins((
                MinimalPlugins,
                AssetPlugin::default(),
                bevy::scene::ScenePlugin,
            ))
            .add_plugins(RetailUiPlugin);
        app
    }

    #[test]
    fn retail_edit_field_receives_focused_keyboard_input() {
        use bevy::input::ButtonState;
        use bevy::input::keyboard::{Key, KeyboardInput};
        use bevy::input_focus::{FocusedInput, InputFocus};
        use bevy::text::TextEdit;
        use bevy::ui_widgets::TextInputPlugin;

        let mut app = scene_app();
        app.add_plugins(TextInputPlugin)
            .init_resource::<ButtonInput<Key>>();
        let world = app.world_mut();
        let field = world
            .spawn_scene(retail_editable_text("A", Some(12)))
            .expect("editable scene")
            .id();
        let window = world.spawn(Window::default()).id();
        world.insert_resource(InputFocus::from_entity(field));
        world.trigger(FocusedInput::new(
            field,
            KeyboardInput {
                key_code: KeyCode::KeyB,
                logical_key: Key::Character("b".into()),
                text: Some("b".into()),
                state: ButtonState::Pressed,
                repeat: false,
                window,
            },
            window,
        ));
        let text = world.get::<EditableText>(field).unwrap();
        assert_eq!(text.value(), "A");
        assert_eq!(text.max_characters, Some(12));
        assert_eq!(
            text.pending_edits.last(),
            Some(&TextEdit::Insert("b".into()))
        );
    }

    #[test]
    fn picture_swap_initializes_checked_state_when_spawned_from_scene() {
        let mut app = scene_app();
        let (idle, active) = {
            let mut images = app.world_mut().resource_mut::<Assets<Image>>();
            (images.add(Image::default()), images.add(Image::default()))
        };
        let idle_for_swap = idle.clone();
        let active_for_assert = active.clone();
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                template(move |_| Ok(ImageNode::new(idle.clone())))
                template(move |_| {
                    Ok(RetailPictureSwap {
                        idle: idle_for_swap.clone(),
                        active: active.clone(),
                    })
                })
                Checked
            })
            .expect("picture swap scene")
            .id();
        app.update();

        assert_eq!(
            app.world().get::<ImageNode>(entity).unwrap().image,
            active_for_assert
        );
    }

    #[test]
    fn picture_button_highlight_changes_only_image_alpha() {
        let mut app = scene_app();
        let tint = Color::srgb(0.25, 0.5, 0.75);
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                bevy::ui_widgets::Button
                ImageNode { color: tint }
                RetailPictureButtonOverlay
            })
            .expect("picture button scene")
            .id();
        let assert_button = |app: &App, visibility: Visibility, alpha: f32| {
            let button = app.world().entity(entity);
            assert_eq!(button.get::<Visibility>(), Some(&visibility));
            assert_eq!(
                button.get::<ImageNode>().unwrap().color,
                tint.with_alpha(alpha)
            );
        };
        assert_button(&app, Visibility::Inherited, 0.0);

        app.world_mut().entity_mut(entity).insert(Pressed);
        assert_button(&app, Visibility::Inherited, 1.0);

        // A screen may hide a control independently while the pointer is still down.
        app.world_mut()
            .entity_mut(entity)
            .insert(Visibility::Hidden);
        app.world_mut().entity_mut(entity).remove::<Pressed>();
        assert_button(&app, Visibility::Hidden, 0.0);
    }

    #[test]
    fn madness_picture_initializes_unchecked_frame_when_spawned_from_scene() {
        let mut app = scene_app();
        let frames: [Handle<Image>; 5] = {
            let mut images = app.world_mut().resource_mut::<Assets<Image>>();
            std::array::from_fn(|_| images.add(Image::default()))
        };
        let expected = frames[madness_frame_index(false, false, false)].clone();
        let frames_for_skin = frames.clone();
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                template(move |_| Ok(ImageNode::new(frames[0].clone())))
                template(move |_| Ok(RetailMadnessPicture { frames: frames_for_skin.clone() }))
            })
            .expect("madness picture scene")
            .id();
        app.update();

        assert_eq!(
            app.world().get::<ImageNode>(entity).unwrap().image,
            expected
        );
    }

    #[test]
    fn radio_text_fill_initializes_checked_state_when_spawned_from_scene() {
        let mut app = scene_app();
        let selected = Color::srgb(1.0, 0.0, 0.0);
        let pressed = Color::srgb(0.0, 1.0, 0.0);
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                BackgroundColor(Color::NONE)
                template(move |_| Ok(RetailRadioTextFill { selected, pressed }))
                Checked
            })
            .expect("radio text fill scene")
            .id();
        app.update();

        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            selected
        );
    }

    #[test]
    fn radio_text_fill_follows_pressed_and_checked() {
        let mut app = scene_app();
        let selected = Color::srgb(1.0, 0.0, 0.0);
        let pressed = Color::srgb(0.0, 1.0, 0.0);
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                BackgroundColor(Color::NONE)
                template(move |_| Ok(RetailRadioTextFill { selected, pressed }))
            })
            .expect("radio text fill scene")
            .id();
        app.update();

        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            Color::NONE
        );

        app.world_mut().entity_mut(entity).insert(Checked);
        app.update();
        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            selected
        );

        app.world_mut().entity_mut(entity).insert(Pressed);
        app.update();
        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            pressed
        );

        app.world_mut().entity_mut(entity).remove::<Pressed>();
        app.update();
        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            selected
        );

        app.world_mut().entity_mut(entity).remove::<Checked>();
        app.update();
        assert_eq!(
            app.world().get::<BackgroundColor>(entity).unwrap().0,
            Color::NONE
        );
    }

    #[test]
    fn child_lookup_ignores_a_nested_duplicate_tag() {
        let mut app = App::new();
        let parent = app.world_mut().spawn_empty().id();
        let direct = app
            .world_mut()
            .spawn((RetailTag(fourcc!("trad")), ChildOf(parent)))
            .id();
        let container = app
            .world_mut()
            .spawn((RetailTag(fourcc!("clus")), ChildOf(parent)))
            .id();
        app.world_mut()
            .spawn((RetailTag(fourcc!("trad")), ChildOf(container)));

        let mut state = SystemState::<RetailTree>::new(app.world_mut());
        let tree = state.get(app.world()).unwrap();

        assert_eq!(tree.child(parent, fourcc!("trad")), direct);
        assert_eq!(tree.view(parent).child(fourcc!("trad")), direct);
        assert_eq!(tree.view(parent).find(fourcc!("clus")), container);
    }

    #[test]
    fn lookup_failures_report_resource_binding_and_recovered_paths() {
        let mut app = App::new();
        let scene = app.world_mut().spawn(RetailScene("Trade.rsrc:2009")).id();
        let window = app
            .world_mut()
            .spawn((RetailTag(fourcc!("WIND")), ChildOf(scene)))
            .id();
        let left = app
            .world_mut()
            .spawn((RetailTag(fourcc!("left")), ChildOf(window)))
            .id();
        let right = app
            .world_mut()
            .spawn((RetailTag(fourcc!("rght")), ChildOf(window)))
            .id();
        for parent in [left, right] {
            app.world_mut()
                .spawn((RetailTag(fourcc!("same")), ChildOf(parent)));
        }

        let mut state = SystemState::<RetailTree>::new(app.world_mut());
        let tree = state.get(app.world()).unwrap();

        let ambiguous = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tree.find(scene, fourcc!("same"));
        }))
        .expect_err("duplicate tags should panic");
        let ambiguous = panic_message(ambiguous);
        assert!(ambiguous.contains("ambiguous (2 matches)"));
        assert!(ambiguous.contains("while binding at"));
        assert!(ambiguous.contains("resource `Trade.rsrc:2009` path `WIND/left/same`"));
        assert!(ambiguous.contains("resource `Trade.rsrc:2009` path `WIND/rght/same`"));

        let missing = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            tree.find(left, fourcc!("none"));
        }))
        .expect_err("missing tags should panic");
        let missing = panic_message(missing);
        assert!(missing.contains("retail tag `none` is missing while binding at"));
        assert!(missing.contains("scope resource `Trade.rsrc:2009` path `WIND/left`"));
    }

    fn panic_message(payload: Box<dyn std::any::Any + Send>) -> String {
        payload
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| {
                payload
                    .downcast_ref::<&str>()
                    .map(|message| message.to_string())
            })
            .expect("panic payload is a string")
    }

    #[test]
    fn family_zero_bevy_text_uses_the_registered_system_font() {
        let mut font_assets = Assets::<Font>::default();
        let fonts = crate::fonts::load_test_fonts(&mut font_assets);
        let style = resolve_retail_text_style(RetailTextStylePreset::explicit(0, 0, 12, 1))
            .expect("family 0 resolves to System");
        assert_eq!(style.face, RetailFontFace::System);

        let system = fonts.get(RetailFontFace::System);
        let registered = font_assets
            .get(system.handle())
            .expect("System is registered as a Bevy Font");
        assert_eq!(
            registered.data.as_ref(),
            include_bytes!("../fonts/system.ttf").as_slice()
        );

        let (text_font, _, line_height, underline) = retail_text_components(style, system);
        assert_eq!(text_font.font, FontSource::from(system.handle().clone()));
        assert_eq!(text_font.font_smoothing, FontSmoothing::None);
        assert_eq!(
            text_font.font_size,
            FontSize::Px(system.size_for_cell_height(style.logical_pixel_height) as f32)
        );
        assert_eq!(
            line_height,
            LineHeight::Px(style.logical_pixel_height as f32)
        );
        assert!(!underline);
    }
}
