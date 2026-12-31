use super::raster::IndexedRasterExt;
use super::text::retail_text_components;
use crate::{RetailAssetsResource, RetailFonts};
use bevy::asset::RenderAssetUsages;
use bevy::ecs::system::SystemParam;
use bevy::ecs::template::TemplateContext;
use bevy::image::{CompressedImageFormats, ImageSampler, ImageType, TextureError};
use bevy::prelude::*;
use bevy::text::LineHeight;
use imperialism_formats::*;
use std::collections::HashMap;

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
    Transparent(PictureId, ColorKey),
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum ColorKey {
    Index(u8),
    BottomLeft,
}

#[derive(Resource, Default)]
pub(in crate::ui) struct RetailPictureHandles(HashMap<RetailImageKey, Handle<Image>>);

/// Cache a distinct image handle for each frame a headless scene needs.
#[cfg(test)]
pub(in crate::ui) fn stub_picture(app: &mut App, id: i16) -> Handle<Image> {
    let world = app.world_mut();
    let handle = world.resource_mut::<Assets<Image>>().add(Image::default());
    world
        .resource_mut::<RetailPictureHandles>()
        .0
        .insert(RetailImageKey::Opaque(PictureId::new(id)), handle.clone());
    handle
}

/// Swap the third retail picture library before constructing the next scene.
/// Existing image handles in the outgoing screen remain valid until despawn.
pub(in crate::ui) fn select_map_art(
    In(slot): In<i16>,
    assets: Option<ResMut<RetailAssetsResource>>,
    handles: Option<ResMut<RetailPictureHandles>>,
    mut commands: Commands,
) {
    let Some(mut assets) = assets else {
        return;
    };
    match assets.0.select_map_art(slot) {
        Ok(true) => {
            // Owner flags and fleet frames are decoded separately from the
            // picture cache. The next map entry builds them for this session.
            commands.remove_resource::<crate::ui::strategic_map::StrategicUnitSprites>();
            if let Some(mut handles) = handles {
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
    pub(in crate::ui) alternate_interior_minister:
        Option<Res<'w, crate::ui::linger::AlternateInteriorMinister>>,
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

    pub fn redraw(
        &mut self,
        handle: &Handle<Image>,
        picture: &IndexedPicture,
        transparent: Option<u8>,
    ) {
        let mut image = self
            .images
            .get_mut(handle)
            .expect("application-owned image");
        picture.write_image(&mut image, self.text.default_dib_palette(), transparent);
    }

    pub fn picture(&mut self, picture_id: PictureId) -> Handle<Image> {
        self.load_picture(RetailImageKey::Opaque(picture_id))
    }

    pub fn keyed_picture(&mut self, picture_id: PictureId, index: u8) -> Handle<Image> {
        self.load_picture(RetailImageKey::Transparent(
            picture_id,
            ColorKey::Index(index),
        ))
    }

    /// The retail building sprites use the first pixel of the bottom row
    /// as their key. Resolve it only on a cache miss, from the same DIB.
    pub fn bottom_left_keyed_picture(&mut self, picture_id: PictureId) -> Handle<Image> {
        self.load_picture(RetailImageKey::Transparent(
            picture_id,
            ColorKey::BottomLeft,
        ))
    }

    fn load_picture(&mut self, key: RetailImageKey) -> Handle<Image> {
        // Borrowing either ResMut mutably would mark a cache hit as a change.
        if let Some(handle) = self.handles.0.get(&key) {
            return handle.clone();
        }
        insert_retail_image(
            key,
            &self.text.retail_assets,
            &mut self.images,
            &mut self.handles,
        )
        .unwrap_or_else(|error| panic!("retail picture {key:?} must load: {error}"))
    }
}

fn insert_retail_image(
    key: RetailImageKey,
    retail_assets: &RetailAssetsResource,
    images: &mut Assets<Image>,
    picture_handles: &mut RetailPictureHandles,
) -> Result<Handle<Image>, RetailPictureError> {
    let image = match key {
        RetailImageKey::Opaque(picture_id) => {
            let bytes = retail_assets.assets().picture(picture_id)?;
            decode_retail_picture(picture_id, &bytes)?
        }
        RetailImageKey::Transparent(picture_id, color_key) => {
            // Decode the indexed DIB once into the UI image instead of applying an
            // alpha mask to Bevy's BMP decoder output. The latter has a distinct
            // scanline layout for some retail DIBs, so its index rows can diverge
            // from the visible RGBA rows (notably atlas 0xee2).
            let indexed = retail_assets.assets().indexed_picture(picture_id)?;
            let index = match color_key {
                ColorKey::Index(index) => index,
                ColorKey::BottomLeft => indexed.bottom_left_index(),
            };
            indexed.to_keyed_image(retail_assets.assets().default_dib_palette(), index)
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

pub(in crate::ui) fn load_template_picture(
    context: &mut TemplateContext,
    picture_id: PictureId,
) -> bevy::ecs::error::Result<Handle<Image>> {
    load_template_image(context, RetailImageKey::Opaque(picture_id))
}

/// Load a palette-keyed transparent picture, cached by `(picture_id, key)`.
pub(in crate::ui) fn load_template_transparent_picture(
    context: &mut TemplateContext,
    picture_id: PictureId,
    palette_index: u8,
) -> bevy::ecs::error::Result<Handle<Image>> {
    load_template_image(
        context,
        RetailImageKey::Transparent(picture_id, ColorKey::Index(palette_index)),
    )
}

fn load_template_image(
    context: &mut TemplateContext,
    key: RetailImageKey,
) -> bevy::ecs::error::Result<Handle<Image>> {
    if let Some(handle) = context.resource::<RetailPictureHandles>().0.get(&key) {
        return Ok(handle.clone());
    }
    Ok(context.entity.world_scope(|world| {
        world.resource_scope(|world, mut handles: Mut<RetailPictureHandles>| {
            world.resource_scope(|world, mut images: Mut<Assets<Image>>| {
                insert_retail_image(
                    key,
                    world.resource::<RetailAssetsResource>(),
                    &mut images,
                    &mut handles,
                )
            })
        })
    })?)
}

pub(in crate::ui) fn template_palette_color(context: &TemplateContext, index: u8) -> Color {
    context
        .resource::<RetailAssetsResource>()
        .palette_color(index)
}

#[cfg(test)]
mod tests {
    use super::*;

    use bevy::ecs::system::SystemState;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn cached_pictures_leave_images_and_handles_unchanged() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(crate::AppState::LandBattle)?;
        let world = app.world_mut();
        let mut state = SystemState::<RetailUiAssets>::new(world);
        let pictures = |assets: &mut RetailUiAssets| {
            [
                assets.picture(PictureId::new(580)),
                assets.keyed_picture(PictureId::new(0xee2), 0x10),
                assets.bottom_left_keyed_picture(PictureId::new(0xee2)),
            ]
        };
        let loaded = pictures(&mut state.get_mut(world).unwrap());
        let mut assets = state.get_mut(world).unwrap();
        assert_eq!(pictures(&mut assets), loaded);
        assert!(!assets.images.is_changed());
        assert!(!assets.handles.is_changed());
        Ok(())
    }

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
            height: 2,
            pixels: vec![0x11, 0x10, 0x10, 0x11],
        };
        // All palette entries have identical RGB. The selected index alone
        // controls transparency, including when it comes from the bottom row.
        let image = indexed.to_keyed_image(&DibPalette::default(), indexed.bottom_left_index());
        let alpha: Vec<_> = image
            .data
            .unwrap()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|p| p[3])
            .collect();
        assert_eq!(alpha, [0xff, 0, 0, 0xff]);
    }
}
