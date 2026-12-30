//! Shared resources, scene primitives and scoped, bind-time hierarchy lookup.

mod assets;
pub(super) mod palette;
mod primitives;
pub(super) mod raster;
pub(super) mod resources;
mod text;
mod tree;

#[cfg(test)]
pub(super) use assets::stub_picture;
pub(super) use assets::{
    RetailPictureHandles, RetailTextAssets, RetailUiAssets, apply_index_transparency,
    load_template_picture, load_template_transparent_picture, select_map_art,
    template_palette_color,
};
pub(super) use primitives::{
    absolute_bounds, absolute_node, retail_background_color, retail_node, retail_padding,
    retail_picture, retail_view,
};
pub(super) use text::{
    RetailBaseline, align_baselines, retail_built_text_style, retail_centered_text_padding,
    retail_edit_field, retail_editable_text, retail_label, retail_text_shadow, retail_text_style,
};
pub(super) use tree::{RetailScene, RetailTag, RetailTree, RetailView};
