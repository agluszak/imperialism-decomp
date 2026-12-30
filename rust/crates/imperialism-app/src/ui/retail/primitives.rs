use super::{RetailScene, RetailTag, load_template_picture, template_palette_color};
use crate::ui::viewport::RetailCanvas;
use bevy::prelude::*;
use imperialism_formats::{FourCc, PictureId};

pub fn retail_view(name: &'static str, root: impl Scene) -> impl Scene {
    // TView clips each child's paint rectangle to its parent content bounds.
    bsn! {
        RetailCanvas
        Name(name)
        RetailScene(name)
        Pickable
        Children [@{root}]
    }
}

/// Runtime artwork positioned in the parent view's pixel coordinates.
pub(in crate::ui) fn absolute_node(
    left: impl ValNum,
    top: impl ValNum,
    width: impl ValNum,
    height: impl ValNum,
) -> Node {
    Node {
        position_type: PositionType::Absolute,
        left: px(left),
        top: px(top),
        width: px(width),
        height: px(height),
        ..default()
    }
}

/// Patch just the pixel bounds so a composed widget can supply its own layout and clipping.
pub(in crate::ui) fn absolute_bounds(
    left: impl ValNum,
    top: impl ValNum,
    width: impl ValNum,
    height: impl ValNum,
) -> impl Scene {
    let (left, top, width, height) = (px(left), px(top), px(width), px(height));
    bsn! {
        Node { position_type: PositionType::Absolute, left, top, width, height }
    }
}

pub fn retail_node(tag: FourCc, x: i32, y: i32, width: i32, height: i32) -> impl Scene {
    bsn! {
        @absolute_bounds(x, y, width, height)
        Node { overflow: Overflow::clip() }
        template(move |_context| Ok(RetailTag(tag)))
    }
}

/// Insets in recovered rectangle order. Later patches can still adjust individual sides.
pub fn retail_padding(left: i32, top: i32, right: i32, bottom: i32) -> impl Scene {
    bsn! {
        Node {
            padding: UiRect {
                left: px(left),
                top: px(top),
                right: px(right),
                bottom: px(bottom),
            },
        }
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

pub fn retail_background_color(index: u8) -> impl Scene {
    bsn! {
        template(move |context| Ok(BackgroundColor(template_palette_color(context, index))))
    }
}
