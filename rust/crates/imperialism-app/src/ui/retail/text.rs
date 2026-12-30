use super::template_palette_color;
use crate::{RetailFont, RetailFonts};
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::ComputedTextBlock;
use bevy::text::{EditableText, EditableTextFilter, LineHeight, TextCursorStyle};
use bevy::ui_widgets::TextInput;
use imperialism_formats::{
    ResolvedRetailTextStyle, RetailFontFace, RetailTextAlignment, RetailTextStylePreset,
    resolve_retail_text_style,
};

pub fn retail_label(
    value: &'static str,
    family: i32,
    face: i32,
    size: i32,
    alignment: i32,
    color: Option<u8>,
) -> impl Scene {
    bsn! {
        Text(value)
        @retail_text_style(family, face, size, alignment, color)
    }
}

/// A missing palette index uses literal black, independently of the active palette.
pub fn retail_text_style(
    font_family: i32,
    face_flags: i32,
    point_size: i32,
    alignment: i32,
    color: Option<u8>,
) -> impl Scene {
    retail_text_style_preset(
        RetailTextStylePreset::explicit(font_family, face_flags, point_size, alignment),
        color,
        None,
    )
}

/// Center a label or editable caption within its recovered height, keeping the top inset.
pub fn retail_centered_text_style(
    font_family: i32,
    face_flags: i32,
    point_size: i32,
    alignment: i32,
    color: Option<u8>,
    height: i32,
    top: i32,
) -> impl Scene {
    retail_text_style_preset(
        RetailTextStylePreset::explicit(font_family, face_flags, point_size, alignment),
        color,
        Some((height, top)),
    )
}

/// `BuildUiTextStyleDescriptor`: family derives from point size (Book Antiqua below 12pt).
pub fn retail_built_text_style(point_size: i32, alignment: i32, color: u8) -> impl Scene {
    retail_text_style_preset(
        RetailTextStylePreset::built(point_size, alignment),
        Some(color),
        None,
    )
}

fn justify(alignment: RetailTextAlignment) -> Justify {
    match alignment {
        RetailTextAlignment::Left => Justify::Left,
        RetailTextAlignment::Center => Justify::Center,
        RetailTextAlignment::Right => Justify::Right,
    }
}

fn retail_text_style_preset(
    preset: RetailTextStylePreset,
    color: Option<u8>,
    center: Option<(i32, i32)>,
) -> impl Scene {
    let style =
        resolve_retail_text_style(preset).expect("generated retail text style must resolve");
    let padding = center.map(|(height, top)| {
        let inset = top + (height - style.logical_pixel_height).max(0) / 2;
        bsn! { Node { padding: UiRect { top: px(inset) } } }
    });
    let underline = style.underline.then_some(bsn! { Underline });
    let line_height = LineHeight::Px(style.logical_pixel_height as f32);
    bsn! {
        template(move |context| {
            Ok(text_font(style, context.resource::<RetailFonts>().get(style.face)))
        })
        line_height
        TextLayout::justify(justify(style.alignment))
        template(move |context| {
            Ok(TextColor(color.map_or(Color::BLACK, |index| template_palette_color(context, index))))
        })
        @{underline}
        @{padding}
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

fn retail_editable_text(value: &'static str, max_characters: Option<usize>) -> impl Scene {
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
pub fn retail_edit_field(value: &'static str, max_characters: Option<usize>) -> impl Scene {
    bsn! {
        Node {
            border: UiRect::all(px(2)),
        }
        template(move |context| Ok(BackgroundColor(template_palette_color(context, 0x13))))
        template(move |context| Ok(BorderColor::all(template_palette_color(context, 0))))
        @retail_editable_text(value, max_characters)
    }
}

fn text_font(style: ResolvedRetailTextStyle, font: &RetailFont) -> TextFont {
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
    text_font
}

pub(super) fn retail_text_components(
    style: ResolvedRetailTextStyle,
    font: &RetailFont,
) -> (TextFont, TextLayout, LineHeight, bool) {
    (
        text_font(style, font),
        TextLayout::justify(justify(style.alignment)),
        LineHeight::Px(style.logical_pixel_height as f32),
        style.underline,
    )
}

#[derive(Component)]
pub(in crate::ui) struct RetailBaseline(pub f32);

// QuickDraw uses TA_BASELINE. Position the shaped text by its measured ascent.
type BaselineInputs = Or<(
    Changed<RetailBaseline>,
    Changed<ComputedTextBlock>,
    Changed<ComputedNode>,
)>;

pub(in crate::ui) fn align_baselines(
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::ui::test_support::scene_app;
    use bevy::text::{FontSize, FontSource};

    #[test]
    fn a_label_patches_the_existing_hover_caption_without_changing_insets() {
        use crate::ui::{hover_help::hover_help_bar, retail::retail_padding};

        let mut app = scene_app();
        app.insert_resource(crate::fonts::load_test_fonts(&mut Assets::default()));
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                @retail_padding(2, 3, 5, 7)
                @hover_help_bar()
                @retail_label("Cost", 1, 0, 12, -1, None)
            })
            .unwrap();
        assert_eq!(entity.get::<Text>().unwrap().0, "Cost");
        assert_eq!(
            entity.get::<Node>().unwrap().padding,
            UiRect::px(2., 5., 3., 7.)
        );
    }

    #[test]
    fn centering_a_label_preserves_geometry_and_other_insets() {
        use crate::ui::hover_help::hover_help_bar;
        use crate::ui::retail::{retail_node, retail_padding};
        use imperialism_formats::fourcc;

        let mut app = scene_app();
        let mut fonts = Assets::<Font>::default();
        app.insert_resource(crate::fonts::load_test_fonts(&mut fonts));
        let entity = app
            .world_mut()
            .spawn_scene(bsn! {
                @retail_node(fourcc!("text"), 13, 14, 48, 25)
                @retail_padding(2, 3, 5, 7)
                // A hover bar supplies a default Text that the recovered label patches.
                @hover_help_bar()
                Text("Cost")
                @retail_centered_text_style(1, 0, 12, -1, None, 25, 3)
            })
            .unwrap();
        let node = entity.get::<Node>().unwrap();
        assert_eq!(
            [node.left, node.top, node.width, node.height],
            [13, 14, 48, 25].map(px)
        );
        // A 15-pixel line centered in 25 pixels adds five to the top inset.
        assert_eq!(node.padding, UiRect::px(2., 5., 8., 7.));
        assert_eq!(entity.get::<Text>().unwrap().0, "Cost");
        assert_eq!(entity.get::<TextLayout>().unwrap().justify, Justify::Right);
        assert_eq!(entity.get::<LineHeight>(), Some(&LineHeight::Px(15.)));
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
            include_bytes!("../../fonts/system.ttf").as_slice()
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
