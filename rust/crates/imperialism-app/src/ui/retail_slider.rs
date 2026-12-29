//! Recovered `TTwoPicSlider` over stock `Slider` (`height - 12` track + zero strip).

use super::retail::{
    load_template_picture, retail_text_color, retail_text_shadow, retail_text_style,
};
use crate::RetailAssetsResource;
use bevy::ecs::template::TemplateContext;
use bevy::picking::events::PointerPress;
use bevy::prelude::*;
use bevy::ui::UiSystems;
use bevy::ui_widgets::{
    Slider, SliderOrientation, SliderPrecision, SliderRange, SliderValue, TrackClick, ValueChange,
};
use imperialism_formats::PictureId;

pub const TWO_PIC_SLIDER_SPLIT_PAD: i16 = 0x0c;

#[derive(Component, FromTemplate, Clone, Copy)]
pub struct RetailTwoPicSliderParts {
    pub input: Entity,
    pub lower: Entity,
    pub off: Entity,
}

#[derive(Component, FromTemplate, Clone, Copy)]
struct TwoPicSliderZeroStrip {
    input: Entity,
}

#[rustfmt::skip]
pub fn retail_two_pic_slider(
    picture_base: i16,
    scale: i16,
    off_group: i16,
    off_index: i16,
) -> impl Scene {
    bsn! {
        Pickable::IGNORE
        RetailTwoPicSliderParts { input: #Input, lower: #Lower, off: #Off }
        template(move |context| {
            Ok(ImageNode::new(load_template_picture(context, PictureId::new(picture_base))?))
        })
        Children [
            #Input
            Node { position_type: PositionType::Absolute, left: px(0), top: px(0), right: px(0), bottom: px(TWO_PIC_SLIDER_SPLIT_PAD as f32) }
            Slider { track_click: TrackClick::Snap, orientation: SliderOrientation::Vertical }
            SliderValue(0.0)
            SliderRange::new(0.0, scale as f32)
            SliderPrecision(0)
            --
            #Zero
            Node { position_type: PositionType::Absolute, left: px(0), right: px(0), bottom: px(0), height: px(TWO_PIC_SLIDER_SPLIT_PAD as f32) }
            TwoPicSliderZeroStrip { input: #Input }
            --
            #Lower
            Node { position_type: PositionType::Absolute, left: px(0), bottom: px(0), width: percent(100), height: px(0), overflow: Overflow::clip() }
            template(move |context| {
                Ok(ImageNode::new(load_template_picture(context, PictureId::new(picture_base + 1))?))
            })
            Pickable::IGNORE
            --
            #Off
            Node { position_type: PositionType::Absolute, left: px(0), top: px(0), width: percent(100), height: percent(100), justify_content: JustifyContent::Center, align_items: AlignItems::Center }
            template(move |context| Ok(Text(load_off_string(context, off_group, off_index))))
            @retail_text_style(1, 0, 14, 1)
            @retail_text_color(0x28)
            @retail_text_shadow(0, 1, 1)
            Visibility::Visible
            Pickable::IGNORE
        ]
    }
}

fn load_off_string(context: &TemplateContext, off_group: i16, off_index: i16) -> String {
    context
        .resource::<RetailAssetsResource>()
        .ui_string(off_group as u16, off_index as u16)
}

pub(super) fn register_slider(app: &mut App) {
    app.add_observer(on_two_pic_zero_strip_press).add_systems(
        PostUpdate,
        sync_two_pic_slider_visuals.before(UiSystems::Prepare),
    );
}

fn on_two_pic_zero_strip_press(
    mut press: On<PointerPress>,
    strips: Query<&TwoPicSliderZeroStrip>,
    mut commands: Commands,
) {
    let Ok(strip) = strips.get(press.event_target()) else {
        return;
    };
    press.propagate(false);
    commands.trigger(ValueChange {
        source: strip.input,
        value: 0.0,
        is_final: true,
    });
}

fn two_pic_slider_split(value: i16, height: i16, scale: i16) -> i16 {
    let span = height - TWO_PIC_SLIDER_SPLIT_PAD;
    if span <= 0 || scale == 0 {
        return 0;
    }
    match value * span / scale {
        0 => 0,
        split => split + TWO_PIC_SLIDER_SPLIT_PAD,
    }
}

fn sync_two_pic_slider_visuals(
    roots: Query<(Ref<RetailTwoPicSliderParts>, Ref<Node>)>,
    values: Query<(Ref<SliderValue>, Ref<SliderRange>)>,
    mut nodes: Query<&mut Node, Without<RetailTwoPicSliderParts>>,
    mut images: Query<&mut ImageNode, Without<RetailTwoPicSliderParts>>,
    mut visibilities: Query<&mut Visibility>,
) {
    for (parts, root) in &roots {
        let Ok((value, range)) = values.get(parts.input) else {
            continue;
        };
        if !parts.is_changed() && !root.is_changed() && !value.is_changed() && !range.is_changed() {
            continue;
        }
        let (Val::Px(height), Val::Px(width)) = (root.height, root.width) else {
            continue;
        };
        let height = height as i16;
        let split = two_pic_slider_split(value.0 as i16, height, range.end() as i16);
        let fill = if split < TWO_PIC_SLIDER_SPLIT_PAD {
            0
        } else {
            split
        };
        if let Ok(n) = nodes.get_mut(parts.lower) {
            n.map_unchanged(|node| &mut node.height)
                .set_if_neq(px(fill as f32));
        }
        if let Ok(image) = images.get_mut(parts.lower) {
            let top = f32::from(height - fill);
            image
                .map_unchanged(|node| &mut node.rect)
                .set_if_neq(Some(Rect {
                    min: Vec2::new(0.0, top),
                    max: Vec2::new(width.max(1.0), f32::from(height).max(top)),
                }));
        }
        if let Ok(mut off) = visibilities.get_mut(parts.off) {
            off.set_if_neq(if split < TWO_PIC_SLIDER_SPLIT_PAD {
                Visibility::Visible
            } else {
                Visibility::Hidden
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn slider_follows_range_and_size_changes_without_rewriting_identical_fills()
    -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(crate::AppState::Preferences)?;
        app.add_plugins(crate::ui::PreferencesPlugin);
        app.update();
        let (root, parts) = app
            .world_mut()
            .query::<(Entity, &RetailTwoPicSliderParts)>()
            .iter(app.world())
            .next()
            .map(|(root, parts)| (root, *parts))
            .unwrap();
        app.world_mut().get_mut::<Node>(root).unwrap().height = px(92);
        app.world_mut()
            .entity_mut(parts.input)
            .insert((SliderValue(50.0), SliderRange::new(0.0, 100.0)));
        app.update();
        let fill = |app: &App| app.world().get::<Node>(parts.lower).unwrap().height;
        assert_eq!(fill(&app), px(52));
        app.world_mut()
            .entity_mut(parts.input)
            .insert(SliderRange::new(0.0, 200.0));
        app.update();
        assert_eq!(fill(&app), px(32));
        app.world_mut().get_mut::<Node>(root).unwrap().height = px(132);
        app.update();
        assert_eq!(fill(&app), px(42));
        let tick = app
            .world()
            .entity(parts.lower)
            .get_ref::<ImageNode>()
            .unwrap()
            .last_changed();
        app.world_mut()
            .entity_mut(parts.input)
            .insert(SliderValue(50.0));
        app.update();
        assert_eq!(
            app.world()
                .entity(parts.lower)
                .get_ref::<ImageNode>()
                .unwrap()
                .last_changed(),
            tick
        );
        app.world_mut()
            .entity_mut(parts.input)
            .insert(SliderValue(0.0));
        app.update();
        assert_eq!(fill(&app), px(0));
        assert_eq!(
            app.world().get::<Visibility>(parts.off),
            Some(&Visibility::Visible)
        );
        Ok(())
    }

    #[test]
    fn slider_split_matches_retail_padding() {
        assert_eq!(two_pic_slider_split(0, 91, 100), 0);
        assert_eq!(two_pic_slider_split(100, 91, 100), 91);
        assert_eq!(two_pic_slider_split(0xff, 91, 0xff), 91);
    }
}
