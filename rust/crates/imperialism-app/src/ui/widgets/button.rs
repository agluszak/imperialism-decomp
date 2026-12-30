//! Visuals for stock Bevy buttons, checkboxes and radio controls.

use crate::ui::retail::{
    RetailUiAssets, load_template_picture, retail_picture, template_palette_color,
};
use bevy::ecs::event::EventPattern;
use bevy::ecs::template::TemplateContext;
use bevy::prelude::*;
use bevy::reflect::Is;
use bevy::ui::{Checked, InteractionDisabled, Pressed};
use imperialism_formats::PictureId;

/// Only the artwork changes on press. The button must remain pickable while idle.
#[derive(Component, Clone, Copy, Debug, Default, Reflect)]
#[reflect(Component)]
struct RetailPictureButtonOverlay;

/// Images displayed by a retail picture control in its resting and active states.
#[derive(Component, Clone, Debug)]
#[component(immutable)]
#[require(ImageNode)]
pub struct RetailPictureSwap {
    pub idle: Handle<Image>,
    pub active: Handle<Image>,
}

impl RetailPictureSwap {
    /// Runtime button variants store the active frame immediately after the idle frame.
    pub(in crate::ui) fn consecutive(assets: &mut RetailUiAssets, idle: PictureId) -> Self {
        Self {
            idle: assets.picture(idle),
            active: assets.picture(idle.offset(1)),
        }
    }
}

/// `TMadnessButton::CheckTheLook` bitmap frames: base+0..=4 from checked/pressed/disabled.
#[derive(Component, Clone, Debug)]
struct RetailMadnessPicture {
    frames: [Handle<Image>; 5],
}

pub fn retail_pressed_overlay(id: i16) -> impl Scene {
    bsn! {
        @retail_picture(id)
        RetailPictureButtonOverlay
    }
}

pub fn retail_picture_swap(idle: i16, active: i16) -> impl Scene {
    bsn! {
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
        ImageNode::default()
        template(move |context| {
            Ok(RetailMadnessPicture {
                frames: load_madness_frames(context, base),
            })
        })
    }
}

/// `TRadioTextCluster` constructor defaults: selected theme `0x49`, pressed `0x4b`.
/// `TViewMgr::GetColor` maps those to palettes `0xfa` and `0x66`.
const RADIO_TEXT_SELECTED_PALETTE: u8 = 0xfa;
const RADIO_TEXT_PRESSED_PALETTE: u8 = 0x66;

/// `TSetupRandomMapPicture::DoPostCreate` sets `frameThemeCode90 = 0x2b6b` on
/// the difficulty and names clusters; `GetColor` maps that theme to palette `0xd2`.
pub const RADIO_CLUSTER_FRAME_PALETTE: u8 = 0xd2;

/// Headless `TRadioText` selection fill. `TRadioText::Draw` fills the option
/// when selected or pressed; picture radios keep their art swap instead.
#[derive(Component, Clone, Copy, Debug)]
struct RetailRadioTextFill {
    selected: Color,
    pressed: Color,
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

pub(super) fn register(app: &mut App) {
    app.add_observer(
        on_retail_picture_button_overlay::<Add<(RetailPictureButtonOverlay, Pressed)>>,
    )
    .add_observer(on_retail_picture_button_overlay::<Remove<Pressed>>)
    // Runtime screen bindings can replace an already checked or pressed scene button.
    .add_observer(on_retail_picture_swap_state::<Insert<(RetailPictureSwap, Pressed, Checked)>>)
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
    let frame = if pressed || checked {
        &swap.active
    } else {
        &swap.idle
    };
    if image.image != *frame {
        image.image = frame.clone();
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    use crate::ui::{
        generated,
        test_support::{scene_app, stub_picture},
    };

    #[test]
    fn picture_swap_initializes_checked_state_when_spawned_from_scene() {
        let mut app = scene_app();
        let idle = stub_picture(&mut app, 1);
        let active = stub_picture(&mut app, 2);
        let entity = app
            .world_mut()
            .spawn_scene(bsn! { @retail_picture_swap(1, 2) Checked })
            .expect("picture swap scene")
            .id();
        app.update();

        assert_eq!(app.world().get::<ImageNode>(entity).unwrap().image, active);
        app.world_mut().entity_mut(entity).remove::<Checked>();
        assert_eq!(app.world().get::<ImageNode>(entity).unwrap().image, idle);
    }

    #[test]
    fn replacing_checked_pictures_preserves_the_active_frame_until_release() {
        let mut app = scene_app();
        let [_, _, idle, active] = [1, 2, 3, 4].map(|id| stub_picture(&mut app, id));
        let entity = app
            .world_mut()
            .spawn_scene(bsn! { @retail_picture_swap(1, 2) Checked })
            .unwrap()
            .id();
        let world = app.world_mut();
        world.entity_mut(entity).insert(RetailPictureSwap {
            idle: idle.clone(),
            active: active.clone(),
        });
        assert_eq!(world.get::<ImageNode>(entity).unwrap().image, active);

        world.clear_trackers();
        world.entity_mut(entity).insert(Pressed).remove::<Checked>();
        assert!(
            !world
                .entity(entity)
                .get_ref::<ImageNode>()
                .unwrap()
                .is_changed()
        );
        world.entity_mut(entity).remove::<Pressed>();
        assert_eq!(world.get::<ImageNode>(entity).unwrap().image, idle);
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
    fn picture_button_is_pickable_while_its_art_is_transparent() {
        use bevy::camera::{ComputedCameraValues, RenderTarget, RenderTargetInfo};
        use bevy::image::{ImagePlugin, TextureAtlasPlugin};
        use bevy::picking::pointer::{
            Location, PointerAction, PointerButton, PointerId, PointerInput,
        };
        use bevy::picking::{InteractionPlugin, PickingPlugin};
        use bevy::ui_widgets::{Activate, ButtonPlugin};

        #[derive(Resource, Default)]
        struct Activations(u32);

        let mut app = scene_app();
        app.add_plugins((
            ImagePlugin::default(),
            TextureAtlasPlugin,
            bevy::text::TextPlugin,
            bevy::input::InputPlugin,
            bevy::ui::UiPlugin,
            PickingPlugin,
            InteractionPlugin,
            ButtonPlugin,
        ))
        .init_resource::<Activations>();
        let size = UVec2::new(640, 480);
        let target = RenderTarget::None { size };
        // Center of the generated dialog's okay button, including its window offset.
        let location = Location {
            target: target.normalize(None).unwrap(),
            position: Vec2::new(59., 76.),
        };
        let camera = app
            .world_mut()
            .spawn((
                Camera {
                    computed: ComputedCameraValues {
                        target_info: Some(RenderTargetInfo {
                            physical_size: size,
                            scale_factor: 1.,
                        }),
                        ..default()
                    },
                    ..default()
                },
                target,
            ))
            .id();
        app.world_mut().spawn(PointerId::Mouse);
        stub_picture(&mut app, 3500);
        stub_picture(&mut app, 3507);
        app.world_mut()
            .spawn_scene(generated::mapview_3500())
            .unwrap()
            .insert(UiTargetCamera(camera));
        let button = app
            .world_mut()
            .query_filtered::<Entity, With<RetailPictureButtonOverlay>>()
            .single(app.world())
            .unwrap();
        app.world_mut()
            .entity_mut(button)
            .observe(|_: On<Activate>, mut count: ResMut<Activations>| count.0 += 1);
        app.update();
        let pointer = |app: &mut App, action| {
            app.world_mut().write_message(PointerInput::new(
                PointerId::Mouse,
                location.clone(),
                action,
            ));
            app.update();
        };
        let alpha = |app: &App| app.world().get::<ImageNode>(button).unwrap().color.alpha();
        pointer(&mut app, PointerAction::Move { delta: Vec2::ZERO });
        assert!(
            app.world()
                .get::<InheritedVisibility>(button)
                .unwrap()
                .get()
        );
        assert_eq!(alpha(&app), 0.);
        pointer(&mut app, PointerAction::Press(PointerButton::Primary));
        assert_eq!(alpha(&app), 1.);
        assert_eq!(app.world().resource::<Activations>().0, 0);
        pointer(&mut app, PointerAction::Release(PointerButton::Primary));
        assert_eq!(alpha(&app), 0.);
        assert_eq!(app.world().resource::<Activations>().0, 1);

        app.world_mut()
            .entity_mut(button)
            .insert(InteractionDisabled);
        pointer(&mut app, PointerAction::Press(PointerButton::Primary));
        assert_eq!(alpha(&app), 0.);
        pointer(&mut app, PointerAction::Release(PointerButton::Primary));
        assert_eq!(app.world().resource::<Activations>().0, 1);
    }

    #[test]
    fn madness_picture_initializes_unchecked_frame_when_spawned_from_scene() {
        let mut app = scene_app();
        let frames = [1, 2, 3, 4, 5].map(|id| stub_picture(&mut app, id));
        let entity = app
            .world_mut()
            .spawn_scene(retail_madness_picture(1))
            .expect("madness picture scene")
            .id();
        app.update();

        assert_eq!(
            app.world().get::<ImageNode>(entity).unwrap().image,
            frames[2]
        );
        app.world_mut()
            .entity_mut(entity)
            .insert(InteractionDisabled);
        assert_eq!(
            app.world().get::<ImageNode>(entity).unwrap().image,
            frames[4]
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
}
