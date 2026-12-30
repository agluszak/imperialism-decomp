use super::session::{ScreenAction, enqueue_screen_action};
use super::viewport::RetailCanvas;
use super::widgets::EnabledControls;
use crate::AppState;
use bevy::ecs::system::{IntoObserverSystem, SystemParam};
use bevy::input::ButtonState;
use bevy::input::keyboard::KeyboardInput;
use bevy::input_focus::tab_navigation::{TabGroup, TabIndex};
use bevy::input_focus::{AutoFocus, FocusCause, FocusedInput, InputFocus};
use bevy::picking::events::{PointerDrag, PointerPress};
use bevy::picking::pointer::PointerButton;
use bevy::prelude::*;
use bevy::scene::SceneList;
use bevy::text::FontSize;
use bevy::ui_widgets::{Activate, Button};

const CAPTION_HEIGHT: f32 = 18.0;
const CLOSE_SIZE: f32 = 14.0;

/// A positioned, z-ordered, focusable window.
#[derive(Component, Debug, Default)]
#[require(GlobalZIndex)]
struct UiWindow;

/// Recovered captioned dialog/window root marker.
#[derive(Component, Debug, Default, Clone, Copy)]
#[require(UiWindow, Pickable)]
pub struct CaptionedWindow;

/// Stable child addresses for captioned-window chrome resolved at scene construction.
#[derive(Component, FromTemplate, Clone, Copy)]
pub struct CaptionedWindowParts {
    pub close: Entity,
}

/// Caption bar, close control, and recovered content on the captioned window root.
pub fn captioned_window(content: impl SceneList) -> impl Scene {
    bsn! {
        #Window
        CaptionedWindow
        CaptionedWindowParts { close: #Close }
        Node { overflow: Overflow::visible() }
        on(on_window_press_raise)
        Children [
            #Caption
            Node {
                position_type: PositionType::Absolute,
                left: px(0),
                top: px(-CAPTION_HEIGHT),
                width: Val::Percent(100.0),
                height: px(CAPTION_HEIGHT),
            }
            BackgroundColor(Color::srgb_u8(0, 0, 128))
            Pickable::default()
            on(on_caption_drag)
            Children [
                #Close
                Button
                Node {
                    position_type: PositionType::Absolute,
                    right: px(2),
                    top: px(2),
                    width: px(CLOSE_SIZE),
                    height: px(CLOSE_SIZE),
                    align_items: AlignItems::Center,
                    justify_content: JustifyContent::Center,
                }
                BackgroundColor(Color::srgb_u8(192, 192, 192))
                ZIndex(1)
                Children [
                    Text("\u{00d7}")
                    TextFont {
                        font_size: FontSize::Px(12.0),
                    }
                    TextColor(Color::BLACK)
                    Pickable::IGNORE
                ]
            ]
            --
            {content}
        ]
    }
}

/// Full-viewport pointer barrier, modal tab group, and restore-on-dismiss focus.
/// A negative tab index catches clicks on non-focusable children without adding
/// the barrier to the tab order. Enter and Escape then stay inside the modal.
#[derive(Component, Debug, Default)]
#[require(
    UiWindow,
    TabGroup = TabGroup::modal(),
    TabIndex = TabIndex(-1),
    Pickable,
    AutoFocus,
    RetailCanvas
)]
pub struct ModalWindow;

pub struct UiWindowPlugin;

impl Plugin for UiWindowPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<InputFocus>()
            .add_observer(on_window_added)
            .add_observer(on_modal_removed);
    }
}

pub fn no_modal(modals: Query<(), With<ModalWindow>>) -> bool {
    modals.is_empty()
}

#[derive(SystemParam)]
pub(super) struct ModalWindows<'w, 's> {
    barriers: Query<'w, 's, (Entity, &'static GlobalZIndex), With<ModalWindow>>,
}

impl ModalWindows<'_, '_> {
    pub(super) fn foreground(&self) -> Option<Entity> {
        self.foreground_except(None)
    }

    fn foreground_except(&self, removed: Option<Entity>) -> Option<Entity> {
        self.barriers
            .iter()
            .filter(|(entity, _)| Some(*entity) != removed)
            .max_by_key(|(_, z)| z.0)
            .map(|(entity, _)| entity)
    }
}

/// Bind to the modal barrier itself, or to a screen or floating window when nonmodal.
pub(super) fn window_accepts_input(root: Entity) -> impl Fn(ModalWindows) -> bool {
    move |windows| windows.foreground().is_none_or(|modal| modal == root)
}

/// A focused control can receive activation after its page or window is hidden.
pub(super) fn window_control_accepts_input(
    root: Entity,
    control: Entity,
) -> impl SystemCondition<()> {
    window_accepts_input(root)
        .and_then(super::session::no_pending_transition)
        .and_then(move |enabled: EnabledControls| enabled.contains(control))
}

/// A button must be interactive both when pressed and after prior commands
/// have changed the foreground window, page or pending screen transition.
pub(super) fn bind_window_action<M: 'static>(
    commands: &mut Commands,
    root: Entity,
    button: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    commands
        .entity(button)
        .observe(enqueue_screen_action.run_if(window_control_accepts_input(root, button)))
        .observe(action.run_if(window_control_accepts_input(root, button)));
}

pub fn window_position(node: &Node) -> IVec2 {
    IVec2::new(px_coord(node.left), px_coord(node.top))
}

pub fn set_window_position(node: &mut Node, position: IVec2) {
    node.left = px(position.x);
    node.top = px(position.y);
}

/// The modal owns the screen binding and the entire recovered scene. Both
/// leave together on dismissal or when the owning screen exits.
pub fn spawn_modal_window(
    commands: &mut Commands,
    scene: impl Scene,
    binding: impl Bundle,
    screen: AppState,
) -> Entity {
    let modal = commands
        .spawn((ModalWindow, binding, DespawnOnExit(screen)))
        .id();
    commands.spawn_scene(scene).insert(ChildOf(modal));
    modal
}

/// Two screen controls can activate before the first menu's barrier has spawned.
/// Check again as each command runs, while still allowing intentional nested prompts.
pub(super) fn queue_screen_menu<S: Scene, B: Bundle>(
    commands: &mut Commands,
    scene: S,
    menu: B,
    screen: AppState,
) {
    commands.run_system_cached_with(
        |In((scene, menu, screen)): In<(S, B, AppState)>,
         windows: ModalWindows,
         mut commands: Commands| {
            if windows.foreground().is_none() {
                spawn_modal_window(&mut commands, scene, menu, screen);
            }
        },
        (scene, menu, screen),
    );
}

/// Routes modal Enter/Escape to the bound default/cancel controls.
pub fn bind_modal_keys(
    commands: &mut Commands,
    root: Entity,
    default: Option<Entity>,
    cancel: Option<Entity>,
) {
    let route = move |mut input: On<FocusedInput<KeyboardInput>>,
                      enabled: EnabledControls,
                      mut commands: Commands| {
        if input.input.state != ButtonState::Pressed || input.input.repeat {
            return;
        }
        let control = match input.input.key_code {
            KeyCode::Enter | KeyCode::NumpadEnter => default,
            KeyCode::Escape => cancel,
            _ => return,
        };
        input.propagate(false);
        if let Some(entity) = control.filter(|&entity| enabled.contains(entity)) {
            commands.trigger(Activate { entity });
        }
    };
    commands
        .entity(root)
        .observe(route.run_if(window_accepts_input(root)));
}

/// A live foreground dialog accepted this button. Only one choice can reach
/// the caller, even when both buttons activate before commands are applied.
#[derive(EntityEvent)]
pub(super) struct DialogChoice {
    entity: Entity,
}

pub(super) fn bind_dialog_choice(commands: &mut Commands, button: Entity, root: Entity) {
    bind_window_action(
        commands,
        root,
        button,
        move |_: On<ScreenAction>, windows: ModalWindows, mut commands: Commands| {
            if windows.foreground() == Some(root) {
                commands.trigger(DialogChoice { entity: button });
                commands.entity(root).try_despawn();
            }
        },
    );
}

/// Dismisses `root` when the given control activates.
pub fn dismiss_on_activate(commands: &mut Commands, button: Entity, root: Entity) {
    bind_window_action(
        commands,
        root,
        button,
        move |_: On<ScreenAction>, mut commands: Commands| {
            commands.entity(root).try_despawn();
        },
    );
}

/// Binds a captioned close control once at scene bind time.
pub fn bind_captioned_close(
    commands: &mut Commands,
    parts: &CaptionedWindowParts,
    dismiss_target: Entity,
) {
    dismiss_on_activate(commands, parts.close, dismiss_target);
}

fn on_window_added(
    added: On<Add<UiWindow>>,
    mut windows: Query<(Entity, &mut GlobalZIndex), With<UiWindow>>,
) {
    raise_window(added.entity, &mut windows);
}

fn on_modal_removed(
    removed: On<Remove<ModalWindow>>,
    modals: ModalWindows,
    mut focus: ResMut<InputFocus>,
) {
    if modals.foreground() == Some(removed.entity)
        && let Some(entity) = modals.foreground_except(Some(removed.entity))
    {
        focus.set(entity, FocusCause::Navigated);
    }
}

fn raise_window(entity: Entity, windows: &mut Query<(Entity, &mut GlobalZIndex), With<UiWindow>>) {
    let next = windows.iter_mut().map(|(_, z)| z.0).max().unwrap_or(0) + 1;
    windows
        .get_mut(entity)
        .expect("window being raised remains present")
        .1
        .0 = next;
}

fn on_caption_drag(
    drag: On<PointerDrag>,
    captions: Query<&ChildOf>,
    mut windows: Query<&mut Node, With<CaptionedWindow>>,
) {
    if drag.button != PointerButton::Primary {
        return;
    }
    let Ok(parent) = captions.get(drag.entity) else {
        return;
    };
    let window = parent.parent();
    let Ok(mut node) = windows.get_mut(window) else {
        return;
    };
    let position = window_position(&node)
        + IVec2::new(drag.delta.x.round() as i32, drag.delta.y.round() as i32);
    set_window_position(&mut node, position);
}

fn on_window_press_raise(
    press: On<PointerPress>,
    mut windows: Query<(Entity, &mut GlobalZIndex), With<UiWindow>>,
) {
    if press.button != PointerButton::Primary {
        return;
    }
    raise_window(press.entity, &mut windows);
}

fn px_coord(value: Val) -> i32 {
    let Val::Px(pixels) = value else {
        panic!("window has a non-pixel position");
    };
    pixels.round() as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::asset::AssetPlugin;
    use bevy::input::keyboard::{Key, NativeKey};
    use bevy::input_focus::{InputFocusPlugin, dispatch_focused_input};
    use bevy::scene::ScenePlugin;
    use bevy::ui::InteractionDisabled;
    use bevy::window::PrimaryWindow;

    #[derive(Resource, Default)]
    struct Activations {
        default: usize,
        cancel: usize,
    }

    fn test_app() -> App {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, AssetPlugin::default(), ScenePlugin))
            .add_message::<KeyboardInput>()
            .add_plugins(InputFocusPlugin)
            .add_systems(PreUpdate, dispatch_focused_input::<KeyboardInput>)
            .init_resource::<NextState<AppState>>()
            .init_resource::<Activations>()
            .add_plugins(UiWindowPlugin);
        crate::ui::test_support::enable_visibility(&mut app);
        app.world_mut().spawn((Window::default(), PrimaryWindow));
        app
    }

    fn keyboard(key_code: KeyCode) -> KeyboardInput {
        KeyboardInput {
            key_code,
            logical_key: Key::Unidentified(NativeKey::Unidentified),
            state: ButtonState::Pressed,
            text: None,
            repeat: false,
            window: Entity::PLACEHOLDER,
        }
    }

    fn bind_test_keys(
        app: &mut App,
        root: Entity,
        default: Option<Entity>,
        cancel: Option<Entity>,
    ) {
        bind_modal_keys(&mut app.world_mut().commands(), root, default, cancel);
        app.update();
    }

    #[test]
    fn leaving_the_screen_removes_the_modal_and_its_scene() {
        #[derive(Component)]
        struct Dialog;

        let mut app = test_app();
        app.add_plugins(bevy::state::app::StatesPlugin)
            .insert_state(AppState::City);
        app.update();
        let modal = spawn_modal_window(
            &mut app.world_mut().commands(),
            bsn! { Node },
            Dialog,
            AppState::City,
        );
        app.update();
        let scene = app.world().get::<Children>(modal).unwrap()[0];
        assert!(app.world().get::<Dialog>(modal).is_some());
        assert!(app.world().get::<Node>(scene).is_some());

        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        app.update();
        assert!(app.world().get_entity(modal).is_err());
        assert!(app.world().get_entity(scene).is_err());
    }

    #[test]
    fn windows_derive_structure_order_and_modal_focus_from_components() {
        let mut app = test_app();
        let floating = app
            .world_mut()
            .spawn_scene(captioned_window(bsn_list! {}))
            .expect("captioned window scene")
            .id();
        let first = app.world_mut().spawn(ModalWindow).id();
        let second = app.world_mut().spawn(ModalWindow).id();

        assert!(app.world().get::<UiWindow>(floating).is_some());
        assert!(app.world().get::<CaptionedWindow>(floating).is_some());
        assert!(app.world().get::<Node>(floating).is_some());
        assert!(app.world().get::<UiWindow>(first).is_some());
        assert!(app.world().get::<TabGroup>(first).unwrap().modal);
        assert!(app.world().get::<Pickable>(first).is_some());
        assert!(app.world().get::<AutoFocus>(first).is_some());
        assert_eq!(app.world().get::<Node>(first).unwrap().width, px(640));
        assert_eq!(app.world().get::<Node>(first).unwrap().height, px(480));
        assert!(
            app.world().get::<GlobalZIndex>(floating).unwrap().0
                < app.world().get::<GlobalZIndex>(first).unwrap().0
        );
        assert!(
            app.world().get::<GlobalZIndex>(first).unwrap().0
                < app.world().get::<GlobalZIndex>(second).unwrap().0
        );
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(second));
    }

    #[test]
    fn dismissing_nested_modal_restores_keyboard_to_modal_below() {
        let mut app = test_app();
        let first = app.world_mut().spawn(ModalWindow).id();
        let cancel = app
            .world_mut()
            .spawn((Node::default(), Button, ChildOf(first)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.cancel += 1;
            })
            .id();
        bind_test_keys(&mut app, first, None, Some(cancel));
        let second = app.world_mut().spawn(ModalWindow).id();
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(second));

        app.world_mut().despawn(second);
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(first));
        app.world_mut().write_message(keyboard(KeyCode::Escape));
        app.update();

        assert_eq!(app.world().resource::<Activations>().cancel, 1);
    }

    #[test]
    fn removing_a_covered_modal_leaves_focus_on_the_foreground_control() {
        let mut app = test_app();
        let lower = app.world_mut().spawn(ModalWindow).id();
        let upper = app.world_mut().spawn(ModalWindow).id();
        let field = app.world_mut().spawn((AutoFocus, ChildOf(upper))).id();
        app.world_mut().despawn(lower);
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(field));
    }

    #[test]
    fn covered_screen_and_modal_ignore_dismissal_and_stale_keyboard_focus() {
        let mut app = test_app();
        let screen = app.world_mut().spawn(Node::default()).id();
        let menu = app.world_mut().spawn(ModalWindow).id();
        let notice = app.world_mut().spawn(ModalWindow).id();
        for root in [menu, screen] {
            let okay = app
                .world_mut()
                .spawn((Node::default(), Button, ChildOf(root)))
                .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                    activations.default += 1;
                })
                .id();
            let close = app
                .world_mut()
                .spawn((Node::default(), Button, ChildOf(root)))
                .id();
            dismiss_on_activate(&mut app.world_mut().commands(), close, root);
            bind_test_keys(&mut app, root, Some(okay), None);
            app.world_mut()
                .resource_mut::<InputFocus>()
                .set(root, FocusCause::Navigated);
            app.world_mut().write_message(keyboard(KeyCode::Enter));
            app.world_mut().trigger(Activate { entity: close });
            app.update();
            assert!(app.world().get_entity(root).is_ok());
            assert_eq!(app.world().resource::<Activations>().default, 0);
        }

        app.world_mut().despawn(notice);
        app.world_mut().write_message(keyboard(KeyCode::Enter));
        app.update();
        assert_eq!(app.world().resource::<Activations>().default, 1);
        app.world_mut().despawn(menu);
        app.world_mut()
            .resource_mut::<InputFocus>()
            .set(screen, FocusCause::Navigated);
        app.world_mut().write_message(keyboard(KeyCode::Enter));
        app.update();
        assert_eq!(app.world().resource::<Activations>().default, 2);
    }

    #[test]
    fn pending_transition_blocks_dialog_choices_and_window_dismissal() {
        let mut app = test_app();
        let world = app.world_mut();
        let root = world.spawn(ModalWindow).id();
        let choice = world
            .spawn((Node::default(), Button, ChildOf(root)))
            .observe(
                |_: On<DialogChoice>, mut activations: ResMut<Activations>| {
                    activations.default += 1;
                },
            )
            .id();
        let close = world.spawn((Node::default(), Button, ChildOf(root))).id();
        bind_dialog_choice(&mut world.commands(), choice, root);
        dismiss_on_activate(&mut world.commands(), close, root);
        app.update();
        let world = app.world_mut();
        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::MainMenu);
        for entity in [choice, close] {
            world.trigger(Activate { entity });
            world.flush();
        }
        assert_eq!(world.resource::<Activations>().default, 0);
        assert!(world.get_entity(root).is_ok());
        *world.resource_mut::<NextState<AppState>>() = NextState::Unchanged;
        world.trigger(Activate { entity: choice });
        world.flush();
        assert_eq!(world.resource::<Activations>().default, 1);
        assert!(world.get_entity(root).is_err());
    }

    #[test]
    fn modal_keys_activate_only_enabled_controls() {
        let mut app = test_app();
        let root = app.world_mut().spawn(ModalWindow).id();
        let okay = app
            .world_mut()
            .spawn((Node::default(), Button, ChildOf(root)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.default += 1;
            })
            .id();
        let cancel = app
            .world_mut()
            .spawn((Node::default(), Button, InteractionDisabled, ChildOf(root)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.cancel += 1;
            })
            .id();
        bind_test_keys(&mut app, root, Some(okay), Some(cancel));

        app.world_mut().write_message(keyboard(KeyCode::Enter));
        app.world_mut().write_message(keyboard(KeyCode::Escape));
        app.update();
        assert_eq!(app.world().resource::<Activations>().default, 1);
        assert_eq!(app.world().resource::<Activations>().cancel, 0);

        app.world_mut()
            .entity_mut(cancel)
            .remove::<InteractionDisabled>();
        app.world_mut().write_message(keyboard(KeyCode::Escape));
        app.update();
        assert_eq!(app.world().resource::<Activations>().cancel, 1);
        assert!(app.world().get_entity(okay).is_ok());
    }

    #[test]
    fn modal_shortcuts_respect_local_and_ancestor_visibility() {
        let mut app = test_app();
        let root = app.world_mut().spawn(ModalWindow).id();
        let row = app.world_mut().spawn((Node::default(), ChildOf(root))).id();
        let okay = app
            .world_mut()
            .spawn((Node::default(), Button, ChildOf(row)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.default += 1;
            })
            .id();
        bind_test_keys(&mut app, root, Some(okay), None);
        let enter = |app: &mut App| {
            app.world_mut().write_message(keyboard(KeyCode::Enter));
            app.update();
            app.world().resource::<Activations>().default
        };

        // Local changes take effect even before the next visibility pass.
        app.world_mut().entity_mut(okay).insert(Visibility::Hidden);
        assert_eq!(enter(&mut app), 0);
        app.world_mut()
            .entity_mut(okay)
            .insert(Visibility::Inherited);
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        app.update();
        assert_eq!(enter(&mut app), 0);
        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        assert_eq!(enter(&mut app), 1);
    }

    #[test]
    fn pressing_a_scroll_track_keeps_modal_keyboard_controls_active() {
        use bevy::input_focus::{AcquireFocus, pointer_focus::PointerFocusPlugin};
        let mut app = test_app();
        app.add_plugins(PointerFocusPlugin);
        let window = app
            .world_mut()
            .query_filtered::<Entity, With<PrimaryWindow>>()
            .single(app.world())
            .unwrap();
        let root = app.world_mut().spawn(ModalWindow).id();
        let track = app.world_mut().spawn(ChildOf(root)).id();
        let okay = app
            .world_mut()
            .spawn((Node::default(), Button, ChildOf(root)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.default += 1
            })
            .id();
        bind_test_keys(&mut app, root, Some(okay), None);
        app.update();
        app.world_mut().trigger(AcquireFocus {
            focused_entity: track,
            window,
        });
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(root));
        app.world_mut().write_message(keyboard(KeyCode::Enter));
        app.update();
        assert_eq!(app.world().resource::<Activations>().default, 1);
    }

    #[test]
    fn focused_modal_child_routes_enter_to_the_modal_default() {
        let mut app = test_app();
        let root = app.world_mut().spawn(ModalWindow).id();
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(root));

        let field = app.world_mut().spawn((AutoFocus, ChildOf(root))).id();
        let okay = app
            .world_mut()
            .spawn((Node::default(), Button, ChildOf(root)))
            .observe(|_: On<Activate>, mut activations: ResMut<Activations>| {
                activations.default += 1;
            })
            .id();
        bind_test_keys(&mut app, root, Some(okay), None);
        assert_eq!(app.world().resource::<InputFocus>().get(), Some(field));

        app.world_mut().write_message(keyboard(KeyCode::Enter));
        app.update();

        assert_eq!(app.world().resource::<Activations>().default, 1);
    }

    #[test]
    fn nested_modals_keep_barrier_z_order_above_the_lower_modal() {
        let mut app = test_app();
        let first = app.world_mut().spawn(ModalWindow).id();
        let first_window = app
            .world_mut()
            .spawn((CaptionedWindow, ChildOf(first)))
            .id();
        let second = app.world_mut().spawn(ModalWindow).id();
        let second_window = app
            .world_mut()
            .spawn((CaptionedWindow, ChildOf(second)))
            .id();
        app.update();

        let first_barrier_z = app.world().get::<GlobalZIndex>(first).unwrap().0;
        let first_window_z = app.world().get::<GlobalZIndex>(first_window).unwrap().0;
        let second_barrier_z = app.world().get::<GlobalZIndex>(second).unwrap().0;
        let second_window_z = app.world().get::<GlobalZIndex>(second_window).unwrap().0;

        assert!(first_window_z > first_barrier_z);
        assert!(second_barrier_z > first_window_z);
        assert!(second_window_z > second_barrier_z);
    }

    #[test]
    fn bind_captioned_close_despawns_target_and_leaves_canvas_alive() {
        let mut app = test_app();
        let canvas = app.world_mut().spawn(Name::new("canvas")).id();
        let window = app
            .world_mut()
            .spawn_scene(bsn! {
                Node {
                    position_type: PositionType::Absolute,
                    left: px(8),
                    top: px(16),
                    width: px(64),
                    height: px(48),
                }
                @captioned_window(bsn_list! {})
            })
            .expect("captioned window scene")
            .id();
        app.world_mut().entity_mut(window).insert(ChildOf(canvas));
        app.update();

        let parts = app
            .world()
            .get::<CaptionedWindowParts>(window)
            .copied()
            .expect("captioned window parts");
        bind_captioned_close(&mut app.world_mut().commands(), &parts, window);
        app.update();

        app.world_mut().commands().trigger(Activate {
            entity: parts.close,
        });
        app.update();

        assert!(app.world().get_entity(canvas).is_ok());
        assert!(app.world().get_entity(window).is_err());
        assert!(app.world().get_entity(parts.close).is_err());
    }

    #[test]
    fn bind_captioned_close_on_modal_dismisses_the_modal_owner() {
        let mut app = test_app();
        let modal = app.world_mut().spawn(ModalWindow).id();
        let window = app
            .world_mut()
            .spawn_scene(captioned_window(bsn_list! {}))
            .expect("captioned window scene")
            .id();
        app.world_mut().entity_mut(window).insert(ChildOf(modal));
        app.update();

        let parts = app
            .world()
            .get::<CaptionedWindowParts>(window)
            .copied()
            .expect("captioned window parts");
        bind_captioned_close(&mut app.world_mut().commands(), &parts, modal);
        app.update();

        app.world_mut().commands().trigger(Activate {
            entity: parts.close,
        });
        app.update();

        assert!(app.world().get_entity(modal).is_err());
        assert!(app.world().get_entity(window).is_err());
    }
}
