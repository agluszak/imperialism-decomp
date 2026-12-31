//! When a control accepts input, and the queue that keeps its effects in order.

use super::window::no_modal;
use crate::AppState;
use bevy::ecs::system::IntoObserverSystem;
use bevy::prelude::*;
use bevy::ui_widgets::Activate;

/// Controls remain alive until Bevy applies the first requested transition.
pub(super) fn no_pending_transition(next: Res<NextState<AppState>>) -> bool {
    matches!(*next, NextState::Unchanged)
}

pub(super) fn screen_accepts_input() -> impl SystemCondition<()> {
    // There may be no modal between the dismissal of a notice and the
    // presentation of the next one. Its queue still owns input for this screen.
    no_modal
        .and_then(no_pending_transition)
        .and_then(super::turn_messages::no_pending_messages)
}

/// A screen control can be activated directly, without a pointer hit.
pub(super) fn screen_control_accepts_input(entity: Entity) -> impl SystemCondition<()> {
    screen_accepts_input()
        .and_then(move |controls: super::widgets::EnabledControls| controls.contains(entity))
}

/// A control press applied in command order, after earlier controls have
/// installed their editors, changed the foreground window or left the screen.
///
/// Everything that changes the game or the screen runs this way, whichever
/// widget it comes from. A press that also needs a position queues an event of
/// its own.
#[derive(EntityEvent)]
pub(super) struct ScreenAction {
    pub entity: Entity,
}

fn enqueue_screen_action<E: EntityEvent>(press: On<E>, mut commands: Commands) {
    commands.trigger(ScreenAction {
        entity: press.event_target(),
    });
}

pub(super) fn bind_screen_action<M: 'static>(
    commands: &mut Commands,
    entity: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    bind_control_action(commands, entity, screen_accepts_input, action);
}

pub(super) fn bind_control_action<M: 'static, C: SystemCondition<()>>(
    commands: &mut Commands,
    button: Entity,
    scope: impl Fn() -> C,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    bind_queued_action(
        commands,
        button,
        scope,
        enqueue_screen_action::<Activate>,
        action,
    );
}

/// Bind a control that sends `E` instead of `Activate`.
pub(super) fn bind_screen_action_on<E: EntityEvent, M: 'static>(
    commands: &mut Commands,
    entity: Entity,
    action: impl IntoObserverSystem<ScreenAction, M>,
) {
    bind_queued_action(
        commands,
        entity,
        screen_accepts_input,
        enqueue_screen_action::<E>,
        action,
    );
}

/// `enqueue` turns a raw input event into the queued `Q`. Eligibility must hold
/// at both boundaries. Bevy evaluates each condition independently, so use a
/// factory for the scope's live checks.
pub(super) fn bind_queued_action<E, Q, N, M, C>(
    commands: &mut Commands,
    control: Entity,
    scope: impl Fn() -> C,
    enqueue: impl IntoObserverSystem<E, N>,
    action: impl IntoObserverSystem<Q, M>,
) where
    E: EntityEvent,
    Q: EntityEvent,
    N: 'static,
    M: 'static,
    C: SystemCondition<()>,
{
    let accepts = || {
        scope()
            .and_then(move |controls: super::widgets::EnabledControls| controls.contains(control))
    };
    commands
        .entity(control)
        .observe(enqueue.run_if(accepts()))
        .observe(action.run_if(accepts()));
}

#[test]
fn screen_actions_require_a_live_button_at_both_ends_of_the_queue() {
    #[derive(Component, Default)]
    struct Count(usize);
    let mut app = super::test_support::scene_app();
    app.init_resource::<NextState<AppState>>();
    let button = app
        .world_mut()
        .spawn((Node::default(), Count::default()))
        .id();
    bind_screen_action(
        &mut app.world_mut().commands(),
        button,
        |event: On<ScreenAction>, mut counts: Query<&mut Count>| {
            counts.get_mut(event.entity).unwrap().0 += 1;
        },
    );
    app.update();
    let world = app.world_mut();
    for (before, after) in [
        (Visibility::Hidden, Visibility::Inherited),
        (Visibility::Inherited, Visibility::Hidden),
    ] {
        *world.get_mut::<Visibility>(button).unwrap() = before;
        world.trigger(Activate { entity: button });
        *world.get_mut::<Visibility>(button).unwrap() = after;
        world.flush();
        assert_eq!(world.get::<Count>(button).unwrap().0, 0);
    }
    *world.get_mut::<Visibility>(button).unwrap() = Visibility::Inherited;
    world.trigger(Activate { entity: button });
    world.flush();
    assert_eq!(world.get::<Count>(button).unwrap().0, 1);
}
