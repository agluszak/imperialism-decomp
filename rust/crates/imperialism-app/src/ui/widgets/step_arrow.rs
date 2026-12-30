//! Shared press-and-repeat timing for recovered quantity arrows.
//!
//! [`RetailSidewaysArrow`] and runtime `TRightLeftView` share the same repeat-deadline
//! algorithm. Only [`TSidewaysArrow`] also hilites via `TUpDownPictureButton`; mark that
//! path with [`RetailSidewaysArrowHilite`].

use super::EnabledControls;
use crate::ui::retail::RetailTree;
use crate::ui::session::screen_control_accepts_input;
use bevy::ecs::event::PropagateEntityTrigger;
use bevy::ecs::query::QueryData;
use bevy::ecs::system::IntoObserverSystem;
use bevy::picking::PickingSystems;
use bevy::picking::events::{
    PointerCancel, PointerDragEnd, PointerEvent, PointerPress, PointerRelease, PointerTraversal,
};
use bevy::picking::hover::HoverMap;
use bevy::picking::pointer::{PointerButton, PointerId};
use bevy::prelude::*;
use bevy::ui::Pressed;
use imperialism_formats::fourcc;

/// Marker for controls that use retail sideways repeat-step input.
#[derive(Component, Clone, Copy, Debug, Default, Reflect)]
#[reflect(Component)]
#[require(Node, Pickable, RetailSidewaysArrowRepeat)]
pub struct RetailSidewaysArrow;

/// `TSidewaysArrow` hilite while held; omit on [`TRightLeftView`] replacements.
#[derive(Component, Clone, Copy, Debug, Default, Reflect)]
#[reflect(Component)]
pub struct RetailSidewaysArrowHilite;

/// Retail `repeatDeadlineTick` survives mouse releases on the control.
#[derive(Component, Clone, Copy, Debug, Default, Reflect)]
#[reflect(Component)]
struct RetailSidewaysArrowRepeat {
    repeat_deadline_tick: u32,
}

/// Semantic quantity step from a sideways arrow (not release-activated).
#[derive(Copy, Clone, Debug, PartialEq, EntityEvent, Reflect)]
#[reflect(Event)]
pub struct Step {
    pub entity: Entity,
}

/// Bind the recovered arrows once. Screens choose the operation and its side effects.
pub(in crate::ui) fn bind_step_pair<M: 'static, S: IntoObserverSystem<Step, M>>(
    commands: &mut Commands,
    tree: &RetailTree,
    row: Entity,
    on_step: impl Fn(i16) -> S,
) -> [Entity; 2] {
    [(fourcc!("left"), -1), (fourcc!("rght"), 1)].map(|(tag, delta)| {
        let arrow = tree.find(row, tag);
        commands
            .entity(arrow)
            .observe(on_step(delta).run_if(screen_control_accepts_input(arrow)));
        arrow
    })
}

#[derive(Component, Clone, Copy, Debug)]
struct RetailSidewaysArrowTracking {
    pointer_id: PointerId,
}

const TICKS_PER_REPEAT: u32 = 5;
const INITIAL_REPEAT_DELAY: u32 = 10;

pub(super) fn register_sideways_arrow(app: &mut App) {
    app.add_observer(on_sideways_arrow_press)
        .add_observer(end_hold::<PointerRelease>)
        .add_observer(end_hold::<PointerCancel>)
        .add_observer(end_hold::<PointerDragEnd>)
        .add_systems(
            PreUpdate,
            repeat_sideways_arrows
                .after(PickingSystems::Hover)
                .run_if(any_with_component::<RetailSidewaysArrowTracking>),
        );
}

fn retail_tick(time: &Time<Real>) -> u32 {
    (time.elapsed().as_millis() / 16) as u32
}

fn pointer_inside(entity: Entity, pointer_id: PointerId, hover_map: &HoverMap) -> bool {
    hover_map
        .0
        .get(&pointer_id)
        .is_some_and(|hits| hits.contains_key(&entity))
}

/// Mirrors retail `TrackMouse` gating: five-tick hold-off, ten-tick begin deferral.
fn next_deadline(deadline: u32, now: u32, begin: bool) -> Option<u32> {
    (now >= deadline.saturating_add(TICKS_PER_REPEAT)).then(|| {
        if begin {
            now.saturating_add(INITIAL_REPEAT_DELAY)
        } else {
            now
        }
    })
}

type AvailableArrow = (
    With<RetailSidewaysArrow>,
    Without<RetailSidewaysArrowTracking>,
);

fn on_sideways_arrow_press(
    mut press: On<PointerPress>,
    time: Res<Time<Real>>,
    enabled: EnabledControls,
    mut arrows: Query<
        (
            &mut RetailSidewaysArrowRepeat,
            Has<RetailSidewaysArrowHilite>,
        ),
        AvailableArrow,
    >,
    mut commands: Commands,
) {
    if press.button != PointerButton::Primary || !enabled.contains(press.entity) {
        return;
    }
    let entity = press.entity;
    let Ok((mut repeat, hilite)) = arrows.get_mut(entity) else {
        return;
    };
    press.propagate(false);
    if hilite {
        commands.entity(entity).insert(Pressed);
    }
    commands.entity(entity).insert(RetailSidewaysArrowTracking {
        pointer_id: press.pointer.id,
    });
    if let Some(deadline) = next_deadline(repeat.repeat_deadline_tick, retail_tick(&time), true) {
        repeat.repeat_deadline_tick = deadline;
        commands.trigger(Step { entity });
    }
}

fn end_hold<E>(
    mut event: On<E>,
    tracking: Query<(&RetailSidewaysArrowTracking, Has<RetailSidewaysArrowHilite>)>,
    mut commands: Commands,
) where
    E: PointerEvent
        + for<'a> Event<Trigger<'a> = PropagateEntityTrigger<true, E, PointerTraversal>>,
{
    let entity = event.event_target();
    let Ok((state, hilite)) = tracking.get(entity) else {
        return;
    };
    if state.pointer_id != event.pointer().id {
        return;
    }
    event.propagate(false);
    commands
        .entity(entity)
        .remove::<RetailSidewaysArrowTracking>();
    if hilite {
        commands.entity(entity).remove::<Pressed>();
    }
}

#[derive(QueryData)]
#[query_data(mutable)]
struct HeldArrow {
    entity: Entity,
    tracking: &'static RetailSidewaysArrowTracking,
    repeat: &'static mut RetailSidewaysArrowRepeat,
    hilite: Has<RetailSidewaysArrowHilite>,
    pressed: Has<Pressed>,
}

fn repeat_sideways_arrows(
    time: Res<Time<Real>>,
    hover_map: Res<HoverMap>,
    enabled: EnabledControls,
    mut tracking: Query<HeldArrow>,
    mut commands: Commands,
) {
    let tick = retail_tick(&time);
    for mut arrow in &mut tracking {
        let entity = arrow.entity;
        if !enabled.contains(entity) {
            commands
                .entity(entity)
                .remove::<RetailSidewaysArrowTracking>();
            if arrow.hilite {
                commands.entity(entity).remove::<Pressed>();
            }
            continue;
        }
        let inside = pointer_inside(entity, arrow.tracking.pointer_id, &hover_map);
        if arrow.hilite && arrow.pressed != inside {
            if inside {
                commands.entity(entity).insert(Pressed);
            } else {
                commands.entity(entity).remove::<Pressed>();
            }
        }
        // Tracking outside still consumes repeat intervals. A return inside
        // does not generate an immediate extra step.
        if let Some(deadline) = next_deadline(arrow.repeat.repeat_deadline_tick, tick, false) {
            arrow.repeat.repeat_deadline_tick = deadline;
            if inside {
                commands.trigger(Step { entity });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::camera::Camera;
    use bevy::ecs::entity::EntityHashMap;
    use bevy::picking::backend::HitData;
    use bevy::picking::events::{Pointer, PointerPress, PointerRelease};
    use bevy::picking::hover::HoverMap;
    use bevy::picking::pointer::{PointerButton, PointerId};
    use bevy::ui::InteractionDisabled;
    use bevy::ui_widgets::{Button, ButtonPlugin};
    use std::time::Duration;

    #[derive(Resource, Default)]
    struct StepCount(u32);

    fn test_app() -> App {
        let mut app = App::new();
        // Only advance_time drives the repeat clock, even under a busy test runner.
        app.add_plugins(ButtonPlugin)
            .init_resource::<Time<Real>>()
            .init_resource::<HoverMap>();
        crate::ui::test_support::enable_visibility(&mut app);
        register_sideways_arrow(&mut app);
        app
    }

    fn dummy_hit() -> HitData {
        HitData::new(Entity::from_bits(1), 0.0, None, None)
    }

    fn pointer_location() -> bevy::picking::pointer::Location {
        bevy::picking::pointer::Location {
            target: bevy::camera::NormalizedRenderTarget::None {
                width: 1,
                height: 1,
            },
            position: Vec2::ZERO,
        }
    }

    fn press(entity: Entity, app: &mut App) {
        app.world_mut().trigger(PointerPress {
            entity,
            pointer: Pointer::new(PointerId::Mouse, pointer_location()),
            button: PointerButton::Primary,
            hit: dummy_hit(),
            count: 1,
        });
    }

    fn release(entity: Entity, app: &mut App) {
        app.world_mut().trigger(PointerRelease {
            entity,
            pointer: Pointer::new(PointerId::Mouse, pointer_location()),
            button: PointerButton::Primary,
            hit: dummy_hit(),
        });
    }

    fn set_hovered(app: &mut App, entity: Entity) {
        let camera = app.world_mut().spawn(Camera::default()).id();
        let mut hover = EntityHashMap::default();
        hover.insert(entity, HitData::new(camera, 0.0, Some(Vec3::ZERO), None));
        app.world_mut()
            .resource_mut::<HoverMap>()
            .0
            .insert(PointerId::Mouse, hover);
    }

    fn advance_time(app: &mut App, ms: u64) {
        app.world_mut()
            .resource_mut::<Time<Real>>()
            .advance_by(Duration::from_millis(ms));
    }

    fn hovered_arrow(extra: impl Bundle) -> (App, Entity) {
        let mut app = test_app();
        let entity = app.world_mut().spawn((RetailSidewaysArrow, extra)).id();
        app.update();
        app.init_resource::<StepCount>();
        app.world_mut()
            .add_observer(move |step: On<Step>, mut count: ResMut<StepCount>| {
                if step.entity == entity {
                    count.0 += 1;
                }
            });
        set_hovered(&mut app, entity);
        advance_time(&mut app, 100 * 16);
        app.update();
        (app, entity)
    }

    #[test]
    fn poll_matches_retail_begin_and_repeat_gates() {
        assert_eq!(next_deadline(0, 100, true), Some(110));
        assert_eq!(next_deadline(110, 114, false), None);
        assert_eq!(next_deadline(110, 115, false), Some(115));
    }

    #[test]
    fn disabled_during_hold_clears_tracking_and_hilite_without_changing_deadline() {
        let mut app = test_app();
        let entity = app
            .world_mut()
            .spawn((RetailSidewaysArrow, RetailSidewaysArrowHilite))
            .id();
        set_hovered(&mut app, entity);
        app.update();
        advance_time(&mut app, 100 * 16);
        press(entity, &mut app);
        let last_deadline_change = |app: &App| {
            app.world()
                .entity(entity)
                .get_ref::<RetailSidewaysArrowRepeat>()
                .unwrap()
                .last_changed()
        };
        let tick = last_deadline_change(&app);
        app.update();
        assert_eq!(last_deadline_change(&app), tick);
        assert!(app.world().get::<Pressed>(entity).is_some());
        app.world_mut()
            .entity_mut(entity)
            .insert(InteractionDisabled);
        app.update();
        assert!(app.world().get::<Pressed>(entity).is_none());
        assert!(
            app.world()
                .get::<RetailSidewaysArrowTracking>(entity)
                .is_none()
        );
        assert_eq!(last_deadline_change(&app), tick);
    }

    #[test]
    fn hiding_a_row_cancels_the_hold_until_a_fresh_press() {
        let mut app = test_app();
        let row = app.world_mut().spawn(Node::default()).id();
        let arrow = app
            .world_mut()
            .spawn((RetailSidewaysArrow, RetailSidewaysArrowHilite, ChildOf(row)))
            .id();
        app.init_resource::<StepCount>()
            .add_observer(|_: On<Step>, mut count: ResMut<StepCount>| count.0 += 1);
        set_hovered(&mut app, arrow);
        app.update();
        advance_time(&mut app, 100 * 16);
        press(arrow, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        // A stale hover hit must not resume a hold after the row is shown again.
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        app.update();
        advance_time(&mut app, 20 * 16);
        app.update();
        assert!(app.world().get::<Pressed>(arrow).is_none());
        press(arrow, &mut app);
        app.world_mut()
            .entity_mut(row)
            .insert(Visibility::Inherited);
        app.update();
        advance_time(&mut app, 20 * 16);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);
        press(arrow, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 2);
    }

    #[test]
    fn ordinary_button_is_untouched_by_global_sideways_observers() {
        let mut app = test_app();
        let button = app.world_mut().spawn(Button).id();
        app.init_resource::<StepCount>();
        app.world_mut()
            .add_observer(|_: On<Step>, mut count: ResMut<StepCount>| count.0 += 1);

        press(button, &mut app);
        app.update();

        assert_eq!(app.world().resource::<StepCount>().0, 0);
        assert!(
            app.world()
                .get::<RetailSidewaysArrowTracking>(button)
                .is_none()
        );
    }

    #[test]
    fn paired_steps_follow_direction_and_ignore_disabled_or_hidden_arrows() {
        use crate::ui::retail::RetailTag;

        #[derive(Resource, Default)]
        struct Steps(Vec<i16>);

        let mut app = test_app();
        app.init_resource::<Steps>()
            .init_resource::<NextState<crate::AppState>>();
        let row = app.world_mut().spawn(Node::default()).id();
        let [left, right] = [fourcc!("left"), fourcc!("rght")].map(|tag| {
            app.world_mut()
                .spawn((RetailTag(tag), Node::default(), ChildOf(row)))
                .id()
        });
        app.add_systems(Startup, move |mut commands: Commands, tree: RetailTree| {
            let pair = bind_step_pair(&mut commands, &tree, row, |delta| {
                move |_: On<Step>, mut steps: ResMut<Steps>| steps.0.push(delta)
            });
            assert_eq!(pair, [left, right]);
        });
        app.update();
        app.world_mut().trigger(Step { entity: left });
        app.world_mut().trigger(Step { entity: right });
        let modal = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.world_mut().trigger(Step { entity: right });
        app.world_mut().despawn(modal);
        app.world_mut().entity_mut(left).insert(InteractionDisabled);
        app.world_mut().trigger(Step { entity: left });
        app.world_mut().entity_mut(right).insert(Visibility::Hidden);
        app.world_mut().trigger(Step { entity: right });
        app.world_mut()
            .entity_mut(right)
            .insert(Visibility::Inherited);
        app.world_mut().entity_mut(row).insert(Visibility::Hidden);
        app.update();
        app.world_mut().trigger(Step { entity: right });
        assert_eq!(app.world().resource::<Steps>().0, [-1, 1]);
    }

    #[test]
    fn gated_repress_tracks_and_repeats_while_held() {
        let (mut app, entity) = hovered_arrow(RetailSidewaysArrowHilite);

        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        release(entity, &mut app);
        app.update();

        advance_time(&mut app, 2 * 16);
        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);
        assert!(
            app.world()
                .get::<RetailSidewaysArrowTracking>(entity)
                .is_some()
        );
        assert!(app.world().get::<Pressed>(entity).is_some());

        advance_time(&mut app, 13 * 16);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 2);
    }

    #[test]
    fn rapid_second_press_respects_persisted_deadline() {
        let (mut app, entity) = hovered_arrow(RetailSidewaysArrowHilite);

        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        release(entity, &mut app);
        app.update();

        advance_time(&mut app, 2 * 16);
        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        advance_time(&mut app, 4 * 16);
        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        advance_time(&mut app, 12 * 16);
        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 2);
    }

    #[test]
    fn held_outside_advances_deadline_without_stepping() {
        let (mut app, entity) = hovered_arrow(RetailSidewaysArrowHilite);

        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        app.world_mut().resource_mut::<HoverMap>().0.clear();
        advance_time(&mut app, 20 * 16);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        set_hovered(&mut app, entity);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);

        advance_time(&mut app, 5 * 16);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 2);
    }

    #[test]
    fn right_left_view_repeats_without_pressed_hilite() {
        let (mut app, entity) = hovered_arrow(());

        press(entity, &mut app);
        app.update();

        assert_eq!(app.world().resource::<StepCount>().0, 1);
        assert!(app.world().get::<Pressed>(entity).is_none());
        assert!(
            app.world()
                .get::<RetailSidewaysArrowTracking>(entity)
                .is_some()
        );
    }

    #[test]
    fn press_emits_step_and_release_does_not_emit_another() {
        let (mut app, entity) = hovered_arrow(RetailSidewaysArrowHilite);

        press(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);
        assert!(app.world().get::<Pressed>(entity).is_some());

        release(entity, &mut app);
        app.update();
        assert_eq!(app.world().resource::<StepCount>().0, 1);
        assert!(app.world().get::<Pressed>(entity).is_none());
        assert!(
            app.world()
                .get::<RetailSidewaysArrowRepeat>(entity)
                .is_some()
        );
    }
}
