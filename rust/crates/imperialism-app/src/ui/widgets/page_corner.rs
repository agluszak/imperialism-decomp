//! Recovered `TPageCorner` triangular hit testing.
//!
//! Triangular acceptance happens in the picking pipeline so rejected clicks fall through.
//! Valid corners use stock [`Button`] release activation like other controls.

use super::set_control_visible;
use crate::ui::retail::RetailTree;
use crate::ui::session::{ScreenAction, enqueue_screen_action};
use crate::ui::window::window_control_accepts_input;
use bevy::picking::PickingSystems;
use bevy::picking::backend::{HitData, PointerHits};
use bevy::prelude::*;
use bevy::ui::ComputedNode;
use bevy::ui::InteractionDisabled;
use bevy::ui::picking_backend::ui_picking;
use bevy::ui_widgets::Button;
use imperialism_formats::fourcc;

/// The row entities already live in the recovered panels' Children, in order.
/// Only the current page needs to outlive binding.
#[derive(Component, Default)]
pub(in crate::ui) struct PageIndex(pub(in crate::ui) usize);

/// A fixed list or a two-sided spread. Rows are positioned in their page
/// slots once, then only the outgoing and incoming rows change visibility.
pub(in crate::ui) fn bind_paged_rows<const N: usize>(
    commands: &mut Commands,
    root: Entity,
    panels: [Entity; N],
    per_page: usize,
) {
    // Defer until the preceding row spawns have populated Children.
    commands.run_system_cached_with(bind_corners::<N>, (root, panels, per_page));
}

fn bind_corners<const N: usize>(
    In((root, panels, per_page)): In<(Entity, [Entity; N], usize)>,
    tree: RetailTree,
    mut commands: Commands,
) {
    let view = tree.view(root);
    let previous = view.find(fourcc!("lcor"));
    let next = view.find(fourcc!("rcor"));
    let mut last = 0;
    for panel in panels {
        if let Ok(rows) = tree.children.get(panel) {
            last = last.max(rows.len().saturating_sub(1) / per_page);
            for row in rows.iter().skip(per_page) {
                commands.entity(row).insert(Visibility::Hidden);
            }
        }
    }
    let show_corners = move |commands: &mut Commands, page: usize| {
        set_control_visible(commands, previous, page > 0);
        set_control_visible(commands, next, page < last);
    };
    commands.entity(root).insert(PageIndex::default());
    show_corners(&mut commands, 0);
    for (button, step) in [(previous, -1), (next, 1)] {
        let turn = move |_: On<ScreenAction>,
                         mut books: Query<&mut PageIndex>,
                         children: Query<&Children>,
                         mut visibility: Query<&mut Visibility>,
                         mut commands: Commands| {
            let Ok(mut page) = books.get_mut(root) else {
                return;
            };
            let target = page.0.saturating_add_signed(step).min(last);
            if target == page.0 {
                return;
            }
            for panel in panels {
                let Ok(rows) = children.get(panel) else {
                    continue;
                };
                for (index, state) in [
                    (page.0, Visibility::Hidden),
                    (target, Visibility::Inherited),
                ] {
                    if let Some(chunk) = rows.chunks(per_page).nth(index) {
                        for &row in chunk {
                            *visibility.get_mut(row).expect("page row has visibility") = state;
                        }
                    }
                }
            }
            page.0 = target;
            show_corners(&mut commands, target);
        };
        // Some scenes supply a TPageCorner or a picture swap, others just artwork.
        // An earlier press may have opened a modal in this same command flush.
        // Check the window both on activation and when the page turn is applied.
        commands
            .entity(button)
            .insert(Button)
            .observe(enqueue_screen_action.run_if(window_control_accepts_input(root, button)))
            .observe(turn.run_if(window_control_accepts_input(root, button)));
    }
}

fn page_corner_pickable() -> Pickable {
    Pickable {
        should_block_lower: false,
        is_hoverable: true,
    }
}

/// `lcor` / `rcor` page-corner marker.
#[derive(Component, FromTemplate, Clone, Copy, Debug, Eq, PartialEq, Reflect)]
#[reflect(Component)]
#[require(Button, Pickable = page_corner_pickable())]
pub enum RetailPageCorner {
    /// `lcor`: accept when local `x < y`.
    #[default]
    Left,
    /// `rcor`: accept when `height - y < x`.
    Right,
}

pub(super) fn register_page_corner(app: &mut App) {
    app.add_systems(
        PreUpdate,
        filter_page_corner_pointer_hits
            .after(ui_picking)
            .in_set(PickingSystems::Backend),
    );
}

/// Retail `TPageCorner::HandleMouseDown` triangle test in pixel coordinates.
pub fn page_corner_hit(corner: RetailPageCorner, width: f32, height: f32, x: f32, y: f32) -> bool {
    if !(0.0..=width).contains(&x) || !(0.0..=height).contains(&y) {
        return false;
    }
    match corner {
        RetailPageCorner::Left => x < y,
        RetailPageCorner::Right => height - y < x,
    }
}

fn local_pixels(hit: Vec3, size: Vec2) -> Option<(f32, f32)> {
    if size.x <= 0.0 || size.y <= 0.0 {
        return None;
    }
    let x = (hit.x + 0.5) * size.x;
    let y = (hit.y + 0.5) * size.y;
    Some((x, y))
}

type CornerHit = (
    &'static RetailPageCorner,
    Option<&'static ComputedNode>,
    Has<InteractionDisabled>,
);

/// Invalid hits fall through. The first accepted corner blocks all lower picks.
fn filter_page_corner_picks(picks: &mut Vec<(Entity, HitData)>, corners: &Query<CornerHit>) {
    let mut blocked = false;
    picks.retain(|(entity, hit)| {
        if blocked {
            return false;
        }
        let Ok((corner, node, disabled)) = corners.get(*entity) else {
            return true;
        };
        let (Some(node), Some(position)) = (node, hit.position) else {
            return false;
        };
        blocked = !disabled
            && local_pixels(position, node.size)
                .is_some_and(|(x, y)| page_corner_hit(*corner, node.size.x, node.size.y, x, y));
        blocked
    });
}

fn filter_page_corner_pointer_hits(
    pointer_hits: Option<MessageMutator<PointerHits>>,
    corners: Query<CornerHit>,
) {
    let Some(mut pointer_hits) = pointer_hits else {
        return;
    };
    for hits in pointer_hits.read() {
        filter_page_corner_picks(&mut hits.picks, &corners);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::camera::Camera;
    use bevy::ecs::system::SystemState;
    use bevy::picking::backend::HitData;
    use bevy::picking::events::{Pointer, PointerClick, PointerPress};
    use bevy::picking::pointer::{PointerButton, PointerId};
    use bevy::ui::Pressed;
    use bevy::ui_widgets::{Activate, ButtonPlugin};
    use std::time::Duration;

    #[derive(Resource, Default)]
    struct ActivateCount(u32);

    fn hit_at(entity: Entity, x: f32, y: f32) -> (Entity, HitData) {
        let camera = Entity::from_bits(1);
        (
            entity,
            HitData::new(camera, 0.0, Some(Vec3::new(x, y, 0.0)), None),
        )
    }

    fn filter_picks(app: &mut App, picks: &mut Vec<(Entity, HitData)>) {
        let mut state = SystemState::<Query<CornerHit>>::new(app.world_mut());
        let corners = state.get_mut(app.world_mut()).unwrap();
        filter_page_corner_picks(picks, &corners);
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

    #[test]
    fn left_corner_accepts_upper_triangle() {
        assert!(page_corner_hit(
            RetailPageCorner::Left,
            41.0,
            36.0,
            10.0,
            20.0
        ));
        assert!(!page_corner_hit(
            RetailPageCorner::Left,
            41.0,
            36.0,
            20.0,
            10.0
        ));
    }

    #[test]
    fn rejected_triangle_lets_lower_target_remain_in_picks() {
        let mut app = App::new();
        app.world_mut().spawn(Camera::default());
        let corner = app
            .world_mut()
            .spawn((
                RetailPageCorner::Left,
                ComputedNode {
                    size: Vec2::new(40.0, 36.0),
                    ..default()
                },
            ))
            .id();
        let lower = app.world_mut().spawn_empty().id();
        let mut picks = vec![hit_at(corner, 0.2, -0.2), hit_at(lower, 0.0, 0.0)];
        filter_picks(&mut app, &mut picks);

        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].0, lower);
    }

    #[test]
    fn valid_triangle_keeps_only_corner_pick() {
        let mut app = App::new();
        app.world_mut().spawn(Camera::default());
        let corner = app
            .world_mut()
            .spawn((
                RetailPageCorner::Left,
                ComputedNode {
                    size: Vec2::new(40.0, 36.0),
                    ..default()
                },
            ))
            .id();
        let lower = app.world_mut().spawn_empty().id();
        let mut picks = vec![hit_at(corner, -0.2, 0.2), hit_at(lower, 0.0, 0.0)];
        filter_picks(&mut app, &mut picks);

        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].0, corner);
    }

    #[test]
    fn disabled_valid_corner_falls_through_to_lower_target() {
        let mut app = App::new();
        let corner = app
            .world_mut()
            .spawn((
                RetailPageCorner::Left,
                InteractionDisabled,
                ComputedNode {
                    size: Vec2::new(40.0, 36.0),
                    ..default()
                },
            ))
            .id();
        let lower = app.world_mut().spawn_empty().id();
        let mut picks = vec![hit_at(corner, -0.2, 0.2), hit_at(lower, 0.0, 0.0)];
        filter_picks(&mut app, &mut picks);

        assert_eq!(picks.len(), 1);
        assert_eq!(picks[0].0, lower);
    }

    #[test]
    fn overlay_before_corner_truncates_after_corner_not_before() {
        let mut app = App::new();
        let overlay = app.world_mut().spawn_empty().id();
        let corner = app
            .world_mut()
            .spawn((
                RetailPageCorner::Left,
                ComputedNode {
                    size: Vec2::new(40.0, 36.0),
                    ..default()
                },
            ))
            .id();
        let lower = app.world_mut().spawn_empty().id();
        let mut picks = vec![
            hit_at(overlay, 0.0, 0.0),
            hit_at(corner, -0.2, 0.2),
            hit_at(lower, 0.0, 0.0),
        ];
        filter_picks(&mut app, &mut picks);

        assert_eq!(picks.len(), 2);
        assert_eq!(picks[0].0, overlay);
        assert_eq!(picks[1].0, corner);
    }

    #[test]
    fn button_press_alone_does_not_activate() {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, ButtonPlugin))
            .init_resource::<ActivateCount>();
        let entity = app.world_mut().spawn(Button).id();
        app.world_mut().add_observer(
            move |activate: On<Activate>, mut count: ResMut<ActivateCount>| {
                if activate.entity == entity {
                    count.0 += 1;
                }
            },
        );

        app.world_mut().trigger(PointerPress {
            entity,
            pointer: Pointer::new(PointerId::Mouse, pointer_location()),
            button: PointerButton::Primary,
            hit: HitData::new(Entity::from_bits(1), 0.0, None, None),
            count: 1,
        });
        app.update();
        assert_eq!(app.world().resource::<ActivateCount>().0, 0);
    }

    #[test]
    fn button_click_after_press_activates() {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, ButtonPlugin))
            .init_resource::<ActivateCount>();
        let entity = app.world_mut().spawn((Button, Pressed)).id();
        app.world_mut().add_observer(
            move |activate: On<Activate>, mut count: ResMut<ActivateCount>| {
                if activate.entity == entity {
                    count.0 += 1;
                }
            },
        );

        app.world_mut().trigger(PointerClick {
            entity,
            pointer: Pointer::new(PointerId::Mouse, pointer_location()),
            button: PointerButton::Primary,
            hit: HitData::new(Entity::from_bits(1), 0.0, None, None),
            duration: Duration::ZERO,
            count: 1,
        });
        app.update();
        assert_eq!(app.world().resource::<ActivateCount>().0, 1);
    }
}
