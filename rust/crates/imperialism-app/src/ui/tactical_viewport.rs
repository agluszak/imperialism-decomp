//! Recovered `TTacticalBattleView` pixel geometry shared by land and naval battles.
//!
//! Land maps `(row, column)` onto `TacticalHex`; navy maps it onto a linear tile index.
//! Gameplay and presentation stay in the battle screens.

use bevy::picking::events::PointerClick;
use bevy::picking::pointer::PointerButton;
use bevy::prelude::*;
use bevy::ui::RelativeCursorPosition;

/// Retail setters 0x5a6830 / 0x5a6860.
pub(in crate::ui) const TACTICAL_TILE_WIDTH_PX: i32 = 0x32;
pub(in crate::ui) const TACTICAL_TILE_ROW_HEIGHT_PX: i32 = 0x1e;
/// `TTacticalBattleView::ComputeTacticalUnitSpriteDrawRectAndApplyFacingOffset` grows the tile up by 0x14.
pub(in crate::ui) const UNIT_SPRITE_LIFT_PX: i32 = 0x14;
pub(in crate::ui) const BATTLEFIELD_WIDTH_PX: i32 = 575;
pub(in crate::ui) const BATTLEFIELD_HEIGHT_PX: i32 = 450;

/// Visible hex rows in the 450px battlefield (`frameHeight / tileRowHeight`).
pub(in crate::ui) const TACTICAL_VIEWPORT_ROWS: i32 =
    BATTLEFIELD_HEIGHT_PX / TACTICAL_TILE_ROW_HEIGHT_PX;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::ui) struct TacticalViewport {
    pub columns: i32,
    pub rows: i32,
    pub origin: IVec2,
}

impl TacticalViewport {
    pub fn new(columns: i32, rows: i32, origin: IVec2) -> Self {
        Self {
            columns,
            rows,
            origin,
        }
    }

    pub fn land(column_count: i32, origin_x: i32) -> Self {
        Self::new(
            column_count,
            TACTICAL_VIEWPORT_ROWS,
            IVec2::new(origin_x, 0),
        )
    }

    pub fn navy(origin: IVec2) -> Self {
        let columns = imperialism_model::NavyBattle::tile_stride();
        Self::new(
            columns,
            imperialism_model::NavyBattle::tile_count() / columns,
            origin,
        )
    }

    pub fn cell_rect(&self, row: i32, column: i32) -> IRect {
        let mut x = column * TACTICAL_TILE_WIDTH_PX - self.origin.x;
        if row & 1 != 0 {
            x += TACTICAL_TILE_WIDTH_PX / 2;
        }
        let y = row * TACTICAL_TILE_ROW_HEIGHT_PX - self.origin.y;
        IRect::new(
            x,
            y,
            x + TACTICAL_TILE_WIDTH_PX,
            y + TACTICAL_TILE_ROW_HEIGHT_PX,
        )
    }

    pub fn unit_rect(&self, row: i32, column: i32) -> IRect {
        let cell = self.cell_rect(row, column);
        IRect::new(
            cell.min.x,
            cell.min.y - UNIT_SPRITE_LIFT_PX,
            cell.max.x,
            cell.max.y,
        )
    }

    pub fn cell_at(&self, point: IVec2) -> Option<(i32, i32)> {
        if self.columns <= 0 || self.rows <= 0 {
            return None;
        }
        let row = ((point.y + self.origin.y) / TACTICAL_TILE_ROW_HEIGHT_PX).clamp(0, self.rows - 1);
        let mut col = self.origin.x + point.x;
        if row & 1 != 0 {
            col -= TACTICAL_TILE_WIDTH_PX / 2;
        }
        col /= TACTICAL_TILE_WIDTH_PX;
        Some((row, col.clamp(0, self.columns - 1)))
    }

    /// `TTacticalBattleView::MakeTileVisible` on X; navy uses the same 2-cell margin on Y.
    pub fn center_on(&mut self, row: i32, column: i32) {
        self.origin.x = snap_origin(
            self.origin.x,
            column,
            TACTICAL_TILE_WIDTH_PX,
            BATTLEFIELD_WIDTH_PX,
            self.max_origin_x(),
        );
        self.origin.y = snap_origin(
            self.origin.y,
            row,
            TACTICAL_TILE_ROW_HEIGHT_PX,
            BATTLEFIELD_HEIGHT_PX,
            self.max_origin_y(),
        );
    }

    pub fn max_origin_x(&self) -> i32 {
        ((self.columns + 1) * TACTICAL_TILE_WIDTH_PX - BATTLEFIELD_WIDTH_PX).max(0)
    }

    pub fn max_origin_y(&self) -> i32 {
        (self.rows * TACTICAL_TILE_ROW_HEIGHT_PX - BATTLEFIELD_HEIGHT_PX).max(0)
    }
}

const FIELD_SIZE: IVec2 = IVec2::new(BATTLEFIELD_WIDTH_PX, BATTLEFIELD_HEIGHT_PX);

fn battlefield_pixel(normalized: Vec2) -> Option<IVec2> {
    let point = (normalized + Vec2::splat(0.5)) * FIELD_SIZE.as_vec2();
    (point.cmpge(Vec2::ZERO) & point.cmplt(FIELD_SIZE.as_vec2()))
        .all()
        .then(|| point.as_ivec2())
}

/// Bubbled hits have child-local coordinates. Only the field itself
/// can supply a board position, even if the pointer has since moved away.
pub(super) fn battlefield_click_pixel(click: &On<PointerClick>) -> Option<IVec2> {
    if click.button != PointerButton::Primary || click.original_event_target() != click.entity {
        return None;
    }
    battlefield_pixel(click.hit.position?.truncate())
}

pub(super) fn battlefield_cursor_pixel(cursor: &RelativeCursorPosition) -> Option<IVec2> {
    battlefield_pixel(cursor.normalized.filter(|_| cursor.cursor_over())?)
}

#[cfg(test)]
pub(super) fn click_at_pixel(entity: Entity, point: IVec2) -> PointerClick {
    super::test_support::primary_click(
        entity,
        point.as_vec2() / FIELD_SIZE.as_vec2() - Vec2::splat(0.5),
    )
}

/// The repeat clock belongs to the active 640×480 dialog. Closing the
/// dialog must not throttle the next encounter's first scroll.
#[derive(Component, Default)]
#[require(RelativeCursorPosition)]
pub(super) struct TacticalEdgeScroll {
    next_tick: u128,
}

#[derive(bevy::ecs::system::SystemParam)]
pub(super) struct TacticalScroll<'w, 's> {
    dialog: Single<
        'w,
        's,
        (
            &'static RelativeCursorPosition,
            &'static mut TacticalEdgeScroll,
        ),
    >,
    time: Res<'w, Time>,
}

impl TacticalScroll<'_, '_> {
    pub fn step(self, axis: IVec2) -> Option<i32> {
        let (cursor, mut clock) = self.dialog.into_inner();
        let direction = edge_direction(cursor)?.dot(axis);
        let tick = self.time.elapsed().as_millis() / 16;
        if direction == 0 || tick < clock.next_tick {
            return None;
        }
        clock.next_tick = tick + 4;
        Some(direction)
    }
}

/// TAmbitApplication::HandleCursor measures a four-pixel strip on the
/// centered dialog. Corners set two edge bits and cannot scroll either board.
fn edge_direction(cursor: &RelativeCursorPosition) -> Option<IVec2> {
    let point = cursor.normalized.filter(|_| cursor.cursor_over())?;
    let x_edge = point.x.abs() >= 0.5 - 4.0 / 640.0;
    let y_edge = point.y.abs() >= 0.5 - 4.0 / 480.0;
    match (x_edge, y_edge) {
        (true, false) => Some(IVec2::X * point.x.signum() as i32),
        (false, true) => Some(IVec2::Y * point.y.signum() as i32),
        _ => None,
    }
}

pub(in crate::ui) fn rect_xywh(rect: IRect) -> (i32, i32, i32, i32) {
    (
        rect.min.x,
        rect.min.y,
        rect.max.x - rect.min.x,
        rect.max.y - rect.min.y,
    )
}

fn snap_origin(current: i32, index: i32, cell: i32, viewport: i32, max_origin: i32) -> i32 {
    let first_visible = current / cell;
    let last_visible = first_visible + viewport / cell;
    if index >= first_visible + 2 && index <= last_visible - 2 {
        return current;
    }
    let centered = (index * cell - viewport / 2).clamp(0, max_origin);
    centered / cell * cell
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_bounds_exclude_the_far_edges_before_land_cell_clamping() {
        assert_eq!(battlefield_pixel(Vec2::splat(-0.5)), Some(IVec2::ZERO));
        assert_eq!(battlefield_pixel(Vec2::new(0.5, 0.0)), None);
        assert_eq!(battlefield_pixel(Vec2::new(0.0, 0.5)), None);
        assert_eq!(battlefield_pixel(Vec2::new(-0.501, 0.0)), None);
    }

    #[test]
    fn only_a_single_dialog_edge_scrolls() {
        let edge = |x, y| {
            edge_direction(&RelativeCursorPosition {
                cursor_over: true,
                normalized: Some(Vec2::new(x, y)),
            })
        };
        assert_eq!(edge(-0.5 + 3. / 640., 0.), Some(IVec2::NEG_X));
        assert_eq!(edge(0.5 - 3. / 640., 0.), Some(IVec2::X));
        assert_eq!(edge(0., -0.5 + 3. / 480.), Some(IVec2::NEG_Y));
        assert_eq!(edge(0., 0.5 - 3. / 480.), Some(IVec2::Y));
        assert_eq!(edge(-0.5, -0.5), None);
        assert_eq!(edge(0., 0.), None);
    }

    #[test]
    fn only_a_direct_primary_hit_can_issue_an_order() {
        #[derive(Resource, Default)]
        struct Orders(Vec<IVec2>);

        let mut world = World::new();
        world.init_resource::<Orders>();
        let field = world
            .spawn_empty()
            .observe(|click: On<PointerClick>, mut orders: ResMut<Orders>| {
                orders.0.extend(battlefield_click_pixel(&click));
            })
            .id();
        let child = world.spawn(ChildOf(field)).id();
        let point = IVec2::new(200, 150);
        world.trigger(click_at_pixel(child, point));
        let mut click = click_at_pixel(field, point);
        click.button = PointerButton::Secondary;
        world.trigger(click);
        let mut click = click_at_pixel(field, point);
        click.hit.position = None;
        world.trigger(click);
        world.trigger(click_at_pixel(field, IVec2::ZERO));
        assert_eq!(world.resource::<Orders>().0, [IVec2::ZERO]);
    }

    #[test]
    fn only_the_requested_axis_consumes_a_scroll_tick() {
        use bevy::ecs::system::RunSystemOnce;
        use std::time::Duration;

        let mut world = World::new();
        world.init_resource::<Time>();
        let dialog = || {
            (
                TacticalEdgeScroll::default(),
                RelativeCursorPosition {
                    cursor_over: true,
                    normalized: Some(Vec2::new(-0.499, 0.)),
                },
            )
        };
        let first = world.spawn(dialog()).id();
        let step = |scroll: TacticalScroll| scroll.step(IVec2::X);
        assert_eq!(
            world
                .run_system_once(|scroll: TacticalScroll| scroll.step(IVec2::Y))
                .unwrap(),
            None
        );
        assert_eq!(world.run_system_once(step).unwrap(), Some(-1));
        world
            .resource_mut::<Time>()
            .advance_by(Duration::from_millis(63));
        assert_eq!(world.run_system_once(step).unwrap(), None);
        world
            .resource_mut::<Time>()
            .advance_by(Duration::from_millis(1));
        assert_eq!(world.run_system_once(step).unwrap(), Some(-1));
        world.despawn(first);
        world.spawn(dialog());
        assert_eq!(world.run_system_once(step).unwrap(), Some(-1));
    }

    #[test]
    fn cell_pixel_round_trip_uses_retail_stagger() {
        let viewport = TacticalViewport::new(16, TACTICAL_VIEWPORT_ROWS, IVec2::new(100, 0));
        let (x, y, width, height) = rect_xywh(viewport.cell_rect(2, 4));
        let center = IVec2::new(x + width / 2, y + height / 2);
        assert_eq!(viewport.cell_at(center), Some((2, 4)));
        let (ox, oy, ow, oh) = rect_xywh(viewport.cell_rect(3, 4));
        assert_eq!(
            ox,
            4 * TACTICAL_TILE_WIDTH_PX + TACTICAL_TILE_WIDTH_PX / 2 - 100
        );
        assert_eq!(
            viewport.cell_at(IVec2::new(ox + ow / 2, oy + oh / 2)),
            Some((3, 4))
        );
    }

    #[test]
    fn navy_origin_y_shifts_row_lookup() {
        let viewport = TacticalViewport::navy(IVec2::new(0, 60));
        let (x, y, width, height) = rect_xywh(viewport.cell_rect(2, 4));
        assert_eq!(y, 2 * TACTICAL_TILE_ROW_HEIGHT_PX - 60);
        assert_eq!(
            viewport.cell_at(IVec2::new(x + width / 2, y + height / 2)),
            Some((2, 4))
        );
        let (ox, oy, ow, oh) = rect_xywh(viewport.cell_rect(3, 4));
        assert_eq!(ox, 4 * TACTICAL_TILE_WIDTH_PX + TACTICAL_TILE_WIDTH_PX / 2);
        assert_eq!(oy, 3 * TACTICAL_TILE_ROW_HEIGHT_PX - 60);
        assert_eq!(
            viewport.cell_at(IVec2::new(ox + ow / 2, oy + oh / 2)),
            Some((3, 4))
        );
    }

    #[test]
    fn center_on_snaps_land_x_and_is_a_no_op_for_navy_x() {
        let mut land = TacticalViewport::land(20, 0);
        land.center_on(4, 14);
        assert_eq!(land.origin.x % TACTICAL_TILE_WIDTH_PX, 0);
        assert_eq!(land.origin, IVec2::new(400, 0));
        land.center_on(4, 10);
        assert_eq!(land.origin.x, 400);

        let mut navy = TacticalViewport::navy(IVec2::ZERO);
        navy.center_on(20, 2);
        assert_eq!(navy.origin.x, 0);
        assert_eq!(navy.origin.y % TACTICAL_TILE_ROW_HEIGHT_PX, 0);
        assert_eq!(navy.origin.y, 360);
        navy.center_on(16, 2);
        assert_eq!(navy.origin.y, 360);
    }
}
