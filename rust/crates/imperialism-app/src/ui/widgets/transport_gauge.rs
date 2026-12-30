//! Transport gauge fill/limit presentation helpers.
//!
//! [`transport_capacity_gauge`] and [`transport_allocation_gauge`] declare
//! [`TransportGaugeParts`] and private track/fill/limit entities in one BSN scope,
//! then merge recovered sibling controls through [`SceneList`] composition.

use crate::ui::retail::retail_background_color;
use bevy::ecs::template::OptionTemplate;
use bevy::prelude::*;
use bevy::scene::SceneList;

const TRACK_WIDTH: f32 = 113.0;
const TRACK_TOP: f32 = 13.0;
const TRACK_HEIGHT: f32 = 4.0;
const LIMIT_TOP: f32 = 18.0;
const LIMIT_WIDTH: f32 = 115.0;
const LIMIT_HEIGHT: f32 = 2.0;
const TRACK_BG_PALETTE: u8 = 0x3b;
const LIMIT_PALETTE: u8 = 0x33;

pub const TRANSPORT_GAUGE_PARTIAL_PALETTE: u8 = 0x33;
pub const TRANSPORT_GAUGE_FULL_PALETTE: u8 = 0x34;

const CAPACITY_FILL_PALETTE: u8 = TRANSPORT_GAUGE_PARTIAL_PALETTE;
const ALLOCATION_FILL_PALETTE: u8 = 0x3a;

/// The track is static. Only the fill and optional limit change at runtime.
#[derive(Component, FromTemplate, Clone, Copy)]
pub struct TransportGaugeParts {
    pub fill: Entity,
    #[template(built_in)]
    pub limit: Option<Entity>,
}

fn gauge_strip(left: f32, width: f32, palette: u8) -> impl Scene {
    bsn! {
        Node {
            position_type: PositionType::Absolute,
            left: px(left),
            top: px(TRACK_TOP),
            width: px(width),
            height: px(TRACK_HEIGHT),
        }
        @retail_background_color(palette)
        Pickable::IGNORE
    }
}

/// Capacity (`tota`) gauge row: parts, private track/fill, then recovered siblings.
pub fn transport_capacity_gauge(owner_left: i32, recovered: impl SceneList) -> impl Scene {
    let track_left = transport_gauge_track_left(owner_left);
    bsn! {
        TransportGaugeParts { fill: #Fill }
        Children [
            @gauge_strip(track_left, TRACK_WIDTH, TRACK_BG_PALETTE)
            --
            #Fill
            @gauge_strip(track_left, 0.0, CAPACITY_FILL_PALETTE)
            --
            {recovered}
        ]
    }
}

/// Allocation gauge row: parts, private track/fill/limit, then recovered siblings.
pub fn transport_allocation_gauge(owner_left: i32, recovered: impl SceneList) -> impl Scene {
    let track_left = transport_gauge_track_left(owner_left);
    bsn! {
        TransportGaugeParts { fill: #Fill, limit: OptionTemplate::Some(#Limit) }
        Children [
            @gauge_strip(track_left, TRACK_WIDTH, TRACK_BG_PALETTE)
            --
            #Fill
            @gauge_strip(track_left, 0.0, ALLOCATION_FILL_PALETTE)
            --
            #Limit
            Node {
                position_type: PositionType::Absolute,
                left: px(track_left - 1.0),
                top: px(LIMIT_TOP),
                width: px(LIMIT_WIDTH),
                height: px(LIMIT_HEIGHT),
            }
            @retail_background_color(LIMIT_PALETTE)
            Visibility::Hidden
            Pickable::IGNORE
            --
            {recovered}
        ]
    }
}

fn transport_gauge_track_left(owner_left: i32) -> f32 {
    if owner_left > 0xC8 {
        0x5D as f32
    } else {
        0x61 as f32
    }
}

/// `TTransportPicture::Refresh` 113px remainder-distribution fill width.
pub fn transport_gauge_width(value: i16, total: i16) -> f32 {
    if total <= 0 {
        return 0.0;
    }
    let pixels_per_unit = TRACK_WIDTH / f32::from(total);
    let remainder = TRACK_WIDTH - pixels_per_unit * f32::from(total);
    let value = f32::from(value);
    let width = if remainder < value {
        remainder * (pixels_per_unit + 1.0) + (value - remainder) * pixels_per_unit
    } else {
        value * (pixels_per_unit + 1.0)
    };
    width.clamp(0.0, TRACK_WIDTH).trunc()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_gauge_track_left_follows_refresh_rule() {
        assert_eq!(transport_gauge_track_left(0xC9), 0x5D as f32);
        assert_eq!(transport_gauge_track_left(0xC8), 0x61 as f32);
    }

    #[test]
    fn transport_gauge_width_distributes_remainder_pixels() {
        assert_eq!(transport_gauge_width(0, 10), 0.0);
        assert_eq!(transport_gauge_width(0, 0), 0.0);
        assert!(transport_gauge_width(5, 10) > 0.0);
        assert!(transport_gauge_width(10, 10) <= TRACK_WIDTH);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn production_gauges_keep_private_parts_before_recovered_controls() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(crate::AppState::Transport)?;
        let world = app.world_mut();
        let capacity = world
            .spawn_scene(transport_capacity_gauge(
                325,
                bsn_list! { Text("capacity") },
            ))
            .expect("capacity gauge scene")
            .id();
        let allocation = world
            .spawn_scene(transport_allocation_gauge(
                70,
                bsn_list! { Text("allocation") },
            ))
            .expect("allocation gauge scene")
            .id();
        world.flush();
        let assets = world.resource::<crate::RetailAssetsResource>();
        for (root, left, palette, caption) in [
            (capacity, 93, CAPACITY_FILL_PALETTE, "capacity"),
            (allocation, 97, ALLOCATION_FILL_PALETTE, "allocation"),
        ] {
            let parts = world.get::<TransportGaugeParts>(root).unwrap();
            let children = world.get::<Children>(root).unwrap();
            for child in [children[0], parts.fill] {
                assert_eq!(world.get::<Visibility>(child), Some(&Visibility::Inherited));
            }
            let track = world.get::<Node>(children[0]).unwrap();
            assert_eq!(track.left, px(left));
            assert_eq!(track.width, px(TRACK_WIDTH));
            assert_eq!(children[1], parts.fill);
            let fill = world.get::<Node>(parts.fill).unwrap();
            assert_eq!(fill.left, track.left);
            assert_eq!(fill.width, px(0));
            assert_eq!(
                world.get::<BackgroundColor>(parts.fill).unwrap().0,
                assets.palette_color(palette),
            );
            let text_index = if root == allocation {
                assert_eq!(parts.limit, Some(children[2]));
                assert_eq!(
                    world.get::<Visibility>(children[2]),
                    Some(&Visibility::Hidden)
                );
                3
            } else {
                assert_eq!(parts.limit, None);
                2
            };
            assert_eq!(world.get::<Text>(children[text_index]).unwrap().0, caption);
        }
        Ok(())
    }
}
