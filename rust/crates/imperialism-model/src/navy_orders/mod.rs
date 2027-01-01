use crate::*;
use bevy_ecs::prelude::*;
use enum_map::{Enum, EnumMap};

/// Retail navy toolbar classes `cls0` through `cls3`.
#[derive(Clone, Copy, Debug, Enum, Eq, Ord, PartialEq, PartialOrd)]
#[repr(i16)]
pub enum NavyToolbarClass {
    Class0,
    Class1,
    Class2,
    Class3,
}

impl NavyToolbarClass {
    pub const fn from_retail(value: i16) -> Option<Self> {
        match value {
            0 => Some(Self::Class0),
            1 => Some(Self::Class1),
            2 => Some(Self::Class2),
            3 => Some(Self::Class3),
            _ => None,
        }
    }
}

/// Recovered navy-order descriptor columns. One semantic record; not the C++
/// dword-column layout.
#[derive(Clone, Copy, Debug)]
pub struct NavyOrderDescriptor {
    pub resolve_weight: i32,
    pub calculate_weight: i32,
    pub task_force_weight: i32,
    pub stock_cap: i32,
    pub navy_priority_weight: i32,
    pub resource_weight: i32,
    pub toolbar_class: Option<NavyToolbarClass>,
    pub descriptor_weight: i32,
    pub priority_tier: i32,
}

#[allow(clippy::too_many_arguments)]
const fn navy_descriptor(
    resolve_weight: i32,
    calculate_weight: i32,
    task_force_weight: i32,
    stock_cap: i32,
    navy_priority_weight: i32,
    resource_weight: i32,
    toolbar_class: Option<NavyToolbarClass>,
    descriptor_weight: i32,
    priority_tier: i32,
) -> NavyOrderDescriptor {
    NavyOrderDescriptor {
        resolve_weight,
        calculate_weight,
        task_force_weight,
        stock_cap,
        navy_priority_weight,
        resource_weight,
        toolbar_class,
        descriptor_weight,
        priority_tier,
    }
}

pub const NAVY_DESCRIPTORS: ShipTypeTable<NavyOrderDescriptor> = ShipTypeTable::from_array([
    navy_descriptor(0, 0, 0, 0, 0, 0, None, 0, 0),
    navy_descriptor(0, 0, 100, 600, 0, 2, None, 1, 0),
    navy_descriptor(0, 0, 95, 1000, 0, 4, None, 1, 0),
    navy_descriptor(300, 5, 90, 900, 4, 0, Some(NavyToolbarClass::Class1), 3, 1),
    navy_descriptor(600, 6, 80, 1700, 3, 0, Some(NavyToolbarClass::Class0), 2, 1),
    navy_descriptor(0, 0, 95, 900, 0, 8, None, 1, 0),
    navy_descriptor(0, 0, 100, 600, 0, 4, None, 1, 0),
    navy_descriptor(300, 7, 80, 700, 7, 0, Some(NavyToolbarClass::Class2), 5, 2),
    navy_descriptor(500, 8, 45, 1200, 5, 0, Some(NavyToolbarClass::Class3), 3, 2),
    navy_descriptor(
        1000,
        10,
        40,
        1800,
        6,
        0,
        Some(NavyToolbarClass::Class0),
        4,
        3,
    ),
    navy_descriptor(0, 0, 75, 1200, 0, 16, None, 1, 0),
    navy_descriptor(600, 9, 50, 1000, 8, 0, Some(NavyToolbarClass::Class1), 6, 3),
    navy_descriptor(
        2000,
        13,
        30,
        2800,
        7,
        0,
        Some(NavyToolbarClass::Class3),
        5,
        4,
    ),
    navy_descriptor(
        1800,
        13,
        45,
        2200,
        9,
        0,
        Some(NavyToolbarClass::Class2),
        6,
        4,
    ),
]);

pub(crate) mod execution;
pub(crate) mod naval_battle;
pub use execution::NavyOrdersContinuation;
pub use naval_battle::NavyBattle;
