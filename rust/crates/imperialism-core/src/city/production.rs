//! Deterministic city production-order state and rules.

mod api;
mod order_capacity;
mod order_items;
mod order_recruitment;
mod order_ships;
mod order_training;
mod pipeline;
mod specs;
mod types;

#[cfg(test)]
mod tests;

use super::buildings::region_capacity;
pub(crate) use order_capacity::*;
use order_items::ProductionRecipe;
pub(crate) use order_recruitment::*;
pub(crate) use order_ships::*;
pub(crate) use order_training::*;
pub(crate) use pipeline::*;
pub(crate) use specs::UNIVERSITY_REQUIREMENT_LEVEL_BY_RETAIL_ID;
pub use specs::*;
pub use types::*;
pub(crate) use types::{ship_creates_navy_object, ship_stock_cap};
