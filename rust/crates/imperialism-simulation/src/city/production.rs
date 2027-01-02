//! Deterministic city production-order state and rules.

pub(crate) mod api;
pub(crate) mod order_capacity;
pub(crate) mod order_items;
pub(crate) mod order_recruitment;
pub(crate) mod order_ships;
pub(crate) mod order_training;
pub(crate) mod pipeline;
pub(crate) mod specs;
pub(crate) mod types;

#[cfg(test)]
mod tests;

pub(crate) use order_capacity::*;
pub(crate) use order_recruitment::*;
pub(crate) use order_ships::*;
pub(crate) use order_training::*;
pub use specs::*;
pub use types::*;
pub(crate) use types::{ship_creates_navy_object, ship_stock_cap};
