//! Facts that several kinds of game object have in common.

use crate::NationId;
use bevy_ecs::prelude::Component;

/// The nation a game object belongs to.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Owner(pub NationId);

/// The display name of a unit, ship or officer.
#[derive(Clone, Component, Debug, Eq, PartialEq)]
pub struct UnitName(pub String);

/// What is left of a unit's or ship's fighting power.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Strength(pub i16);

/// Battle experience. Every hundred points make a level.
#[derive(Clone, Copy, Component, Debug, Eq, PartialEq)]
pub struct Experience(pub i16);
