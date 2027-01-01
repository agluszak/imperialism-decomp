//! The simulation as a plugin, for the graphical app and for headless runs.

use bevy_app::{App, Plugin};

/// Installs the systems that carry out the player's commands and the schedule
/// that resolves a turn.
pub struct SimulationPlugin;

impl Plugin for SimulationPlugin {
    fn build(&self, app: &mut App) {
        app.add_schedule(crate::turn_schedule::advance_turn_schedule());
        crate::army::observe_commands(app.world_mut());
        crate::navy::observe_commands(app.world_mut());
        crate::player::observe_commands(app.world_mut());
    }
}
