//! The simulation as a plugin, for the graphical app and for headless runs.

use bevy_app::{App, Plugin};
use bevy_ecs::prelude::World;
use imperialism_model::*;

/// Installs the systems that carry out the player's commands and the schedule
/// that resolves a turn.
pub struct SimulationPlugin;

impl Plugin for SimulationPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<crate::civilian_work::CivilianRosters>()
            .init_resource::<crate::advisory_missions::RelativeForces>()
            .init_resource::<crate::military_cleanup::NationOrderPriorityMetrics>()
            .init_resource::<crate::military_cleanup::Frontiers>()
            .init_resource::<TradePhase>()
            .init_resource::<crate::trade_phase::TradeStep>()
            .add_schedule(crate::trade_phase::resolve_trade_schedule())
            .add_schedule(crate::city_transport_phase::city_turn_schedule())
            .add_schedule(crate::navy_orders::execution::finish_navy_orders_schedule())
            .add_schedule(crate::turn_schedule::advance_turn_schedule());
        // Comparison cases stop at phase boundaries. Register the same system
        // configurations here so gameplay stays directly on AdvanceTurn.
        #[cfg(any(test, feature = "oracle"))]
        app.add_systems(
            crate::military_phase::MilitaryOrders,
            crate::military_phase::military_phase(),
        )
        .add_systems(
            crate::military_cleanup::MilitaryCleanup,
            crate::military_cleanup::military_cleanup_phase(),
        );
        app.add_observer(crate::missions::retire_mission)
            .add_observer(crate::advisory_missions::plan_missions)
            .add_observer(crate::military_phase::issue_orders)
            .add_observer(crate::military_phase::order_army)
            .add_observer(crate::navy_orders::execution::order_navy);
        crate::army::observe_commands(app.world_mut());
        crate::navy::observe_commands(app.world_mut());
        crate::player::observe_commands(app.world_mut());
    }
}

/// Runs a game without the app.
pub trait StartGame {
    /// This game in a world of its own, ready for the player's commands.
    fn start(self) -> World;
}

impl StartGame for GameSnapshot {
    fn start(self) -> World {
        let mut app = App::empty();
        app.add_plugins(SimulationPlugin);
        self.install(app.world_mut());
        std::mem::take(app.world_mut())
    }
}
