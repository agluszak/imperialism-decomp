//! The simulation as a plugin, for the graphical app and for headless runs.

use bevy_app::{App, Plugin};
use bevy_ecs::prelude::{IntoSystem, World};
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
            .add_schedule(crate::turn_schedule::advance_turn_schedule());
        #[cfg(any(test, feature = "oracle"))]
        register_retail_steps(app);
        app.add_observer(crate::city_site::found_capital)
            .add_observer(crate::civilian_work::name_town)
            .add_observer(crate::tactical_battle::start_army_battle)
            .add_observer(
                crate::turn_tail::notify_nation_eliminated
                    .pipe(crate::turn_tail::remove_major_nation),
            )
            .add_observer(crate::missions::retire_mission)
            .add_observer(crate::advisory_missions::plan_missions)
            .add_observer(crate::military_phase::issue_orders)
            .add_observer(crate::military_phase::order_army)
            .add_observer(crate::navy_orders::execution::order_navy);
        crate::diplomacy_phase::register(app);
        crate::technology::register(app);
        crate::territory::register(app);
        crate::scenario::register(app);
        crate::civilian_phase::register(app);
        crate::recruitment::register(app);
        crate::military::register(app);
        crate::army::observe_commands(app);
        crate::navy::register(app);
        crate::strategic_orders::register(app);
        app.add_observer(crate::navy_orders::naval_battle::play_naval_battle);
        crate::player::register(app);
    }
}

/// Stops used by unit tests and the native comparison driver. Gameplay installs
/// the same systems directly in AdvanceTurn, where decisions can suspend play.
#[cfg(any(test, feature = "oracle"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, bevy_ecs::schedule::ScheduleLabel)]
pub enum RetailStep {
    Diplomacy,
    Trade,
    Civilians,
    Military,
    MilitaryCleanup,
    City,
    Elimination,
    CombatMoves,
    HomeCitySetup,
    ReturnToMap,
    AdvisoryMissions,
    ArmyMovement,
    HomeFleets,
    #[cfg(test)]
    FleetPreparation,
    #[cfg(test)]
    FleetExecution,
}

#[cfg(any(test, feature = "oracle"))]
fn register_retail_steps(app: &mut App) {
    use crate::advisory_missions::{PlanMissions, relative_forces};
    use crate::military_phase::IssueOrders;
    use crate::missions::AiPowers;
    use RetailStep::*;
    use bevy_ecs::prelude::{Commands, IntoScheduleConfigs};

    app.add_systems(Diplomacy, crate::diplomacy_phase::diplomacy_phase())
        .add_systems(Trade, crate::trade_phase::trade_phase())
        .add_systems(Civilians, crate::civilian_work::civilian_phase())
        .add_systems(Military, crate::military_phase::military_phase())
        .add_systems(
            MilitaryCleanup,
            crate::military_cleanup::military_cleanup_phase(),
        )
        .add_systems(City, crate::city_transport_phase::city_phase())
        .add_systems(HomeCitySetup, crate::recruitment::home_city_setup)
        .add_systems(CombatMoves, crate::combat_moves::combat_moves_phase())
        .add_systems(Elimination, crate::turn_tail::elimination_phase())
        .add_systems(ReturnToMap, crate::turn_tail::return_to_map_phase())
        .add_systems(
            HomeFleets,
            crate::navy_orders::assessment::review_home_fleets,
        );

    #[cfg(test)]
    app.add_systems(
        FleetPreparation,
        crate::navy_orders::execution::prepare_to_carry_out_navy_orders(),
    );

    #[cfg(test)]
    app.add_systems(
        FleetExecution,
        crate::navy_orders::execution::naval_execution(),
    );

    // Retail also exposes the ministers' two calls independently.
    app.add_systems(
        AdvisoryMissions,
        (
            relative_forces,
            |powers: AiPowers, mut commands: Commands| {
                for (entity, _) in powers.iter() {
                    commands.trigger(PlanMissions { entity });
                }
            },
        )
            .chain(),
    );
    app.add_systems(ArmyMovement, |powers: AiPowers, mut commands: Commands| {
        for (_, power) in powers.iter() {
            commands.trigger(IssueOrders(power.nation()));
        }
    });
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
