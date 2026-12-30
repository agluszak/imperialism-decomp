//! Management screens read the session, but their inputs can only issue
//! orders for the active nation. Rejections must leave Bevy's change tick alone.
use super::GameSession;
use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use imperialism_core::{
    GameState, MajorNationId, Technology, TechnologyResearchRejection, TradeCommodity,
    TradeOrderEdit, TransportAllocation,
};

#[derive(SystemParam)]
pub(super) struct ManagementOrders<'w> {
    session: ResMut<'w, GameSession>,
}

impl ManagementOrders<'_> {
    // Keep the change signal separate from feedback such as a rejection
    // reason or whether to play a sound.
    fn apply<T>(&mut self, order: impl FnOnce(&mut GameState, MajorNationId) -> (bool, T)) -> T {
        let nation = self.session.active_major_nation();
        let (changed, feedback) = order(&mut self.session.bypass_change_detection().game, nation);
        if changed {
            self.session.set_changed();
        }
        feedback
    }

    pub(super) fn trade(&mut self, commodity: TradeCommodity, edit: TradeOrderEdit) {
        self.apply(|game, nation| (game.edit_trade_order(nation, commodity, edit), ()));
    }

    pub(super) fn transport(&mut self, allocation: TransportAllocation, delta: i16) -> bool {
        self.apply(|game, nation| {
            let changed = game.step_transport_allocation(nation, allocation, delta);
            (changed, changed)
        })
    }

    pub(super) fn research(
        &mut self,
        technology: Technology,
    ) -> Result<(), TechnologyResearchRejection> {
        self.apply(|game, nation| {
            let result = game.toggle_technology_research(nation, technology);
            (result.is_ok(), result.map(drop))
        })
    }
}

pub(super) fn open_trade(mut session: ResMut<GameSession>) {
    let nation = session.active_major_nation();
    session.game.open_trade_board(nation);
}

pub(super) fn close_trade(mut session: ResMut<GameSession>) {
    let nation = session.active_major_nation();
    session.game.remember_trade_bids(nation);
}

pub(super) fn prepare_transport(mut session: ResMut<GameSession>) {
    let nation = session.active_major_nation();
    session.game.rebuild_nation_resource_yields(nation);
}
