//! Complete player actions on the strategic map. Each one takes the current
//! selection and returns the next, including every fleet it releases, unit it
//! activates and order cycle it advances. A presentation only shows the result.

use crate::*;

impl GameState {
    /// Leaving a fleet for another target releases its temporary force.
    fn change_strategic_selection(
        &mut self,
        from: StrategicSelection,
        to: StrategicSelection,
    ) -> StrategicSelection {
        if let Some(focus) = from.navy()
            && to.navy() != Some(focus)
        {
            self.release_navy_focus(focus);
        }
        to
    }

    /// Apply one press of the map. An accepted order moves on to the next unit.
    pub fn click_strategic_map(
        &mut self,
        selection: StrategicSelection,
        tile: TileId,
    ) -> Change<StrategicMapOutcome> {
        use StrategicMapClick as Click;
        let change = self.resolve_strategic_click(selection, tile);
        let changed = matches!(change, Change::Changed(_));
        let click = change.into_inner();
        let (selection, completion) = match click {
            Click::SelectProvince(province) => (
                self.change_strategic_selection(selection, StrategicSelection::Army(province)),
                None,
            ),
            Click::SelectCivilian(unit) => (
                self.change_strategic_selection(selection, StrategicSelection::Civilian(unit)),
                None,
            ),
            Click::SelectZone(focus) => (
                self.change_strategic_selection(selection, StrategicSelection::Navy(Some(focus))),
                None,
            ),
            Click::CivilianOrderIssued(_) | Click::OrdersIssued => {
                self.cycle_strategic_selection(selection)
            }
            _ => (selection, None),
        };
        Change::when(
            changed,
            StrategicMapOutcome {
                click,
                selection,
                completion,
            },
        )
    }

    /// Select an army from the national roster.
    pub fn select_army(
        &mut self,
        selection: StrategicSelection,
        province: ProvinceId,
    ) -> StrategicSelection {
        let next = self.change_strategic_selection(selection, StrategicSelection::Army(province));
        self.apply_army_province_selection(Some(province));
        next
    }

    /// `TMiniCivView` selects a tile. Resolve the stack that is there now.
    pub fn select_civilian_on_tile(
        &mut self,
        selection: StrategicSelection,
        tile: TileId,
    ) -> Result<StrategicSelection, OrderRefused> {
        let (id, _) = self
            .civilian_on_tile_for_nation(tile, self.turn.active_nation)
            .filter(|(_, unit)| unit.order.is_selectable())
            .ok_or(OrderRefused)?;
        let next =
            self.change_strategic_selection(selection, StrategicSelection::Civilian(Some(id)));
        self.activate_civilian_selection(id);
        Ok(next)
    }

    /// Select a fleet from the national roster, or leave the map tools to show
    /// where a ship with orders is. Also returns that order's marker.
    pub fn select_roster_ship(
        &mut self,
        selection: StrategicSelection,
        ship: ShipId,
    ) -> Result<(StrategicSelection, Option<TileId>), OrderRefused> {
        let (next, marker) = match self
            .select_navy_roster_ship(selection.navy(), ship)
            .ok_or(OrderRefused)?
        {
            NavyRosterTarget::Focus(focus) => (StrategicSelection::Navy(Some(focus)), None),
            NavyRosterTarget::Order(marker) => (StrategicSelection::None, marker),
        };
        Ok((self.change_strategic_selection(selection, next), marker))
    }

    /// Set the selected civilian aside and move on.
    pub fn finish_civilian(
        &mut self,
        selection: StrategicSelection,
        mode: CivilianIdleOrderMode,
    ) -> Result<StrategicCycle, OrderRefused> {
        let unit = selection.civilian().ok_or(OrderRefused)?;
        self.set_civilian_idle_order(unit, mode)?;
        Ok(self.cycle_strategic_selection(selection))
    }

    /// Set the selected army aside and move on.
    pub fn finish_army(
        &mut self,
        selection: StrategicSelection,
        mode: ArmyIdleOrderMode,
    ) -> Result<StrategicCycle, OrderRefused> {
        let province = selection.army().ok_or(OrderRefused)?;
        self.set_idle_unit_orders_on_province(province, mode);
        Ok(self.cycle_strategic_selection(selection))
    }

    /// Move on from the selected fleet, optionally leaving its ships behind.
    pub fn finish_fleet(
        &mut self,
        selection: StrategicSelection,
        reserve_extra: Option<bool>,
    ) -> Result<StrategicCycle, OrderRefused> {
        if !matches!(selection, StrategicSelection::Navy(_)) {
            return Err(OrderRefused);
        }
        if let (Some(force), Some(reserve_extra)) = (selection.navy_force(), reserve_extra) {
            self.drop_task_force_ships(force, reserve_extra);
        }
        Ok(self.cycle_strategic_selection(selection))
    }

    pub fn disband_civilian(
        &mut self,
        selection: StrategicSelection,
        unit: CivilianUnitId,
    ) -> Result<StrategicCycle, OrderRefused> {
        self.remove_disbanded_civilian(unit)?;
        Ok(self.cycle_strategic_selection(selection))
    }

    pub fn order_engineer_construction(
        &mut self,
        selection: StrategicSelection,
        unit: CivilianUnitId,
        choice: EngineerConstructionChoice,
    ) -> Result<StrategicCycle, CivilianOrderRejection> {
        self.queue_engineer_construction(unit, choice)?;
        Ok(self.cycle_strategic_selection(selection))
    }

    pub fn order_developer_purchase(
        &mut self,
        selection: StrategicSelection,
        unit: CivilianUnitId,
        tile: TileId,
    ) -> Result<StrategicCycle, CivilianOrderRejection> {
        self.confirm_developer_tile_purchase(unit, tile)?;
        Ok(self.cycle_strategic_selection(selection))
    }

    /// Take back a civilian's work order and select it again.
    pub fn recall_civilian(
        &mut self,
        selection: StrategicSelection,
        unit: CivilianUnitId,
    ) -> Result<StrategicSelection, CivilianOrderRejection> {
        self.cancel_civilian_work_order(unit)?;
        Ok(self.change_strategic_selection(selection, StrategicSelection::Civilian(Some(unit))))
    }

    /// Cancel a fleet's orders and select the zone it was in.
    pub fn recall_fleet(
        &mut self,
        selection: StrategicSelection,
        force: TaskForceId,
    ) -> StrategicSelection {
        let zone = NavyFocus::Force(force).zone(self);
        self.cancel_task_force(force);
        self.change_strategic_selection(
            selection,
            StrategicSelection::Navy(zone.map(NavyFocus::Zone)),
        )
    }

    /// Wake every army. An idle map moves on to the first one.
    pub fn wake_armies(&mut self, selection: StrategicSelection) -> Option<StrategicCycle> {
        self.clear_nation_army_action_modes(self.turn.active_nation);
        (!selection.has_target()).then(|| self.cycle_strategic_selection(selection))
    }

    /// Wake every civilian. An idle map moves on to the first one.
    pub fn wake_civilians(&mut self, selection: StrategicSelection) -> Option<StrategicCycle> {
        self.clear_nation_civilian_action_modes(self.turn.active_nation);
        (!selection.has_target()).then(|| self.cycle_strategic_selection(selection))
    }

    /// Cancel every fleet. A selected one leaves its zone selected.
    pub fn free_player_ships(&mut self, selection: StrategicSelection) -> StrategicSelection {
        let next = match selection.navy() {
            Some(focus @ NavyFocus::Force(_)) => {
                StrategicSelection::Navy(focus.zone(self).map(NavyFocus::Zone))
            }
            _ => selection,
        };
        self.free_ships_of(self.turn.active_nation);
        next
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{game_state, push_unit, seed_province};
    use StrategicSelection::{Army, Civilian, Navy};

    #[test]
    fn a_player_can_work_through_every_map_tool_without_a_presentation() {
        let mut game = game_state();
        let nation = game.turn.active_nation;
        let province = ProvinceId::new(3);
        seed_province(&mut game, province.get(), 0, &[]);
        push_unit(
            &mut game,
            0,
            province.get(),
            MilitaryUnitKind::Regulars,
            None,
        );
        let tile = TileId::new(1);
        let miner = game.unit_ids.next_civilian();
        game.insert_civilian_unit(
            miner,
            CivilianUnitState::idle(
                nation,
                CivilianUnitKind::Miner,
                CivilianLocation::OnMap(tile),
            ),
        );
        let (selection, _) = game.cycle_strategic_selection(StrategicSelection::None);
        assert_eq!(selection, Civilian(Some(miner)));
        let (selection, _) = game
            .finish_civilian(selection, CivilianIdleOrderMode::Done)
            .unwrap();
        assert_eq!(selection, Army(province));

        let zone = OceanZoneId::new(game.ocean.zones.len() as u16);
        game.ocean.zones.push(ZoneKind::Zone(Zone::default()));
        let ship = game.insert_ship(ShipState {
            ship_type: ShipType::Frigate,
            location: zone,
            aggression: NavalAggression::Balanced,
            nation,
            name: String::new(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        });
        // The roster assembles a temporary fleet. Leaving it frees the ship.
        let (fleet, marker) = game.select_roster_ship(selection, ship).unwrap();
        let force = fleet.navy_force().expect("a temporary fleet");
        assert_eq!(marker, None);
        assert_eq!(game.select_army(fleet, province), Army(province));
        assert!(game.task_force(force).is_none());

        let (fleet, _) = game.select_roster_ship(Army(province), ship).unwrap();
        assert_eq!(
            game.free_player_ships(fleet),
            Navy(Some(NavyFocus::Zone(zone)))
        );
        assert_eq!(game.task_forces().len(), 0);

        // Waking units moves on only when nothing is selected.
        assert_eq!(game.wake_civilians(Army(province)), None);
        let (selection, _) = game.wake_civilians(StrategicSelection::None).unwrap();
        assert_eq!(selection, Civilian(Some(miner)));
        let (selection, _) = game.disband_civilian(selection, miner).unwrap();
        assert_eq!(selection, Army(province));
        assert_eq!(
            game.finish_civilian(selection, CivilianIdleOrderMode::Done),
            Err(OrderRefused)
        );
    }
}
