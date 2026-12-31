use crate::*;

/// The error of an operation that validates before it changes anything, so a
/// refused action leaves the whole game as it was. An operation that can record
/// something about a rejected attempt returns [`Change`] instead.
pub(crate) trait Refusal {}

impl Refusal for OrderRefused {}
impl Refusal for CivilianOrderRejection {}
impl Refusal for PlayerDiplomacyRefusal {}
impl Refusal for TechnologyResearchRejection {}
impl Refusal for ArmyActionRejection {}

/// The result of an operation, and whether it changed the game. `false` is a
/// guarantee. `true` can be conservative.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Change<T> {
    changed: bool,
    value: T,
}

impl<T> Change<T> {
    pub(crate) fn is_changed(&self) -> bool {
        self.changed
    }

    pub(crate) fn into_inner(self) -> T {
        self.value
    }

    pub(crate) fn when(changed: bool, value: T) -> Self {
        Self { changed, value }
    }

    pub(crate) fn changed(value: T) -> Self {
        Self::when(true, value)
    }

    pub(crate) fn unchanged(value: T) -> Self {
        Self::when(false, value)
    }
}

impl<T, E: Refusal> Change<Result<T, E>> {
    fn unless_refused(result: Result<T, E>) -> Self {
        Self::when(result.is_ok(), result)
    }
}

/// One action of the interactive player or the screen in front of them. Each
/// method uses up the permit. Answering the turn is not among them.
pub struct PlayerActions<'a> {
    game: &'a mut GameState,
    changed: &'a mut bool,
}

impl PlayerActions<'_> {
    fn report<T>(self, change: Change<T>) -> T {
        *self.changed = change.is_changed();
        change.into_inner()
    }
}

impl GameState {
    /// Perform one action. Returns its result, and whether it can have changed
    /// the game. The action itself reports that, not the caller.
    pub fn act<T>(&mut self, action: impl FnOnce(PlayerActions<'_>) -> T) -> (T, bool) {
        let mut changed = false;
        let result = action(PlayerActions {
            game: self,
            changed: &mut changed,
        });
        (result, changed)
    }
}

macro_rules! player_actions {
    ($(
        $(#[doc = $doc:literal])*
        $kind:ident { $($name:ident($($arg:ident: $ty:ty),*) -> $result:ty;)* }
    )*) => {
        $($(#[doc = $doc])* impl PlayerActions<'_> {
            $(player_actions!(@$kind $name($($arg: $ty),*) -> $result);)*
        })*
    };
    (@refusable $name:ident($($arg:ident: $ty:ty),*) -> $result:ty) => {
        pub fn $name(self, $($arg: $ty),*) -> $result {
            let change = Change::unless_refused(self.game.$name($($arg),*));
            self.report(change)
        }
    };
    (@reported $name:ident($($arg:ident: $ty:ty),*) -> $result:ty) => {
        pub fn $name(self, $($arg: $ty),*) -> $result {
            let change = self.game.$name($($arg),*);
            self.report(change)
        }
    };
    (@effective $name:ident($($arg:ident: $ty:ty),*) -> $result:ty) => {
        pub fn $name(self, $($arg: $ty),*) -> $result {
            let change = Change::changed(self.game.$name($($arg),*));
            self.report(change)
        }
    };
}

player_actions! {
    /// Leave the game alone when they are refused.
    refusable {
        // Strategic map
        disband_civilian(from: StrategicSelection, unit: CivilianUnitId)
            -> Result<StrategicCycle, OrderRefused>;
        order_engineer_construction(
            from: StrategicSelection,
            unit: CivilianUnitId,
            choice: EngineerConstructionChoice
        ) -> Result<StrategicCycle, CivilianOrderRejection>;
        order_developer_purchase(from: StrategicSelection, unit: CivilianUnitId, tile: TileId)
            -> Result<StrategicCycle, CivilianOrderRejection>;
        select_civilian_on_tile(from: StrategicSelection, tile: TileId)
            -> Result<StrategicSelection, OrderRefused>;
        recall_civilian(from: StrategicSelection, unit: CivilianUnitId)
            -> Result<StrategicSelection, CivilianOrderRejection>;
        finish_civilian(from: StrategicSelection, mode: CivilianIdleOrderMode)
            -> Result<StrategicCycle, OrderRefused>;
        finish_army(from: StrategicSelection, mode: ArmyIdleOrderMode)
            -> Result<StrategicCycle, OrderRefused>;
        finish_fleet(from: StrategicSelection, reserve_extra: Option<bool>)
            -> Result<StrategicCycle, OrderRefused>;
        select_roster_ship(from: StrategicSelection, ship: ShipId)
            -> Result<(StrategicSelection, Option<TileId>), OrderRefused>;
        toggle_task_force_ship(force: TaskForceId, ship: ShipId) -> Result<bool, OrderRefused>;
        select_task_force_toolbar_class(
            force: TaskForceId,
            class: NavyToolbarClass,
            selecting: bool
        ) -> Result<(), OrderRefused>;
        set_task_force_aggression(force: TaskForceId, aggression: NavalAggression)
            -> Result<(), OrderRefused>;
        rename_task_force_ship(force: TaskForceId, ship: ShipId, name: &str)
            -> Result<(), OrderRefused>;
        toggle_garrison_unit_ready(unit: MilitaryUnitId, dismiss: bool)
            -> Result<(), OrderRefused>;
        upgrade_garrison_unit(unit: MilitaryUnitId) -> Result<(), OrderRefused>;
        upgrade_army_roster_unit(unit: MilitaryUnitId) -> Result<(), OrderRefused>;
        rename_garrison_unit(unit: MilitaryUnitId, name: &str) -> Result<(), OrderRefused>;

        // Management screens
        order_power_plant_upgrade(nation: MajorNationId) -> Result<(), OrderRefused>;
        step_transport_allocation(
            nation: MajorNationId,
            allocation: TransportAllocation,
            delta: i16
        ) -> Result<(), OrderRefused>;
        edit_trade_order(nation: MajorNationId, commodity: TradeCommodity, edit: TradeOrderEdit)
            -> Result<(), OrderRefused>;
        toggle_technology_research(nation: MajorNationId, technology: Technology)
            -> Result<TechnologyOffer, TechnologyResearchRejection>;
        toggle_player_diplomacy_policy(
            source: MajorNationId,
            target: NationId,
            policy: DiplomacyPolicy,
            confirm_entanglements: bool
        ) -> Result<(), PlayerDiplomacyRefusal>;
        toggle_player_diplomacy_grant(
            source: MajorNationId,
            target: NationId,
            grant: DiplomacyGrant
        ) -> Result<(), PlayerDiplomacyRefusal>;
        toggle_player_colony_boycott(source: MajorNationId, target: NationId)
            -> Result<(), PlayerDiplomacyRefusal>;
        apply_player_trade_policy(
            source: MajorNationId,
            target: NationId,
            policy: TradePolicyScore,
            seek_favorite: bool
        ) -> Result<(), PlayerDiplomacyRefusal>;

        // Land battle
        apply_army_control(control: ArmyBattleControl, options: TurnOptions)
            -> Result<ArmyBattleProgress, ArmyActionRejection>;
        cycle_selected_army_target() -> Result<ArmyTargetCycle, ArmyActionRejection>;
    }

    /// Report for themselves whether they changed the game, because the result
    /// alone does not say.
    reported {
        click_strategic_map(from: StrategicSelection, tile: TileId)
            -> StrategicMapOutcome;
        adjust_city_order(nation: MajorNationId, order: CityOrderId, delta: i16)
            -> Result<(), OrderLimit>;
        set_city_order_quantity(nation: MajorNationId, order: CityOrderId, quantity: i16)
            -> Result<(), OrderLimit>;
        set_facility_expansion(nation: MajorNationId, facility: ExpandableFacility, enabled: bool)
            -> Result<(), OrderLimit>;
        apply_navy_action(action: NavalBattleAction, options: TurnOptions)
            -> Result<NavyBattleProgress, NavyActionRejection>;
        army_action_at(target: TacticalHex, options: TurnOptions)
            -> Result<(ArmyAction, ArmyBattleProgress), ArmyActionRejection>;
    }

    /// Always take effect.
    effective {
        enter_terrain_map() -> StrategicCycle;
        wake_armies(from: StrategicSelection) -> Option<StrategicCycle>;
        wake_civilians(from: StrategicSelection) -> Option<StrategicCycle>;
        select_army(from: StrategicSelection, province: ProvinceId) -> StrategicSelection;
        recall_fleet(from: StrategicSelection, force: TaskForceId) -> StrategicSelection;
        free_player_ships(from: StrategicSelection) -> StrategicSelection;
        adjust_army_availability(
            province: ProvinceId,
            category: ArmyUnitCategory,
            change: ArmyAvailabilityChange
        ) -> i16;
        dismiss_garrison_units(province: ProvinceId) -> ();
        visit_management_screen(screen: ManagementScreen) -> ();
        set_power_plant_upgrade(nation: MajorNationId, enabled: bool) -> ();
        open_trade_board(nation: MajorNationId) -> ();
        remember_trade_bids(nation: MajorNationId) -> ();
        rebuild_nation_resource_yields(nation: MajorNationId) -> ();
        remember_overlay_anchors() -> ();
        capture_battle_report_captions(
            generate: impl FnMut(&GameState, &BattleReport, BattleReportSideSlot) -> BattleReportCaption
        ) -> ();
        synchronize_army_battle(options: TurnOptions) -> Option<ArmyBattleProgress>;
        synchronize_navy_battle(options: TurnOptions) -> Option<TacticalResult>;
    }
}
