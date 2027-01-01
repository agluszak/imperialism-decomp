//! What the player tells the government to do. Each command is one event for
//! the active great power, and the rules decide whether it takes effect.

use crate::diplomacy::{
    PlayerDiplomacyRefusal, apply_player_trade_policy, toggle_player_colony_boycott,
    toggle_player_diplomacy_grant, toggle_player_diplomacy_policy,
};
use crate::turn_advice::visit_management_screen;
use crate::*;
use bevy_ecs::prelude::*;
use imperialism_model::*;

/// Raise or lower what the city makes or trains.
#[derive(Clone, Copy, Debug, Event)]
pub struct AdjustCityOrder {
    pub order: CityOrderId,
    pub change: i16,
}

/// Set how much the city makes or trains.
#[derive(Clone, Copy, Debug, Event)]
pub struct SetCityOrder {
    pub order: CityOrderId,
    pub quantity: i16,
}

/// Order or cancel the next capacity of an industry.
#[derive(Clone, Copy, Debug, Event)]
pub struct ExpandFacility {
    pub facility: ExpandableFacility,
    pub expand: bool,
}

/// Order or cancel the next power plant.
#[derive(Clone, Copy, Debug, Event)]
pub struct UpgradePowerPlant {
    pub upgrade: bool,
}

/// Recall last turn's bids for this turn's cargo space.
#[derive(Clone, Copy, Debug, Event)]
pub struct OpenTradeBoard;

/// Remember the bids for the next turn.
#[derive(Clone, Copy, Debug, Event)]
pub struct CloseTradeBoard;

/// Change the bid or offer for one commodity.
#[derive(Clone, Copy, Debug, Event)]
pub struct EditTradeOrder {
    pub commodity: TradeCommodity,
    pub edit: TradeOrderEdit,
}

/// Count what the linked land yields before the player divides the transport.
#[derive(Clone, Copy, Debug, Event)]
pub struct OpenTransportBoard;

/// Move one unit of transport to or from a resource.
#[derive(Clone, Copy, Debug, Event)]
pub struct StepTransport {
    pub allocation: TransportAllocation,
    pub direction: i16,
}

/// A [`StepTransport`] took effect.
#[derive(Clone, Copy, Debug, Event)]
pub struct TransportStepped;

/// Buy a technology, or take back a purchase of this turn.
#[derive(Clone, Copy, Debug, Event)]
pub struct ToggleResearch(pub Technology);

/// A [`ToggleResearch`] could not take effect.
#[derive(Clone, Copy, Debug, Event)]
pub struct ResearchRefused(pub TechnologyResearchRejection);

/// What the player asks of another country.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiplomacyRequest {
    /// Propose or withdraw a treaty. One that would entangle the player in a war
    /// has to be confirmed.
    Policy {
        policy: DiplomacyPolicy,
        confirmed: bool,
    },
    Grant(DiplomacyGrant),
    ColonyBoycott,
    Trade {
        score: TradePolicyScore,
        seek_favorite: bool,
    },
}

#[derive(Clone, Copy, Debug, Event)]
pub struct OrderDiplomacy {
    pub target: NationId,
    pub request: DiplomacyRequest,
}

/// The result of an [`OrderDiplomacy`].
#[derive(Clone, Copy, Debug, Event)]
pub struct DiplomacyOrdered {
    pub order: OrderDiplomacy,
    pub result: Result<(), PlayerDiplomacyRefusal>,
}

/// Retail remembers which screens the player has seen this turn.
#[derive(Clone, Copy, Debug, Event)]
pub struct VisitScreen(pub ManagementScreen);

pub(crate) fn observe_commands(world: &mut World) {
    world.add_observer(adjust_order);
    world.add_observer(set_order);
    world.add_observer(expand_facility);
    world.add_observer(upgrade_power_plant);
    world.add_observer(open_trade_board_command);
    world.add_observer(close_trade_board);
    world.add_observer(edit_order);
    world.add_observer(open_transport_board);
    world.add_observer(step_transport);
    world.add_observer(toggle_research);
    world.add_observer(order_diplomacy);
    world.add_observer(visit_screen);
}

fn adjust_order(
    command: On<AdjustCityOrder>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    mut city_orders: Query<&mut CityOrders>,
    mut production: Query<&mut Production>,
    mut stockpiles: Query<&mut Stockpile>,
    mut workforces: Query<&mut Workforce>,
) {
    let nation = turn.active_major_nation();
    let _ = adjust_city_order(
        nation,
        command.order,
        command.change,
        &nations,
        &mut treasuries,
        &eligible,
        &credits,
        &mut city_orders,
        &mut production,
        &mut stockpiles,
        &mut workforces,
    );
}

fn set_order(
    command: On<SetCityOrder>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    mut city_orders: Query<&mut CityOrders>,
    mut production: Query<&mut Production>,
    mut stockpiles: Query<&mut Stockpile>,
    mut workforces: Query<&mut Workforce>,
) {
    let nation = turn.active_major_nation();
    let _ = set_city_order_quantity(
        nation,
        command.order,
        command.quantity,
        &nations,
        &mut treasuries,
        &eligible,
        &credits,
        &mut city_orders,
        &mut production,
        &mut stockpiles,
        &mut workforces,
    );
}

fn expand_facility(
    command: On<ExpandFacility>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    eligible: Query<&DiplomacyEligible>,
    credits: Query<&Credit>,
    mut city_orders: Query<&mut CityOrders>,
    mut production: Query<&mut Production>,
    mut stockpiles: Query<&mut Stockpile>,
    mut workforces: Query<&mut Workforce>,
) {
    let nation = turn.active_major_nation();
    let _ = set_facility_expansion(
        nation,
        command.facility,
        command.expand,
        &nations,
        &mut treasuries,
        &eligible,
        &credits,
        &mut city_orders,
        &mut production,
        &mut stockpiles,
        &mut workforces,
    );
}

fn upgrade_power_plant(
    command: On<UpgradePowerPlant>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    credits: Query<&Credit>,
    mut production: Query<&mut Production>,
) {
    let nation = turn.active_major_nation();
    if !command.upgrade {
        set_power_plant_upgrade(nation, false, &nations, &mut treasuries, &mut production);
        return;
    }
    let _ = order_power_plant_upgrade(nation, &nations, &mut treasuries, &credits, &mut production);
}

fn open_trade_board_command(
    _: On<OpenTradeBoard>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    eligible: Query<&DiplomacyEligible>,
    mut capacities: Query<&mut NationCapacities>,
    mut ledgers: Query<&mut TradeLedger>,
    mut aid: Query<&mut AidAllocation>,
    stockpiles: Query<&Stockpile>,
    output_counts: Query<&OutputCounts>,
) {
    let nation = turn.active_major_nation();
    open_trade_board(
        nation,
        &nations,
        &eligible,
        &mut capacities,
        &mut ledgers,
        &mut aid,
        &stockpiles,
        &output_counts,
    );
}

fn close_trade_board(
    _: On<CloseTradeBoard>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut ledgers: Query<&mut TradeLedger>,
) {
    let nation = turn.active_major_nation();
    remember_trade_bids(nation, &nations, &mut ledgers);
}

fn edit_order(
    command: On<EditTradeOrder>,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    eligible: Query<&DiplomacyEligible>,
    capacities: Query<&NationCapacities>,
    mut ledgers: Query<&mut TradeLedger>,
    stockpiles: Query<&Stockpile>,
) {
    let nation = turn.active_major_nation();
    let _ = edit_trade_order(
        nation,
        command.commodity,
        command.edit,
        &technology,
        &nations,
        &eligible,
        &capacities,
        &mut ledgers,
        &stockpiles,
    );
}

fn open_transport_board(
    _: On<OpenTransportBoard>,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    development: Query<&Development>,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    homes: Query<&HomeTile>,
    mut capacities: Query<&mut NationCapacities>,
    mut needs: Query<&mut TransportNeeds>,
    autos: Query<&AutoGreatPowerState>,
    towns: Query<&Towns>,
    town_tiles: Query<&TownTile>,
    mut town_states: Query<&mut TownState>,
    patrols: SeaPatrols,
) {
    let nation = turn.active_major_nation();
    rebuild_nation_resource_yields(
        nation,
        &turn,
        &map,
        &provinces,
        &development,
        &diplomacy,
        &nations,
        &homes,
        &mut capacities,
        &mut needs,
        &autos,
        &towns,
        &town_tiles,
        &mut town_states,
        &patrols,
    );
}

fn step_transport(
    command: On<StepTransport>,
    turn: Res<TurnState>,
    market: Res<TradeMarket>,
    nations: Res<NationEntities>,
    holdings: Query<&Holdings>,
    mut capacities: Query<&mut NationCapacities>,
    mut needs: Query<&mut TransportNeeds>,
    pending_actions: Query<&PendingActions>,
    city_orders: Query<&CityOrders>,
    production: Query<&Production>,
    stockpiles: Query<&Stockpile>,
    workforces: Query<&Workforce>,
    city_phases: Query<&CityPhase>,
    mut commands: Commands,
) {
    let nation = turn.active_major_nation();
    if step_transport_allocation(
        nation,
        command.allocation,
        command.direction,
        &market,
        &nations,
        &holdings,
        &mut capacities,
        &mut needs,
        &pending_actions,
        &city_orders,
        &production,
        &stockpiles,
        &workforces,
        &city_phases,
    )
    .is_ok()
    {
        commands.trigger(TransportStepped);
    }
}

fn toggle_research(
    command: On<ToggleResearch>,
    turn: Res<TurnState>,
    mut technology_state: ResMut<TechnologyState>,
    nations: Res<NationEntities>,
    mut treasuries: Query<&mut Treasury>,
    credits: Query<&Credit>,
    mut commands: Commands,
) {
    let nation = turn.active_major_nation();
    if let Err(rejection) = toggle_technology_research(
        nation,
        command.0,
        &turn,
        &mut technology_state,
        &nations,
        &mut treasuries,
        &credits,
    ) {
        commands.trigger(ResearchRefused(rejection));
    }
}

/// A treaty can reach the whole game: a declaration of war sends units home.
fn order_diplomacy(command: On<OrderDiplomacy>, mut commands: Commands) {
    let order = *command;
    commands.queue(move |world: &mut World| {
        let source = world.resource::<TurnState>().active_major_nation();
        let target = order.target;
        let result = match order.request {
            DiplomacyRequest::Policy { policy, confirmed } => {
                toggle_player_diplomacy_policy(source, target, policy, confirmed, world)
            }
            DiplomacyRequest::Grant(grant) => world.access(
                |turn: Res<TurnState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 eligible: Query<&DiplomacyEligible>,
                 mut foreign_policies: Query<&mut ForeignPolicies>,
                 credits: Query<&Credit>| {
                    toggle_player_diplomacy_grant(
                        source,
                        target,
                        grant,
                        &turn,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &eligible,
                        &mut foreign_policies,
                        &credits,
                    )
                },
            ),
            DiplomacyRequest::ColonyBoycott => world.access(
                |nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 eligible: Query<&DiplomacyEligible>,
                 mut boycotts: Query<&mut ColonyBoycotts>| {
                    toggle_player_colony_boycott(
                        source,
                        target,
                        &nations,
                        &statuses,
                        &mut trade_policies,
                        &eligible,
                        &mut boycotts,
                    )
                },
            ),
            DiplomacyRequest::Trade {
                score,
                seek_favorite,
            } => world.access(
                |turn: Res<TurnState>,
                 diplomacy: Res<DiplomacyState>,
                 nations: Res<NationEntities>,
                 statuses: Query<&CountryStatus>,
                 mut treasuries: Query<&mut Treasury>,
                 mut trade_policies: Query<&mut TradePolicies>,
                 eligible: Query<&DiplomacyEligible>,
                 mut foreign_policies: Query<&mut ForeignPolicies>,
                 credits: Query<&Credit>| {
                    apply_player_trade_policy(
                        source,
                        target,
                        score,
                        seek_favorite,
                        &turn,
                        &diplomacy,
                        &nations,
                        &statuses,
                        &mut treasuries,
                        &mut trade_policies,
                        &eligible,
                        &mut foreign_policies,
                        &credits,
                    )
                },
            ),
        };
        world.trigger(DiplomacyOrdered { order, result });
    });
}

fn visit_screen(
    command: On<VisitScreen>,
    mut turn: ResMut<TurnState>,
    mut diplomacy: ResMut<DiplomacyState>,
) {
    visit_management_screen(command.0, &mut turn, &mut diplomacy);
}
