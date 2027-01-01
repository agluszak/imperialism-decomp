//! What the player tells the government to do. Each command is one event for
//! the active great power, and the rules decide whether it takes effect.

use crate::diplomacy::{
    PlayerDiplomacyRefusal, apply_player_trade_policy, toggle_player_colony_boycott,
    toggle_player_diplomacy_grant, toggle_player_diplomacy_policy,
};
use crate::trade::trade_commodity_unlocked;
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
    mut cities: Query<CityEconomy>,
) {
    let entity = nations
        .nation(turn.active_major_nation())
        .expect("player nation");
    let mut city = cities.get_mut(entity).expect("player city");
    let _ = city.adjust(command.order, command.change);
}

fn set_order(
    command: On<SetCityOrder>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut cities: Query<CityEconomy>,
) {
    let entity = nations
        .nation(turn.active_major_nation())
        .expect("player nation");
    let mut city = cities.get_mut(entity).expect("player city");
    let _ = city.set_quantity(command.order, command.quantity);
}

fn expand_facility(
    command: On<ExpandFacility>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut cities: Query<CityEconomy>,
) {
    let entity = nations
        .nation(turn.active_major_nation())
        .expect("player nation");
    let mut city = cities.get_mut(entity).expect("player city");
    let _ = set_facility_expansion(command.facility, command.expand, &mut city);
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
    mut powers: Query<(
        &DiplomacyEligible,
        &OutputCounts,
        &Stockpile,
        &mut NationCapacities,
        &mut TradeLedger,
        &mut AidAllocation,
    )>,
) {
    let player = nations
        .nation(turn.active_nation)
        .expect("player is present");
    let (eligible, counts, stock, mut freight, mut ledger, mut aid) =
        powers.get_mut(player).unwrap();
    assert!(eligible.0, "only a player recalls orders on the board");
    set_merchant_capacity(&mut freight, counts);
    recall_trade_bids(&mut ledger, &mut aid, stock);
    if freight.trade_offer == 0 {
        for commodity in all_trade_commodities() {
            let potential = &mut ledger.item_potentials[commodity.resource()];
            *potential = (*potential).min(0);
        }
    }
}

fn close_trade_board(
    _: On<CloseTradeBoard>,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    mut ledgers: Query<&mut TradeLedger>,
) {
    nations
        .write(turn.active_nation, &mut ledgers)
        .remember_trade_bids();
}

/// Resolve a queued edit against the current row. A quantity change cannot
/// open a new sale or replace a more recent bid.
fn edit_order(
    command: On<EditTradeOrder>,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    mut powers: Query<(
        &DiplomacyEligible,
        &NationCapacities,
        &Stockpile,
        &mut TradeLedger,
    )>,
) {
    use PlayerTradeOrder::{Buy, Sell};
    use TradeOrderEdit::*;
    let commodity = command.commodity;
    if !trade_commodity_unlocked(commodity, &technology) {
        return;
    }
    let player = nations
        .nation(turn.active_nation)
        .expect("player is present");
    let (eligible, freight, stock, mut ledger) = powers.get_mut(player).unwrap();
    assert!(eligible.0, "only a player edits trade orders");
    let resource = commodity.resource();
    let maximum = stock[resource].min(freight.trade_offer);
    let next = match (command.edit, player_trade_order(commodity, &ledger)) {
        (ToggleBid, Buy) | (ToggleOffer, Sell(_)) | (SetOfferQuantity(0), Sell(_)) => 0,
        (ToggleBid, _) if can_add_trade_bid(freight, &ledger) => -1,
        (ToggleOffer, _) if maximum > 0 => maximum,
        (SetOfferQuantity(n), Sell(_)) if n > 0 && maximum > 0 => n.min(maximum),
        // Recalled sales can exceed today's capacity. Step down one at a time.
        (StepOffer(-1), Sell(n)) if n > 1 => n - 1,
        (StepOffer(1), Sell(n)) if n < maximum => n + 1,
        (StepOffer(delta), Sell(_)) if !matches!(delta, -1 | 1) => {
            panic!("trade offer step must be -1 or 1")
        }
        _ => return,
    };
    if ledger.item_potentials[resource] != next {
        ledger.item_potentials[resource] = next;
    }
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
    mut powers: Query<(CityDemand, &mut NationCapacities, &mut TransportNeeds)>,
    mut commands: Commands,
) {
    let active = nations
        .nation(turn.active_major_nation())
        .expect("player is present");
    let (city, capacities, needs) = powers
        .get_mut(active)
        .expect("player has a transport ledger");
    if step_transport_allocation(
        command.allocation,
        command.direction,
        &market,
        &city,
        capacities,
        needs,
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
