use crate::*;
use bevy_ecs::prelude::{Bundle, Component};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinorTradeThresholds {
    pub primary_manufactured_price: i16,
    pub secondary_manufactured_price: i16,
    pub general_offer_price: i16,
    pub random_offer_price: i16,
    pub coal_offer_price: i16,
    pub iron_offer_price: i16,
    pub oil_offer_price: i16,
}

/// What a minor nation sells and wants to buy.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinorTradeState {
    pub current_supply: ResourceTable<i16>,
    pub offers: ResourceTable<i16>,
    pub grant_deltas: ResourceTable<i16>,
    pub thresholds: MinorTradeThresholds,
    pub primary_manufactured_request: Option<TradeCommodity>,
    pub secondary_manufactured_request: Option<TradeCommodity>,
    pub primary_request_fulfilled: i16,
    pub secondary_request_fulfilled: i16,
    pub independent_resource_counts: ResourceTable<i16>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ForeignTradeBid {
    pub commodity: TradeCommodity,
    pub amount: i16,
}

/// What a foreign minister trades for.
#[derive(Clone, Component, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ForeignTradeState {
    pub interior_bid: Option<ForeignTradeBid>,
    pub phase_counter: i16,
    pub refresh_interval: i16,
    pub requested_ship: ShipType,
    pub purchase_priority: TradeCommodityTable<i16>,
    pub preferred_resources: [Option<TradeCommodity>; 4],
    pub capability_flag_14: i16,
    pub capability_flag_16: i16,
    pub trade_partner_enabled: TradePartnerCommodityTable<bool>,
}

impl ForeignTradeState {
    pub fn for_random_start(personality: ForeignMinisterPersonality) -> Self {
        let refresh_interval = match personality {
            ForeignMinisterPersonality::Arms
            | ForeignMinisterPersonality::Bill
            | ForeignMinisterPersonality::Ted => 4,
            _ => 5,
        };
        let requested_ship = match personality {
            ForeignMinisterPersonality::Arms | ForeignMinisterPersonality::Bill => ShipType::Trader,
            _ => ShipType::Indiaman,
        };
        Self {
            refresh_interval,
            requested_ship,
            trade_partner_enabled: TradePartnerCommodityTable::from_array([true; 7]),
            ..Self::inactive()
        }
    }

    /// No foreign minister runs trade bids for a protectorate.
    pub fn inactive() -> Self {
        Self {
            interior_bid: None,
            phase_counter: 0,
            refresh_interval: 0,
            requested_ship: ShipType::Trader,
            purchase_priority: TradeCommodityTable::default(),
            preferred_resources: [None; 4],
            capability_flag_14: 0,
            capability_flag_16: 0,
            trade_partner_enabled: TradePartnerCommodityTable::default(),
        }
    }
}

/// Whether the human plays a great power. Retail
/// `TGreatPower::diplomacyEligibilityA0`, which is independent of the subclass.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DiplomacyEligible(pub bool);

/// Who advises a great power on foreign affairs and defense.
#[derive(Clone, Component, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Ministers {
    pub foreign_minister_personality: ForeignMinisterPersonality,
    pub foreign_minister_skill_index: i16,
    pub defense_minister_skill_index: i16,
}

/// What a great power wants to transport and what it has booked.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransportNeeds {
    pub need_current_by_type: ResourceTable<i16>,
    pub need_target_by_type: ResourceTable<i16>,
    pub relation_delta_current: ResourceTable<i16>,
}

/// A great power's offers and bids, and the goods they brought.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct TradeLedger {
    /// What the nation offers, or bids for when negative.
    pub item_potentials: ResourceTable<i16>,
    pub purchased_items_by_resource: ResourceTable<i16>,
    pub transported_items_by_resource: ResourceTable<i16>,
    pub remembered_trade_offers_by_resource: ResourceTable<i16>,
    pub unfilled_trade_turns_by_resource: ResourceTable<i16>,
    pub unfilled_trade_offer_count: i16,
    pub special_resource_trade_balance: i32,
}

/// The deals of the last trading session.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DealBook(pub TradeCommodityTable<Vec<TradeDealBookEntry>>);

/// What a great power paid minor nations above the market price.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AidAllocation {
    pub aid_allocation_by_minor_nation: MinorNationTable<ResourceTable<i32>>,
    pub aid_allocation_total: i32,
}

#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct DevelopmentGrants(pub NationTable<i16>);

/// The diplomatic orders a great power gives for the next turn.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ForeignPolicies {
    pub diplomacy_policy_by_nation: NationTable<Option<DiplomacyPolicy>>,
    pub diplomacy_grants_by_nation: NationTable<Option<DiplomacyGrant>>,
    pub grant_total_cost: i32,
}

/// The nations whose colonies a great power boycotts.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct ColonyBoycotts(pub NationTable<u8>);

/// The nations a great power would fight.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct Rivals(pub NationTable<u8>);

/// How far a great power can overdraw its treasury, and its debts.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Credit {
    pub diplomacy_budget_base: i32,
    pub escalation_counter: i16,
    pub pressure_counter: i16,
    pub pending_commitment_cost: i32,
}

/// The cash that trade moved this turn.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct BudgetPool {
    pub budget_pool_base: i32,
    pub budget_pool_delta: i32,
}

#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MilitaryBudget {
    pub army_movement_budget: i32,
    pub military_expenses: i32,
}

/// The rewards and events that wait for a great power.
#[derive(Clone, Component, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct PendingActions(pub PendingActionTable<PendingActionState>);

/// The ship that the computer plans to build next.
#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(transparent)]
pub struct PendingShip(pub Option<ShipType>);

#[derive(Clone, Component, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct CampaignProgress {
    pub scenario_initialized: bool,
    pub turn_finished: bool,
}

/// The components that only great powers have.
#[derive(Bundle, Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct GreatPowerState {
    pub diplomacy_eligible: DiplomacyEligible,
    #[serde(flatten)]
    pub ministers: Ministers,
    pub foreign_trade: ForeignTradeState,
    pub capacities: NationCapacities,
    #[serde(flatten)]
    pub needs: TransportNeeds,
    #[serde(flatten)]
    pub ledger: TradeLedger,
    pub deal_book: DealBook,
    #[serde(flatten)]
    pub aid: AidAllocation,
    pub development_grant_by_nation: DevelopmentGrants,
    #[serde(flatten)]
    pub foreign_policies: ForeignPolicies,
    pub colony_boycott_flags: ColonyBoycotts,
    pub candidate_nation_flags: Rivals,
    #[serde(flatten)]
    pub credit: Credit,
    #[serde(flatten)]
    pub budget: BudgetPool,
    #[serde(flatten)]
    pub military_budget: MilitaryBudget,
    pub interior_civilian: InteriorCivilianState,
    pub pending_actions: PendingActions,
    pub pending_ship: PendingShip,
    #[serde(flatten)]
    pub progress: CampaignProgress,
}

impl GreatPowerState {
    /// The post-`IGreatPower`/`IAutoGreatPower` construction state a major nation
    /// carries at the random-game start boundary. Only the human is diplomacy
    /// eligible before capital selection.
    pub fn for_random_start(
        human: bool,
        difficulty: Difficulty,
        foreign_minister_personality: ForeignMinisterPersonality,
    ) -> Self {
        let (diplomacy_budget_base, escalation_counter) = match difficulty {
            Difficulty::Introductory => (100_000, 8),
            Difficulty::Easy => (50_000, 10),
            Difficulty::Normal => (20_000, 12),
            Difficulty::Hard => (10_000, 15),
            Difficulty::NighOnImpossible => (1_000, 19),
        };
        Self {
            diplomacy_eligible: DiplomacyEligible(human),
            ministers: Ministers {
                foreign_minister_personality,
                foreign_minister_skill_index: foreign_minister_personality.initial_skill_index(),
                defense_minister_skill_index: 0,
            },
            foreign_trade: ForeignTradeState::for_random_start(foreign_minister_personality),
            capacities: NationCapacities::from_array([0, 0, 0x0f, 0]),
            needs: TransportNeeds::default(),
            ledger: TradeLedger::default(),
            deal_book: DealBook::default(),
            aid: AidAllocation::default(),
            development_grant_by_nation: DevelopmentGrants::default(),
            foreign_policies: ForeignPolicies::default(),
            colony_boycott_flags: ColonyBoycotts::default(),
            candidate_nation_flags: Rivals::default(),
            credit: Credit {
                diplomacy_budget_base,
                escalation_counter,
                ..Credit::default()
            },
            budget: BudgetPool::default(),
            military_budget: MilitaryBudget {
                army_movement_budget: 0x0f,
                military_expenses: 0,
            },
            interior_civilian: InteriorCivilianState::for_random_start(human),
            pending_actions: PendingActions::default(),
            pending_ship: PendingShip::default(),
            progress: CampaignProgress {
                scenario_initialized: false,
                turn_finished: true,
            },
        }
    }
}

const TRANSPORT_NEED_PRIORITY: [ResourceKind; 10] = [
    ResourceKind::Grain,
    ResourceKind::Fruit,
    ResourceKind::Livestock,
    ResourceKind::Fish,
    ResourceKind::Timber,
    ResourceKind::Coal,
    ResourceKind::Iron,
    ResourceKind::Cotton,
    ResourceKind::Wool,
    ResourceKind::Horses,
];

impl Credit {
    /// Mirrors the inline `TGreatPower::ComputeAvailableDiplomacyBudget` clamp.
    pub fn available_diplomacy_budget(&self, treasury: i32) -> i32 {
        (treasury + self.diplomacy_budget_base / 100).max(0)
    }
}

impl ForeignPolicies {
    /// Release a pending reservation and return the amount. A voluntary
    /// replacement refunds it, while elimination leaves the treasury alone.
    pub fn cancel_pending_grant(&mut self, target: NationId) -> i32 {
        let amount = self.diplomacy_grants_by_nation[target]
            .take()
            .map_or(0, |grant| grant.amount);
        self.grant_total_cost -= amount;
        amount
    }
}

impl TransportNeeds {
    pub fn update_need_target(
        &mut self,
        resource: ResourceKind,
        value: i16,
        capacities: &mut NationCapacities,
    ) {
        let target = &mut self.need_target_by_type[resource];
        capacities.reserved_transport += value - *target;
        *target = value;
    }

    pub fn allocate_transport_needs(&mut self, capacities: &mut NationCapacities) {
        for resource in TRANSPORT_NEED_PRIORITY {
            let headroom = capacities.transport - capacities.reserved_transport;
            if headroom == 0 {
                break;
            }
            self.update_need_target(
                resource,
                self.need_current_by_type[resource].min(headroom),
                capacities,
            );
        }
    }
}

impl NationCapacities {
    pub fn deliver_item(&mut self, amount: i16) {
        self.available_merchant -= amount;
    }
}

impl TradeLedger {
    pub fn amount_unsold(&self, resource: ResourceKind) -> i16 {
        self.item_potentials[resource] + self.purchased_items_by_resource[resource]
    }

    pub fn advanced_manufactured_offers_exhausted(&self) -> bool {
        for resource in [
            ResourceKind::Clothing,
            ResourceKind::Furniture,
            ResourceKind::Hardware,
            ResourceKind::Arms,
        ] {
            let potential = self.item_potentials[resource];
            if potential > 0
                && i32::from(self.purchased_items_by_resource[resource]) + i32::from(potential) > 0
            {
                return false;
            }
        }
        true
    }

    pub fn set_item_potential(
        &mut self,
        resource: ResourceKind,
        value: i16,
        capacities: &NationCapacities,
    ) {
        self.item_potentials[resource] = value.min(capacities.trade_offer);
    }

    pub fn remember_trade_bids(&mut self) {
        self.remembered_trade_offers_by_resource
            .clone_from(&self.item_potentials);
    }

    pub fn clear_trade_offer(&mut self, resource: ResourceKind) {
        self.item_potentials[resource] = 0;
    }

    pub fn is_still_buying(&self, resource: ResourceKind, capacities: &NationCapacities) -> bool {
        capacities.available_merchant > 0 && self.item_potentials[resource] < 0
    }

    pub fn settle_transported_items(&mut self, stockpile: &mut Stockpile) {
        for resource in all_resources() {
            let amount = self.transported_items_by_resource[resource];
            stockpile.wrapping_add_and_verify(resource, amount);
            self.transported_items_by_resource[resource] = 0;
        }
    }

    pub fn settle_purchased_items(&mut self, stockpile: &mut Stockpile) {
        for resource in all_resources() {
            let purchased = self.purchased_items_by_resource[resource];
            stockpile.wrapping_add_and_verify(resource, purchased);
            if self.remembered_trade_offers_by_resource[resource] == -1 && purchased == 0 {
                self.unfilled_trade_turns_by_resource[resource] += 1;
            } else {
                self.unfilled_trade_turns_by_resource[resource] = 0;
            }
            self.purchased_items_by_resource[resource] = 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Trader {
        capacities: NationCapacities,
        needs: TransportNeeds,
        ledger: TradeLedger,
        credit: Credit,
    }

    fn trading_nation() -> Trader {
        Trader {
            capacities: NationCapacities::from_array([0, 0, 15, 11]),
            ..Trader::default()
        }
    }

    #[test]
    fn clamps_the_available_diplomacy_budget() {
        let mut state = trading_nation();
        state.credit.diplomacy_budget_base = 250;
        assert_eq!(state.credit.available_diplomacy_budget(10), 12);
        assert_eq!(state.credit.available_diplomacy_budget(-2), 0);
        assert_eq!(state.credit.available_diplomacy_budget(-20), 0);
    }

    #[test]
    fn updates_current_target_and_reserved_capacity() {
        let mut state = trading_nation();
        let resource = ResourceKind::Steel;
        state.needs.need_current_by_type[resource] = 10;
        state
            .needs
            .update_need_target(resource, 7, &mut state.capacities);
        assert_eq!(state.needs.need_target_by_type[resource], 7);
        assert_eq!(state.capacities.reserved_transport, 18);
        state
            .needs
            .update_need_target(resource, 3, &mut state.capacities);
        assert_eq!(state.capacities.reserved_transport, 14);
    }

    #[test]
    fn trade_offer_leaves_preserve_capacity() {
        let mut state = trading_nation();
        state.capacities.available_merchant = 5;
        state.capacities.trade_offer = 3;
        state.capacities.deliver_item(2);
        assert_eq!(state.capacities.available_merchant, 3);

        let resource = ResourceKind::Coal;
        state
            .ledger
            .set_item_potential(resource, 7, &state.capacities);
        assert_eq!(state.ledger.item_potentials[resource], 3);
        state
            .ledger
            .set_item_potential(resource, -1, &state.capacities);
        assert!(state.ledger.is_still_buying(resource, &state.capacities));
        state.ledger.purchased_items_by_resource[resource] = 4;
        assert_eq!(state.ledger.amount_unsold(resource), 3);
        state.ledger.clear_trade_offer(resource);
        assert!(!state.ledger.is_still_buying(resource, &state.capacities));
    }

    #[test]
    fn advanced_manufactured_exhaustion_uses_only_resources_thirteen_through_sixteen() {
        let mut state = trading_nation();
        state.ledger.item_potentials[ResourceKind::Steel] = 10;
        state.ledger.item_potentials[ResourceKind::Clothing] = 2;
        state.ledger.purchased_items_by_resource[ResourceKind::Clothing] = -2;
        assert!(state.ledger.advanced_manufactured_offers_exhausted());

        state.ledger.purchased_items_by_resource[ResourceKind::Clothing] = -1;
        assert!(!state.ledger.advanced_manufactured_offers_exhausted());
    }

    #[test]
    fn purchased_settlement_tracks_only_unfilled_requested_offers() {
        let mut state = trading_nation();
        let mut owner_city = CityState::inactive();
        let cotton = ResourceKind::Cotton;
        let wool = ResourceKind::Wool;
        let timber = ResourceKind::Timber;
        state.ledger.remembered_trade_offers_by_resource[cotton] = -1;
        state.ledger.unfilled_trade_turns_by_resource[cotton] = 3;
        state.ledger.remembered_trade_offers_by_resource[wool] = -1;
        state.ledger.purchased_items_by_resource[wool] = 2;
        state.ledger.unfilled_trade_turns_by_resource[wool] = 9;
        state.ledger.unfilled_trade_turns_by_resource[timber] = 9;

        state
            .ledger
            .settle_purchased_items(&mut owner_city.stockpile);
        assert_eq!(state.ledger.unfilled_trade_turns_by_resource[cotton], 4);
        assert_eq!(state.ledger.unfilled_trade_turns_by_resource[wool], 0);
        assert_eq!(state.ledger.unfilled_trade_turns_by_resource[timber], 0);
        assert_eq!(owner_city.stockpile[wool], 2);
        assert!(
            state
                .ledger
                .purchased_items_by_resource
                .iter()
                .all(|(_, amount)| *amount == 0)
        );
    }

    #[test]
    fn allocates_transport_needs_in_retail_priority_order() {
        let mut state = trading_nation();
        state.capacities.transport = 8;
        state.capacities.reserved_transport = 2;
        state.needs.need_current_by_type[ResourceKind::Grain] = 4;
        state.needs.need_current_by_type[ResourceKind::Fruit] = 3;
        state.needs.need_current_by_type[ResourceKind::Livestock] = 6;

        state.needs.allocate_transport_needs(&mut state.capacities);

        assert_eq!(state.needs.need_target_by_type[ResourceKind::Grain], 4);
        assert_eq!(state.needs.need_target_by_type[ResourceKind::Fruit], 2);
        assert_eq!(state.needs.need_target_by_type[ResourceKind::Livestock], 0);
        assert_eq!(state.capacities.reserved_transport, 8);
    }
}
