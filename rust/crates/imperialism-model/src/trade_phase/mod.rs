pub(crate) mod advice;
pub(crate) mod bids;
use crate::*;
use serde::{Deserialize, Serialize};

pub const DEAL_CATEGORY_ORDER: [TradeCommodity; TradeCommodity::LENGTH] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
    TradeCommodity::Arms,
    TradeCommodity::Food,
    TradeCommodity::Fabric,
    TradeCommodity::Lumber,
    TradeCommodity::Paper,
    TradeCommodity::Steel,
    TradeCommodity::Fuel,
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];

pub const RAW_COMMODITIES: [TradeCommodity; 7] = [
    TradeCommodity::Cotton,
    TradeCommodity::Wool,
    TradeCommodity::Timber,
    TradeCommodity::Coal,
    TradeCommodity::Iron,
    TradeCommodity::Horses,
    TradeCommodity::Oil,
];

pub const MANUFACTURED_COMMODITIES: [TradeCommodity; 4] = [
    TradeCommodity::Clothing,
    TradeCommodity::Furniture,
    TradeCommodity::Hardware,
    TradeCommodity::Arms,
];

/// One Offer Sheet interruption from `TGreatPower::ReplyToTradeOffer`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PendingTradeOffer {
    pub buyer: NationId,
    pub seller: NationId,
    pub amount: i16,
    pub price: i16,
    pub commodity: TradeCommodity,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RankedDeal {
    pub buyer: NationId,
    pub seller: NationId,
    pub offer_amount: i16,
    pub standing: i16,
    pub price: i32,
}

impl RankedDeal {
    fn rank(self, commodity: TradeCommodity) -> (i32, i32) {
        let standing = i32::from(self.standing);
        let score = if MANUFACTURED_COMMODITIES.contains(&commodity) {
            (0xff - standing) * self.price
        } else {
            -self.price * standing
        };
        let tie = (i32::from(self.offer_amount) * i32::from(self.buyer.get())
            + self.price
            + i32::from(self.seller.get()) * standing
            + i32::from(commodity as u8))
            % 7;
        (score, tie)
    }
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
pub struct TradePhase {
    /// Yield from each foreign company's improvements, retained until settlement.
    pub company_yield: MinorNationTable<ResourceTable<MajorNationTable<i16>>>,
    pub deals: TradeCommodityTable<Vec<RankedDeal>>,
    pub arms_basic_split: i16,
    pub arms_advanced_split: i16,
    pub category_index: usize,
    pub entry_index: usize,
}

impl TradePhase {
    pub fn insert_deal(&mut self, commodity: TradeCommodity, deal: RankedDeal) {
        let deals = &mut self.deals[commodity];
        let rank = deal.rank(commodity);
        // Retail inserts a new deal before any existing deal with equal rank.
        let index = deals.partition_point(|other| other.rank(commodity) < rank);
        deals.insert(index, deal);
    }

    pub fn skip_empty_categories(&mut self) {
        while let Some(&category) = DEAL_CATEGORY_ORDER.get(self.category_index) {
            if self.entry_index < self.deals[category].len() {
                break;
            }
            self.category_index += 1;
            self.entry_index = 0;
        }
    }

    // An offer suspends execution with the cursor already past the displayed deal.
    pub fn next_deal(&mut self) -> Option<(TradeCommodity, RankedDeal)> {
        let &category = DEAL_CATEGORY_ORDER.get(self.category_index)?;
        let deal = self.deals[category][self.entry_index];
        self.entry_index += 1;
        self.skip_empty_categories();
        Some((category, deal))
    }
}

/// A trade continuation exists only while a buyer has an offer to answer.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct TradeSession {
    pub phase: Box<TradePhase>,
    pub pending: PendingTradeOffer,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deal_order_breaks_exact_ties_newest_first_and_skips_empty_categories() {
        let mut phase = TradePhase::default();
        let deal = RankedDeal {
            buyer: NationId::new(0),
            seller: NationId::new(1),
            offer_amount: 1,
            standing: 100,
            price: 30,
        };
        // Same standing, price and tie-breaker, even though the seller changed.
        let tied = RankedDeal {
            seller: NationId::new(8),
            ..deal
        };
        let cheaper = RankedDeal { price: 20, ..deal };
        for commodity in [TradeCommodity::Furniture, TradeCommodity::Cotton] {
            for entry in [deal, tied, cheaper] {
                phase.insert_deal(commodity, entry);
            }
        }
        phase.skip_empty_categories();
        let ordered = std::iter::from_fn(|| phase.next_deal()).collect::<Vec<_>>();
        assert_eq!(
            ordered,
            [
                (TradeCommodity::Furniture, cheaper),
                (TradeCommodity::Furniture, tied),
                (TradeCommodity::Furniture, deal),
                (TradeCommodity::Cotton, tied),
                (TradeCommodity::Cotton, deal),
                (TradeCommodity::Cotton, cheaper),
            ]
        );
    }
}
