use super::*;
use crate::*;

impl MinorTradeState {
    pub fn offer_resources(
        &mut self,
        market: &TradeMarket,
        random_offer: TradeCommodity,
        companies: &ResourceTable<MajorNationTable<i16>>,
    ) {
        for commodity in RAW_COMMODITIES.into_iter().chain([TradeCommodity::Food]) {
            let resource = commodity.resource();
            let price = market.rows[commodity].price;
            if price > i32::from(self.thresholds.general_offer_price)
                || (commodity == random_offer
                    && price > i32::from(self.thresholds.random_offer_price))
            {
                self.offers[resource] = self.current_supply[resource];
            }
        }

        // A below-threshold mineral is offered only from foreign holdings,
        // even if the general price rule already offered the entire supply.
        for (commodity, threshold) in [
            (TradeCommodity::Coal, self.thresholds.coal_offer_price),
            (TradeCommodity::Iron, self.thresholds.iron_offer_price),
            (TradeCommodity::Oil, self.thresholds.oil_offer_price),
        ] {
            let resource = commodity.resource();
            if market.rows[commodity].price > i32::from(threshold) {
                self.offers[resource] = self.current_supply[resource];
            } else {
                let foreign = companies[resource].iter().sum();
                if foreign != 0 {
                    self.offers[resource] = foreign;
                }
            }
        }
        for resource in [
            ResourceKind::Cotton,
            ResourceKind::Wool,
            ResourceKind::Timber,
        ] {
            if self.offers[resource] == 0 {
                self.offers[resource] = companies[resource].iter().sum();
            }
        }
    }
}
