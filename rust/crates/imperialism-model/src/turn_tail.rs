use crate::*;
use serde::{Deserialize, Serialize};

/// One retail turn-alert modal, in the order posted by
/// `ShowTurnAlertsForActiveNation`.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TurnAlert {
    LandCapitolThreatened,
    NavalCapitolThreatened,
    Treasury { prompt_code: i16 },
    CommodityShortage,
    TransportShortage,
    Starvation,
}

/// Interior minister messages from `CheckBankruptcy` and `SellStockToCoverDebt`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DebtNotice {
    OverLimit,
    LiquidationWarning,
    ForcedSale,
    Sale {
        proceeds: i32,
        sold: Vec<(ResourceKind, i16)>,
    },
    Bankruptcy,
}
