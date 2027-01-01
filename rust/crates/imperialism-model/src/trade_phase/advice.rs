use super::*;

impl TradeCommodity {
    pub fn supply(self, table: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        match self {
            TradeCommodity::Cotton | TradeCommodity::Wool => {
                TransportAllocation::CottonAndWool.total(table)
            }
            commodity => table[commodity.resource()],
        }
    }
}
