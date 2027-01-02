use crate::*;

/// One row in retail's transport-allocation ledger.
///
/// Cotton and wool share a row, as do fish and livestock. The remaining
/// visible rows each address one resource directly.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TransportAllocation {
    CottonAndWool,
    Timber,
    Coal,
    Iron,
    Horses,
    Oil,
    Fabric,
    Lumber,
    Steel,
    Fuel,
    Clothing,
    Furniture,
    Hardware,
    Grain,
    Fruit,
    FishAndLivestock,
    Gems,
    Gold,
}

impl TransportAllocation {
    pub const fn resources(self) -> (ResourceKind, Option<ResourceKind>) {
        match self {
            Self::CottonAndWool => (ResourceKind::Cotton, Some(ResourceKind::Wool)),
            Self::Timber => (ResourceKind::Timber, None),
            Self::Coal => (ResourceKind::Coal, None),
            Self::Iron => (ResourceKind::Iron, None),
            Self::Horses => (ResourceKind::Horses, None),
            Self::Oil => (ResourceKind::Oil, None),
            Self::Fabric => (ResourceKind::Fabric, None),
            Self::Lumber => (ResourceKind::Lumber, None),
            Self::Steel => (ResourceKind::Steel, None),
            Self::Fuel => (ResourceKind::Fuel, None),
            Self::Clothing => (ResourceKind::Clothing, None),
            Self::Furniture => (ResourceKind::Furniture, None),
            Self::Hardware => (ResourceKind::Hardware, None),
            Self::Grain => (ResourceKind::Grain, None),
            Self::Fruit => (ResourceKind::Fruit, None),
            Self::FishAndLivestock => (ResourceKind::Fish, Some(ResourceKind::Livestock)),
            Self::Gems => (ResourceKind::Gems, None),
            Self::Gold => (ResourceKind::Gold, None),
        }
    }
}

impl TransportAllocation {
    pub fn total(self, amounts: &impl std::ops::Index<ResourceKind, Output = i16>) -> i16 {
        let (primary, secondary) = self.resources();
        amounts[primary].wrapping_add(secondary.map_or(0, |resource| amounts[resource]))
    }
}
