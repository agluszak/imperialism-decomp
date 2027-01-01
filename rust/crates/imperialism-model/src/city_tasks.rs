use crate::*;

impl ItemInputs {
    pub fn sheet(self, quantity: i16) -> Vec<(ResourceKind, i16)> {
        match self {
            Self::Double(resource) => vec![(resource, quantity * 2)],
            Self::Both(primary, secondary) | Self::Either(primary, secondary) => {
                vec![(primary, quantity), (secondary, quantity)]
            }
        }
    }
}
