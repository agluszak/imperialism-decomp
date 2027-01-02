use crate::*;

impl ItemInputs {
    pub fn sheet(self, quantity: i16) -> [Option<(ResourceKind, i16)>; 2] {
        match self {
            Self::Double(resource) => [Some((resource, quantity * 2)), None],
            Self::Both(primary, secondary) | Self::Either(primary, secondary) => {
                [Some((primary, quantity)), Some((secondary, quantity))]
            }
        }
    }
}
