use crate::*;

pub fn at_war(source: NationId, target: NationId, diplomacy: &DiplomacyState) -> bool {
    diplomacy.relationships[source][target] == DiplomaticRelationship::War
}
