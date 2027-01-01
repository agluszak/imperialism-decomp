use crate::*;

/// Localized retail strings consumed while an accepted random map becomes a game.
///
/// Nation names are the localized `0x2715` table in slot order. Province entries start
/// with the first name assigned by `GenerateProvinceNames`; each nation's separate
/// capital-city name is not part of this operation. Zone templates and fallback names
/// retain their direct C++ table order.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RandomGameNames {
    /// PREPLUT %R selects the nation grammar for setup names and unnamed seas.
    pub name_nation: NationId,
    pub localized_nation_names: NationTable<String>,
    pub province_names_by_nation: NationTable<Vec<String>>,
    pub zone_headline_templates: Vec<String>,
    pub fallback_ocean_names: Vec<String>,
}
