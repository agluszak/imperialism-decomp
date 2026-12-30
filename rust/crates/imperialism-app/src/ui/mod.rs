mod battle_reports;
mod city;
mod city_site;
mod council;
mod council_map;
mod credits;
mod cursor;
mod deal_book;
mod diplomacy;
mod diplomacy_map;
mod endgame;
mod game_shell;
mod game_status;
pub(crate) mod generated;
mod high_scores;
mod hover_help;
mod land_battle;
mod linger;
pub(crate) mod load_save;
mod main_menu;
mod map_help;
mod naval_battle;
mod newspaper;
mod offer_sheet;
mod preferences;
mod query_floater;
mod random_setup;
mod random_setup_map;
mod retail;
mod satellite_preview;
mod scenario_setup;
mod session;
mod strategic_map;
mod tactical_viewport;
mod technology;
mod technology_store;
#[cfg(test)]
pub(crate) mod test_support;
mod town_naming;
mod trade;
mod transport;
mod turn_messages;
mod turn_rewards;
mod viewport;
mod widgets;
pub(crate) mod window;

pub(crate) use battle_reports::BattleReportPlugin;
use bevy::prelude::{App, Commands, Entity, Plugin, Visibility};
pub(crate) use city::CityPlugin;
pub(crate) use city_site::CitySitePlugin;
pub(crate) use credits::CreditsPlugin;
pub(crate) use cursor::CursorPlugin;
pub(crate) use deal_book::DealBookPlugin;
pub(crate) use diplomacy::DiplomacyPlugin;
pub(crate) use endgame::EndgamePlugin;
pub(crate) use game_shell::GameShellPlugin;
pub(crate) use land_battle::LandBattlePlugin;
pub(crate) use load_save::{LoadSavePlugin, SaveDirectory};
pub(crate) use main_menu::MainMenuPlugin;
pub(crate) use naval_battle::NavalBattlePlugin;
pub(crate) use newspaper::NewspaperPlugin;
pub(crate) use offer_sheet::OfferSheetPlugin;
pub(crate) use preferences::{GamePreferences, PreferencesPlugin};
pub(crate) use query_floater::QueryFloaterPlugin;
pub(crate) use random_setup::RandomSetupPlugin;
pub(crate) use random_setup_map::MapPreviewPlugin;
use retail::RetailUiAssets;
pub(crate) use scenario_setup::ScenarioSetupPlugin;
#[cfg(test)]
pub(crate) use session::insert_game_session_world;
pub(crate) use session::{
    BattleReportPresentation, CityWindows, GameCatalog, GameSession, remove_game_session,
    restore_game,
};
pub(crate) use strategic_map::StrategicMapPlugin;
pub(crate) use strategic_map::StrategicMapSession;
pub(crate) use technology::TechnologyAdvancePlugin;
pub(crate) use technology_store::TechnologyStorePlugin;
pub(crate) use town_naming::TownNamingPlugin;
pub(crate) use trade::TradePlugin;
pub(crate) use transport::TransportPlugin;
pub(crate) use turn_messages::TurnMessagesPlugin;
pub(crate) use viewport::RetailViewportPlugin;
pub(crate) use window::UiWindowPlugin;

pub(crate) struct RetailUiPlugin;

impl Plugin for RetailUiPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<retail::RetailPictureHandles>()
            .add_systems(bevy::prelude::Update, retail::align_baselines);
        linger::register(app);
        widgets::register(app);
        hover_help::register_hover_help(app);
    }
}

/// Locally shown controls must still respect a hidden parent.
pub(in crate::ui) fn set_child_visible(commands: &mut Commands, entity: Entity, visible: bool) {
    commands.entity(entity).insert(if visible {
        Visibility::Inherited
    } else {
        Visibility::Hidden
    });
}

/// TEventHandler::HandleIdle measures time in 16 ms ticks.
const ANIMATOR_TICK: std::time::Duration =
    std::time::Duration::from_millis(16 * imperialism_formats::ANIMATOR_IDLE_FREQUENCY as u64);

pub(in crate::ui) fn format_currency(value: i32) -> String {
    let negative = value < 0;
    let digits = i64::from(value).abs().to_string();
    let mut grouped = String::with_capacity(digits.len() + digits.len() / 3);
    for (index, digit) in digits.chars().enumerate() {
        if index != 0 && (digits.len() - index).is_multiple_of(3) {
            grouped.push(',');
        }
        grouped.push(digit);
    }
    if negative {
        format!("-${grouped}")
    } else {
        format!("${grouped}")
    }
}
