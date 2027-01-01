//! Present minister messages in order, one dialog at a time. Each queue is
//! owned by the screen where it is displayed, including notices carried from
//! the newspaper to the map after the simulation clears its turn events.

use super::linger::{Minister, MinisterHeading, bind_linger_dialog, open_linger_dialog};
use super::preferences::GamePreferences;
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailUiAssets, SceneParts};
use super::session::{Briefings, TurnResponse};
use super::strategic_map::StrategicView;
use super::window::{DialogChoice, no_modal};
use crate::media::RetailAudioAssets;
use crate::ui::generated;
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use imperialism_formats::SoundId;
use imperialism_model::{
    CityGap, CivilianCompletion, CountryName, CountryStatus, DebtNotice, Difficulty, LandSale,
    MapMgr, MilitaryUnitKind, NationCapacities, NationEntities, NewsState, Ocean, PendingWorkState,
    ProducedUnit, Production, ProvinceEntities, ProvinceName, TechnologyState, TurnAdvice,
    TurnAlert, TurnContinuation, TurnState, TurnSummary, Workforce,
};
use imperialism_simulation::{
    FightingShips, FightingUnits, TurnAnswer, city_advice, current_debt_notice, newspaper_advice,
    newspaper_messages_due,
};
use std::collections::VecDeque;
use std::fmt::Write;

pub(crate) struct TurnMessagesPlugin;

impl Plugin for TurnMessagesPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<LastCityAdvice>()
            .add_systems(OnEnter(AppState::Newspaper), queue_newspaper)
            .add_systems(OnEnter(AppState::City), queue_city_advice)
            .add_systems(OnEnter(AppState::DebtNotice), show_debt_notice)
            .add_systems(
                Update,
                show_next.run_if(
                    resource_exists::<TurnState>
                        .and_then(no_modal)
                        .and_then(not(no_pending_messages)),
                ),
            );
    }
}

#[derive(Component, Default)]
pub(super) struct PendingTurnMessages {
    // The newspaper owns the awards until it closes. Only the unread range
    // belongs to the presentation, followed by any generated notices.
    rewards: std::ops::Range<usize>,
    notices: VecDeque<Notice>,
}

/// The queue can contain an alert before its modal has been spawned.
pub(super) fn no_pending_messages(
    screen: Option<Res<State<AppState>>>,
    pending: Query<(&DespawnOnExit<AppState>, &PendingTurnMessages)>,
) -> bool {
    screen.is_none_or(|screen| {
        !pending
            .iter()
            .any(|(owner, queue)| queue.is_pending_for(owner, *screen.get()))
    })
}

impl PendingTurnMessages {
    fn is_pending_for(&self, owner: &DespawnOnExit<AppState>, screen: AppState) -> bool {
        owner.0 == screen && !self.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.rewards.is_empty() && self.notices.is_empty()
    }

    fn spawn(self, commands: &mut Commands, owner: AppState) {
        if !self.is_empty() {
            commands.spawn((self, DespawnOnExit(owner)));
        }
    }
}

enum Notice {
    Production(String),
    Debt,
    Alert(TurnAlert),
    Advice(TurnAdvice),
    LandSale(LandSale),
    Civilian(CivilianCompletion),
}

// Land sales can already be waiting when entering the map cycles a unit.
// Append in command order so simultaneous producers share one screen queue.
fn append_map_notices(
    In(notices): In<VecDeque<Notice>>,
    mut queues: Query<(&DespawnOnExit<AppState>, &mut PendingTurnMessages)>,
    mut commands: Commands,
) {
    if let Some((_, mut pending)) = queues
        .iter_mut()
        .find(|(owner, _)| owner.0 == AppState::StrategicMap)
    {
        pending.notices.extend(notices);
    } else {
        PendingTurnMessages {
            notices,
            ..default()
        }
        .spawn(&mut commands, AppState::StrategicMap);
    }
}

pub(super) fn queue_completion(commands: &mut Commands, completion: CivilianCompletion) {
    commands.run_system_cached_with(
        append_map_notices,
        VecDeque::from([Notice::Civilian(completion)]),
    );
}

pub(super) fn queue_alerts(commands: &mut Commands, alerts: Vec<TurnAlert>) {
    commands.run_system_cached_with(
        append_map_notices,
        alerts.into_iter().map(Notice::Alert).collect(),
    );
}

pub(super) fn queue_land_sales(commands: &mut Commands, sales: impl Iterator<Item = LandSale>) {
    commands.run_system_cached_with(append_map_notices, sales.map(Notice::LandSale).collect());
}

/// The last turn with city advice, across every game of the process. Retail
/// keeps it at 0x6a31bc, and only HandlePostDispatchTurnStateEventUpdates
/// touches it. A later game gets no advice until it passes this turn.
#[derive(Resource, Default)]
struct LastCityAdvice(i32);

fn queue_city_advice(
    mut commands: Commands,
    turn: Res<TurnState>,
    technology: Res<TechnologyState>,
    nations: Res<NationEntities>,
    statuses: Query<&CountryStatus>,
    capacities: Query<&NationCapacities>,
    production: Query<&Production>,
    workforces: Query<&Workforce>,
    units: FightingUnits,
    navy: FightingShips,
    preferences: Res<GamePreferences>,
    mut last_shown: ResMut<LastCityAdvice>,
) {
    let tick = turn.economic_turn;
    if preferences.turn_alerts_enabled()
        && last_shown.0 < tick
        && let Some(message) = city_advice(
            &turn,
            &technology,
            &nations,
            &statuses,
            &capacities,
            &production,
            &workforces,
            &units,
            &navy,
        )
    {
        last_shown.0 = tick;
        PendingTurnMessages {
            notices: VecDeque::from([Notice::Advice(message)]),
            ..default()
        }
        .spawn(&mut commands, AppState::City);
    }
}

fn queue_newspaper(
    mut commands: Commands,
    turn: Res<TurnState>,
    nations: Res<NationEntities>,
    capacities: Query<&NationCapacities>,
    news: Res<NewsState>,
    pending_state: Res<PendingWorkState>,
    continuation: Res<TurnContinuation>,
    assets: Res<RetailAssetsResource>,
) {
    if !newspaper_messages_due(&turn, &continuation) {
        return;
    }

    let nation = turn.active_major_nation();
    let mut pending = PendingTurnMessages {
        rewards: 0..news.rewards.len(),
        ..default()
    };
    if let Some(body) = production_report(
        &pending_state.nations[nation].turn_summary,
        turn.economic_turn - 1,
        nations.read(nation, &capacities).trade_offer,
        assets.assets().language(),
        |group, offset| assets.get_string(group, offset),
    ) {
        pending.notices.push_back(Notice::Production(body));
    }
    pending.notices.extend(
        newspaper_advice(&continuation)
            .iter()
            .cloned()
            .map(Notice::Advice),
    );
    pending.spawn(&mut commands, AppState::Newspaper);
}

fn show_next(
    mut commands: Commands,
    mut pending: Query<(&DespawnOnExit<AppState>, &mut PendingTurnMessages)>,
    screen: Res<State<AppState>>,
    turn: Res<TurnState>,
    map_state: Res<MapMgr>,
    news: Res<NewsState>,
    mut map: ResMut<StrategicView>,
    mut briefings: ResMut<Briefings>,
    mut audio: RetailAudioAssets,
) {
    // The screen owns the queue even when drained. A producer in the same
    // update can append another notice before deferred commands are applied.
    let Some((owner, mut pending)) = pending
        .iter_mut()
        .find(|(owner, queue)| queue.is_pending_for(owner, *screen.get()))
    else {
        return;
    };
    if let Some(index) = pending.rewards.next() {
        super::turn_rewards::spawn(&mut commands, news.rewards[index]);
        return;
    }
    let notice = pending
        .notices
        .pop_front()
        .expect("selected a nonempty queue");
    match &notice {
        Notice::Production(_) => audio.play(&mut commands, SoundId::new(0xbcb)),
        Notice::LandSale(sale) => {
            map.center_on(sale.tile, &map_state);
        }
        Notice::Civilian(completion) => {
            if let Some(sound) = super::strategic_map::completion_sound(*completion) {
                audio.play(&mut commands, sound);
            }
            if turn.difficulty != Difficulty::Introductory
                || !briefings.0.record_civilian_completion(*completion)
            {
                return;
            }
        }
        _ => {}
    }
    spawn_notice(&mut commands, notice, owner.0);
}

fn show_debt_notice(mut commands: Commands) {
    spawn_notice(&mut commands, Notice::Debt, AppState::DebtNotice);
}

fn acknowledge_debt_notice(_: On<DialogChoice>, turn: TurnResponse) {
    turn.answer(TurnAnswer::AcknowledgeDebt);
}

fn spawn_notice(commands: &mut Commands, notice: Notice, owner: AppState) {
    // Consume the message after scene spawn. The controls own the rendered text.
    open_linger_dialog(commands, owner, bind_notice, |root| (root, notice));
}

fn bind_notice(
    In((root, notice)): In<(Entity, Notice)>,
    mut commands: Commands,
    turn: Res<TurnState>,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    ocean: Res<Ocean>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
    continuation: Res<TurnContinuation>,
    scenes: SceneParts<generated::Linger2020>,
    mut assets: RetailUiAssets,
) {
    let debt = matches!(notice, Notice::Debt);
    let linger = bind_linger_dialog(&mut commands, root, scenes.of(root));
    let (minister, heading, body) = notice.text(
        &assets,
        &map,
        &provinces,
        &province_names,
        &ocean,
        &nations,
        &names,
        &continuation,
    );
    linger.set_minister_heading(
        &mut commands,
        &mut assets,
        turn.active_nation,
        minister,
        heading,
    );
    linger.set_notice_body(&mut commands, &assets, body);
    if debt {
        commands
            .entity(linger.okay)
            .observe(acknowledge_debt_notice);
    }
}

impl Notice {
    fn text(
        self,
        assets: &RetailUiAssets,
        map: &MapMgr,
        provinces: &ProvinceEntities,
        province_names: &Query<&ProvinceName>,
        ocean: &Ocean,
        nations: &NationEntities,
        names: &Query<&CountryName>,
        continuation: &TurnContinuation,
    ) -> (Minister, MinisterHeading, String) {
        use Minister::*;
        use MinisterHeading::*;
        let name = |nation| {
            nations
                .get(nation, names)
                .map(|name| name.0.as_str())
                .unwrap_or_default()
        };
        let pair = |minister, kind: fn(String) -> MinisterHeading, offset: u16, names: &[&str]| {
            let title = assets.get_string(0x2753, offset);
            let mut body = assets.get_string(0x2753, offset + 1);
            if !names.is_empty() {
                body = assets.fill_brackets(&body, names);
            }
            (minister, kind(title), body)
        };
        match self {
            Self::Civilian(completion) => {
                let title = match completion {
                    CivilianCompletion::MineralsDiscovered => 0x2c,
                    CivilianCompletion::Rail => 0x2e,
                    CivilianCompletion::Development(_) => 0x30,
                    CivilianCompletion::Depot => 0x32,
                    CivilianCompletion::Port => 0x34,
                };
                pair(Interior, Advice, title, &[])
            }
            Self::Production(body) => (Interior, Report(String::new()), body),
            Self::Debt => {
                let notice = current_debt_notice(continuation).expect("pending debt notice");
                (
                    Interior,
                    Report(String::new()),
                    debt_notice_text(notice, assets),
                )
            }
            Self::LandSale(sale) => {
                let seller = map[sale.tile]
                    .owner_nation
                    .and_then(|tag| tag.nation())
                    .map(name)
                    .unwrap_or_default();
                let body = assets
                    .fill_brackets(&assets.get_string(0x274d, 6), &[seller, name(sale.nation)]);
                (Foreign, Report(String::new()), body)
            }
            Self::Alert(alert) => match alert {
                TurnAlert::LandCapitolThreatened => pair(Military, Report, 0x28, &[]),
                TurnAlert::NavalCapitolThreatened => pair(Military, Report, 0x2a, &[]),
                TurnAlert::Treasury { prompt_code } => {
                    pair(Foreign, Advice, (prompt_code - 1) as u16, &[])
                }
                TurnAlert::CommodityShortage => pair(Interior, Advice, 0x46, &[]),
                TurnAlert::TransportShortage => pair(Interior, Advice, 0x22, &[]),
                TurnAlert::Starvation => pair(Interior, Advice, 0x20, &[]),
            },
            Self::Advice(advice) => match advice {
                TurnAdvice::City { gap, leader } => {
                    let (minister, offset) = match gap {
                        CityGap::Transport => (Interior, 0),
                        CityGap::MerchantFleet => (Foreign, 2),
                        CityGap::Labor => (Interior, 4),
                        CityGap::Textiles => (Interior, 6),
                        CityGap::Steel => (Interior, 8),
                        CityGap::Lumber => (Interior, 10),
                        CityGap::MissingRefinery => (Interior, 12),
                        CityGap::OilDrilling => (Interior, 14),
                        CityGap::Refining => (Interior, 16),
                        CityGap::Army => (Military, 18),
                        CityGap::Navy => (Military, 20),
                    };
                    pair(minister, Advice, offset, &[name(leader.nation())])
                }
                TurnAdvice::LostInfluence { minor, favorite } => pair(
                    Foreign,
                    Report,
                    0x1a,
                    &[name(minor.nation()), name(favorite.nation())],
                ),
                TurnAdvice::LostTrade { minor, favorite } => pair(
                    Foreign,
                    Report,
                    0x1e,
                    &[name(favorite.nation()), name(minor.nation())],
                ),
                TurnAdvice::WarDeclared(nation) => pair(Foreign, Report, 0x1c, &[name(nation)]),
                TurnAdvice::UndefendedCoast(zones) => {
                    let mut report = pair(Military, Report, 0x3c, &[]);
                    for zone in zones {
                        let name = &ocean.zones[usize::from(zone.get())].zone().display_name;
                        write!(report.2, "\n     {name}").unwrap();
                    }
                    report
                }
                TurnAdvice::DisconnectedTowns(towns) => {
                    let mut report = pair(Military, Report, 0x42, &[]);
                    for town in towns {
                        write!(
                            report.2,
                            "\n     {}",
                            provinces.read(town, province_names).0
                        )
                        .unwrap();
                    }
                    report
                }
                TurnAdvice::FoodSubstitution => pair(Interior, Advice, 0x16, &[]),
                TurnAdvice::TechnologyReminder => pair(Interior, Advice, 0x18, &[]),
            },
        }
    }
}

fn debt_notice_text(notice: &DebtNotice, assets: &RetailUiAssets) -> String {
    let message = |offset| assets.get_string(0x274b, offset);
    match notice {
        DebtNotice::OverLimit => message(2),
        DebtNotice::LiquidationWarning => message(3),
        DebtNotice::ForcedSale => message(1),
        DebtNotice::Bankruptcy => message(4),
        DebtNotice::Sale { proceeds, sold } => {
            // SellStockToCoverDebt (0x4db21f) appends the list to the currency header.
            let mut body = format!("{}{}: \n", message(0), super::format_currency(*proceeds));
            for (index, (resource, amount)) in sold.iter().enumerate() {
                if index > 0 {
                    body.push_str(", ");
                }
                write!(body, "{amount} {}", assets.string(resource.name_string())).unwrap();
            }
            body
        }
    }
}

fn production_report(
    history: &[TurnSummary],
    previous_turn: i32,
    merchant_capacity: i16,
    language: &imperialism_formats::LanguageTable,
    get_string: impl Fn(u16, u16) -> String,
) -> Option<String> {
    let mut body = None;
    let mut cargo_gain = 0_i16;
    for &entry in history
        .iter()
        .filter(|entry| entry.turn_tick == previous_turn)
    {
        let body = body.get_or_insert_with(|| get_string(0x2749, 9));
        let plural = entry.count > 1;
        let label = match entry.unit {
            ProducedUnit::Warship(ship) | ProducedUnit::Merchant(ship) => {
                if matches!(entry.unit, ProducedUnit::Merchant(_)) {
                    cargo_gain =
                        cargo_gain.wrapping_add(ship.cargo_hold().wrapping_mul(entry.count));
                }
                get_string(if plural { 0x271a } else { 0x2716 }, ship.retail().into())
            }
            ProducedUnit::CivilianRecruit(kind) => {
                get_string(if plural { 0x2748 } else { 0x2718 }, kind.retail().into())
            }
            ProducedUnit::Admiral => get_string(0x2744, 2),
            ProducedUnit::MilitaryRecruit(
                MilitaryUnitKind::GeneralEra1
                | MilitaryUnitKind::GeneralEra2
                | MilitaryUnitKind::GeneralEra3,
            ) if !plural => get_string(0x2744, 0),
            ProducedUnit::MilitaryRecruit(kind) => language.fill_brackets(
                &get_string(0x2747, plural.into()),
                &[&get_string(0x2717, kind.retail().into())],
            ),
        };
        write!(body, "\n      {} {label}", entry.count).expect("writing to a String");
    }
    let mut body = body?;
    if cargo_gain != 0 {
        body.push_str("\n\n");
        body.push_str(
            &language.fill_brackets(&get_string(0x2739, 1), &[&merchant_capacity.to_string()]),
        );
    }
    Some(body)
}

#[cfg(test)]
mod tests;
