use super::council_map::{country_picture, spawn_vote_flags};
use super::cursor::RequestedCursor;
use super::diplomacy_map::{
    DIPLOMACY_MAP_HEIGHT, DIPLOMACY_MAP_WIDTH, TileInk, diplomacy_map_owners, map_bands,
    nation_at_normalized, paint_bands,
};
use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::hover_help::HoverHelpText;
use super::input::{
    ScreenAction, bind_radio_action, bind_screen_action, ctrl_held, screen_accepts_input,
    screen_control_accepts_input,
};
use super::linger::{Minister, MinisterHeading, bind_linger_dialog, open_linger_dialog};
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, SceneParts, absolute_node};
use super::session::{TurnResponse, next_prompt};
use super::window::DialogChoice;
use super::{RetailUiAssets, format_currency, generated};
use crate::media::{ButtonClickSound, RetailAudioAssets};
use crate::ui::game_shell::ManagementNav;
use crate::{AppState, RetailAssetsResource};
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::math::Rect;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::Activate;
use bevy::window::PrimaryWindow;
use enum_map::{Enum, EnumMap, enum_map};
use imperialism_formats::*;
use imperialism_model::*;
use imperialism_simulation::*;

mod letter;
mod map;
mod orders;
mod panel;
#[cfg(test)]
mod tests;

use letter::{
    DiplomacyLetter, answer_diplomacy_offer, bind_offer_text, diplomacy_offer_key,
    enable_letter_controls, pose_next_letter, render_diplomacy_letter,
};
use map::{
    DiplomacyMapPicture, bind_diplomacy_map, bind_diplomacy_map_key, render_diplomacy_map,
    sync_diplomacy_information, sync_diplomacy_map_cursor,
};
use orders::{answer_order, apply_diplomacy_target, on_diplomacy_map_click};
use panel::{
    bind_diplomacy_panel_text, layout_diplomacy_panel_text, spawn_panel_text,
    sync_country_information, sync_diplomacy_panel_text,
};

const PANEL_TOP: f32 = 354.0;
const PANEL_OFFSCREEN_TOP: f32 = 800.0;
const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const TREATY_POLICIES: [DiplomacyPolicy; 7] = [
    DiplomacyPolicy::JoinEmpire,
    DiplomacyPolicy::Alliance,
    DiplomacyPolicy::NonAggressionPact,
    DiplomacyPolicy::PeaceTreaty,
    DiplomacyPolicy::DeclareWar,
    DiplomacyPolicy::BuildConsulate,
    DiplomacyPolicy::BuildEmbassy,
];

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DiplomacyTopic {
    Information,
    Treaties,
    Grants,
    Trade,
    Council,
    Offers,
}

impl DiplomacyTopic {
    /// TDiplomacyMapView::SwitchToPanel repurposes the treaties tab while
    /// the turn is paused for an offer. Information and Council remain usable.
    fn destination(self, posing: bool) -> Option<Self> {
        match (posing, self) {
            (true, Self::Treaties) => Some(Self::Offers),
            (true, Self::Grants | Self::Trade) => None,
            _ => Some(self),
        }
    }
}

#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum DiplomacyInformationOverlay {
    Owner,
    RelationshipNotch,
    Trade,
    RelationshipType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TradePolicyChoice {
    Policy(TradePolicyScore),
    ColonyBoycott,
}

impl TradePolicyChoice {
    fn map_action(self) -> DiplomacyMapAction {
        match self {
            Self::ColonyBoycott => DiplomacyMapAction::LinkTradePolicy,
            Self::Policy(score) if score == TradePolicyScore::BOYCOTT => {
                DiplomacyMapAction::Boycott
            }
            Self::Policy(_) => DiplomacyMapAction::TradeSubsidy,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiplomacyMode {
    Information {
        overlay: DiplomacyInformationOverlay,
    },
    Treaty(DiplomacyPolicy),
    Grant(DiplomacyGrant),
    Trade(TradePolicyChoice),
    Council,
    Offers,
}

impl DiplomacyMode {
    fn from_topic(topic: DiplomacyTopic) -> Self {
        match topic {
            DiplomacyTopic::Information => Self::Information {
                overlay: DiplomacyInformationOverlay::Owner,
            },
            DiplomacyTopic::Treaties => Self::Treaty(DiplomacyPolicy::BuildConsulate),
            DiplomacyTopic::Grants => diplomacy_grant_mode(0),
            DiplomacyTopic::Trade => Self::Trade(TradePolicyChoice::Policy(
                TradePolicyScore::PLAYER_CHOICES[0],
            )),
            DiplomacyTopic::Council => Self::Council,
            DiplomacyTopic::Offers => Self::Offers,
        }
    }

    fn topic(self) -> DiplomacyTopic {
        match self {
            Self::Information { .. } => DiplomacyTopic::Information,
            Self::Treaty(_) => DiplomacyTopic::Treaties,
            Self::Grant(_) => DiplomacyTopic::Grants,
            Self::Trade(_) => DiplomacyTopic::Trade,
            Self::Council => DiplomacyTopic::Council,
            Self::Offers => DiplomacyTopic::Offers,
        }
    }

    /// The order panels reuse the corresponding information overlay, including
    /// its mission markers. The selected radio only changes the next order.
    fn overlay(self) -> DiplomacyInformationOverlay {
        match self {
            Self::Information { overlay } => overlay,
            Self::Grant(_) => DiplomacyInformationOverlay::RelationshipNotch,
            Self::Treaty(_) => DiplomacyInformationOverlay::RelationshipType,
            Self::Trade(_) => DiplomacyInformationOverlay::Trade,
            Self::Council | Self::Offers => DiplomacyInformationOverlay::Owner,
        }
    }

    fn map_action(self) -> DiplomacyMapAction {
        match self {
            Self::Information { .. } | Self::Offers => DiplomacyMapAction::InspectNation,
            Self::Treaty(policy) => policy
                .map_action()
                .expect("treaty mode holds a map-selectable policy"),
            Self::Grant(grant) if grant.recurring => DiplomacyMapAction::RecurringGrant,
            Self::Grant(_) => DiplomacyMapAction::OneTimeGrant,
            Self::Trade(choice) => choice.map_action(),
            Self::Council => DiplomacyMapAction::None,
        }
    }

    fn cursor_offset(self) -> usize {
        match self {
            Self::Grant(grant) => DiplomacyGrant::PLAYER_AMOUNTS
                .iter()
                .position(|&candidate| candidate == grant.amount)
                .unwrap_or(0),
            Self::Trade(TradePolicyChoice::Policy(score)) => TradePolicyScore::PLAYER_CHOICES
                .iter()
                .position(|&candidate| candidate == score)
                .unwrap_or(0),
            _ => 0,
        }
    }
}

#[derive(Component, Clone, Copy, PartialEq, Eq)]
struct DiplomacyScreen {
    framed_nation: NationId,
    mode: DiplomacyMode,
}

impl DiplomacyScreen {
    fn open(turn: &TurnState, pending: &PendingWorkState, continuation: &TurnContinuation) -> Self {
        let mut screen = Self {
            framed_nation: turn.active_nation,
            mode: DiplomacyMode::from_topic(DiplomacyTopic::Information),
        };
        screen.pose_pending(pending, continuation);
        screen
    }

    /// Pose once per turn stop. A war-join letter retains the map frame,
    /// while PoseOffer explicitly frames the nation making the proposal.
    fn pose_pending(&mut self, pending: &PendingWorkState, continuation: &TurnContinuation) {
        match diplomacy_phase_result(pending, continuation) {
            DiplomacyPhaseResult::Offer(prompt) => {
                self.mode = DiplomacyMode::Offers;
                self.framed_nation = prompt.source;
            }
            DiplomacyPhaseResult::WarJoin(_) => self.mode = DiplomacyMode::Offers,
            DiplomacyPhaseResult::Resolved => {}
        }
    }

    fn with_topic(mut self, topic: DiplomacyTopic, player: NationId) -> Self {
        if self.topic() != topic {
            self.mode = DiplomacyMode::from_topic(topic);
            self.framed_nation = player;
        }
        self
    }

    fn inspecting(mut self, target: NationId) -> Self {
        if self.framed_nation != target {
            self.framed_nation = target;
            self.mode = DiplomacyMode::from_topic(self.topic());
        }
        self
    }

    fn topic(&self) -> DiplomacyTopic {
        self.mode.topic()
    }

    fn map_action(&self) -> DiplomacyMapAction {
        self.mode.map_action()
    }
}

#[derive(Component)]
struct DiplomacyRadio(DiplomacyMode);

struct DiplomacyPanel {
    entity: Entity,
    bracket: Handle<Image>,
}

#[derive(Component)]
struct DiplomacyView {
    vote_layer: Entity,
    panels: EnumMap<DiplomacyTopic, DiplomacyPanel>,
    map_key_labels: Vec<(DiplomacyInformationOverlay, Entity)>,
    map_keys: EnumMap<DiplomacyInformationOverlay, Handle<Image>>,
}

pub(crate) struct DiplomacyPlugin;

impl Plugin for DiplomacyPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Diplomacy),
            (
                remember_overlay_anchors,
                enter_diplomacy_screen,
                bind_diplomacy_screen,
                render_diplomacy_letter,
            )
                .chain(),
        )
        .add_systems(
            next_prompt(AppState::Diplomacy),
            (pose_next_letter, render_diplomacy_letter).chain(),
        )
        .add_systems(
            Update,
            (
                (render_diplomacy_chrome, enable_letter_controls)
                    .run_if(any_match_filter::<Changed<DiplomacyScreen>>),
                sync_diplomacy_panel_text.run_if(
                    resource_exists_and_changed::<TurnState>
                        .or_eager(resource_exists_and_changed::<DiplomacyState>)
                        .or_eager(resource_exists_and_changed::<NationEntities>)
                        .or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<DiplomacyScreen>,
                                    Changed<CountryName>,
                                    Changed<ForeignPolicies>,
                                )>,
                            >,
                        ),
                ),
                military_arms
                    .pipe(sync_country_information)
                    .run_if(|screen: Single<&DiplomacyScreen>| {
                        screen.topic() == DiplomacyTopic::Information
                    })
                    .run_if(
                        resource_exists_and_changed::<TurnState>
                            .or_eager(resource_exists_and_changed::<MapMgr>)
                            .or_eager(resource_exists_and_changed::<TradeMarket>)
                            .or_eager(resource_exists_and_changed::<TechnologyState>)
                            .or_eager(resource_exists_and_changed::<DiplomacyState>)
                            .or_eager(resource_exists_and_changed::<NationEntities>)
                            .or_eager(resource_exists_and_changed::<FleetRoster>)
                            .or_eager(
                                any_match_filter::<
                                    Or<(
                                        Changed<CountryStatus>,
                                        Changed<Holdings>,
                                        Changed<TradePolicies>,
                                        Changed<CountryName>,
                                        Changed<MinorTradeState>,
                                        Changed<Production>,
                                        Changed<Owner>,
                                        Changed<MilitaryUnitKind>,
                                        Changed<ShipType>,
                                        Changed<DiplomacyScreen>,
                                    )>,
                                >,
                            ),
                    ),
                sync_diplomacy_information.run_if(
                    resource_exists_and_changed::<DiplomacyState>
                        .or_eager(resource_exists_and_changed::<NationEntities>)
                        .or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<HomeTile>,
                                    Changed<OverlayAnchor>,
                                    Changed<TradePolicies>,
                                    Changed<ForeignPolicies>,
                                    Changed<ColonyBoycotts>,
                                    Changed<DiplomacyScreen>,
                                )>,
                            >,
                        ),
                ),
                render_diplomacy_map.run_if(
                    resource_exists_and_changed::<MapMgr>
                        .or_eager(resource_exists_and_changed::<DiplomacyState>)
                        .or_eager(resource_exists_and_changed::<NationEntities>)
                        .or_eager(any_match_filter::<Changed<DiplomacyScreen>>),
                ),
                layout_diplomacy_panel_text,
                super::diplomacy_map::layout_diplomacy_nation_label_entities,
                sync_diplomacy_map_cursor.run_if(
                    resource_exists_and_changed::<TurnState>
                        .or_eager(resource_exists_and_changed::<MapMgr>)
                        .or_eager(resource_exists_and_changed::<DiplomacyState>)
                        .or_eager(resource_exists_and_changed::<NationEntities>)
                        .or_eager(
                            any_match_filter::<
                                Or<(
                                    Changed<CountryStatus>,
                                    Changed<Treasury>,
                                    Changed<ForeignPolicies>,
                                    Changed<Credit>,
                                    Changed<DiplomacyScreen>,
                                    (With<DiplomacyMapPicture>, Changed<RelativeCursorPosition>),
                                )>,
                            >,
                        ),
                ),
            )
                .run_if(in_state(AppState::Diplomacy)),
        )
        .add_observer(answer_order)
        .add_observer(
            diplomacy_offer_key
                .run_if(in_state(AppState::Diplomacy).and_then(screen_accepts_input())),
        );
    }
}

fn enter_diplomacy_screen(
    mut commands: Commands,
    turn: Res<TurnState>,
    pending: Res<PendingWorkState>,
    continuation: Res<TurnContinuation>,
) {
    let root = commands.spawn_scene(generated::diplo_2008()).id();
    let screen = DiplomacyScreen::open(&turn, &pending, &continuation);
    commands
        .entity(root)
        .insert((screen, DespawnOnExit(AppState::Diplomacy)));
}

fn bind_diplomacy_screen(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Diplo2008), Added<generated::Diplo2008>>,
    mut assets: RetailUiAssets,
    map: Res<MapMgr>,
    provinces: Res<ProvinceEntities>,
    owners: ProvinceOwners,
    diplomacy: Res<DiplomacyState>,
    nations: Res<NationEntities>,
    labels: Query<super::diplomacy_map::CountryLabel>,
    pending: Res<PendingWorkState>,
    continuation: Res<TurnContinuation>,
) {
    let (root, scene) = *scene;
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    let posing = diplomacy_phase_result(&pending, &continuation) != DiplomacyPhaseResult::Resolved;
    let main = scene.main;
    if posing {
        for control in [scene.topb.node, scene.quer, scene.end] {
            commands.entity(control).despawn();
        }
        commands
            .entity(main)
            .insert(ImageNode::new(assets.picture(PictureId::new(8400))));
    } else {
        bind_management_nav(
            &mut commands,
            root,
            &ManagementNav {
                toolbar: scene.topb,
                query: scene.quer,
                end: scene.end,
            },
            ManagementScreen::Diplomacy,
            |i| assets.get_string(0x2730, i),
        );
    }

    let mut panel = |control, picture| DiplomacyPanel {
        entity: control,
        bracket: assets.picture(PictureId::new(picture)),
    };
    let panels = enum_map! {
        DiplomacyTopic::Information => panel(scene.info.node, 5001),
        DiplomacyTopic::Treaties => panel(scene.trty, 5003),
        DiplomacyTopic::Grants => panel(scene.gran, 5004),
        DiplomacyTopic::Trade => panel(scene.trad.node, 5005),
        DiplomacyTopic::Council => panel(scene.coun, 5002),
        DiplomacyTopic::Offers => panel(scene.offr, 8410),
    };

    bind_diplomacy_tabs(&mut commands, scene, posing, &assets);
    bind_diplomacy_radios(&mut commands, scene, &assets);

    // The single-player view always uses the letter, never the multiplayer wait sheet.
    commands.entity(scene.wait).despawn();
    let accept = scene.acce;
    let reject = scene.reje;
    if posing {
        let text = bind_offer_text(&mut commands, &assets, scene.prop);
        commands
            .entity(text)
            .insert(DiplomacyLetter { accept, reject });
        // TOffersPanelView uses the same WAVE on clicks and Enter/Escape.
        for (button, hint) in [(accept, 6), (reject, 7)] {
            commands.entity(button).insert((
                HoverHelpText(assets.get_string(0x274a, hint)),
                ButtonClickSound(SoundId::new(0x1388)),
            ));
        }
        bind_screen_action(&mut commands, accept, answer_diplomacy_offer::<true>);
        bind_screen_action(&mut commands, reject, answer_diplomacy_offer::<false>);
    } else {
        for button in [accept, reject] {
            commands.entity(button).insert(InteractionDisabled);
        }
    }

    let vote_layer = bind_diplomacy_map(
        &mut commands,
        main,
        &mut assets,
        &map,
        ProvinceId::all().filter(|&id| owners.get(provinces[id]).unwrap().0.is_some()),
        &diplomacy,
        &nations,
        labels.iter_many(nations.in_slot_order()).matched(),
    );
    let map_keys = enum_map! {
        DiplomacyInformationOverlay::Owner => assets.picture(PictureId::new(0x1393)),
        DiplomacyInformationOverlay::RelationshipType => assets.picture(PictureId::new(0x1395)),
        DiplomacyInformationOverlay::RelationshipNotch => assets.picture(PictureId::new(0x1396)),
        DiplomacyInformationOverlay::Trade => assets.picture(PictureId::new(0x1397)),
    };
    let map_key_labels = bind_diplomacy_map_key(&mut commands, &scene.info, &assets, |id| {
        nations
            .nation(id)
            .and_then(|entity| labels.get(entity).ok())
            .map(|(_, name, ..)| name.0.as_str())
    });
    let view = DiplomacyView {
        vote_layer,
        panels,
        map_key_labels,
        map_keys,
    };
    let panel_content = bind_diplomacy_panel_text(&mut commands, &assets, scene, &view);
    commands.entity(root).insert((view, panel_content));
}

fn bind_diplomacy_tabs(
    commands: &mut Commands,
    scene: &generated::Diplo2008,
    posing: bool,
    assets: &RetailAssetsResource,
) {
    for (index, (control, topic)) in [
        (scene.inft, DiplomacyTopic::Information),
        (scene.trtt, DiplomacyTopic::Treaties),
        (scene.grat, DiplomacyTopic::Grants),
        (scene.trat, DiplomacyTopic::Trade),
        (scene.cout, DiplomacyTopic::Council),
    ]
    .into_iter()
    .enumerate()
    {
        let mut entity = commands.entity(control);
        let Some(destination) = topic.destination(posing) else {
            entity.insert(InteractionDisabled);
            continue;
        };
        let hint = if destination == DiplomacyTopic::Offers {
            assets.get_string(0x274a, 5)
        } else {
            assets.get_string(0x2733, 0x52 + index as u16)
        };
        let choose = move |_: On<ScreenAction>,
                           screen: Single<&mut DiplomacyScreen>,
                           turn: Res<TurnState>| {
            let next = screen.with_topic(destination, turn.active_nation);
            screen.into_inner().set_if_neq(next);
        };
        entity
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(hint));
        bind_screen_action(commands, control, choose);
    }
}

fn diplomacy_grant_mode(index: usize) -> DiplomacyMode {
    DiplomacyMode::Grant(DiplomacyGrant {
        amount: DiplomacyGrant::PLAYER_AMOUNTS[index / 2],
        recurring: !index.is_multiple_of(2),
    })
}

fn bind_diplomacy_radios(
    commands: &mut Commands,
    scene: &generated::Diplo2008,
    assets: &RetailAssetsResource,
) {
    for (index, control) in [
        scene.doc0, scene.doc1, scene.doc2, scene.doc3, scene.doc4, scene.doc5, scene.doc6,
        scene.doc7,
    ]
    .into_iter()
    .enumerate()
    {
        commands.entity(control).insert(HoverHelpText(
            assets.get_string(0x2733, 0x3e + index as u16),
        ));
        bind_diplomacy_radio(commands, control, diplomacy_grant_mode(index));
    }
    let trade = &scene.trad;
    for (index, (score, control)) in TradePolicyScore::PLAYER_CHOICES
        .into_iter()
        .zip([
            trade.traa, trade.trab, trade.trac, trade.trad, trade.trae, trade.traf, trade.trag,
        ])
        .enumerate()
    {
        commands.entity(control).insert(HoverHelpText(
            assets.get_string(0x2733, 0x46 + index as u16),
        ));
        bind_diplomacy_radio(
            commands,
            control,
            DiplomacyMode::Trade(TradePolicyChoice::Policy(score)),
        );
    }
    for (overlay, control, hint) in [
        (DiplomacyInformationOverlay::Owner, scene.info.ovr0, 0x4e),
        (
            DiplomacyInformationOverlay::RelationshipNotch,
            scene.info.ovr1,
            0x50,
        ),
        (DiplomacyInformationOverlay::Trade, scene.info.ovr2, 0x51),
        (
            DiplomacyInformationOverlay::RelationshipType,
            scene.info.ovr4,
            0x4f,
        ),
    ] {
        commands
            .entity(control)
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(assets.get_string(0x2733, hint)));
        bind_diplomacy_radio(commands, control, DiplomacyMode::Information { overlay });
    }
    for (index, (policy, control)) in TREATY_POLICIES
        .into_iter()
        .zip([
            scene.scr0, scene.scr1, scene.scr2, scene.scr3, scene.scr4, scene.scr5, scene.scr6,
        ])
        .enumerate()
    {
        commands
            .entity(control)
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(
                assets.get_string(0x2733, 0x37 + index as u16),
            ));
        bind_diplomacy_radio(commands, control, DiplomacyMode::Treaty(policy));
    }
    let boycott = trade.link;
    commands
        .entity(boycott)
        .remove::<InteractionDisabled>()
        .insert(HoverHelpText(assets.get_string(0x2733, 0x4d)));
    bind_diplomacy_radio(
        commands,
        boycott,
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott),
    );
}

fn bind_diplomacy_radio(commands: &mut Commands, control: Entity, mode: DiplomacyMode) {
    commands.entity(control).insert(DiplomacyRadio(mode));
    bind_radio_action(commands, control, on_diplomacy_radio);
}

fn on_diplomacy_radio(
    press: On<ScreenAction>,
    radios: Query<&DiplomacyRadio>,
    screen: Single<&mut DiplomacyScreen>,
) {
    let mode = radios.get(press.entity).expect("bound diplomacy choice").0;
    if screen.topic() == mode.topic() {
        screen
            .into_inner()
            .map_unchanged(|screen| &mut screen.mode)
            .set_if_neq(mode);
    }
}

fn render_diplomacy_chrome(
    mut commands: Commands,
    screen: Single<(&generated::Diplo2008, &DiplomacyView, &DiplomacyScreen)>,
    mut nodes: Query<&mut Node>,
    mut images: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
    radios: Query<(Entity, &DiplomacyRadio, Has<Checked>)>,
) {
    let (scene, view, screen) = *screen;
    visibilities
        .get_mut(view.vote_layer)
        .expect("bound vote overlay")
        .set_if_neq(if screen.mode == DiplomacyMode::Council {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        });
    for (topic, panel) in &view.panels {
        let node = nodes
            .get_mut(panel.entity)
            .expect("bound diplomacy panel must exist");
        node.map_unchanged(|node| &mut node.top)
            .set_if_neq(Val::Px(if topic == screen.topic() {
                PANEL_TOP
            } else {
                PANEL_OFFSCREEN_TOP
            }));
    }

    for (entity, choice, checked) in &radios {
        set_checked(&mut commands, entity, checked, screen.mode == choice.0);
    }

    let left_visible = matches!(
        screen.topic(),
        DiplomacyTopic::Information | DiplomacyTopic::Council
    );
    for (entity, left) in [(scene.ltab, true), (scene.rtab, false)] {
        let visible = left == left_visible;
        visibilities
            .get_mut(entity)
            .expect("bound diplomacy bracket must exist")
            .set_if_neq(if visible {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
        if !visible {
            continue;
        }
        let picture = &view.panels[screen.topic()].bracket;
        images
            .get_mut(entity)
            .expect("bound diplomacy bracket must exist")
            .map_unchanged(|image| &mut image.image)
            .clone_from_if_neq(picture);
    }

    let current = match screen.mode {
        DiplomacyMode::Information { overlay } => overlay,
        _ => DiplomacyInformationOverlay::Owner,
    };
    images
        .get_mut(scene.info.mkey)
        .expect("bound diplomacy map key must exist")
        .map_unchanged(|image| &mut image.image)
        .clone_from_if_neq(&view.map_keys[current]);
    for &(overlay, entity) in &view.map_key_labels {
        visibilities
            .get_mut(entity)
            .expect("bound diplomacy map key label")
            .set_if_neq(if overlay == current {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
    }
}

fn set_checked(
    commands: &mut Commands,
    entity: Entity,
    currently_checked: bool,
    should_be_checked: bool,
) {
    if currently_checked == should_be_checked {
        return;
    }
    if should_be_checked {
        commands.entity(entity).insert(Checked);
    } else {
        commands.entity(entity).remove::<Checked>();
    }
}
