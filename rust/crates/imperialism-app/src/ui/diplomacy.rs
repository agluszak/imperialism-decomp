use super::GameSession;
use super::RetailUiAssets;
use super::council_map::{country_picture, spawn_vote_flags};
use super::cursor::RequestedCursor;
use super::diplomacy_map::{
    DIPLOMACY_MAP_HEIGHT, DIPLOMACY_MAP_WIDTH, TileInk, diplomacy_map_owners, map_bands,
    nation_at_normalized, paint_bands,
};
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::linger::{Minister, MinisterHeading, bind_linger_dialog, spawn_linger_dialog};
use super::retail::resources::ResourceKindRetailResources;
use super::retail::{RetailTextAssets, RetailTree, RetailView, absolute_node};
use super::session::{
    TurnResponse, next_prompt, screen_accepts_input, screen_control_accepts_input,
};
use super::window::DialogChoice;
use crate::AppState;
use crate::RetailAssetsResource;
use crate::media::{ButtonClickSound, RetailAudioAssets};
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::math::Rect;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, ValueChange};
use bevy::window::PrimaryWindow;
use enum_map::{Enum, EnumMap, enum_map};
use imperialism_core::*;
use imperialism_formats::*;

const PANEL_TOP: f32 = 354.0;
const PANEL_OFFSCREEN_TOP: f32 = 800.0;
const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const DIPLOMACY_IDLE_CURSOR: u16 = 0x41b;
const DIPLOMACY_CURSOR_BY_ACTION: EnumMap<DiplomacyMapAction, u16> = EnumMap::from_array([
    0x41b, 0x41b, 0x408, 0x407, 0x406, 0x404, 0x405, 0x411, 0x415, 0x409, 0x41b, 0x40f, 0x410,
    0x3f3, 0x419, 0x41a,
]);
const TREATY_POLICIES: [DiplomacyPolicy; 7] = [
    DiplomacyPolicy::JoinEmpire,
    DiplomacyPolicy::Alliance,
    DiplomacyPolicy::NonAggressionPact,
    DiplomacyPolicy::PeaceTreaty,
    DiplomacyPolicy::DeclareWar,
    DiplomacyPolicy::BuildConsulate,
    DiplomacyPolicy::BuildEmbassy,
];
const RELATIONSHIP_SELF_PALETTE: u8 = 0x22;
const TREATY_LABEL_CENTERS: [(f32, f32); 7] = [
    (74.0, 63.0),
    (74.0, 114.0),
    (267.0, 63.0),
    (218.0, 114.0),
    (325.0, 114.0),
    (434.0, 114.0),
    (386.0, 63.0),
];

fn standing_palette(standing: i16) -> u8 {
    match standing {
        ..=0x14 => 0x20, // hostile
        0x15..=0x31 => 0x2d,
        0x32..=0x4f => 0x30,
        0x50..=0x64 => 0x2e,
        0x65..=0x87 => 0x27, // neutral
        0x88..=0xaa => 0x24,
        0xab..=0xcd => 0x26,
        0xce..=0xf0 => 0x18,
        0xf1.. => 0x14, // devoted
    }
}

const DIPLOMACY_MAP_KEY_MAJOR_NAME_TAGS: [FourCc; 7] = [
    fourcc!("nam0"),
    fourcc!("nam1"),
    fourcc!("nam2"),
    fourcc!("nam3"),
    fourcc!("nam4"),
    fourcc!("nam5"),
    fourcc!("nam6"),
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
    fn open(game: &GameState) -> Self {
        let mut screen = Self {
            framed_nation: game.turn().active_nation,
            mode: DiplomacyMode::from_topic(DiplomacyTopic::Information),
        };
        screen.pose_pending(game);
        screen
    }

    /// Pose once per turn stop. A war-join letter retains the map frame,
    /// while PoseOffer explicitly frames the nation making the proposal.
    fn pose_pending(&mut self, game: &GameState) {
        match game.diplomacy_phase_result() {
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
    map_key: Entity,
    map_key_labels: Vec<(DiplomacyInformationOverlay, Entity)>,
    map_keys: EnumMap<DiplomacyInformationOverlay, Handle<Image>>,
    left_bracket: Entity,
    right_bracket: Entity,
}

/// Bound to the proposal text only when the turn is paused for a letter.
#[derive(Component)]
struct DiplomacyLetter {
    accept: Entity,
    reject: Entity,
}

/// Keep only the rendered geometry and the per-country palette. Picking
/// always reads live owners, even while the old image is still on screen.
#[derive(Component, Default)]
#[require(RequestedCursor)]
struct DiplomacyMapPicture {
    bands: Vec<(NationId, IRect)>,
    paint: Option<MapPaint>,
}

#[derive(PartialEq, Eq)]
struct MapPaint {
    framed: NationId,
    fills: Option<NationTable<u8>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DiplomacyNationIconKind {
    Compatibility,
    Order,
    Boycott,
}

#[derive(Component, Clone, Copy)]
struct DiplomacyNationIcon {
    nation: NationId,
    kind: DiplomacyNationIconKind,
}

impl DiplomacyNationIcon {
    fn anchor(self, nations: &Nations) -> Option<TileId> {
        match self.kind {
            DiplomacyNationIconKind::Compatibility => nations.home_tile(self.nation),
            // CreateDrawGeometries places both policy icons at the same cached
            // geopolitical center as the label, even after territory changes.
            DiplomacyNationIconKind::Order | DiplomacyNationIconKind::Boycott => {
                nations.overlay_anchor_tile(self.nation)
            }
        }
    }
}

enum DiplomacyNotice {
    Rejected(PlayerDiplomacyRejection),
    ConfirmEntanglement {
        target: NationId,
        policy: DiplomacyPolicy,
    },
}

pub(crate) struct DiplomacyPlugin;

impl Plugin for DiplomacyPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Diplomacy),
            (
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
                (
                    sync_diplomacy_panel_text,
                    sync_diplomacy_information,
                    render_diplomacy_map,
                )
                    .run_if(
                        resource_exists_and_changed::<GameSession>
                            .or_eager(any_match_filter::<Changed<DiplomacyScreen>>),
                    ),
                layout_diplomacy_panel_text,
                super::diplomacy_map::layout_diplomacy_nation_label_entities,
                sync_diplomacy_map_cursor,
            )
                .run_if(in_state(AppState::Diplomacy)),
        )
        .add_observer(
            diplomacy_offer_key
                .run_if(in_state(AppState::Diplomacy).and_then(screen_accepts_input())),
        );
    }
}

fn enter_diplomacy_screen(mut commands: Commands, session: Res<GameSession>) {
    let root = commands.spawn_scene(generated::diplo_2008()).id();
    let screen = DiplomacyScreen::open(&session.game);
    commands
        .entity(root)
        .insert((screen, DespawnOnExit(AppState::Diplomacy)));
}

fn bind_diplomacy_screen(
    mut commands: Commands,
    root: Single<Entity, Added<DiplomacyScreen>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    mut session: ResMut<GameSession>,
) {
    bind_game_status_display(&mut commands, &assets, *root, &tree);
    let view = bind_diplomacy_controls(&mut commands, *root, &tree, &mut assets, &mut session.game);
    let panel_content = bind_diplomacy_panel_text(&mut commands, &assets, &view);
    commands.entity(*root).insert((view, panel_content));
}

fn bind_diplomacy_panel_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    view: &DiplomacyView,
) -> DiplomacyPanelContent {
    let panel = |topic| view.panels[topic].entity;
    let title = RetailTextStylePreset::built(14, 0);
    let row = RetailTextStylePreset::built(12, 0);
    let small = RetailTextStylePreset::explicit(1, 0, 10, 0);
    let council = RetailTextStylePreset::built(18, 0);

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        assets.get_string(0x2733, 0),
        IVec2::new(15, 13),
        title,
        Justify::Left,
    );
    let information_name = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        String::new(),
        IVec2::new(110, 13),
        title,
        Justify::Left,
    );
    // TMapKey::RenderMapHintOverlayMode2 continues past the reconstructed
    // drawing code at 0x4fdc59. Four 32x24 commodity icons start at (436,393).
    let export_icons = std::array::from_fn(|slot| {
        commands
            .spawn((
                Node {
                    position_type: PositionType::Absolute,
                    left: px(111 + slot as i32 * 32),
                    top: px(36),
                    width: px(32),
                    height: px(24),
                    ..default()
                },
                ImageNode::default(),
                Visibility::Hidden,
                Pickable::IGNORE,
                ChildOf(view.map_key),
            ))
            .id()
    });
    let overlay_title = spawn_panel_text(
        commands,
        assets,
        view.map_key,
        String::new(),
        IVec2::new(120, 13),
        row,
        Justify::Center,
    );
    let information_status = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Information),
        String::new(),
        IVec2::new(15, 36),
        row,
        Justify::Left,
    );
    let information_labels = [54, 71, 88].map(|baseline| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Information),
            String::new(),
            IVec2::new(15, baseline),
            row,
            Justify::Left,
        )
    });
    let information_values = [54, 71, 88].map(|baseline| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Information),
            String::new(),
            IVec2::new(110, baseline),
            row,
            Justify::Left,
        )
    });

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Treaties),
        assets.get_string(0x2733, 0x20),
        IVec2::new(74, 15),
        title,
        Justify::Center,
    );
    for (index, (center, baseline)) in TREATY_LABEL_CENTERS.into_iter().enumerate() {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Treaties),
            assets.get_string(0x2733, index as u16 + 6),
            IVec2::new(center as i32, baseline as i32),
            small,
            Justify::Center,
        );
    }

    for (index, origin, is_title) in [
        (0x21, IVec2::new(15, 13), true),
        (0x22, IVec2::new(174, 13), false),
        (0x23, IVec2::new(276, 30), false),
        (0x24, IVec2::new(440, 30), false),
        (0x26, IVec2::new(37, 115), false),
        (0x27, IVec2::new(175, 115), false),
        (0x28, IVec2::new(314, 115), false),
        (0x29, IVec2::new(446, 115), false),
    ] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Grants),
            assets.get_string(0x2733, index),
            origin,
            if is_title { title } else { row },
            Justify::Left,
        );
    }
    let grants_total = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Grants),
        String::new(),
        IVec2::new(15, 37),
        row,
        Justify::Left,
    );

    spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Trade),
        assets.get_string(0x2733, 0x2a),
        IVec2::new(15, 13),
        title,
        Justify::Left,
    );
    for (index, origin) in [
        (0x2b, IVec2::new(25, 85)),
        (0x2c, IVec2::new(74, 34)),
        (0x2d, IVec2::new(125, 85)),
        (0x2e, IVec2::new(177, 34)),
        (0x2f, IVec2::new(228, 85)),
        (0x30, IVec2::new(275, 34)),
    ] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Trade),
            assets.get_string(0x2733, index),
            origin,
            row,
            Justify::Left,
        );
    }
    for (index, center) in [(0x31, 156), (0x32, 380), (0x33, 473)] {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Trade),
            assets.get_string(0x2733, index),
            IVec2::new(center, 108),
            row,
            Justify::Center,
        );
    }

    let council_title = spawn_panel_text(
        commands,
        assets,
        panel(DiplomacyTopic::Council),
        String::new(),
        IVec2::new(259, 36),
        council,
        Justify::Center,
    );
    let council_labels = std::array::from_fn(|row| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Council),
            String::new(),
            IVec2::new(259, 60 + row as i32 * 16),
            title,
            Justify::Right,
        )
    });
    let council_values = std::array::from_fn(|row| {
        spawn_panel_text(
            commands,
            assets,
            panel(DiplomacyTopic::Council),
            String::new(),
            IVec2::new(263, 60 + row as i32 * 16),
            title,
            Justify::Left,
        )
    });

    DiplomacyPanelContent {
        export_icons,
        overlay_title,
        information_name,
        information_status,
        information_labels,
        information_values,
        grants_total,
        council_title,
        council_labels,
        council_values,
    }
}

fn bind_diplomacy_map_key(
    commands: &mut Commands,
    tree: &RetailTree,
    assets: &RetailTextAssets,
    game: &GameState,
    map_key: Entity,
) -> Vec<(DiplomacyInformationOverlay, Entity)> {
    use DiplomacyInformationOverlay::{Owner, RelationshipNotch, RelationshipType, Trade};

    // TMapKey::RenderMapHintOverlayMode{0,1,2} and DrawTreatyPanel.
    // Baselines relative to mkey at (325, 357). Several x coordinates
    // alias unrelated locals in the reconstruction. Use the retail tables
    // at 0x4fd220, 0x4fd5c0 and 0x4fd910 for the swatch positions.
    let mut labels = Vec::new();
    for (overlay, offset, x, y) in [
        (Owner, 0x1e, 106, 12),
        (Owner, 5, 153, 108),
        (RelationshipType, 6, 36, 43),
        (RelationshipType, 7, 36, 62),
        (RelationshipType, 8, 36, 102),
        (RelationshipType, 9, 160, 34),
        (RelationshipType, 10, 160, 51),
        (RelationshipType, 11, 160, 68),
        (RelationshipType, 12, 160, 102),
        (RelationshipNotch, 0xe, 38, 68),
        (RelationshipNotch, 0xf, 173, 68),
        (RelationshipNotch, 0x10, 38, 102),
        (Trade, 0x12, 14, 51),
        (Trade, 0x13, 32, 76),
        (Trade, 0x14, 144, 76),
        (Trade, 0x15, 32, 104),
        (Trade, 0x60, 144, 104),
    ] {
        let style = if overlay == Owner {
            RetailTextStylePreset::explicit(3, 0, 10, 0)
        } else {
            RetailTextStylePreset::built(12, 0)
        };
        let entity = spawn_panel_text(
            commands,
            assets,
            map_key,
            assets.get_string(0x2733, offset),
            IVec2::new(x, y),
            style,
            Justify::Left,
        );
        labels.push((overlay, entity));
    }

    for (index, tag) in DIPLOMACY_MAP_KEY_MAJOR_NAME_TAGS.into_iter().enumerate() {
        let entity = tree.find(map_key, tag);
        let major = MajorNationId::new(index as u8);
        // TMapKey::DoPostCreate left-aligns each name beside its swatch.
        commands.entity(entity).insert((
            Visibility::Inherited,
            TextLayout::justify(Justify::Left),
            Text::new(game.nations().display_name(major.nation()).map_or_else(
                || assets.get_string(0x275d, 2),
                |name| {
                    assets
                        .assets()
                        .language()
                        .plain_country_name(name)
                        .to_owned()
                },
            )),
        ));
        labels.push((Owner, entity));
    }
    labels
}

fn bind_diplomacy_controls(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
    game: &mut GameState,
) -> DiplomacyView {
    let posing = game.diplomacy_phase_result() != DiplomacyPhaseResult::Resolved;
    let main = tree.find(root, fourcc!("main"));
    if posing {
        for tag in [fourcc!("topB"), fourcc!("quer"), fourcc!("end ")] {
            commands.entity(tree.find(main, tag)).despawn();
        }
        commands
            .entity(main)
            .insert(ImageNode::new(assets.picture(PictureId::new(8400))));
    } else {
        bind_management_nav(commands, root, tree, ManagementScreen::Diplomacy, |i| {
            assets.get_string(0x2730, i)
        });
    }

    let view = tree.view(main);
    let mut panel = |tag, picture| DiplomacyPanel {
        entity: view.child(tag),
        bracket: assets.picture(PictureId::new(picture)),
    };
    let panels = enum_map! {
        DiplomacyTopic::Information => panel(fourcc!("info"), 5001),
        DiplomacyTopic::Treaties => panel(fourcc!("trty"), 5003),
        DiplomacyTopic::Grants => panel(fourcc!("gran"), 5004),
        DiplomacyTopic::Trade => panel(fourcc!("trad"), 5005),
        DiplomacyTopic::Council => panel(fourcc!("coun"), 5002),
        DiplomacyTopic::Offers => panel(fourcc!("offr"), 8410),
    };
    let information = panels[DiplomacyTopic::Information].entity;
    let offers = panels[DiplomacyTopic::Offers].entity;
    let trade_cluster = tree.find(panels[DiplomacyTopic::Trade].entity, fourcc!("clus"));

    bind_diplomacy_tabs(commands, &view, posing, assets);
    bind_diplomacy_radios(commands, tree, root, information, trade_cluster, assets);

    // The single-player view always uses the letter, never the multiplayer wait sheet.
    commands
        .entity(tree.find(offers, fourcc!("wait")))
        .despawn();
    let sheet = tree.view(tree.find(offers, fourcc!("shee")));
    let accept = sheet.child(fourcc!("acce"));
    let reject = sheet.child(fourcc!("reje"));
    if posing {
        let text = bind_offer_text(commands, assets, sheet.child(fourcc!("prop")));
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
        commands
            .entity(accept)
            .observe(answer_diplomacy_offer::<true>.run_if(screen_accepts_input()));
        commands
            .entity(reject)
            .observe(answer_diplomacy_offer::<false>.run_if(screen_accepts_input()));
    } else {
        for button in [accept, reject] {
            commands.entity(button).insert(InteractionDisabled);
        }
    }

    let vote_layer = bind_diplomacy_map(commands, main, assets, game);
    let map_key = tree.find(information, fourcc!("mkey"));
    let map_keys = enum_map! {
        DiplomacyInformationOverlay::Owner => assets.picture(PictureId::new(0x1393)),
        DiplomacyInformationOverlay::RelationshipType => assets.picture(PictureId::new(0x1395)),
        DiplomacyInformationOverlay::RelationshipNotch => assets.picture(PictureId::new(0x1396)),
        DiplomacyInformationOverlay::Trade => assets.picture(PictureId::new(0x1397)),
    };
    let map_key_labels = bind_diplomacy_map_key(commands, tree, assets, game, map_key);

    DiplomacyView {
        vote_layer,
        panels,
        map_key,
        map_key_labels,
        map_keys,
        left_bracket: tree.find(root, fourcc!("ltab")),
        right_bracket: tree.find(root, fourcc!("rtab")),
    }
}

fn bind_diplomacy_tabs(
    commands: &mut Commands,
    view: &RetailView,
    posing: bool,
    assets: &RetailAssetsResource,
) {
    for (index, (tag, topic)) in [
        (fourcc!("inft"), DiplomacyTopic::Information),
        (fourcc!("trtt"), DiplomacyTopic::Treaties),
        (fourcc!("grat"), DiplomacyTopic::Grants),
        (fourcc!("trat"), DiplomacyTopic::Trade),
        (fourcc!("cout"), DiplomacyTopic::Council),
    ]
    .into_iter()
    .enumerate()
    {
        let mut entity = commands.entity(view.child(tag));
        let Some(destination) = topic.destination(posing) else {
            entity.insert(InteractionDisabled);
            continue;
        };
        let hint = if destination == DiplomacyTopic::Offers {
            assets.get_string(0x274a, 5)
        } else {
            assets.get_string(0x2733, 0x52 + index as u16)
        };
        let choose = move |_: On<Activate>,
                           screen: Single<&mut DiplomacyScreen>,
                           session: Res<GameSession>| {
            let next = screen.with_topic(destination, session.game.turn().active_nation);
            screen.into_inner().set_if_neq(next);
        };
        entity
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(hint))
            .observe(choose.run_if(screen_accepts_input()));
    }
}

fn bind_diplomacy_map(
    commands: &mut Commands,
    main: Entity,
    assets: &mut RetailUiAssets,
    game: &mut GameState,
) -> Entity {
    let map = commands
        .spawn((
            absolute_node(MAP_LEFT, MAP_TOP, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
            BackgroundColor(Color::NONE),
            Pickable::default(),
            RelativeCursorPosition::default(),
            DiplomacyMapPicture::default(),
            ZIndex(1),
            ChildOf(main),
        ))
        .observe(on_diplomacy_map_click.run_if(screen_accepts_input()))
        .id();
    commands
        .entity(map)
        .observe(apply_diplomacy_target.run_if(screen_control_accepts_input(map)));
    super::diplomacy_map::spawn_diplomacy_nation_labels(
        commands,
        assets,
        map,
        game,
        NationId::all(),
    );
    // Previous votes are a snapshot. Switching topics hides or reveals
    // the whole overlay without revisiting individual provinces.
    let votes = commands
        .spawn((
            absolute_node(0, 0, DIPLOMACY_MAP_WIDTH, DIPLOMACY_MAP_HEIGHT),
            Pickable::IGNORE,
            ChildOf(map),
        ))
        .id();
    spawn_vote_flags(commands, assets, votes, game, None);
    let icon_atlas = assets.keyed_picture(PictureId::new(802), 0x10);
    spawn_diplomacy_map_icons(commands, map, icon_atlas, game.nations());
    votes
}

fn bind_offer_text(commands: &mut Commands, assets: &RetailTextAssets, prop: Entity) -> Entity {
    // TOffersPanelView centers the wrapped proposal within the generated prop rectangle.
    commands
        .entity(prop)
        .entry::<Node>()
        .and_modify(|mut node| node.align_items = AlignItems::Center);
    let (font, _, line_height, _) = assets.text_style(RetailTextStylePreset::built(0, 1));
    commands
        .spawn((
            Node {
                width: percent(100),
                ..default()
            },
            Text::default(),
            font,
            line_height,
            TextLayout::justify(Justify::Center),
            TextColor(assets.palette_color(0xd2)),
            TextShadow {
                offset: Vec2::ONE,
                color: assets.palette_color(0x13),
            },
            Pickable::IGNORE,
            ChildOf(prop),
        ))
        .id()
}

fn diplomacy_grant_mode(index: usize) -> DiplomacyMode {
    DiplomacyMode::Grant(DiplomacyGrant {
        amount: DiplomacyGrant::PLAYER_AMOUNTS[index / 2],
        recurring: !index.is_multiple_of(2),
    })
}

fn bind_diplomacy_radios(
    commands: &mut Commands,
    tree: &RetailTree,
    root: Entity,
    information: Entity,
    trade_cluster: Entity,
    assets: &RetailAssetsResource,
) {
    for (index, tag) in [
        fourcc!("doc0"),
        fourcc!("doc1"),
        fourcc!("doc2"),
        fourcc!("doc3"),
        fourcc!("doc4"),
        fourcc!("doc5"),
        fourcc!("doc6"),
        fourcc!("doc7"),
    ]
    .into_iter()
    .enumerate()
    {
        let control = tree.find(root, tag);
        commands.entity(control).insert(HoverHelpText(
            assets.get_string(0x2733, 0x3e + index as u16),
        ));
        bind_diplomacy_radio(commands, control, diplomacy_grant_mode(index));
    }
    for (index, (score, tag)) in TradePolicyScore::PLAYER_CHOICES
        .into_iter()
        .zip([
            fourcc!("traa"),
            fourcc!("trab"),
            fourcc!("trac"),
            fourcc!("trad"),
            fourcc!("trae"),
            fourcc!("traf"),
            fourcc!("trag"),
        ])
        .enumerate()
    {
        let control = tree.find(trade_cluster, tag);
        commands.entity(control).insert(HoverHelpText(
            assets.get_string(0x2733, 0x46 + index as u16),
        ));
        bind_diplomacy_radio(
            commands,
            control,
            DiplomacyMode::Trade(TradePolicyChoice::Policy(score)),
        );
    }
    for (overlay, tag, hint) in [
        (DiplomacyInformationOverlay::Owner, fourcc!("ovr0"), 0x4e),
        (
            DiplomacyInformationOverlay::RelationshipNotch,
            fourcc!("ovr1"),
            0x50,
        ),
        (DiplomacyInformationOverlay::Trade, fourcc!("ovr2"), 0x51),
        (
            DiplomacyInformationOverlay::RelationshipType,
            fourcc!("ovr4"),
            0x4f,
        ),
    ] {
        let control = tree.find(information, tag);
        commands
            .entity(control)
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(assets.get_string(0x2733, hint)));
        bind_diplomacy_radio(commands, control, DiplomacyMode::Information { overlay });
    }
    for (index, (policy, tag)) in TREATY_POLICIES
        .into_iter()
        .zip([
            fourcc!("scr0"),
            fourcc!("scr1"),
            fourcc!("scr2"),
            fourcc!("scr3"),
            fourcc!("scr4"),
            fourcc!("scr5"),
            fourcc!("scr6"),
        ])
        .enumerate()
    {
        let control = tree.find(root, tag);
        commands
            .entity(control)
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(
                assets.get_string(0x2733, 0x37 + index as u16),
            ));
        bind_diplomacy_radio(commands, control, DiplomacyMode::Treaty(policy));
    }
    let boycott = tree.find(trade_cluster, fourcc!("link"));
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
    commands
        .entity(control)
        .insert(DiplomacyRadio(mode))
        .observe(on_diplomacy_radio.run_if(screen_accepts_input()));
}

fn on_diplomacy_radio(
    change: On<ValueChange<bool>>,
    radios: Query<&DiplomacyRadio>,
    screen: Single<&mut DiplomacyScreen>,
) {
    if !change.value {
        return;
    }
    let mode = radios.get(change.source).expect("bound diplomacy choice").0;
    if screen.topic() == mode.topic() {
        screen
            .into_inner()
            .map_unchanged(|screen| &mut screen.mode)
            .set_if_neq(mode);
    }
}

fn spawn_diplomacy_map_icons(
    commands: &mut Commands,
    map: Entity,
    icon_atlas: Handle<Image>,
    nations: &Nations,
) {
    for (nation, _) in nations.common_states() {
        for kind in [
            DiplomacyNationIconKind::Compatibility,
            DiplomacyNationIconKind::Order,
            DiplomacyNationIconKind::Boycott,
        ] {
            commands.spawn((
                Node {
                    position_type: PositionType::Absolute,
                    width: Val::Px(16.0),
                    height: Val::Px(16.0),
                    ..default()
                },
                ImageNode::new(icon_atlas.clone()),
                Visibility::Hidden,
                Pickable::IGNORE,
                ChildOf(map),
                DiplomacyNationIcon { nation, kind },
            ));
        }
    }
}

fn diplomacy_offer_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    screen: Single<&DiplomacyScreen>,
    letter: Single<&DiplomacyLetter>,
    enabled: super::widgets::EnabledControls,
    mut commands: Commands,
) {
    if screen.mode != DiplomacyMode::Offers
        || !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let entity = match input.input.key_code {
        KeyCode::Enter | KeyCode::NumpadEnter => letter.accept,
        KeyCode::Escape => letter.reject,
        _ => return,
    };
    if enabled.contains(entity) {
        commands.trigger(Activate { entity });
    }
}

fn answer_diplomacy_offer<const ACCEPT: bool>(
    _: On<Activate>,
    screen: Single<&DiplomacyScreen>,
    turn: TurnResponse,
) {
    if screen.mode == DiplomacyMode::Offers {
        turn.answer(|game| game.answer_diplomacy_prompt(ACCEPT));
    }
}

fn pose_next_letter(mut screen: Single<&mut DiplomacyScreen>, session: Res<GameSession>) {
    screen.pose_pending(&session.game);
}

#[derive(EntityEvent)]
struct DiplomacyTarget {
    entity: Entity,
    mode: DiplomacyMode,
    nation: NationId,
    control: bool,
}

fn on_diplomacy_map_click(
    click: On<PointerClick>,
    screen: Single<&DiplomacyScreen>,
    keys: Res<ButtonInput<KeyCode>>,
    session: Res<GameSession>,
    mut commands: Commands,
) {
    if click.original_event_target() == click.entity
        && let Some(nation) = click
            .hit
            .position
            .and_then(|position| nation_at_normalized(&session.game, position.truncate()))
    {
        // A later radio press can change the selected order before the
        // foreground check runs. Keep the order, hit and modifier together.
        commands.trigger(DiplomacyTarget {
            entity: click.entity,
            mode: screen.mode,
            nation,
            control: keys.any_pressed([KeyCode::ControlLeft, KeyCode::ControlRight]),
        });
    }
}

fn apply_diplomacy_target(
    click: On<DiplomacyTarget>,
    mut audio: RetailAudioAssets,
    screen: Single<&mut DiplomacyScreen>,
    mut session: ResMut<GameSession>,
    mut commands: Commands,
) {
    let target = click.nation;
    let source = session.active_major_nation();
    let rejection = match click.mode {
        DiplomacyMode::Information { .. } | DiplomacyMode::Offers => {
            if screen.mode != click.mode {
                return;
            }
            let next = screen.inspecting(target);
            screen.into_inner().set_if_neq(next);
            None
        }
        DiplomacyMode::Council => return,
        DiplomacyMode::Treaty(policy) => {
            match session
                .game
                .toggle_player_diplomacy_policy(source, target, policy, false)
            {
                PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => {
                    spawn_diplomacy_notice(
                        &mut commands,
                        DiplomacyNotice::ConfirmEntanglement { target, policy },
                    );
                    return;
                }
                other => player_diplomacy_rejection(other),
            }
        }
        DiplomacyMode::Grant(grant) => player_diplomacy_rejection(
            session
                .game
                .toggle_player_diplomacy_grant(source, target, grant),
        ),
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott) => {
            player_diplomacy_rejection(session.game.toggle_player_colony_boycott(source, target))
        }
        DiplomacyMode::Trade(TradePolicyChoice::Policy(score)) => player_diplomacy_rejection(
            session
                .game
                .apply_player_trade_policy(source, target, score, click.control),
        ),
    };
    if let Some(rejection) = rejection {
        spawn_diplomacy_notice(&mut commands, DiplomacyNotice::Rejected(rejection));
    } else {
        audio.play(&mut commands, SoundId::new(4000));
    }
}

fn player_diplomacy_rejection(
    result: PlayerDiplomacyOrderResult,
) -> Option<PlayerDiplomacyRejection> {
    match result {
        PlayerDiplomacyOrderResult::Rejected(rejection)
        | PlayerDiplomacyOrderResult::NotApplied(rejection) => Some(rejection),
        PlayerDiplomacyOrderResult::Applied
        | PlayerDiplomacyOrderResult::SelectedNation
        | PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => None,
    }
}

fn sync_diplomacy_map_cursor(
    map: Single<(Ref<RelativeCursorPosition>, &mut RequestedCursor), With<DiplomacyMapPicture>>,
    screen: Single<Ref<DiplomacyScreen>>,
    session: Res<GameSession>,
) {
    let (cursor, mut requested) = map.into_inner();
    if !cursor.is_changed() && !screen.is_changed() && !session.is_changed() {
        return;
    }
    if !cursor.cursor_over() {
        requested.set_if_neq(RequestedCursor::Arrow);
        return;
    }
    let target = cursor
        .normalized
        .and_then(|point| nation_at_normalized(&session.game, point));
    let action = screen.map_action();
    let valid = target.is_some_and(|target| {
        session.game.player_diplomacy_map_action_is_valid(
            session.active_major_nation(),
            target,
            action,
        )
    });
    let id = diplomacy_map_cursor_resource_id(action, screen.mode.cursor_offset(), valid);
    requested.set_if_neq(RequestedCursor::TurnEvent(id));
}

/// `TDiplomacyMapView::HandleCursorHoverSelectionByChildHitTestAndFallback` cursor id.
fn diplomacy_map_cursor_resource_id(
    action: DiplomacyMapAction,
    row_offset: usize,
    valid: bool,
) -> u16 {
    if !valid {
        return DIPLOMACY_IDLE_CURSOR;
    }
    let mut resource_id = DIPLOMACY_CURSOR_BY_ACTION[action];
    if matches!(
        action,
        DiplomacyMapAction::TradeSubsidy
            | DiplomacyMapAction::OneTimeGrant
            | DiplomacyMapAction::RecurringGrant
    ) {
        resource_id += u16::try_from(row_offset).expect("diplomacy grant row fits u16");
    }
    resource_id
}

fn spawn_diplomacy_notice(commands: &mut Commands, notice: DiplomacyNotice) -> Entity {
    let root = spawn_linger_dialog(commands, AppState::Diplomacy);
    commands.run_system_cached_with(bind_diplomacy_notice, (root, notice));
    root
}

fn bind_diplomacy_notice(
    In((root, notice)): In<(Entity, DiplomacyNotice)>,
    mut commands: Commands,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    let player = session.active_major_nation().nation();
    match notice {
        DiplomacyNotice::Rejected(rejection) => {
            linger.set_minister(&mut commands, &mut assets, player, Minister::Foreign);
            linger.set_notice_body(
                &mut commands,
                &assets,
                assets.get_string(0x2754, (rejection.proposal_mode() - 1) as u16),
            );
        }
        DiplomacyNotice::ConfirmEntanglement { target, policy } => {
            let title = assets.get_string(0x275d, 5);
            linger.set_minister_heading(
                &mut commands,
                &mut assets,
                player,
                Minister::Foreign,
                MinisterHeading::Report(title),
            );
            let body = diplomacy_entanglement_body(&session.game, &assets, target, policy);
            linger.set_confirmation_body(&mut commands, &assets, body);
            let accept = move |_: On<DialogChoice>,
                               mut session: ResMut<GameSession>,
                               mut commands: Commands,
                               mut audio: RetailAudioAssets| {
                let source = session.active_major_nation();
                let result = session
                    .game
                    .toggle_player_diplomacy_policy(source, target, policy, true);
                if let Some(rejection) = player_diplomacy_rejection(result) {
                    spawn_diplomacy_notice(&mut commands, DiplomacyNotice::Rejected(rejection));
                } else {
                    audio.play(&mut commands, SoundId::new(4000));
                }
            };
            commands.entity(linger.okay).observe(accept);
        }
    }
}

fn diplomacy_entanglement_body(
    state: &GameState,
    assets: &RetailAssetsResource,
    target: NationId,
    policy: DiplomacyPolicy,
) -> String {
    let target_name = state.nations().display_name(target).unwrap_or("");
    let intro_index = if policy == DiplomacyPolicy::Alliance {
        0
    } else {
        4
    };
    let intro = assets.fill_brackets(&assets.get_string(0x275d, intro_index), &[target_name]);
    let mut names = String::new();
    for major in MajorNationId::all() {
        if state.diplomacy().relationships[target][major.nation()] != DiplomaticRelationship::War {
            continue;
        }
        let Some(name) = state.nations().display_name(major.nation()) else {
            continue;
        };
        names.push_str("   ");
        names.push_str(assets.assets().language().plain_country_name(name));
        names.push('\n');
    }
    format!("{intro}\n{names}")
}

fn nation_label(state: &GameState, nation: NationId) -> String {
    state
        .nations()
        .display_name(nation)
        .unwrap_or("")
        .to_string()
}

fn diplomacy_offer_message(
    state: &GameState,
    assets: &RetailAssetsResource,
    prompt: DiplomacyOfferPrompt,
) -> String {
    let target = nation_label(state, prompt.source);
    let (group, index) = match prompt.policy {
        DiplomacyPolicy::JoinEmpire => (0x274a, 0),
        DiplomacyPolicy::Alliance if prompt.warns_of_entanglements(state) => (0x274a, 8),
        DiplomacyPolicy::Alliance => (0x274a, 1),
        DiplomacyPolicy::NonAggressionPact => (0x274a, 2),
        DiplomacyPolicy::PeaceTreaty if prompt.warns_of_entanglements(state) => (0x274a, 9),
        DiplomacyPolicy::PeaceTreaty => (0x274a, 3),
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => (0x274a, 4),
        // A saved proposal queue can also contain unilateral orders.
        // TOffersPanelView::PoseOffer opens the sheet with no template for these.
        DiplomacyPolicy::DeclareWar
        | DiplomacyPolicy::BuildConsulate
        | DiplomacyPolicy::BuildEmbassy => return String::new(),
    };
    assets.fill_brackets(&assets.get_string(group, index), &[&target, &target])
}

fn diplomacy_war_join_message(
    state: &GameState,
    assets: &RetailAssetsResource,
    prompt: DiplomacyWarJoinPrompt,
) -> String {
    let minor = nation_label(state, prompt.target);
    let enemy = nation_label(state, prompt.source);
    let entangled = prompt.warns_of_entanglements(state);
    let (index, args): (u16, [&str; 4]) = match prompt.kind {
        DiplomacyWarJoinKind::DefendMinor => {
            (if entangled { 4 } else { 0 }, [&enemy, &minor, &enemy, ""])
        }
        DiplomacyWarJoinKind::JoinTargetAlly => (
            if entangled { 5 } else { 1 },
            [&enemy, &minor, &minor, &enemy],
        ),
        DiplomacyWarJoinKind::JoinSourceAlly => (2, [&enemy, &minor, &enemy, &minor]),
        DiplomacyWarJoinKind::AnnexMinor => (
            if entangled { 8 } else { 3 },
            [&minor, &enemy, &minor, &minor],
        ),
    };
    assets.fill_brackets(&assets.get_string(0x2729, index), &args)
}

/// Dynamic diplomacy panel text updated by [`sync_diplomacy_panel_text`].
#[derive(Component)]
struct DiplomacyPanelContent {
    export_icons: [Entity; 4],
    overlay_title: Entity,
    information_name: Entity,
    information_status: Entity,
    information_labels: [Entity; 3],
    information_values: [Entity; 3],
    grants_total: Entity,
    council_title: Entity,
    council_labels: [Entity; 3],
    council_values: [Entity; 3],
}

/// Bevy text positioned at bind time. Centered/right-aligned labels keep
/// [`DiplomacyPanelText`] so [`layout_diplomacy_panel_text`] can adjust origin.
#[derive(Component)]
struct DiplomacyPanelText {
    origin: IVec2,
    alignment: Justify,
}

#[allow(clippy::too_many_arguments)]
fn spawn_panel_text(
    commands: &mut Commands,
    assets: &RetailTextAssets,
    panel: Entity,
    text: String,
    origin: IVec2,
    preset: RetailTextStylePreset,
    alignment: Justify,
) -> Entity {
    let (font, _layout, line_height, _) = assets.text_style(preset);
    let logical_height = resolve_retail_text_style(preset)
        .map(|style| style.logical_pixel_height)
        .unwrap_or(14);
    let mut entity = commands.spawn((
        Node {
            position_type: PositionType::Absolute,
            left: px(origin.x),
            top: px((origin.y - logical_height) as f32),
            ..default()
        },
        Text::new(text),
        font,
        TextLayout::justify(alignment),
        line_height,
        TextColor(assets.palette_color(0xd2)),
        TextShadow {
            offset: Vec2::ONE,
            color: assets.palette_color(0x13),
        },
        Pickable::IGNORE,
        ChildOf(panel),
    ));
    if matches!(alignment, Justify::Center | Justify::Right) {
        entity.insert(DiplomacyPanelText { origin, alignment });
    }
    entity.id()
}

/// Retail draws a single intrinsic string at its measured origin.  Bevy needs
/// one layout pass before the corresponding centered/right-aligned origin is
/// known; no fabricated wrapping rectangle is involved.
fn layout_diplomacy_panel_text(
    mut labels: Query<(&DiplomacyPanelText, &ComputedNode, &mut Node), Changed<ComputedNode>>,
) {
    for (label, computed, mut node) in &mut labels {
        let width = computed.size.x * computed.inverse_scale_factor();
        if width <= 0.0 {
            continue;
        }
        let left = match label.alignment {
            Justify::Center => label.origin.x as f32 - width / 2.0,
            Justify::Right => label.origin.x as f32 - width,
            _ => label.origin.x as f32,
        };
        if node.left != px(left) {
            node.left = px(left);
        }
    }
}

fn sync_diplomacy_panel_text(
    session: Res<GameSession>,
    screen: Single<&DiplomacyScreen>,
    panels: Single<&DiplomacyPanelContent>,
    mut texts: Query<&mut Text>,
    mut visibilities: Query<&mut Visibility>,
    mut images: Query<&mut ImageNode>,
    mut assets: RetailUiAssets,
) {
    let state = &session.game;
    let mut write = |entity, value: String| {
        texts
            .get_mut(entity)
            .expect("bound diplomacy panel text")
            .set_if_neq(Text(value));
    };
    match screen.topic() {
        DiplomacyTopic::Information => {
            let (name, status, labels, values) =
                diplomacy_information(state, screen.framed_nation, &assets);
            let exports = match screen.mode {
                DiplomacyMode::Information {
                    overlay: DiplomacyInformationOverlay::Trade,
                } => state.diplomacy_exports(screen.framed_nation),
                _ => [None; 4],
            };
            for (entity, resource) in panels.export_icons.into_iter().zip(exports) {
                let mut visible = visibilities.get_mut(entity).expect("bound export icon");
                if let Some(resource) = resource {
                    images
                        .get_mut(entity)
                        .expect("bound export icon")
                        .map_unchanged(|node| &mut node.image)
                        .set_if_neq(assets.keyed_picture(resource.material_picture(), 0x10));
                    visible.set_if_neq(Visibility::Inherited);
                } else {
                    visible.set_if_neq(Visibility::Hidden);
                }
            }
            let caption = match screen.mode {
                DiplomacyMode::Information {
                    overlay: DiplomacyInformationOverlay::RelationshipNotch,
                } => Some(0xd),
                DiplomacyMode::Information {
                    overlay: DiplomacyInformationOverlay::Trade,
                } => Some(0x11),
                DiplomacyMode::Information {
                    overlay: DiplomacyInformationOverlay::RelationshipType,
                } => Some(0x1f),
                _ => None,
            };
            write(
                panels.overlay_title,
                caption.map_or_else(String::new, |offset| {
                    assets.fill_brackets(&assets.get_string(0x2733, offset), &[&name])
                }),
            );
            write(panels.information_name, name);
            write(panels.information_status, status);
            for (entity, label) in panels.information_labels.into_iter().zip(labels) {
                write(entity, label);
            }
            for (entity, value) in panels.information_values.into_iter().zip(values) {
                write(entity, value);
            }
        }
        DiplomacyTopic::Grants => {
            let economy = &state.nations().major(session.active_major_nation()).economy;
            write(
                panels.grants_total,
                format!(
                    "{} {}",
                    assets.get_string(0x2733, 0x25),
                    format_currency(economy.grant_total_cost)
                ),
            );
        }
        DiplomacyTopic::Council => {
            let council = council_panel_text(state, &assets);
            write(panels.council_title, council.title);
            let visible = if council.rows.is_some() {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            };
            for entity in panels
                .council_labels
                .into_iter()
                .chain(panels.council_values)
            {
                visibilities
                    .get_mut(entity)
                    .expect("bound council row")
                    .set_if_neq(visible);
            }
            if let Some(rows) = council.rows {
                for (row, (label, value)) in rows.into_iter().enumerate() {
                    write(panels.council_labels[row], label);
                    write(panels.council_values[row], value);
                }
            }
        }
        DiplomacyTopic::Treaties | DiplomacyTopic::Trade | DiplomacyTopic::Offers => {}
    }
}

fn render_diplomacy_letter(
    mut text: Single<&mut Text, With<DiplomacyLetter>>,
    session: Res<GameSession>,
    assets: Res<RetailAssetsResource>,
) {
    let game = &session.game;
    text.0 = match game.diplomacy_phase_result() {
        DiplomacyPhaseResult::Offer(prompt) => diplomacy_offer_message(game, &assets, prompt),
        DiplomacyPhaseResult::WarJoin(prompt) => diplomacy_war_join_message(game, &assets, prompt),
        DiplomacyPhaseResult::Resolved => unreachable!("bound letter requires a diplomacy prompt"),
    };
}

fn enable_letter_controls(
    mut commands: Commands,
    screen: Single<&DiplomacyScreen>,
    letter: Single<&DiplomacyLetter>,
    disabled: Query<(), With<InteractionDisabled>>,
) {
    let enabled = screen.mode == DiplomacyMode::Offers;
    for entity in [letter.accept, letter.reject] {
        if enabled && disabled.contains(entity) {
            commands.entity(entity).remove::<InteractionDisabled>();
        } else if !enabled && !disabled.contains(entity) {
            commands.entity(entity).insert(InteractionDisabled);
        }
    }
}

fn render_diplomacy_chrome(
    mut commands: Commands,
    screen: Single<&DiplomacyScreen>,
    view: Single<&DiplomacyView>,
    mut nodes: Query<&mut Node>,
    mut images: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
    radios: Query<(Entity, &DiplomacyRadio, Has<Checked>)>,
) {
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
    for (entity, left) in [(view.left_bracket, true), (view.right_bracket, false)] {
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
        .get_mut(view.map_key)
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

fn sync_diplomacy_information(
    session: Res<GameSession>,
    screen: Single<&DiplomacyScreen>,
    mut icons: Query<(
        &DiplomacyNationIcon,
        &mut ImageNode,
        &mut Node,
        &mut Visibility,
    )>,
) {
    let state = &session.game;
    let Some(framed) = state.nations().common(screen.framed_nation) else {
        for (_, _, _, mut visibility) in &mut icons {
            visibility.set_if_neq(Visibility::Hidden);
        }
        return;
    };
    let framed_economy = MajorNationId::from_nation(screen.framed_nation)
        .and_then(|major| state.nations().try_major(major))
        .map(|major| &major.economy);
    let overlay = screen.mode.overlay();
    for (icon, image, mut node, mut visibility) in &mut icons {
        let trade_policy = framed.trade_policy_by_nation[icon.nation];
        let colony_boycott = overlay == DiplomacyInformationOverlay::Trade
            && framed_economy.is_some_and(|economy| economy.colony_boycott_flags[icon.nation] != 0);
        let (atlas_offset, left_offset, top_offset) = match icon.kind {
            DiplomacyNationIconKind::Compatibility => {
                let level = state.diplomacy().mission_levels[screen.framed_nation][icon.nation];
                let atlas_offset = if overlay == DiplomacyInformationOverlay::Owner {
                    None
                } else {
                    match level {
                        DiplomaticMissionLevel::None => None,
                        DiplomaticMissionLevel::TradeConsulate => Some(0x170),
                        DiplomaticMissionLevel::Embassy => Some(0x180),
                    }
                };
                (atlas_offset, 0.0, -8.0)
            }
            DiplomacyNationIconKind::Order => {
                let atlas_offset = match overlay {
                    DiplomacyInformationOverlay::RelationshipType => {
                        framed_economy.and_then(|economy| {
                            economy.diplomacy_policy_by_nation[icon.nation]
                                .map(diplomacy_policy_icon_offset)
                        })
                    }
                    DiplomacyInformationOverlay::Trade
                        if trade_policy == TradePolicyScore::BOYCOTT && colony_boycott =>
                    {
                        Some(0x190)
                    }
                    DiplomacyInformationOverlay::Trade => trade_policy_icon_offset(trade_policy),
                    DiplomacyInformationOverlay::RelationshipNotch => {
                        framed_economy.and_then(|economy| {
                            economy.diplomacy_grants_by_nation[icon.nation]
                                .and_then(diplomacy_grant_icon_offset)
                        })
                    }
                    DiplomacyInformationOverlay::Owner => None,
                };
                (atlas_offset, 0.0, 8.0)
            }
            DiplomacyNationIconKind::Boycott => (
                (colony_boycott && trade_policy != TradePolicyScore::BOYCOTT).then_some(0xc0),
                if trade_policy == TradePolicyScore::NEUTRAL {
                    0.0
                } else {
                    16.0
                },
                8.0,
            ),
        };
        let Some(atlas_offset) = atlas_offset else {
            visibility.set_if_neq(Visibility::Hidden);
            continue;
        };
        let Some(anchor) = icon.anchor(state.nations()) else {
            visibility.set_if_neq(Visibility::Hidden);
            continue;
        };
        let (row, column) = state.map().geometry().row_column(anchor);
        let scale = super::diplomacy_map::DIPLOMACY_TILE_SCALE as f32;
        let left = px(f32::from(column) * scale - 8.0 + left_offset);
        let top = px(f32::from(row) * scale + top_offset);
        if (node.left, node.top) != (left, top) {
            node.left = left;
            node.top = top;
        }
        image
            .map_unchanged(|image| &mut image.rect)
            .set_if_neq(Some(Rect::new(
                atlas_offset as f32,
                0.0,
                (atlas_offset + 16) as f32,
                16.0,
            )));
        visibility.set_if_neq(Visibility::Inherited);
    }
}

fn render_diplomacy_map(
    mut commands: Commands,
    session: Res<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut images: ResMut<Assets<Image>>,
    screen: Single<&DiplomacyScreen>,
    map: Single<(Entity, &mut DiplomacyMapPicture, Option<&ImageNode>)>,
) {
    let (entity, mut map, image_node) = map.into_inner();
    let state = &session.game;
    let framed = screen.framed_nation;
    let fills = match screen.mode.overlay() {
        DiplomacyInformationOverlay::RelationshipNotch => Some(NationTable::from_fn(|nation| {
            standing_palette(state.diplomacy_standing(framed, nation))
        })),
        DiplomacyInformationOverlay::RelationshipType => Some(NationTable::from_fn(|nation| {
            diplomacy_relationship_fill(state, framed, nation)
        })),
        DiplomacyInformationOverlay::Owner | DiplomacyInformationOverlay::Trade => None,
    };
    let paint = MapPaint { framed, fills };
    let owner = diplomacy_map_owners(state);
    // Radio changes do not affect borders. A session change can affect them,
    // but submitting a grant or changing a subsidy usually leaves them alone.
    if map.paint.is_none()
        || (session.is_changed() && !map.bands.iter().copied().eq(map_bands(&owner)))
    {
        map.bands.clear();
        map.bands.extend(map_bands(&owner));
    } else if map.paint.as_ref() == Some(&paint) {
        return;
    }
    let picture = if let Some(fills) = &paint.fills {
        let colors = map.bands.iter().map(|&(id, bounds)| {
            let ink = if id == framed {
                TileInk::Framed(fills[id])
            } else {
                TileInk::Fill(fills[id])
            };
            (ink, bounds)
        });
        paint_bands(colors, |tile| owner(tile) == Some(framed))
    } else {
        country_picture(&map.bands, owner, framed, |id| assets.indexed_picture(id)).0
    };
    map.paint = Some(paint);
    super::retail::raster::draw_map_image(
        &mut commands,
        &mut images,
        entity,
        image_node,
        &picture,
        assets.default_dib_palette(),
        Some(0x10),
    );
}

// TInfoPanelView::Draw reports political status on its own line. Colonies
// still display their favorite trading nation underneath the owner's name.
fn diplomacy_information(
    state: &GameState,
    nation: NationId,
    assets: &RetailAssetsResource,
) -> (String, String, [String; 3], [String; 3]) {
    let get = |offset| assets.get_string(0x2733, offset);
    let plain = |name| {
        assets
            .assets()
            .language()
            .plain_country_name(name)
            .to_owned()
    };
    let name = state
        .nations()
        .display_name(nation)
        .map(plain)
        .unwrap_or_default();
    let mut labels = [get(1), String::new(), String::new()];
    let mut values = [
        state
            .nations()
            .owned_region_count(nation)
            .unwrap_or_default()
            .to_string(),
        String::new(),
        String::new(),
    ];
    let Some(status) = state.nations().country_status(nation) else {
        return (name, String::new(), labels, values);
    };
    let status_text = match status {
        CountryStatus::ColonyOf(master) => {
            let master = state.nations().display_name(master).unwrap_or_default();
            assets.fill_brackets(&get(0x16), &[master])
        }
        CountryStatus::ProtectorateOf(_) => get(0x17),
        CountryStatus::Independent => String::new(),
    };
    let anarchy = matches!(status, CountryStatus::ProtectorateOf(_));
    if let Some(major) = MajorNationId::from_nation(nation) {
        labels[1] = get(2);
        labels[2] = get(3);
        values[1] = get(0x19 + u16::from(state.diplomacy_military_power_band(major)));
        if !anarchy {
            values[2] = get(0x19 + u16::from(state.diplomacy_industry_band(major)));
        }
    } else if !anarchy {
        labels[1] = get(0x61);
        labels[2] = get(0x62);
        values[2] = state
            .favorite_trade_partner(MinorNationId::new(nation.get()))
            .and_then(|partner| state.nations().display_name(partner.nation()))
            .map_or_else(|| get(0x18), plain);
    }
    (name, status_text, labels, values)
}

fn diplomacy_grant_icon_offset(grant: DiplomacyGrant) -> Option<usize> {
    let row = DiplomacyGrant::PLAYER_AMOUNTS
        .iter()
        .position(|amount| *amount == grant.amount)?;
    Some((if grant.recurring { 17 + row } else { 13 + row }) * 16)
}

fn diplomacy_policy_icon_offset(policy: DiplomacyPolicy) -> usize {
    match policy {
        DiplomacyPolicy::JoinEmpire | DiplomacyPolicy::JoinEmpireWithWarEntanglements => 0x40,
        DiplomacyPolicy::Alliance => 0x30,
        DiplomacyPolicy::NonAggressionPact => 0x20,
        DiplomacyPolicy::PeaceTreaty => 0x00,
        DiplomacyPolicy::DeclareWar => 0x10,
        DiplomacyPolicy::BuildConsulate => 0x150,
        DiplomacyPolicy::BuildEmbassy => 0x160,
    }
}

fn trade_policy_icon_offset(policy: TradePolicyScore) -> Option<usize> {
    TradePolicyScore::PLAYER_CHOICES
        .iter()
        .position(|candidate| *candidate == policy)
        .map(|row| (row + 5) * 16)
}

fn diplomacy_relationship_fill(state: &GameState, framed: NationId, nation: NationId) -> u8 {
    if nation == framed {
        return RELATIONSHIP_SELF_PALETTE;
    }
    relationship_type_palette(state.diplomacy().relationships[framed][nation])
}

fn relationship_type_palette(relationship: DiplomaticRelationship) -> u8 {
    // Mode-4 fills use `g_aDiplomacyRelationPaletteColorCodes` through `TViewMgr::GetColor`.
    match relationship {
        DiplomaticRelationship::Alliance => 0x1b,
        DiplomaticRelationship::NonAggressionPact => 0x21,
        DiplomaticRelationship::Peace => 0x29,
        DiplomaticRelationship::JoinedEmpire => 0x22,
        DiplomaticRelationship::War => 0x17,
    }
}

struct CouncilPanelText {
    title: String,
    rows: Option<[(String, String); 3]>,
}

fn council_panel_text(state: &GameState, assets: &RetailAssetsResource) -> CouncilPanelText {
    let congress = &state.diplomacy().congress;
    if let (Some(chairman), Some(counterpart)) = (congress.chairman, congress.counterpart) {
        let decade = (state.turn().economic_turn / 4) / 10 * 10 + 1815;
        CouncilPanelText {
            title: assets.fill_brackets(&assets.get_string(0x2733, 0x35), &[&decade.to_string()]),
            rows: Some([
                (
                    format!(
                        "{}:",
                        state
                            .nations()
                            .display_name(chairman.nation())
                            .unwrap_or("")
                    ),
                    congress.chairman_support.to_string(),
                ),
                (
                    format!(
                        "{}:",
                        state
                            .nations()
                            .display_name(counterpart.nation())
                            .unwrap_or("")
                    ),
                    congress.counterpart_support.to_string(),
                ),
                (
                    assets.get_string(0x2733, 0x36),
                    congress.neutral_support.to_string(),
                ),
            ]),
        }
    } else {
        CouncilPanelText {
            title: assets.get_string(0x2733, 0x34),
            rows: None,
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use indexmap::IndexMap;

    #[test]
    fn relationship_type_fill_uses_get_color_of_retail_relation_codes() {
        assert_eq!(
            relationship_type_palette(DiplomaticRelationship::Alliance),
            0x1b
        );
        assert_eq!(
            relationship_type_palette(DiplomaticRelationship::NonAggressionPact),
            0x21
        );
        assert_eq!(
            relationship_type_palette(DiplomaticRelationship::Peace),
            0x29
        );
        assert_eq!(
            relationship_type_palette(DiplomaticRelationship::JoinedEmpire),
            0x22
        );
        assert_eq!(relationship_type_palette(DiplomaticRelationship::War), 0x17);
    }

    #[test]
    fn treaty_radio_value_change_selects_that_pact() {
        let mut app = App::new();
        app.init_resource::<NextState<AppState>>();
        let screen = app.world_mut().spawn(DiplomacyScreen {
            framed_nation: NationId::new(0),
            mode: DiplomacyMode::Treaty(DiplomacyPolicy::BuildConsulate),
        });
        let screen_id = screen.id();
        let mode = DiplomacyMode::Treaty(DiplomacyPolicy::NonAggressionPact);
        let radio = app.world_mut().spawn_empty().id();
        bind_diplomacy_radio(&mut app.world_mut().commands(), radio, mode);
        app.world_mut().commands().trigger(ValueChange {
            source: radio,
            value: true,
            is_final: true,
        });
        app.world_mut().flush();

        let screen = app
            .world()
            .entity(screen_id)
            .get::<DiplomacyScreen>()
            .unwrap();
        assert_eq!(
            screen.mode,
            DiplomacyMode::Treaty(DiplomacyPolicy::NonAggressionPact)
        );
        assert_eq!(screen.map_action(), DiplomacyMapAction::NonAggressionPact);
    }

    #[test]
    fn idle_cursor_when_the_pointer_is_not_over_a_nation() {
        let mut parts = fixture_parts();
        parts.map[TileId::new(0)].owner_nation = None;
        let game = GameState::from_parts(parts);
        let mut app = App::new();
        app.world_mut().spawn(DiplomacyScreen::open(&game));
        let map = app
            .world_mut()
            .spawn((
                DiplomacyMapPicture::default(),
                RelativeCursorPosition {
                    cursor_over: true,
                    normalized: Some(Vec2::splat(-0.5)),
                },
            ))
            .id();
        app.insert_resource(GameSession::new(game))
            .add_systems(Update, sync_diplomacy_map_cursor);
        app.update();
        assert_eq!(
            *app.world().get::<RequestedCursor>(map).unwrap(),
            RequestedCursor::TurnEvent(DIPLOMACY_IDLE_CURSOR)
        );
    }

    #[test]
    fn invalid_target_uses_the_idle_diplomacy_cursor() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::Alliance, 0, false),
            DIPLOMACY_IDLE_CURSOR
        );
    }

    #[test]
    fn inspect_and_treaty_actions_use_the_retail_cursor_ids() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::InspectNation, 0, true),
            0x3f3
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::DeclareWar, 0, true),
            0x405
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::BuildEmbassy, 0, true),
            0x41a
        );
    }

    #[test]
    fn grant_and_subsidy_rows_offset_the_base_cursor_id() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::OneTimeGrant, 3, true),
            0x414
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::RecurringGrant, 1, true),
            0x416
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(DiplomacyMapAction::TradeSubsidy, 2, true),
            0x40b
        );
    }

    #[test]
    fn diplomacy_choices_use_the_same_row_for_controls_cursors_and_icons() {
        for (row, amount) in DiplomacyGrant::PLAYER_AMOUNTS.into_iter().enumerate() {
            for recurring in [false, true] {
                let mode = diplomacy_grant_mode(row * 2 + usize::from(recurring));
                let grant = DiplomacyGrant { amount, recurring };
                assert_eq!(mode, DiplomacyMode::Grant(grant));
                assert_eq!(mode.cursor_offset(), row);
                let base = if recurring { 0x110 } else { 0xd0 };
                assert_eq!(diplomacy_grant_icon_offset(grant), Some(base + row * 16));
            }
        }
        for (row, score) in TradePolicyScore::PLAYER_CHOICES.into_iter().enumerate() {
            let mode = DiplomacyMode::Trade(TradePolicyChoice::Policy(score));
            assert_eq!(mode.cursor_offset(), row);
            assert_eq!(trade_policy_icon_offset(score), Some(0x50 + row * 16));
        }
        assert_eq!(trade_policy_icon_offset(TradePolicyScore::NEUTRAL), None);
    }

    use crate::ui::test_support::beginning_of_game_parts;

    fn fixture_parts() -> GameStateParts {
        beginning_of_game_parts()
    }

    fn rebuild_nations(
        parts: &mut GameStateParts,
        mutate: impl Fn(MajorNationId, &mut MajorNation),
    ) {
        let majors = MajorNationTable::from_fn(|id| {
            let mut major = parts.nations.major(id).clone();
            mutate(id, &mut major);
            major
        });
        let minors = MinorNationId::all()
            .filter_map(|id| parts.nations.minor(id).cloned().map(|minor| (id, minor)))
            .collect::<IndexMap<_, _>>();
        parts.nations = Nations::new(majors, minors);
    }

    #[test]
    fn diplomacy_icons_share_the_saved_label_anchor_but_missions_stay_at_home() {
        use DiplomacyNationIconKind::*;

        let mut parts = fixture_parts();
        let home = TileId::new(53);
        let saved = TileId::new(1400);
        rebuild_nations(&mut parts, |id, major| {
            major.common.home_tile = Some(home);
            major.common.overlay_anchor_tile = (id.get() == 0).then_some(saved);
        });
        let anchor = |slot, kind| {
            DiplomacyNationIcon {
                nation: NationId::new(slot),
                kind,
            }
            .anchor(&parts.nations)
        };
        for kind in [Order, Boycott] {
            assert_eq!(anchor(0, kind), Some(saved));
            assert_eq!(anchor(1, kind), None);
        }
        assert_eq!(anchor(0, Compatibility), Some(home));
        assert_eq!(anchor(1, Compatibility), Some(home));
    }

    fn alliance_offer_state() -> GameState {
        alliance_offers(1)
    }

    fn alliance_offers(count: usize) -> GameState {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation)
            .expect("beginning-of-game fixture names a major nation");
        let computers = MajorNationId::all()
            .filter(|id| *id != player)
            .take(count)
            .collect::<Vec<_>>();
        rebuild_nations(&mut parts, |id, major| {
            if !computers.contains(&id) {
                return;
            }
            major.auto = Some(AutoGreatPowerState::default());
            major.economy.diplomacy_policy_by_nation[player.nation()] =
                Some(DiplomacyPolicy::Alliance);
        });
        let mut state = GameState::from_parts(parts);
        let TurnStop::DiplomacyOffer = state.finish_player_orders(true) else {
            panic!("alliance offer must stop for the diplomacy-offer dialog");
        };
        state
    }

    fn war_join_state() -> GameState {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation)
            .expect("beginning-of-game fixture names a major nation");
        let computer = MajorNationId::new(if player.get() == 0 { 1 } else { 0 });
        let minor = NationId::new(7);
        rebuild_nations(&mut parts, |id, major| {
            if id != computer {
                return;
            }
            major.auto = Some(AutoGreatPowerState::default());
            major.economy.diplomacy_policy_by_nation[minor] = Some(DiplomacyPolicy::DeclareWar);
        });
        parts.diplomacy.mission_levels[player.nation()][minor] = DiplomaticMissionLevel::Embassy;
        parts.diplomacy.mission_levels[minor][player.nation()] = DiplomaticMissionLevel::Embassy;
        parts.diplomacy.standings[player.nation()][minor] = 0xff;
        parts.diplomacy.standings[minor][player.nation()] = 0xff;
        for other in MajorNationId::all() {
            if other == player {
                continue;
            }
            parts.diplomacy.mission_levels[minor][other.nation()] = DiplomaticMissionLevel::None;
            parts.diplomacy.standings[minor][other.nation()] = 0x5a;
        }
        let mut state = GameState::from_parts(parts);
        state.set_country_status(minor, CountryStatus::Independent);
        let TurnStop::DiplomacyWarJoin = state.finish_player_orders(true) else {
            panic!("declare-war on the favorite's minor must stop for the war-join dialog");
        };
        state
    }

    fn dialog_app(state: GameState) -> (App, Entity, Entity) {
        let screen = DiplomacyScreen::open(&state);
        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .add_plugins(bevy::state::app::StatesPlugin)
            .insert_resource(GameSession::new(state))
            .init_resource::<crate::ui::GamePreferences>()
            .insert_state(AppState::Diplomacy);
        app.world_mut().spawn(screen);
        let accept = app
            .world_mut()
            .spawn_empty()
            .observe(answer_diplomacy_offer::<true>)
            .id();
        let reject = app
            .world_mut()
            .spawn_empty()
            .observe(answer_diplomacy_offer::<false>)
            .id();
        app.world_mut().spawn(DiplomacyLetter { accept, reject });
        (app, accept, reject)
    }

    fn activate(app: &mut App, entity: Entity) {
        app.world_mut().commands().trigger(Activate { entity });
        app.world_mut().flush();
        app.update();
    }

    #[test]
    fn only_management_mode_allows_new_orders_while_browsing_topics() {
        use DiplomacyTopic::*;
        for (tab, incoming) in [
            (Information, Some(Information)),
            (Treaties, Some(Offers)),
            (Grants, None),
            (Trade, None),
            (Council, Some(Council)),
        ] {
            assert_eq!(tab.destination(false), Some(tab));
            assert_eq!(tab.destination(true), incoming);
        }
    }

    #[test]
    fn inspecting_another_nation_resets_the_overlay_but_preserves_the_letter() {
        let player = NationId::new(1);
        let other = NationId::new(6);
        let trade = DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Trade,
        };
        let mut screen = DiplomacyScreen {
            framed_nation: player,
            mode: trade,
        };
        screen = screen.inspecting(player);
        assert_eq!(screen.mode, trade);
        screen = screen.inspecting(other);
        assert_eq!(screen.framed_nation, other);
        assert_eq!(
            screen.mode,
            DiplomacyMode::from_topic(DiplomacyTopic::Information)
        );
        screen = screen
            .with_topic(DiplomacyTopic::Offers, player)
            .inspecting(NationId::new(7));
        assert_eq!(screen.framed_nation, NationId::new(7));
        assert_eq!(screen.mode, DiplomacyMode::Offers);
    }

    fn diplomacy_app(state: GameState) -> anyhow::Result<(App, Entity)> {
        let mut app = crate::ui::test_support::retail_app(AppState::Diplomacy)?;
        crate::ui::insert_game_session_world(app.world_mut(), state);
        app.add_plugins(DiplomacyPlugin);
        let window = app
            .world_mut()
            .spawn((Window::default(), PrimaryWindow))
            .id();
        app.update();
        Ok((app, window))
    }

    fn tagged(app: &mut App, tag: FourCc) -> Entity {
        use crate::ui::retail::RetailTag;
        app.world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, retail)| retail.0 == tag)
            .unwrap()
            .0
    }

    fn press_key(app: &mut App, window: Entity, key_code: KeyCode) {
        use bevy::input::keyboard::Key;
        let key = KeyboardInput {
            key_code,
            logical_key: match key_code {
                KeyCode::Escape => Key::Escape,
                KeyCode::Space => Key::Space,
                _ => Key::Enter,
            },
            state: ButtonState::Pressed,
            text: None,
            repeat: false,
            window,
        };
        app.world_mut()
            .trigger(FocusedInput::new(window, key, window));
        app.update();
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_the_first_foreground_choice_can_confirm_an_alliance() -> anyhow::Result<()> {
        use crate::ui::window::ModalWindow;
        use bevy::ecs::system::RunSystemOnce;

        let mut parts = fixture_parts();
        let player = parts.turn.active_nation;
        let source = MajorNationId::from_nation(player).unwrap();
        let mut others = MajorNationId::all()
            .map(MajorNationId::nation)
            .filter(|&nation| nation != player);
        let target = others.next().unwrap();
        let enemy = others.next().unwrap();
        parts.diplomacy.mission_levels[player][target] = DiplomaticMissionLevel::Embassy;
        parts.diplomacy.relationships[target][enemy] = DiplomaticRelationship::War;
        parts.diplomacy.relationships[enemy][target] = DiplomaticRelationship::War;
        let mut game = GameState::from_parts(parts);
        let policy = DiplomacyPolicy::Alliance;
        assert_eq!(
            game.toggle_player_diplomacy_policy(source, target, policy, false),
            PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation
        );
        let (mut app, _) = diplomacy_app(game)?;
        let order = |app: &App| {
            app.world()
                .resource::<GameSession>()
                .game
                .nations()
                .major(source)
                .economy
                .diplomacy_policy_by_nation[target]
        };
        let treaties = tagged(&mut app, fourcc!("trtt"));
        activate(&mut app, treaties);
        let alliance = tagged(&mut app, fourcc!("scr1"));
        app.world_mut().trigger(ValueChange {
            source: alliance,
            value: true,
            is_final: true,
        });
        for accept in [false, true] {
            for _ in 0..2 {
                click_nation(app.world_mut(), target)?;
            }
            app.world_mut().flush();
            app.update();
            let root = app
                .world_mut()
                .query_filtered::<Entity, With<ModalWindow>>()
                .single(app.world())?;
            let [okay, cancel] = app
                .world_mut()
                .run_system_once(move |tree: RetailTree| {
                    [fourcc!("okay"), fourcc!("cncl")].map(|tag| tree.find(root, tag))
                })
                .unwrap();

            let cover = app.world_mut().spawn(ModalWindow).id();
            app.world_mut().trigger(Activate { entity: okay });
            app.world_mut().flush();
            assert!(app.world().get_entity(root).is_ok());
            assert_eq!(order(&app), None);
            app.world_mut().despawn(cover);

            // A second confirmation would toggle the just-posted alliance off.
            for entity in [if accept { okay } else { cancel }, okay] {
                app.world_mut().trigger(Activate { entity });
            }
            app.world_mut().flush();
            assert!(app.world().get_entity(root).is_err());
            assert_eq!(order(&app), accept.then_some(policy));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn switching_overlays_replaces_the_map_key_and_restores_owner_names() -> anyhow::Result<()> {
        use crate::ui::retail::RetailTag;

        let mut parts = fixture_parts();
        let player = parts.turn.active_nation;
        for (good, count) in [
            (TradeCommodity::Clothing, 0),
            (TradeCommodity::Furniture, 5),
            (TradeCommodity::Hardware, 0),
            (TradeCommodity::Arms, 1),
        ] {
            parts.market.rows[good].maximum_offer_by_nation[player] = count;
        }
        let (mut app, _) = diplomacy_app(GameState::from_parts(parts))?;
        let mut keys = app
            .world_mut()
            .query::<(&DiplomacyView, &DiplomacyPanelContent)>();
        for (tag, offsets) in [
            (fourcc!("ovr4"), &[6, 7, 8, 9, 10, 11, 12][..]),
            (fourcc!("ovr1"), &[0xe, 0xf, 0x10]),
            (fourcc!("ovr2"), &[0x12, 0x13, 0x14, 0x15, 0x60]),
            (fourcc!("ovr0"), &[0x1e, 5]),
        ] {
            let radio = tagged(&mut app, tag);
            app.world_mut().trigger(ValueChange {
                source: radio,
                value: true,
                is_final: true,
            });
            app.update();

            let world = app.world();
            let (view, panel) = keys.single(world)?;
            let assets = world.resource::<RetailAssetsResource>();
            let owner = tag == fourcc!("ovr0");
            let mut labels = Vec::new();
            let mut names = 0;
            for &(_, entity) in &view.map_key_labels {
                if world.get::<Visibility>(entity) == Some(&Visibility::Hidden) {
                    continue;
                }
                if world.get::<RetailTag>(entity).is_some() {
                    names += 1;
                } else {
                    labels.push(world.get::<Text>(entity).unwrap().0.clone());
                }
            }
            assert_eq!(names, if owner { 7 } else { 0 });
            let showing = panel
                .export_icons
                .map(|entity| world.get::<Visibility>(entity) != Some(&Visibility::Hidden));
            let trade = tag == fourcc!("ovr2");
            assert_eq!(showing, [trade, trade, false, false]);
            assert_eq!(
                labels,
                offsets
                    .iter()
                    .map(|&offset| assets.get_string(0x2733, offset))
                    .collect::<Vec<_>>(),
            );
            let caption = &world.get::<Text>(panel.overlay_title).unwrap().0;
            assert_eq!(caption.is_empty(), owner);
            assert!(!caption.contains('['));
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn minister_notice_blocks_topic_changes_until_dismissed() -> anyhow::Result<()> {
        use bevy::ecs::system::RunSystemOnce;

        let (mut app, _) = diplomacy_app(GameState::from_parts(fixture_parts()))?;
        let treaties = tagged(&mut app, fourcc!("trtt"));
        let mut screens = app.world_mut().query::<&DiplomacyScreen>();
        let initial = screens.single(app.world())?.mode;
        let modal = spawn_diplomacy_notice(
            &mut app.world_mut().commands(),
            DiplomacyNotice::Rejected(PlayerDiplomacyRejection::EmbassyRequired),
        );
        app.world_mut().flush();
        app.update();
        let body = crate::ui::test_support::linger_body(app.world_mut(), modal);
        assert!(!app.world().get::<Text>(body).unwrap().0.is_empty());
        activate(&mut app, treaties);
        assert_eq!(screens.single(app.world())?.mode, initial);
        let [okay, cancel] = app
            .world_mut()
            .run_system_once(move |tree: RetailTree| {
                [fourcc!("okay"), fourcc!("cncl")].map(|tag| tree.find(modal, tag))
            })
            .unwrap();
        activate(&mut app, cancel);
        assert!(app.world().get_entity(modal).is_ok());
        activate(&mut app, okay);
        activate(&mut app, treaties);
        assert_eq!(
            screens.single(app.world())?.mode.topic(),
            DiplomacyTopic::Treaties
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn loaded_unilateral_order_keeps_an_empty_sheet_and_resumes_at_the_next_offer()
    -> anyhow::Result<()> {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let source = MajorNationId::all()
            .find(|&nation| nation != player)
            .unwrap()
            .nation();
        parts.pending.nations[player].proposals =
            [DiplomacyPolicy::BuildEmbassy, DiplomacyPolicy::Alliance]
                .map(|policy| DiplomacyProposal { source, policy })
                .into();
        let mut state = GameState::from_parts(parts);
        assert_eq!(state.finish_player_orders(true), TurnStop::DiplomacyOffer);
        let (mut app, _) = diplomacy_app(state)?;
        let mut letters = app.world_mut().query::<(&DiplomacyLetter, &Text)>();
        let (letter, text) = letters.single(app.world())?;
        assert!(text.0.is_empty());
        let reject = letter.reject;
        activate(&mut app, reject);
        let (letter, text) = letters.single(app.world())?;
        assert_eq!(letter.reject, reject);
        assert!(!text.0.is_empty());
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_a_displayed_letter_can_be_answered() -> anyhow::Result<()> {
        let (mut app, _) = diplomacy_app(alliance_offers(2))?;
        let mut expected = app.world().resource::<GameSession>().game.clone();
        let mut letters = app.world_mut().query::<(&DiplomacyLetter, &Text)>();
        let (letter, text) = letters.single(app.world())?;
        let first = text.0.clone();
        let (accept, reject) = (letter.accept, letter.reject);
        for button in [accept, reject] {
            assert_eq!(
                app.world().get::<ButtonClickSound>(button).unwrap().0,
                SoundId::new(5000)
            );
        }
        assert_eq!(
            expected.answer_diplomacy_prompt(true),
            TurnStop::DiplomacyOffer
        );
        let info = tagged(&mut app, fourcc!("inft"));
        for entity in [accept, info, reject] {
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert!(app.world().resource::<GameSession>().game == expected);
        let screen = app
            .world_mut()
            .query::<&DiplomacyScreen>()
            .single(app.world())?;
        assert_eq!(screen.mode, DiplomacyMode::Offers);
        let DiplomacyPhaseResult::Offer(prompt) = expected.diplomacy_phase_result() else {
            panic!("expected second alliance offer");
        };
        assert_eq!(screen.framed_nation, prompt.source);
        let (letter, text) = letters.single(app.world())?;
        assert_eq!((letter.accept, letter.reject), (accept, reject));
        assert_ne!(text.0, first);
        expected.answer_diplomacy_prompt(false);
        activate(&mut app, reject);
        assert!(app.world().resource::<GameSession>().game == expected);
        Ok(())
    }

    fn click_nation(world: &mut World, target: NationId) -> anyhow::Result<()> {
        let game = &world.resource::<GameSession>().game;
        let tile = TileId::all()
            .find(|&tile| game.map()[tile].owner_nation == Some(TileOwnerTag::from_nation(target)))
            .unwrap();
        let (row, column) = game.map().geometry().row_column(tile);
        let point =
            crate::ui::diplomacy_map::diplomacy_tile_pixel(row, column).as_vec2() + Vec2::splat(1.);

        let map = world
            .query_filtered::<Entity, With<DiplomacyMapPicture>>()
            .single(world)?;
        world.init_resource::<ButtonInput<KeyCode>>();
        let normalized = point / Vec2::new(DIPLOMACY_MAP_WIDTH as f32, DIPLOMACY_MAP_HEIGHT as f32)
            - Vec2::splat(0.5);
        // Delivery can occur after the pointer has moved off the original target.
        *world.get_mut::<RelativeCursorPosition>(map).unwrap() = RelativeCursorPosition::default();
        world.trigger(crate::ui::test_support::primary_click(map, normalized));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn alliance_warning_blocks_map_orders_until_cancelled_or_confirmed() -> anyhow::Result<()> {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut others = MajorNationId::all().filter(|&nation| nation != player);
        let target = others.next().unwrap().nation();
        let enemy = others.next().unwrap().nation();
        parts.diplomacy.mission_levels[player.nation()][target] = DiplomaticMissionLevel::Embassy;
        parts.diplomacy.relationships[target][enemy] = DiplomaticRelationship::War;
        parts.diplomacy.relationships[enemy][target] = DiplomaticRelationship::War;
        let (mut app, _) = diplomacy_app(GameState::from_parts(parts))?;
        let treaties = tagged(&mut app, fourcc!("trtt"));
        activate(&mut app, treaties);
        let alliance = tagged(&mut app, fourcc!("scr1"));
        app.world_mut().trigger(ValueChange {
            source: alliance,
            value: true,
            is_final: true,
        });
        let policy = |app: &App| {
            app.world()
                .resource::<GameSession>()
                .game
                .nations()
                .major(player)
                .economy
                .diplomacy_policy_by_nation[target]
        };
        click_nation(app.world_mut(), target)?;
        app.update();
        let mut warnings = app
            .world_mut()
            .query_filtered::<Entity, With<crate::ui::window::ModalWindow>>();
        let warning = warnings.single(app.world())?;
        let title = tagged(&mut app, fourcc!("titl"));
        let assets = app.world().resource::<RetailAssetsResource>();
        let heading = assets.fill_brackets(
            &assets.get_string(0x2749, 3),
            &[&assets.get_string(0x2749, 0)],
        );
        let suffix = assets.get_string(0x275d, 5);
        assert_eq!(
            app.world().get::<Text>(title).unwrap().0,
            format!("{heading}\n\n{suffix}")
        );
        click_nation(app.world_mut(), target)?;
        app.update();
        assert_eq!(warnings.single(app.world())?, warning);
        let cancel = tagged(&mut app, fourcc!("cncl"));
        activate(&mut app, cancel);
        assert_eq!(warnings.iter(app.world()).count(), 0);
        assert_eq!(policy(&app), None);
        click_nation(app.world_mut(), target)?;
        app.update();
        let okay = tagged(&mut app, fourcc!("okay"));
        activate(&mut app, okay);
        assert_eq!(policy(&app), Some(DiplomacyPolicy::Alliance));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn control_click_on_a_minor_sets_the_first_winning_subsidy() -> anyhow::Result<()> {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let target = NationId::new(7);
        parts.diplomacy.mission_levels[player.nation()][target] =
            DiplomaticMissionLevel::TradeConsulate;
        for major in MajorNationId::all() {
            parts.diplomacy.standings[target][major.nation()] =
                if major == player { 80 } else { 110 };
        }
        let mut state = GameState::from_parts(parts);
        state.set_country_status(target, CountryStatus::Independent);
        for major in MajorNationId::all() {
            state.set_trade_policy(major, target, TradePolicyScore::NEUTRAL);
        }
        let (mut app, _) = diplomacy_app(state)?;
        let trade = tagged(&mut app, fourcc!("trat"));
        activate(&mut app, trade);
        let other_policy = tagged(&mut app, fourcc!("trab"));
        let world = app.world_mut();
        world.init_resource::<ButtonInput<KeyCode>>();
        world
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(KeyCode::ControlRight);
        let policy = |world: &World| {
            world
                .resource::<GameSession>()
                .game
                .nations()
                .major(player)
                .common
                .trade_policy_by_nation[target]
        };
        click_nation(world, target)?;
        world
            .resource_mut::<ButtonInput<KeyCode>>()
            .release(KeyCode::ControlRight);
        world.flush();
        assert_eq!(policy(world), TradePolicyScore::new(50));

        click_nation(world, target)?;
        world.trigger(ValueChange {
            source: other_policy,
            value: true,
            is_final: true,
        });
        world.flush();
        assert_eq!(policy(world), TradePolicyScore::new(95));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn council_tab_reveals_previous_province_votes_only_while_open() -> anyhow::Result<()> {
        let mut parts = fixture_parts();
        let province = ProvinceId::all()
            .find(|&id| {
                let p = &parts.map.provinces[id];
                p.owner().is_some() && p.city_tile().is_some()
            })
            .unwrap();
        parts.diplomacy.influence_sides = ProvinceTable::default();
        parts.diplomacy.influence_sides[province] = Some(MajorNationId::new(3));
        parts.diplomacy.council_vote_tiers[province] = Some(6);
        let (mut app, _) = diplomacy_app(GameState::from_parts(parts))?;
        let layer = app
            .world_mut()
            .query::<&DiplomacyView>()
            .single(app.world())?
            .vote_layer;
        let [flag] = **app.world().get::<Children>(layer).unwrap() else {
            panic!("one province voted");
        };
        let visible = |app: &App| app.world().get::<InheritedVisibility>(flag).unwrap().get();
        assert!(!visible(&app));
        let council = tagged(&mut app, fourcc!("cout"));
        activate(&mut app, council);
        assert!(visible(&app));
        let info = tagged(&mut app, fourcc!("inft"));
        activate(&mut app, info);
        assert!(!visible(&app));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn treaty_radio_changes_keep_the_map_and_border_changes_refresh_picking() -> anyhow::Result<()>
    {
        let mut parts = fixture_parts();
        let tile = TileId::new(0);
        parts.map[tile].owner_nation = None;
        let (mut app, _) = diplomacy_app(GameState::from_parts(parts))?;
        let mut maps = app
            .world_mut()
            .query_filtered::<Entity, With<DiplomacyMapPicture>>();
        let map = maps.single(app.world())?;
        let image = app.world().get::<ImageNode>(map).unwrap().image.clone();
        let map_tick = |app: &App| {
            app.world()
                .entity(map)
                .get_ref::<DiplomacyMapPicture>()
                .unwrap()
                .last_changed()
        };
        // An unrelated simulation change should leave the country textures
        // untouched, just as selecting another treaty leaves the fills alone.
        let textured = map_tick(&app);
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(map_tick(&app), textured);
        let treaties = tagged(&mut app, fourcc!("trtt"));
        activate(&mut app, treaties);
        let before = map_tick(&app);
        assert_ne!(before, textured);
        let (root, &screen) = app
            .world_mut()
            .query::<(Entity, &DiplomacyScreen)>()
            .single(app.world())?;
        let (radio, &DiplomacyRadio(mode)) = app
            .world_mut()
            .query::<(Entity, &DiplomacyRadio)>()
            .iter(app.world())
            .find(|(_, mode)| mode.0.topic() == DiplomacyTopic::Treaties && mode.0 != screen.mode)
            .unwrap();
        let click = ValueChange {
            source: radio,
            value: true,
            is_final: true,
        };
        app.world_mut().trigger(click);
        app.update();
        let current = app
            .world()
            .entity(root)
            .get_ref::<DiplomacyScreen>()
            .unwrap();
        assert_eq!(current.mode, mode);
        let tick = current.last_changed();
        assert_eq!(map_tick(&app), before);
        app.world_mut().trigger(click);
        app.world_mut().resource_mut::<GameSession>().set_changed();
        app.update();
        assert_eq!(
            app.world()
                .entity(root)
                .get_ref::<DiplomacyScreen>()
                .unwrap()
                .last_changed(),
            tick
        );
        assert_eq!(map_tick(&app), before);
        let mut changed = fixture_parts();
        let owner = changed.turn.active_nation;
        changed.map[tile].owner_nation = Some(TileOwnerTag::from_nation(owner));
        let top_left = Vec2::splat(-0.5);
        assert_eq!(
            nation_at_normalized(&app.world().resource::<GameSession>().game, top_left),
            None
        );
        app.world_mut().resource_mut::<GameSession>().game = GameState::from_parts(changed);
        // Input can arrive while the rendered image still shows the previous borders.
        assert_eq!(
            nation_at_normalized(&app.world().resource::<GameSession>().game, top_left),
            Some(owner)
        );
        assert_eq!(map_tick(&app), before);
        app.update();
        assert_ne!(map_tick(&app), before);
        assert_eq!(app.world().get::<ImageNode>(map).unwrap().image, image);
        let pixels = app
            .world()
            .resource::<Assets<Image>>()
            .get(&image)
            .unwrap()
            .data
            .as_ref()
            .unwrap();
        assert_eq!(pixels[3], 255);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn inspecting_an_eliminated_power_hides_its_orders_and_missions() -> anyhow::Result<()> {
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let eliminated = MajorNationId::all()
            .find(|&id| id != player)
            .unwrap()
            .nation();
        parts.nations = Nations::new(
            indexmap::indexmap! { player => parts.nations.major(player).clone() },
            IndexMap::new(),
        );
        parts.diplomacy.mission_levels[eliminated][player.nation()] =
            DiplomaticMissionLevel::Embassy;
        let (mut app, _) = diplomacy_app(GameState::from_parts(parts))?;
        let root = app
            .world_mut()
            .query_filtered::<Entity, With<DiplomacyScreen>>()
            .single(app.world())?;
        for overlay in [
            DiplomacyInformationOverlay::RelationshipType,
            DiplomacyInformationOverlay::RelationshipNotch,
            DiplomacyInformationOverlay::Trade,
        ] {
            let mut screen = app.world_mut().get_mut::<DiplomacyScreen>(root).unwrap();
            screen.framed_nation = eliminated;
            screen.mode = DiplomacyMode::Information { overlay };
            app.update();
            let mut icons = app
                .world_mut()
                .query::<(&DiplomacyNationIcon, &Visibility)>();
            assert_eq!(icons.iter(app.world()).count(), 3);
            for (icon, visibility) in icons.iter(app.world()) {
                assert_eq!(icon.nation, player.nation());
                assert_eq!(*visibility, Visibility::Hidden);
            }
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn browse_information_and_council_then_return_to_the_same_offer() -> anyhow::Result<()> {
        let (mut app, window) = diplomacy_app(alliance_offer_state())?;
        let root = app
            .world_mut()
            .query_filtered::<Entity, With<DiplomacyScreen>>()
            .single(app.world())?;
        let screen = |app: &App| *app.world().get::<DiplomacyScreen>(root).unwrap();
        let mut expected = app.world().resource::<GameSession>().game.clone();
        let DiplomacyPhaseResult::Offer(prompt) = expected.diplomacy_phase_result() else {
            panic!("expected alliance letter")
        };
        assert_eq!(screen(&app).framed_nation, prompt.source);
        let view = app.world().get::<DiplomacyView>(root).unwrap();
        let picture = view.panels[DiplomacyTopic::Offers].bracket.clone();
        let bracket = view.right_bracket;
        let (letter, message) = app
            .world_mut()
            .query::<(&DiplomacyLetter, &Text)>()
            .single(app.world())?;
        let accept = letter.accept;
        assert!(!message.0.is_empty() && !message.0.contains('['));
        assert_eq!(
            app.world().get::<ImageNode>(bracket).unwrap().image,
            picture
        );
        let info = tagged(&mut app, fourcc!("inft"));
        let council = tagged(&mut app, fourcc!("cout"));
        let letter = tagged(&mut app, fourcc!("trtt"));
        activate(&mut app, letter);
        assert_eq!(screen(&app).framed_nation, prompt.source);
        press_key(&mut app, window, KeyCode::Space);
        activate(&mut app, info);
        assert_eq!(screen(&app).topic(), DiplomacyTopic::Information);
        assert_eq!(screen(&app).framed_nation, prompt.nation.nation());
        for tag in [fourcc!("grat"), fourcc!("trat")] {
            let control = tagged(&mut app, tag);
            assert!(app.world().get::<InteractionDisabled>(control).is_some());
            activate(&mut app, control);
            assert_eq!(screen(&app).topic(), DiplomacyTopic::Information);
        }
        activate(&mut app, accept);
        press_key(&mut app, window, KeyCode::Enter);
        activate(&mut app, council);
        assert_eq!(screen(&app).topic(), DiplomacyTopic::Council);
        press_key(&mut app, window, KeyCode::Escape);
        activate(&mut app, letter);
        assert_eq!(screen(&app).topic(), DiplomacyTopic::Offers);
        assert_eq!(screen(&app).framed_nation, prompt.nation.nation());
        assert!(app.world().resource::<GameSession>().game == expected);
        expected.answer_diplomacy_prompt(true);
        press_key(&mut app, window, KeyCode::NumpadEnter);
        assert!(app.world().resource::<GameSession>().game == expected);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn escape_rejects_an_incoming_war_join() -> anyhow::Result<()> {
        let (mut app, window) = diplomacy_app(war_join_state())?;
        let mut expected = app.world().resource::<GameSession>().game.clone();
        expected.answer_diplomacy_prompt(false);
        press_key(&mut app, window, KeyCode::Escape);
        assert!(app.world().resource::<GameSession>().game == expected);
        Ok(())
    }

    #[test]
    fn accepting_a_diplomacy_offer_calls_the_core_offer_answer() {
        let state = alliance_offer_state();
        let DiplomacyPhaseResult::Offer(prompt) = state.diplomacy_phase_result() else {
            panic!("alliance fixture poses an offer")
        };
        let (mut app, accept, _) = dialog_app(state);
        activate(&mut app, accept);
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(
            game.diplomacy_phase_result(),
            DiplomacyPhaseResult::Resolved
        );
        assert_eq!(
            game.diplomacy().relationships[prompt.nation.nation()][prompt.source],
            DiplomaticRelationship::Alliance
        );
    }

    #[test]
    fn rejecting_a_war_join_calls_the_core_war_join_answer() {
        let state = war_join_state();
        assert!(matches!(
            state.diplomacy_phase_result(),
            DiplomacyPhaseResult::WarJoin(_)
        ));
        let (mut app, _, reject) = dialog_app(state);
        activate(&mut app, reject);
        let game = &app.world().resource::<GameSession>().game;
        assert_eq!(
            game.diplomacy_phase_result(),
            DiplomacyPhaseResult::Resolved
        );
    }
}
