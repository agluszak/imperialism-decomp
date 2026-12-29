use super::GameSession;
use super::RetailUiAssets;
use super::cursor::{RequestedCursor, request_arrow_cursor, request_turn_event_cursor};
use super::diplomacy_map::{DiplomacyMapGeometry, compose_diplomacy_map, diplomacy_map_owners};
use super::fill_brackets;
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::retail::RetailTree;
use super::retail_raster::{IndexedRasterExt, indexed_picture};
use super::satellite_preview::nation_owner_palette;
use super::session::TurnNavigation;
use crate::AppState;
use crate::RetailAssetsResource;
use bevy::input::{ButtonState, keyboard::KeyboardInput};
use bevy::input_focus::FocusedInput;
use bevy::math::Rect;
use bevy::picking::events::PointerClick;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled, RelativeCursorPosition};
use bevy::ui_widgets::{Activate, Button as UiButton, ValueChange};
use bevy::window::PrimaryWindow;
use enum_map::EnumMap;
use imperialism_core::*;
use imperialism_formats::*;

const PANEL_TOP: f32 = 354.0;
const PANEL_OFFSCREEN_TOP: f32 = 800.0;
const MAP_LEFT: f32 = 49.0;
const MAP_TOP: f32 = 45.0;
const MAP_WIDTH: f32 = 540.0;
const MAP_HEIGHT: f32 = 300.0;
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
const INFORMATION_BAND_NAMES: [&str; 5] = ["Poor", "Fair", "Good", "Excellent", "Awesome"];

#[derive(Clone, Copy)]
enum DiplomacyRelationshipNotch {
    Hostile,
    VeryUnfriendly,
    Unfriendly,
    Reserved,
    Neutral,
    Friendly,
    VeryFriendly,
    Allied,
    Devoted,
}

impl DiplomacyRelationshipNotch {
    fn from_standing(standing: i16) -> Self {
        if standing <= 0x14 {
            Self::Hostile
        } else if standing <= 0x31 {
            Self::VeryUnfriendly
        } else if standing <= 0x4f {
            Self::Unfriendly
        } else if standing <= 0x64 {
            Self::Reserved
        } else if standing <= 0x87 {
            Self::Neutral
        } else if standing <= 0xaa {
            Self::Friendly
        } else if standing <= 0xcd {
            Self::VeryFriendly
        } else if standing <= 0xf0 {
            Self::Allied
        } else {
            Self::Devoted
        }
    }

    fn palette(self) -> u8 {
        match self {
            Self::Hostile => 0x20,
            Self::VeryUnfriendly => 0x2d,
            Self::Unfriendly => 0x30,
            Self::Reserved => 0x2e,
            Self::Neutral => 0x27,
            Self::Friendly => 0x24,
            Self::VeryFriendly => 0x26,
            Self::Allied => 0x18,
            Self::Devoted => 0x14,
        }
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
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

#[derive(Component, Clone, Copy)]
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
        if let Some(prompt) = game.current_diplomacy_offer() {
            self.mode = DiplomacyMode::Offers;
            self.framed_nation = prompt.source;
        } else if game.current_diplomacy_war_join().is_some() {
            self.mode = DiplomacyMode::Offers;
        }
    }

    fn switch_topic(&mut self, topic: DiplomacyTopic, player: NationId) {
        if self.topic() != topic {
            self.mode = DiplomacyMode::from_topic(topic);
            self.framed_nation = player;
        }
    }

    fn inspect(&mut self, target: NationId) {
        if self.framed_nation != target {
            self.framed_nation = target;
            self.mode = DiplomacyMode::from_topic(self.topic());
        }
    }

    fn topic(&self) -> DiplomacyTopic {
        self.mode.topic()
    }

    fn map_action(&self) -> DiplomacyMapAction {
        self.mode.map_action()
    }
}

#[derive(Component)]
struct DiplomacyView {
    information: Entity,
    treaties: Entity,
    grants: Entity,
    trade: Entity,
    council: Entity,
    offers: Entity,
    grant_radios: [Entity; 8],
    trade_radios: [Entity; 7],
    colony_boycott: Entity,
    overlay_radios: [Entity; 4],
    treaty_radios: [Entity; 7],
    accept: Entity,
    reject: Entity,
    offer_text: Entity,
    map_key: Entity,
    map_key_names: [Entity; 7],
    left_bracket: Entity,
    right_bracket: Entity,
    brackets: DiplomacyBracketPictures,
    map_key_owner: Handle<Image>,
    map_key_relationship_notch: Handle<Image>,
    map_key_trade: Handle<Image>,
    map_key_relationship_type: Handle<Image>,
}

impl DiplomacyView {
    fn panel(&self, topic: DiplomacyTopic) -> Entity {
        match topic {
            DiplomacyTopic::Information => self.information,
            DiplomacyTopic::Treaties => self.treaties,
            DiplomacyTopic::Grants => self.grants,
            DiplomacyTopic::Trade => self.trade,
            DiplomacyTopic::Council => self.council,
            DiplomacyTopic::Offers => self.offers,
        }
    }
}

#[derive(Component)]
struct DiplomacyMapPicture;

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

#[derive(Component)]
struct DiplomacyNotice(PlayerDiplomacyRejection);

#[derive(Clone, Copy, Debug, Event)]
struct OpenDiplomacyRejectionNotice {
    rejection: PlayerDiplomacyRejection,
}

#[derive(Clone, Copy, Debug, Event)]
struct OpenDiplomacyEntanglementNotice {
    target: NationId,
    policy: DiplomacyPolicy,
}

#[derive(Component, Clone, Copy)]
struct DiplomacyEntanglementNotice {
    target: NationId,
    policy: DiplomacyPolicy,
}

#[derive(Clone)]
struct DiplomacyBracketPictures {
    information: Handle<Image>,
    council: Handle<Image>,
    treaties: Handle<Image>,
    grants: Handle<Image>,
    trade: Handle<Image>,
    offers: Handle<Image>,
}

pub(crate) struct DiplomacyPlugin;

impl Plugin for DiplomacyPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::Diplomacy),
            (enter_diplomacy_screen, bind_diplomacy_screen).chain(),
        )
        .add_systems(
            Update,
            (
                bind_diplomacy_notice,
                bind_diplomacy_entanglement_notice,
                render_diplomacy_chrome,
                sync_diplomacy_panel_text,
                layout_diplomacy_panel_text,
                sync_diplomacy_information,
                render_diplomacy_map,
                super::diplomacy_map::layout_diplomacy_nation_label_entities,
                sync_diplomacy_map_cursor,
            )
                .chain()
                .run_if(in_state(AppState::Diplomacy)),
        )
        .add_systems(OnExit(AppState::Diplomacy), reset_diplomacy_cursor)
        .add_observer(
            diplomacy_offer_key
                .run_if(in_state(AppState::Diplomacy).and_then(super::window::no_modal)),
        )
        .add_observer(open_diplomacy_rejection_notice.run_if(in_state(AppState::Diplomacy)))
        .add_observer(open_diplomacy_entanglement_notice.run_if(in_state(AppState::Diplomacy)));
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
    bind_game_status_display(&mut commands, &mut assets, *root, &tree);
    let pictures = DiplomacyBracketPictures {
        information: assets.picture(PictureId::new(5001)),
        council: assets.picture(PictureId::new(5002)),
        treaties: assets.picture(PictureId::new(5003)),
        grants: assets.picture(PictureId::new(5004)),
        trade: assets.picture(PictureId::new(5005)),
        offers: assets.picture(PictureId::new(8410)),
    };
    let icon_picture = PictureId::new(802);
    let icon_atlas = assets.keyed_picture(icon_picture, 0x10);
    let view = bind_diplomacy_controls(
        &mut commands,
        *root,
        &tree,
        pictures,
        icon_atlas,
        &mut assets,
        &mut session,
    );
    let panel_content = bind_diplomacy_panel_text(&mut commands, &mut assets, &view);
    commands.entity(*root).insert((view, panel_content));
}

fn bind_diplomacy_panel_text(
    commands: &mut Commands,
    assets: &mut RetailUiAssets,
    view: &DiplomacyView,
) -> DiplomacyPanelContent {
    let title = RetailTextStylePreset::built(14, 0);
    let row = RetailTextStylePreset::built(12, 0);
    let small = RetailTextStylePreset::explicit(1, 0, 10, 0);
    let council = RetailTextStylePreset::built(18, 0);

    spawn_panel_text(
        commands,
        assets,
        view.information,
        assets.get_string(0x2733, 0),
        IVec2::new(15, 13),
        title,
        Justify::Left,
    );
    let information_name = spawn_panel_text(
        commands,
        assets,
        view.information,
        String::new(),
        IVec2::new(110, 13),
        title,
        Justify::Left,
    );
    let information_labels = [54, 71, 88].map(|baseline| {
        spawn_panel_text(
            commands,
            assets,
            view.information,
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
            view.information,
            String::new(),
            IVec2::new(110, baseline),
            row,
            Justify::Left,
        )
    });

    spawn_panel_text(
        commands,
        assets,
        view.treaties,
        assets.get_string(0x2733, 0x20),
        IVec2::new(74, 15),
        title,
        Justify::Center,
    );
    for (index, (center, baseline)) in TREATY_LABEL_CENTERS.into_iter().enumerate() {
        spawn_panel_text(
            commands,
            assets,
            view.treaties,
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
            view.grants,
            assets.get_string(0x2733, index),
            origin,
            if is_title { title } else { row },
            Justify::Left,
        );
    }
    let grants_total = spawn_panel_text(
        commands,
        assets,
        view.grants,
        String::new(),
        IVec2::new(15, 37),
        row,
        Justify::Left,
    );

    spawn_panel_text(
        commands,
        assets,
        view.trade,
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
            view.trade,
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
            view.trade,
            assets.get_string(0x2733, index),
            IVec2::new(center, 108),
            row,
            Justify::Center,
        );
    }

    let council_title = spawn_panel_text(
        commands,
        assets,
        view.council,
        String::new(),
        IVec2::new(259, 36),
        council,
        Justify::Center,
    );
    let council_labels = std::array::from_fn(|row| {
        spawn_panel_text(
            commands,
            assets,
            view.council,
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
            view.council,
            String::new(),
            IVec2::new(263, 60 + row as i32 * 16),
            title,
            Justify::Left,
        )
    });

    DiplomacyPanelContent {
        information_name,
        information_labels,
        information_values,
        grants_total,
        council_title,
        council_labels,
        council_values,
    }
}

#[allow(clippy::too_many_arguments)]
fn bind_diplomacy_controls(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    pictures: DiplomacyBracketPictures,
    icon_atlas: Handle<Image>,
    assets: &mut RetailUiAssets,
    session: &mut GameSession,
) -> DiplomacyView {
    let posing = session.game.current_diplomacy_offer().is_some()
        || session.game.current_diplomacy_war_join().is_some();
    let main = tree.find(root, fourcc!("main"));
    if posing {
        for tag in [fourcc!("topB"), fourcc!("quer"), fourcc!("end ")] {
            commands.entity(tree.find(main, tag)).despawn();
        }
        commands
            .entity(main)
            .insert(ImageNode::new(assets.picture(PictureId::new(8400))));
    } else {
        bind_native_game_screen_nav(
            commands,
            root,
            tree,
            fourcc!("topB"),
            Some(fourcc!("too3")),
            true,
            AppState::Diplomacy,
        );
    }

    let view = tree.view(main);
    let information = view.child(fourcc!("info"));
    let treaties = view.child(fourcc!("trty"));
    let grants = view.child(fourcc!("gran"));
    let trade = view.child(fourcc!("trad"));
    let council = view.child(fourcc!("coun"));
    let offers = view.child(fourcc!("offr"));
    let trade_cluster = tree.find(trade, fourcc!("clus"));

    for panel in [information, treaties, grants, trade, council] {
        let picture = indexed_picture(518, 122, 0x10);
        let image = assets.add_image(picture.to_keyed_image(assets.default_dib_palette(), 0x10));
        commands.entity(panel).insert(ImageNode::new(image));
    }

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
        entity
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(hint))
            .observe(
                move |_activate: On<Activate>,
                      mut screen: Single<&mut DiplomacyScreen>,
                      session: Res<GameSession>| {
                    screen.switch_topic(destination, session.active_major_nation().nation());
                },
            );
    }

    let start_mode = DiplomacyMode::from_topic(DiplomacyTopic::Information);
    let grant_radios = [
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
    .map(|(index, tag)| {
        bind_diplomacy_radio(
            commands,
            tree.find(root, tag),
            diplomacy_grant_mode(index),
            start_mode,
        )
    })
    .collect::<Vec<_>>()
    .try_into()
    .expect("eight grant radios");

    let trade_radios = TradePolicyScore::PLAYER_CHOICES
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
        .map(|(score, tag)| {
            bind_diplomacy_radio(
                commands,
                tree.find(trade_cluster, tag),
                DiplomacyMode::Trade(TradePolicyChoice::Policy(score)),
                start_mode,
            )
        })
        .collect::<Vec<_>>()
        .try_into()
        .expect("seven trade radios");

    let overlay_radios = [
        (DiplomacyInformationOverlay::Owner, fourcc!("ovr0")),
        (
            DiplomacyInformationOverlay::RelationshipNotch,
            fourcc!("ovr1"),
        ),
        (DiplomacyInformationOverlay::Trade, fourcc!("ovr2")),
        (
            DiplomacyInformationOverlay::RelationshipType,
            fourcc!("ovr4"),
        ),
    ]
    .map(|(overlay, tag)| {
        let control = tree.find(information, tag);
        let hint = match overlay {
            DiplomacyInformationOverlay::Owner => 0x4e,
            DiplomacyInformationOverlay::RelationshipType => 0x4f,
            DiplomacyInformationOverlay::RelationshipNotch => 0x50,
            DiplomacyInformationOverlay::Trade => 0x51,
        };
        commands
            .entity(control)
            .remove::<InteractionDisabled>()
            .insert(HoverHelpText(assets.get_string(0x2733, hint)));
        bind_diplomacy_radio(
            commands,
            control,
            DiplomacyMode::Information { overlay },
            start_mode,
        )
    });

    let treaty_radios = TREATY_POLICIES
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
        .map(|(policy, tag)| {
            let control = tree.find(root, tag);
            commands.entity(control).remove::<InteractionDisabled>();
            bind_diplomacy_radio(commands, control, DiplomacyMode::Treaty(policy), start_mode)
        })
        .collect::<Vec<_>>()
        .try_into()
        .expect("seven treaty radios");

    let colony_boycott = tree.find(trade_cluster, fourcc!("link"));
    commands
        .entity(colony_boycott)
        .remove::<InteractionDisabled>()
        .remove::<Checked>();
    bind_diplomacy_radio(
        commands,
        colony_boycott,
        DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott),
        start_mode,
    );

    // The single-player view always uses the letter, never the multiplayer wait sheet.
    commands
        .entity(tree.find(offers, fourcc!("wait")))
        .despawn();
    let sheet = tree.view(tree.find(offers, fourcc!("shee")));
    let offer_text = bind_offer_text(commands, assets, sheet.child(fourcc!("prop")));
    let accept = sheet.child(fourcc!("acce"));
    let reject = sheet.child(fourcc!("reje"));
    commands
        .entity(accept)
        .insert(HoverHelpText(assets.get_string(0x274a, 6)))
        .observe(answer_diplomacy_offer::<true>);
    commands
        .entity(reject)
        .insert(HoverHelpText(assets.get_string(0x274a, 7)))
        .observe(answer_diplomacy_offer::<false>);

    let map = commands
        .spawn((
            Node {
                position_type: PositionType::Absolute,
                left: Val::Px(MAP_LEFT),
                top: Val::Px(MAP_TOP),
                width: Val::Px(MAP_WIDTH),
                height: Val::Px(MAP_HEIGHT),
                ..default()
            },
            BackgroundColor(Color::NONE),
            UiButton,
            RelativeCursorPosition::default(),
            DiplomacyMapPicture,
            DiplomacyMapGeometry::default(),
            ZIndex(1),
            ChildOf(main),
        ))
        .observe(on_diplomacy_map_click)
        .id();
    super::diplomacy_map::spawn_diplomacy_nation_labels(
        commands,
        assets,
        map,
        &mut session.game,
        NationId::all(),
    );
    spawn_diplomacy_map_icons(commands, map, icon_atlas, session.game.nations());

    let map_key = tree.find(information, fourcc!("mkey"));
    let map_key_owner = assets.picture(PictureId::new(0x1393));
    let map_key_relationship_type = assets.picture(PictureId::new(0x1395));
    let map_key_relationship_notch = assets.picture(PictureId::new(0x1396));
    let map_key_trade = assets.picture(PictureId::new(0x1397));
    let map_key_names = MajorNationId::all()
        .zip(DIPLOMACY_MAP_KEY_MAJOR_NAME_TAGS)
        .map(|(_, tag)| {
            let entity = tree.find(root, tag);
            commands.entity(entity).insert(Visibility::Inherited);
            entity
        })
        .collect::<Vec<_>>()
        .try_into()
        .expect("seven map-key major names");

    DiplomacyView {
        information,
        treaties,
        grants,
        trade,
        council,
        offers,
        grant_radios,
        trade_radios,
        colony_boycott,
        overlay_radios,
        treaty_radios,
        accept,
        reject,
        offer_text,
        map_key,
        map_key_names,
        left_bracket: tree.find(root, fourcc!("ltab")),
        right_bracket: tree.find(root, fourcc!("rtab")),
        brackets: pictures,
        map_key_owner,
        map_key_relationship_notch,
        map_key_trade,
        map_key_relationship_type,
    }
}

fn bind_offer_text(commands: &mut Commands, assets: &mut RetailUiAssets, prop: Entity) -> Entity {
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

fn bind_diplomacy_radio(
    commands: &mut Commands,
    control: Entity,
    mode: DiplomacyMode,
    start_mode: DiplomacyMode,
) -> Entity {
    let mut entity = commands.entity(control);
    entity.observe(
        move |change: On<ValueChange<bool>>, mut screens: Query<&mut DiplomacyScreen>| {
            if !change.value {
                return;
            }
            let mut screen = screens
                .single_mut()
                .expect("Diplomacy control has one open Diplomacy screen");
            select_diplomacy_radio_mode(mode, &mut screen);
        },
    );
    if start_mode == mode {
        entity.insert(Checked);
    } else {
        entity.remove::<Checked>();
    }
    control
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

fn select_diplomacy_radio_mode(mode: DiplomacyMode, screen: &mut DiplomacyScreen) {
    if screen.topic() == mode.topic() {
        screen.mode = mode;
    }
}

fn diplomacy_offer_key(
    input: On<FocusedInput<KeyboardInput>>,
    windows: Query<(), With<PrimaryWindow>>,
    screen: Single<(&DiplomacyScreen, &DiplomacyView)>,
    mut commands: Commands,
) {
    let (screen, view) = *screen;
    if screen.mode != DiplomacyMode::Offers
        || !windows.contains(input.focused_entity)
        || input.input.state != ButtonState::Pressed
        || input.input.repeat
    {
        return;
    }
    let entity = match input.input.key_code {
        KeyCode::Enter | KeyCode::NumpadEnter => view.accept,
        KeyCode::Escape => view.reject,
        _ => return,
    };
    commands.trigger(Activate { entity });
}

fn answer_diplomacy_offer<const ACCEPT: bool>(
    _: On<Activate>,
    mut screen: Single<&mut DiplomacyScreen>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if screen.mode != DiplomacyMode::Offers {
        return;
    }
    let stop = if session.game.current_diplomacy_offer().is_some() {
        session.game.answer_current_diplomacy_offer(ACCEPT)
    } else if session.game.current_diplomacy_war_join().is_some() {
        session.game.answer_current_diplomacy_war_join(ACCEPT)
    } else {
        return;
    };
    match stop {
        TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => screen.pose_pending(&session.game),
        stop => navigation.apply(&mut session.game, stop),
    }
}

fn on_diplomacy_map_click(
    click: On<PointerClick>,
    maps: Query<(&RelativeCursorPosition, &DiplomacyMapGeometry), With<DiplomacyMapPicture>>,
    mut screens: Query<&mut DiplomacyScreen>,
    mut session: ResMut<GameSession>,
    mut commands: Commands,
) {
    let Ok((cursor, geometry)) = maps.get(click.entity) else {
        return;
    };
    if !cursor.cursor_over() {
        return;
    };
    let Some(normalized) = cursor.normalized else {
        return;
    };
    let Some(target) = geometry.nation_at_normalized(normalized) else {
        return;
    };
    let mut screen = screens
        .single_mut()
        .expect("Diplomacy map has one open Diplomacy screen");
    let source = session.active_major_nation();
    let rejection = match screen.mode {
        DiplomacyMode::Information { .. } | DiplomacyMode::Offers => {
            screen.inspect(target);
            None
        }
        DiplomacyMode::Council => None,
        DiplomacyMode::Treaty(policy) => {
            match session
                .game
                .toggle_player_diplomacy_policy(source, target, policy, false)
            {
                PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => {
                    commands.trigger(OpenDiplomacyEntanglementNotice { target, policy });
                    None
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
                .toggle_player_trade_policy(source, target, score),
        ),
    };
    if let Some(rejection) = rejection {
        commands.trigger(OpenDiplomacyRejectionNotice { rejection });
    }
}

fn player_diplomacy_rejection(
    result: PlayerDiplomacyOrderResult,
) -> Option<PlayerDiplomacyRejection> {
    match result {
        PlayerDiplomacyOrderResult::Rejected(rejection) => Some(rejection),
        PlayerDiplomacyOrderResult::Applied
        | PlayerDiplomacyOrderResult::NotApplied
        | PlayerDiplomacyOrderResult::SelectedNation
        | PlayerDiplomacyOrderResult::NeedsEntanglementConfirmation => None,
    }
}

fn sync_diplomacy_map_cursor(
    maps: Query<(&RelativeCursorPosition, &DiplomacyMapGeometry), With<DiplomacyMapPicture>>,
    screens: Query<&DiplomacyScreen>,
    session: Res<GameSession>,
    mut requested: ResMut<RequestedCursor>,
) {
    let Ok(screen) = screens.single() else {
        request_arrow_cursor(&mut requested);
        return;
    };
    let Ok((cursor, geometry)) = maps.single() else {
        request_arrow_cursor(&mut requested);
        return;
    };
    if !cursor.cursor_over() {
        request_arrow_cursor(&mut requested);
        return;
    }
    let Some(normalized) = cursor.normalized else {
        request_turn_event_cursor(&mut requested, DIPLOMACY_IDLE_CURSOR);
        return;
    };
    let source = session.active_major_nation();
    let Some(target) = geometry.nation_at_normalized(normalized) else {
        request_turn_event_cursor(&mut requested, DIPLOMACY_IDLE_CURSOR);
        return;
    };
    let action = screen.map_action();
    let valid = session
        .game
        .player_diplomacy_map_action_is_valid(source, target, action);
    request_turn_event_cursor(
        &mut requested,
        diplomacy_map_cursor_resource_id(true, action, screen.mode.cursor_offset(), valid),
    );
}

fn reset_diplomacy_cursor(mut requested: ResMut<RequestedCursor>) {
    request_arrow_cursor(&mut requested);
}

/// `TDiplomacyMapView::HandleCursorHoverSelectionByChildHitTestAndFallback` cursor id.
fn diplomacy_map_cursor_resource_id(
    nation_hit: bool,
    action: DiplomacyMapAction,
    row_offset: usize,
    valid: bool,
) -> u16 {
    if !nation_hit || !valid {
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

fn open_diplomacy_rejection_notice(
    request: On<OpenDiplomacyRejectionNotice>,
    mut commands: Commands,
) {
    spawn_linger_dialog(
        &mut commands,
        DiplomacyNotice(request.rejection),
        AppState::Diplomacy,
    );
}

fn bind_diplomacy_notice(
    mut commands: Commands,
    notice: Single<(Entity, &DiplomacyNotice), Added<DiplomacyNotice>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let (root, notice) = *notice;
    let body = assets.get_string(0x2754, (notice.0.proposal_mode() - 1) as u16);
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    linger.set_title(
        &mut commands,
        &mut assets,
        "Report from your\nForeign Minister\n\n",
    );
    linger.set_body(&mut commands, &mut assets, body);
    let source = session.active_major_nation();
    let coat_picture = diplomacy_coat_picture(source);
    commands
        .entity(linger.coat)
        .insert(ImageNode::new(assets.picture(coat_picture)));
    commands.entity(linger.okay).remove::<InteractionDisabled>();
    commands.entity(linger.cancel).insert(Visibility::Hidden);
}

fn diplomacy_coat_picture(nation: MajorNationId) -> PictureId {
    PictureId::new(9500).offset(i16::from(nation.get()))
}

fn open_diplomacy_entanglement_notice(
    request: On<OpenDiplomacyEntanglementNotice>,
    mut commands: Commands,
) {
    spawn_linger_dialog(
        &mut commands,
        DiplomacyEntanglementNotice {
            target: request.target,
            policy: request.policy,
        },
        AppState::Diplomacy,
    );
}

fn bind_diplomacy_entanglement_notice(
    mut commands: Commands,
    notice: Single<(Entity, &DiplomacyEntanglementNotice), Added<DiplomacyEntanglementNotice>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
) {
    let (root, notice) = *notice;
    let title = assets.get_string(0x275d, 5);
    let body = diplomacy_entanglement_body(&session.game, &assets, notice.target, notice.policy);
    let linger = bind_linger_dialog(&mut commands, root, &tree);
    linger.set_title(&mut commands, &mut assets, title);
    linger.set_body(&mut commands, &mut assets, body);
    let source = session.active_major_nation();
    let target = notice.target;
    let policy = notice.policy;
    commands.entity(linger.coat).insert(ImageNode::new(
        assets.picture(diplomacy_coat_picture(source)),
    ));
    commands
        .entity(linger.okay)
        .remove::<InteractionDisabled>()
        .observe(
            move |_: On<Activate>, mut session: ResMut<GameSession>, mut commands: Commands| {
                let source = session.active_major_nation();
                if let Some(rejection) = player_diplomacy_rejection(
                    session
                        .game
                        .toggle_player_diplomacy_policy(source, target, policy, true),
                ) {
                    commands.trigger(OpenDiplomacyRejectionNotice { rejection });
                }
            },
        );
    commands
        .entity(linger.cancel)
        .remove::<InteractionDisabled>();
}

fn diplomacy_entanglement_body(
    state: &GameState,
    assets: &RetailUiAssets,
    target: NationId,
    policy: DiplomacyPolicy,
) -> String {
    let target_name = state.nations().display_name(target).unwrap_or("");
    let intro_index = if policy == DiplomacyPolicy::Alliance {
        0
    } else {
        4
    };
    let intro = fill_brackets(&assets.get_string(0x275d, intro_index), &[target_name]);
    let mut names = String::new();
    for major in MajorNationId::all() {
        if state.diplomacy().relationships[target][major.nation()] != DiplomaticRelationship::War {
            continue;
        }
        let Some(name) = state.nations().display_name(major.nation()) else {
            continue;
        };
        names.push_str("   ");
        names.push_str(name);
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

fn diplomacy_offer_message(state: &GameState, assets: &RetailAssetsResource) -> Option<String> {
    let prompt = state.current_diplomacy_offer()?;
    let target = nation_label(state, prompt.source);
    let (group, index) = match prompt.policy {
        DiplomacyPolicy::JoinEmpire => (0x274a, 0),
        DiplomacyPolicy::Alliance if prompt.warns_of_entanglements(state) => (0x274a, 8),
        DiplomacyPolicy::Alliance => (0x274a, 1),
        DiplomacyPolicy::NonAggressionPact => (0x274a, 2),
        DiplomacyPolicy::PeaceTreaty if prompt.warns_of_entanglements(state) => (0x274a, 9),
        DiplomacyPolicy::PeaceTreaty => (0x274a, 3),
        DiplomacyPolicy::JoinEmpireWithWarEntanglements => (0x274a, 4),
        _ => return None,
    };
    Some(fill_brackets(
        &assets.get_string(group, index),
        &[&target, &target],
    ))
}

fn diplomacy_war_join_message(state: &GameState, assets: &RetailAssetsResource) -> Option<String> {
    let prompt = state.current_diplomacy_war_join()?;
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
    Some(fill_brackets(&assets.get_string(0x2729, index), &args))
}

/// Dynamic diplomacy panel text updated by [`sync_diplomacy_panel_text`].
#[derive(Component)]
struct DiplomacyPanelContent {
    information_name: Entity,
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
    assets: &mut RetailUiAssets,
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
fn layout_diplomacy_panel_text(mut labels: Query<(&DiplomacyPanelText, &ComputedNode, &mut Node)>) {
    for (label, computed, mut node) in &mut labels {
        let width = computed.size.x;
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
    screens: Query<Ref<DiplomacyScreen>>,
    panels: Single<Ref<DiplomacyPanelContent>>,
    mut texts: Query<&mut Text>,
    mut visibilities: Query<&mut Visibility>,
    assets: RetailUiAssets,
) {
    let screen = screens
        .single()
        .expect("Diplomacy state has one Diplomacy screen");
    if !session.is_changed() && !screen.is_added() && !screen.is_changed() && !panels.is_added() {
        return;
    }
    let panels = panels.into_inner();
    let state = &session.game;
    let source = MajorNationId::from_nation(state.turn().active_nation)
        .expect("Diplomacy screen requires an active major nation");
    let major = state.nations().major(source);
    let (name, labels, values) = diplomacy_information(state, screen.framed_nation);
    texts
        .get_mut(panels.information_name)
        .expect("bound diplomacy information name")
        .0 = name;
    for (entity, label) in panels.information_labels.into_iter().zip(labels) {
        texts
            .get_mut(entity)
            .expect("bound diplomacy information label")
            .0 = label;
    }
    for (entity, value) in panels.information_values.into_iter().zip(values) {
        texts
            .get_mut(entity)
            .expect("bound diplomacy information value")
            .0 = value;
    }
    texts
        .get_mut(panels.grants_total)
        .expect("bound diplomacy grants total")
        .0 = format!(
        "{} {}",
        assets.get_string(0x2733, 0x25),
        format_currency(major.economy.grant_total_cost)
    );

    let council_data = council_panel_text(state, &assets);
    texts
        .get_mut(panels.council_title)
        .expect("bound diplomacy council title")
        .0 = council_data.title;
    if let Some(rows) = council_data.rows {
        for (row, (label, value)) in rows.into_iter().enumerate() {
            *visibilities
                .get_mut(panels.council_labels[row])
                .expect("bound diplomacy council label") = Visibility::Inherited;
            *visibilities
                .get_mut(panels.council_values[row])
                .expect("bound diplomacy council value") = Visibility::Inherited;
            texts
                .get_mut(panels.council_labels[row])
                .expect("bound diplomacy council label")
                .0 = label;
            texts
                .get_mut(panels.council_values[row])
                .expect("bound diplomacy council value")
                .0 = value;
        }
    } else {
        for row in 0..3 {
            *visibilities
                .get_mut(panels.council_labels[row])
                .expect("bound diplomacy council label") = Visibility::Hidden;
            *visibilities
                .get_mut(panels.council_values[row])
                .expect("bound diplomacy council value") = Visibility::Hidden;
        }
    }
}

fn render_diplomacy_chrome(
    mut commands: Commands,
    session: Res<GameSession>,
    screens: Query<Ref<DiplomacyScreen>>,
    view: Single<Ref<DiplomacyView>>,
    assets: Res<RetailAssetsResource>,
    mut nodes: Query<&mut Node>,
    mut texts: Query<&mut Text>,
    mut images: Query<&mut ImageNode>,
    mut visibilities: Query<&mut Visibility>,
    checked: Query<(), With<Checked>>,
) {
    let screen = screens
        .single()
        .expect("Diplomacy state has one Diplomacy screen");
    if !session.is_changed() && !screen.is_added() && !screen.is_changed() && !view.is_added() {
        return;
    }
    let view = view.into_inner();
    for topic in [
        DiplomacyTopic::Information,
        DiplomacyTopic::Treaties,
        DiplomacyTopic::Grants,
        DiplomacyTopic::Trade,
        DiplomacyTopic::Council,
        DiplomacyTopic::Offers,
    ] {
        let mut node = nodes
            .get_mut(view.panel(topic))
            .expect("bound diplomacy panel must exist");
        node.top = Val::Px(if topic == screen.topic() {
            PANEL_TOP
        } else {
            PANEL_OFFSCREEN_TOP
        });
    }

    let mode = screen.mode;
    for (index, entity) in view.grant_radios.into_iter().enumerate() {
        set_checked(
            &mut commands,
            entity,
            checked.contains(entity),
            mode == diplomacy_grant_mode(index),
        );
    }
    for (score, entity) in TradePolicyScore::PLAYER_CHOICES
        .into_iter()
        .zip(view.trade_radios)
    {
        set_checked(
            &mut commands,
            entity,
            checked.contains(entity),
            mode == DiplomacyMode::Trade(TradePolicyChoice::Policy(score)),
        );
    }
    set_checked(
        &mut commands,
        view.colony_boycott,
        checked.contains(view.colony_boycott),
        mode == DiplomacyMode::Trade(TradePolicyChoice::ColonyBoycott),
    );
    for (overlay, entity) in [
        DiplomacyInformationOverlay::Owner,
        DiplomacyInformationOverlay::RelationshipNotch,
        DiplomacyInformationOverlay::Trade,
        DiplomacyInformationOverlay::RelationshipType,
    ]
    .into_iter()
    .zip(view.overlay_radios)
    {
        set_checked(
            &mut commands,
            entity,
            checked.contains(entity),
            mode == DiplomacyMode::Information { overlay },
        );
    }
    for (policy, entity) in TREATY_POLICIES.into_iter().zip(view.treaty_radios) {
        set_checked(
            &mut commands,
            entity,
            checked.contains(entity),
            mode == DiplomacyMode::Treaty(policy),
        );
    }

    let left_visible = matches!(
        screen.topic(),
        DiplomacyTopic::Information | DiplomacyTopic::Council
    );
    for (entity, left) in [(view.left_bracket, true), (view.right_bracket, false)] {
        let visible = left == left_visible;
        *visibilities
            .get_mut(entity)
            .expect("bound diplomacy bracket must exist") = if visible {
            Visibility::Visible
        } else {
            Visibility::Hidden
        };
        if !visible {
            continue;
        }
        let picture = match screen.topic() {
            DiplomacyTopic::Information => &view.brackets.information,
            DiplomacyTopic::Treaties => &view.brackets.treaties,
            DiplomacyTopic::Grants => &view.brackets.grants,
            DiplomacyTopic::Trade => &view.brackets.trade,
            DiplomacyTopic::Council => &view.brackets.council,
            DiplomacyTopic::Offers => &view.brackets.offers,
        };
        images
            .get_mut(entity)
            .expect("bound diplomacy bracket must exist")
            .image = picture.clone();
    }

    for entity in [view.accept, view.reject] {
        if mode == DiplomacyMode::Offers {
            commands.entity(entity).remove::<InteractionDisabled>();
        } else {
            commands.entity(entity).insert(InteractionDisabled);
        }
    }

    let state = &session.game;
    if let Some(message) = diplomacy_offer_message(state, &assets)
        .or_else(|| diplomacy_war_join_message(state, &assets))
    {
        texts
            .get_mut(view.offer_text)
            .expect("bound diplomacy offer text must exist")
            .0 = message;
    }
    let show_map_key_names = match screen.mode {
        DiplomacyMode::Information { overlay } => overlay == DiplomacyInformationOverlay::Owner,
        _ => true,
    };
    for (major, entity) in MajorNationId::all().zip(view.map_key_names) {
        let text = &mut texts
            .get_mut(entity)
            .expect("bound diplomacy map-key name must exist")
            .0;
        text.clear();
        text.push_str(state.nations().display_name(major.nation()).unwrap_or(""));
        *visibilities
            .get_mut(entity)
            .expect("bound diplomacy map-key name must exist") = if show_map_key_names {
            Visibility::Visible
        } else {
            Visibility::Hidden
        };
    }
}

fn sync_diplomacy_information(
    session: Res<GameSession>,
    screens: Query<Ref<DiplomacyScreen>>,
    view: Single<&DiplomacyView>,
    mut map_keys: Query<&mut ImageNode, Without<DiplomacyNationIcon>>,
    mut icons: Query<(
        &DiplomacyNationIcon,
        &mut ImageNode,
        &mut Node,
        &mut Visibility,
    )>,
) {
    let screen = screens
        .single()
        .expect("Diplomacy state has one Diplomacy screen");
    if !session.is_changed() && !screen.is_added() && !screen.is_changed() {
        return;
    }
    let state = &session.game;
    map_keys
        .get_mut(view.map_key)
        .expect("bound diplomacy map key must exist")
        .image = match screen.mode {
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipNotch,
        } => view.map_key_relationship_notch.clone(),
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Trade,
        } => view.map_key_trade.clone(),
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipType,
        } => view.map_key_relationship_type.clone(),
        _ => view.map_key_owner.clone(),
    };

    let Some(framed) = state.nations().common(screen.framed_nation) else {
        for (_, _, _, mut visibility) in &mut icons {
            visibility.set_if_neq(Visibility::Hidden);
        }
        return;
    };
    let framed_economy = MajorNationId::from_nation(screen.framed_nation)
        .and_then(|major| state.nations().try_major(major))
        .map(|major| &major.economy);
    let show_compat = !matches!(
        screen.mode,
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Owner,
        } | DiplomacyMode::Council
            | DiplomacyMode::Offers
    );
    let show_trade_orders = matches!(
        screen.mode,
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::Trade,
        } | DiplomacyMode::Trade(_)
    );
    for (icon, mut image, mut node, mut visibility) in &mut icons {
        let trade_policy = framed.trade_policy_by_nation[icon.nation];
        let colony_boycott = show_trade_orders
            && framed_economy.is_some_and(|economy| economy.colony_boycott_flags[icon.nation] != 0);
        let (atlas_offset, left_offset, top_offset) = match icon.kind {
            DiplomacyNationIconKind::Compatibility => {
                let level = state.diplomacy().mission_levels[screen.framed_nation][icon.nation];
                let atlas_offset = if !show_compat {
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
                let atlas_offset = match screen.mode {
                    DiplomacyMode::Information {
                        overlay: DiplomacyInformationOverlay::RelationshipType,
                    }
                    | DiplomacyMode::Treaty(_) => framed_economy.and_then(|economy| {
                        economy.diplomacy_policy_by_nation[icon.nation]
                            .and_then(diplomacy_policy_icon_offset)
                    }),
                    DiplomacyMode::Information {
                        overlay: DiplomacyInformationOverlay::Trade,
                    }
                    | DiplomacyMode::Trade(_) => {
                        if trade_policy == TradePolicyScore::BOYCOTT && colony_boycott {
                            Some(0x190)
                        } else {
                            trade_policy_icon_offset(trade_policy)
                        }
                    }
                    DiplomacyMode::Information {
                        overlay: DiplomacyInformationOverlay::RelationshipNotch,
                    }
                    | DiplomacyMode::Grant(_) => framed_economy.and_then(|economy| {
                        economy.diplomacy_grants_by_nation[icon.nation]
                            .and_then(diplomacy_grant_icon_offset)
                    }),
                    _ => None,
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
            *visibility = Visibility::Hidden;
            continue;
        };
        let Some(anchor) = icon.anchor(state.nations()) else {
            *visibility = Visibility::Hidden;
            continue;
        };
        let (row, column) = state.map().geometry().row_column(anchor);
        node.left = Val::Px(f32::from(column) * 5.0 - 8.0 + left_offset);
        node.top = Val::Px(f32::from(row) * 5.0 + top_offset);
        image.rect = Some(Rect::new(
            atlas_offset as f32,
            0.0,
            (atlas_offset + 16) as f32,
            16.0,
        ));
        *visibility = Visibility::Visible;
    }
}

fn render_diplomacy_map(
    mut commands: Commands,
    session: Res<GameSession>,
    mut assets: RetailUiAssets,
    screen: Single<Ref<DiplomacyScreen>>,
    map: Single<(Entity, Option<&ImageNode>), With<DiplomacyMapPicture>>,
) {
    if !session.is_changed() && !screen.is_added() && !screen.is_changed() {
        return;
    }
    let (entity, image_node) = map.into_inner();
    let state = &session.game;
    let framed = screen.framed_nation;
    let fill = |nation: NationId| match screen.mode {
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipNotch,
        }
        | DiplomacyMode::Grant(_) => {
            DiplomacyRelationshipNotch::from_standing(state.diplomacy_standing(framed, nation))
                .palette()
        }
        DiplomacyMode::Information {
            overlay: DiplomacyInformationOverlay::RelationshipType,
        }
        | DiplomacyMode::Treaty(_) => diplomacy_relationship_fill(state, framed, nation),
        _ => nation_owner_palette(nation),
    };
    let (picture, geometry) =
        compose_diplomacy_map(diplomacy_map_owners(state), fill, Some(framed));
    let image = picture.to_keyed_image(assets.default_dib_palette(), 0x10);
    let mut entity_commands = commands.entity(entity);
    entity_commands.insert(geometry);
    if let Some(image_node) = image_node {
        assets.replace_image(&image_node.image, image);
    } else {
        let handle = assets.add_image(image);
        entity_commands.insert(ImageNode::new(handle));
    }
}

fn diplomacy_information(
    state: &GameState,
    nation: NationId,
) -> (String, [String; 3], [String; 3]) {
    let name = state
        .nations()
        .display_name(nation)
        .unwrap_or_default()
        .to_owned();
    let mut labels = ["Provinces:".to_owned(), String::new(), String::new()];
    let mut values = [
        state
            .nations()
            .owned_region_count(nation)
            .unwrap_or_default()
            .to_string(),
        String::new(),
        String::new(),
    ];
    match state.nations().country_status(nation) {
        Some(CountryStatus::ColonyOf(master)) => {
            let master = state.nations().display_name(master).unwrap_or_default();
            labels[1] = format!("Colony of {master}");
        }
        Some(CountryStatus::ProtectorateOf(_)) => labels[1] = "Anarchy".to_owned(),
        Some(CountryStatus::Independent) => {
            if let Some(major) = MajorNationId::from_nation(nation) {
                labels[1] = "Military:".to_owned();
                labels[2] = "Industry:".to_owned();
                values[1] = INFORMATION_BAND_NAMES
                    [usize::from(state.diplomacy_military_power_band(major))]
                .to_owned();
                values[2] = INFORMATION_BAND_NAMES
                    [usize::from(state.diplomacy_industry_band(major))]
                .to_owned();
            } else {
                let minor = MinorNationId::new(nation.get());
                labels[1] = "Most Favored".to_owned();
                labels[2] = "Trading Nation:".to_owned();
                values[2] = state
                    .favorite_trade_partner(minor)
                    .and_then(|partner| state.nations().display_name(partner.nation()))
                    .unwrap_or("None")
                    .to_owned();
            }
        }
        None => {}
    }
    (name, labels, values)
}

fn diplomacy_grant_icon_offset(grant: DiplomacyGrant) -> Option<usize> {
    let row = DiplomacyGrant::PLAYER_AMOUNTS
        .iter()
        .position(|amount| *amount == grant.amount)?;
    Some((if grant.recurring { 17 + row } else { 13 + row }) * 16)
}

fn diplomacy_policy_icon_offset(policy: DiplomacyPolicy) -> Option<usize> {
    Some(match policy {
        DiplomacyPolicy::JoinEmpire | DiplomacyPolicy::JoinEmpireWithWarEntanglements => 0x40,
        DiplomacyPolicy::Alliance => 0x30,
        DiplomacyPolicy::NonAggressionPact => 0x20,
        DiplomacyPolicy::PeaceTreaty => 0x00,
        DiplomacyPolicy::DeclareWar => 0x10,
        DiplomacyPolicy::BuildConsulate => 0x150,
        DiplomacyPolicy::BuildEmbassy => 0x160,
    })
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

fn council_panel_text(state: &GameState, assets: &RetailUiAssets) -> CouncilPanelText {
    let congress = &state.diplomacy().congress;
    if let (Some(chairman), Some(counterpart)) = (congress.chairman, congress.counterpart) {
        let decade = (state.turn().economic_turn / 4) / 10 * 10 + 1815;
        CouncilPanelText {
            title: fill_brackets(&assets.get_string(0x2733, 0x35), &[&decade.to_string()]),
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
        let screen = app.world_mut().spawn(DiplomacyScreen {
            framed_nation: NationId::new(0),
            mode: DiplomacyMode::Treaty(DiplomacyPolicy::BuildConsulate),
        });
        let screen_id = screen.id();
        let mode = DiplomacyMode::Treaty(DiplomacyPolicy::NonAggressionPact);
        let radio = {
            let mut commands = app.world_mut().commands();
            bind_diplomacy_radio(
                &mut commands,
                screen_id,
                mode,
                DiplomacyMode::Treaty(DiplomacyPolicy::BuildConsulate),
            )
        };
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
        assert_eq!(
            diplomacy_map_cursor_resource_id(false, DiplomacyMapAction::DeclareWar, 0, true),
            DIPLOMACY_IDLE_CURSOR
        );
    }

    #[test]
    fn invalid_target_uses_the_idle_diplomacy_cursor() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::Alliance, 0, false),
            DIPLOMACY_IDLE_CURSOR
        );
    }

    #[test]
    fn inspect_and_treaty_actions_use_the_retail_cursor_ids() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::InspectNation, 0, true),
            0x3f3
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::DeclareWar, 0, true),
            0x405
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::BuildEmbassy, 0, true),
            0x41a
        );
    }

    #[test]
    fn grant_and_subsidy_rows_offset_the_base_cursor_id() {
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::OneTimeGrant, 3, true),
            0x414
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::RecurringGrant, 1, true),
            0x416
        );
        assert_eq!(
            diplomacy_map_cursor_resource_id(true, DiplomacyMapAction::TradeSubsidy, 2, true),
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
        let mut parts = fixture_parts();
        let player = MajorNationId::from_nation(parts.turn.active_nation)
            .expect("beginning-of-game fixture names a major nation");
        let computer = MajorNationId::new(if player.get() == 0 { 1 } else { 0 });
        rebuild_nations(&mut parts, |id, major| {
            if id != computer {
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
        screen.inspect(player);
        assert_eq!(screen.mode, trade);
        screen.inspect(other);
        assert_eq!(screen.framed_nation, other);
        assert_eq!(
            screen.mode,
            DiplomacyMode::from_topic(DiplomacyTopic::Information)
        );
        screen.switch_topic(DiplomacyTopic::Offers, player);
        screen.inspect(NationId::new(7));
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
        let prompt = expected.current_diplomacy_offer().unwrap();
        assert_eq!(screen(&app).framed_nation, prompt.source);
        let view = app.world().get::<DiplomacyView>(root).unwrap();
        let accept = view.accept;
        let message = app.world().get::<Text>(view.offer_text).unwrap();
        assert!(!message.0.is_empty() && !message.0.contains('['));
        assert_eq!(
            app.world()
                .get::<ImageNode>(view.right_bracket)
                .unwrap()
                .image,
            view.brackets.offers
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
        expected.answer_current_diplomacy_offer(true);
        press_key(&mut app, window, KeyCode::NumpadEnter);
        assert!(app.world().resource::<GameSession>().game == expected);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn escape_rejects_an_incoming_war_join() -> anyhow::Result<()> {
        let (mut app, window) = diplomacy_app(war_join_state())?;
        let mut expected = app.world().resource::<GameSession>().game.clone();
        expected.answer_current_diplomacy_war_join(false);
        press_key(&mut app, window, KeyCode::Escape);
        assert!(app.world().resource::<GameSession>().game == expected);
        Ok(())
    }

    #[test]
    fn accepting_a_diplomacy_offer_calls_the_core_offer_answer() {
        let state = alliance_offer_state();
        let prompt = state
            .current_diplomacy_offer()
            .expect("alliance fixture poses an offer");
        let (mut app, accept, _) = dialog_app(state);
        activate(&mut app, accept);
        let game = &app.world().resource::<GameSession>().game;
        assert!(game.current_diplomacy_offer().is_none());
        assert_eq!(
            game.diplomacy().relationships[prompt.nation.nation()][prompt.source],
            DiplomaticRelationship::Alliance
        );
    }

    #[test]
    fn rejecting_a_war_join_calls_the_core_war_join_answer() {
        let state = war_join_state();
        assert!(state.current_diplomacy_war_join().is_some());
        let (mut app, _, reject) = dialog_app(state);
        activate(&mut app, reject);
        let game = &app.world().resource::<GameSession>().game;
        assert!(game.current_diplomacy_war_join().is_none());
        assert!(game.current_diplomacy_offer().is_none());
    }
}
