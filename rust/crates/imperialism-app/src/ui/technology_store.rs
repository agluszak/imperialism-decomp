use super::fill_brackets;
use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::map_help;
use super::retail::{RetailPictureSwap, RetailTree, RetailUiAssets, retail_text_style};
use super::retail_resources::TechnologyRetailResources;
use super::session::GameSession;
use super::window::{bind_modal_keys, dismiss_on_activate, spawn_modal_window};
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::{Activate, Button};
use imperialism_core::{Technology, TechnologyOffer, TechnologyResearchRejection};
use imperialism_formats::{PictureId, RetailTextStylePreset, fourcc};

const TECHNOLOGIES_PER_PAGE: usize = 6;

#[derive(Component)]
struct TechnologyStoreRoot;

#[derive(Component, Clone, Copy)]
struct TechnologyPurchase(Technology);

#[derive(Component)]
struct TechnologyStoreView {
    current_page: usize,
    previous: Entity,
    next: Entity,
    rows: Vec<Entity>,
}

#[derive(Component, Clone, Copy)]
struct TechnologyHistory(Technology);

#[derive(Component)]
struct TechnologyHistoryRoot(Technology);

#[derive(Component)]
struct TechnologyNoticeRoot;

pub(crate) struct TechnologyStorePlugin;

impl Plugin for TechnologyStorePlugin {
    fn build(&self, app: &mut App) {
        app.add_observer(
            on_technology_purchase.run_if(
                in_state(AppState::TechnologyStore).and_then(resource_exists::<GameSession>),
            ),
        );
        app.add_observer(on_technology_history)
            .add_systems(
                OnEnter(AppState::TechnologyStore),
                (spawn_technology_store, bind_technology_store).chain(),
            )
            .add_systems(
                Update,
                (bind_technology_modals, render_technology_page)
                    .run_if(in_state(AppState::TechnologyStore)),
            );
    }
}

pub(crate) fn bind_open_control(commands: &mut Commands, entity: Entity) {
    commands
        .entity(entity)
        .remove::<InteractionDisabled>()
        .observe(on_open_technology_store);
}

fn on_open_technology_store(
    _activate: On<Activate>,
    session: Res<GameSession>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    super::game_shell::open_management_screen(&session, AppState::TechnologyStore, &mut next_state);
}

fn spawn_technology_store(mut commands: Commands) {
    let root = commands.spawn_scene(generated::techstore_2300()).id();
    commands.entity(root).insert((
        TechnologyStoreRoot,
        DespawnOnExit(AppState::TechnologyStore),
    ));
}

fn bind_technology_store(
    mut commands: Commands,
    root: Single<Entity, Added<TechnologyStoreRoot>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
    session: Res<GameSession>,
    mut nodes: Query<&mut Node>,
) {
    let root = *root;
    bind_native_game_screen_nav(
        &mut commands,
        root,
        &tree,
        fourcc!("topB"),
        Some(fourcc!("tool")),
        false,
        AppState::TechnologyStore,
    );
    bind_game_status_display(&mut commands, &assets, root, &tree);
    commands
        .entity(tree.find(root, fourcc!("quer")))
        .remove::<InteractionDisabled>()
        .observe(on_technology_help);

    let page = tree.find(root, fourcc!("page"));
    nodes
        .get_mut(page)
        .expect("technology-store page node")
        .overflow = Overflow::clip();
    let nation = session.active_major_nation();
    let previous = tree.find(root, fourcc!("lcor"));
    let next = tree.find(root, fourcc!("rcor"));
    let turn = |commands: &mut Commands, entity: Entity, delta: isize| {
        commands.entity(entity).insert(Button).observe(
            move |_: On<Activate>, mut views: Query<&mut TechnologyStoreView>| {
                if let Ok(mut view) = views.get_mut(root) {
                    let page = view
                        .current_page
                        .saturating_add_signed(delta)
                        .min(view.last_page());
                    if page != view.current_page {
                        view.current_page = page;
                    }
                }
            },
        );
    };
    turn(&mut commands, previous, -1);
    turn(&mut commands, next, 1);
    let research = session.game.technology();
    let mut rows = Vec::new();
    for technology in Technology::all().rev() {
        let Some(offer) = research.store_offer(nation, technology) else {
            continue;
        };
        let y = (rows.len() % TECHNOLOGIES_PER_PAGE) as f32 * 63.0;
        let year = 1815 + i32::from(research.scheduled_unlock_turn_by_technology[technology]) / 4;
        let scene = technology_row_scene(&mut assets, y, technology, year, offer);
        rows.push(commands.spawn_scene(scene).insert(ChildOf(page)).id());
    }
    commands.entity(root).insert(TechnologyStoreView {
        current_page: 0,
        previous,
        next,
        rows,
    });
}

impl TechnologyStoreView {
    fn last_page(&self) -> usize {
        self.rows.len().saturating_sub(1) / TECHNOLOGIES_PER_PAGE
    }
}

fn technology_row_scene(
    assets: &mut RetailUiAssets,
    y: f32,
    technology: Technology,
    year: i32,
    offer: TechnologyOffer,
) -> impl Scene + use<> {
    let [picture, active_picture] = technology.store_pictures().map(|id| assets.picture(id));
    let name = format!("{}\n{year}", assets.string(technology.name_string()));
    let description = assets.string(technology.description_string());
    let history_help = HoverHelpText(assets.ui_string(0x274f, 8));
    let status = offer_text(offer, assets);
    // TTechItemView uses full-height labels for dates and missing prerequisites.
    let (left, top, height) = match offer {
        TechnologyOffer::Missing { .. } => (189, 0, 63),
        TechnologyOffer::Researched { .. } => (186, 0, 63),
        TechnologyOffer::Available { .. } | TechnologyOffer::Pending => (186, 18, 24),
    };
    let purchase_pictures = purchase_help(offer, assets).map(|help| {
        (
            assets.picture(PictureId::new(0x08ff)),
            assets.picture(PictureId::new(0x0900)),
            help,
        )
    });
    let purchase = purchase_pictures.map(|(idle, active, help)| {
        let image = idle.clone();
        bsn! {
            Button
            template(move |_context| Ok(TechnologyPurchase(technology)))
            template(move |_context| Ok(help.clone()))
            template(move |_context| Ok(ImageNode::new(image.clone())))
            template(move |_context| Ok(RetailPictureSwap {
                idle: idle.clone(),
                active: active.clone(),
            }))
        }
    });
    let history_picture = picture.clone();
    bsn! {
        Node {
            position_type: PositionType::Absolute,
            left: px(0),
            top: px(y),
            width: px(562),
            height: px(63),
        }
        Children [
            Node {
                position_type: PositionType::Absolute,
                left: px(0), top: px(0), width: px(64), height: px(63),
            }
            Button
            template(move |_context| Ok(TechnologyHistory(technology)))
            template(move |_context| Ok(history_help.clone()))
            template(move |_context| Ok(ImageNode::new(history_picture.clone())))
            template(move |_context| Ok(RetailPictureSwap {
                idle: picture.clone(),
                active: active_picture.clone(),
            }))
            --
            Node {
                position_type: PositionType::Absolute,
                left: px(77), top: px(0), width: px(105), height: px(63),
                align_items: AlignItems::Center,
            }
            template(move |_context| Ok(Text::new(name.clone())))
            @retail_text_style(1, 0, 12, -2)
            TextColor(Color::BLACK)
            --
            Node {
                position_type: PositionType::Absolute,
                left: px(left), top: px(top), width: px(83), height: px(height),
                justify_content: JustifyContent::Center,
                align_items: AlignItems::Center,
            }
            template(move |_context| Ok(Text::new(status.clone())))
            @retail_text_style(1, 0, 12, -2)
            TextColor(Color::BLACK)
            @{purchase}
            --
            Node {
                position_type: PositionType::Absolute,
                left: px(295), top: px(0), width: px(269), height: px(63),
                align_items: AlignItems::Center,
            }
            template(move |_context| Ok(Text::new(description.clone())))
            @retail_text_style(1, 0, 12, -2)
            TextColor(Color::BLACK)
        ]
    }
}

fn on_technology_purchase(
    activate: On<Activate>,
    mut purchases: Query<(&TechnologyPurchase, &mut Text, &mut HoverHelpText)>,
    mut session: ResMut<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut commands: Commands,
) {
    let Ok((purchase, mut caption, mut help)) = purchases.get_mut(activate.entity) else {
        return;
    };
    let nation = session.active_major_nation();
    // Rejecting a purchase leaves gameplay and every displayed row unchanged.
    match session
        .bypass_change_detection()
        .game
        .toggle_technology_research(nation, purchase.0)
    {
        Ok(offer) => {
            session.set_changed();
            caption.0 = offer_text(offer, &assets);
            *help = purchase_help(offer, &assets).expect("a toggle returns a purchase or refund");
        }
        Err(TechnologyResearchRejection::InsufficientFunds) => {
            spawn_linger_dialog(
                &mut commands,
                TechnologyNoticeRoot,
                AppState::TechnologyStore,
            );
        }
        Err(_) => {}
    }
}

fn render_technology_page(
    mut commands: Commands,
    views: Query<&TechnologyStoreView, Changed<TechnologyStoreView>>,
    mut visibility: Query<&mut Visibility>,
) {
    let Ok(view) = views.single() else {
        return;
    };
    let last_page = view.last_page();
    for (index, &row) in view.rows.iter().enumerate() {
        let visible = index / TECHNOLOGIES_PER_PAGE == view.current_page;
        visibility
            .get_mut(row)
            .expect("technology row")
            .set_if_neq(if visible {
                Visibility::Inherited
            } else {
                Visibility::Hidden
            });
    }
    for (entity, enabled) in [
        (view.previous, view.current_page > 0),
        (view.next, view.current_page < last_page),
    ] {
        *visibility.get_mut(entity).expect("btn vis") = if enabled {
            Visibility::Inherited
        } else {
            Visibility::Hidden
        };
        if enabled {
            commands.entity(entity).remove::<InteractionDisabled>();
        } else {
            commands.entity(entity).insert(InteractionDisabled);
        }
    }
}

fn on_technology_history(
    activate: On<Activate>,
    histories: Query<&TechnologyHistory>,
    mut commands: Commands,
) {
    let Ok(history) = histories.get(activate.entity).copied() else {
        return;
    };
    let (modal, _window) = spawn_modal_window(&mut commands, generated::techstore_2370());
    commands.entity(modal).insert((
        TechnologyHistoryRoot(history.0),
        DespawnOnExit(AppState::TechnologyStore),
    ));
}

fn bind_technology_modals(
    mut commands: Commands,
    histories: Query<(Entity, &TechnologyHistoryRoot), Added<TechnologyHistoryRoot>>,
    notices: Query<Entity, Added<TechnologyNoticeRoot>>,
    tree: RetailTree,
    mut assets: RetailUiAssets,
) {
    for (root, history) in &histories {
        let view = tree.view(root);
        let technology = history.0;
        let (title_font, title_layout, title_line_height, _) =
            assets.text_style(RetailTextStylePreset::explicit(1, 0, 18, 1));
        commands.entity(view.find(fourcc!("titl"))).insert((
            Text::new(assets.string(technology.name_string())),
            title_font,
            title_layout,
            title_line_height,
            TextColor(Color::BLACK),
        ));
        let picture = assets.picture(technology.history_picture());
        commands
            .entity(view.find(fourcc!("pict")))
            .insert(ImageNode::new(picture));

        // ScrollArea / ScrollPosition / overflow come from codegen for TScrollView.
        let scroll = view.find(fourcc!("scvw"));
        let (body_font, body_layout, body_line_height, _) =
            assets.text_style(RetailTextStylePreset::explicit(1, 0, 12, -2));
        commands.spawn((
            Node {
                width: percent(100),
                ..default()
            },
            Text::new(assets.text(technology.history_text_id())),
            body_font,
            body_layout,
            body_line_height,
            TextColor(Color::BLACK),
            Pickable::IGNORE,
            ChildOf(scroll),
        ));
        let okay = view.find(fourcc!("okay"));
        dismiss_on_activate(&mut commands, okay, root);
        bind_modal_keys(&mut commands, root, Some(okay), None);
    }
    for root in &notices {
        let linger = bind_linger_dialog(&mut commands, root, &tree);
        let body = assets.ui_string(0x2745, 4);
        linger.set_title(&mut commands, &mut assets, "");
        linger.set_body(&mut commands, &mut assets, body);
        commands.entity(linger.cancel).insert(Visibility::Hidden);
    }
}

fn purchase_help(offer: TechnologyOffer, assets: &RetailAssetsResource) -> Option<HoverHelpText> {
    let entry = match offer {
        TechnologyOffer::Available { .. } => 9,
        TechnologyOffer::Pending => 10,
        _ => return None,
    };
    Some(HoverHelpText(assets.ui_string(0x274f, entry)))
}

fn offer_text(offer: TechnologyOffer, assets: &RetailAssetsResource) -> String {
    match offer {
        TechnologyOffer::Researched { year_offset } => {
            let year = (1815 + i32::from(year_offset)).to_string();
            fill_brackets(&assets.ui_string(0x274f, 1), &[&year])
        }
        TechnologyOffer::Pending => assets.ui_string(0x274f, 4),
        TechnologyOffer::Available { cost } => format_currency(cost),
        TechnologyOffer::Missing { first, second } => {
            let first = assets.string(first.name_string());
            if let Some(second) = second {
                let second = assets.string(second.name_string());
                fill_brackets(&assets.ui_string(0x274f, 2), &[&first, &second])
            } else {
                fill_brackets(&assets.ui_string(0x274f, 3), &[&first])
            }
        }
    }
}

fn on_technology_help(_activate: On<Activate>, mut commands: Commands) {
    map_help::spawn_technology(&mut commands);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_the_activated_research_button_changes_on_purchase_and_refund() -> anyhow::Result<()> {
        use crate::ui::{self, test_support};
        use imperialism_core::{GameState, MajorNationId, TechnologyResearchStatus};

        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let research = &mut parts.technology;
        for technology in [
            Technology::CottonGin,
            Technology::SeedDrill,
            Technology::SpinningJenny,
        ] {
            research.global_unlocks_by_technology[technology] = true;
            research.research_status_by_nation[nation][technology] =
                TechnologyResearchStatus::NotStarted;
            research.completion_year_by_nation[nation][technology] = 0;
        }
        let game = GameState::from_parts(parts);
        let mut app = test_support::retail_app(AppState::TechnologyStore)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(TechnologyStorePlugin);
        app.update();
        let mut buttons = app.world_mut().query::<(Entity, &TechnologyPurchase)>();
        let mut find = |tech| {
            buttons
                .iter(app.world())
                .find(|(_, button)| button.0 == tech)
                .map(|(id, _)| id)
        };
        let selected = find(Technology::CottonGin).unwrap();
        let other = find(Technology::SeedDrill).unwrap();
        assert_eq!(find(Technology::SpinningJenny), None);
        let other_tick = app
            .world()
            .entity(other)
            .get_ref::<Text>()
            .unwrap()
            .last_changed();
        let initial_help = app
            .world()
            .get::<HoverHelpText>(selected)
            .unwrap()
            .0
            .clone();
        let initial_price = app.world().get::<Text>(selected).unwrap().0.clone();
        assert_eq!(initial_price, format_currency(1000));
        for pending in [true, false] {
            app.world_mut().trigger(Activate { entity: selected });
            app.update();
            let text = &app.world().get::<Text>(selected).unwrap().0;
            let help = &app.world().get::<HoverHelpText>(selected).unwrap().0;
            assert_eq!(text != &initial_price, pending);
            assert_eq!(help != &initial_help, pending);
            assert_eq!(
                app.world()
                    .entity(other)
                    .get_ref::<Text>()
                    .unwrap()
                    .last_changed(),
                other_tick
            );
            let session = app.world().resource::<GameSession>();
            assert_eq!(
                session.game.nations().major(nation).common.treasury,
                game.nations().major(nation).common.treasury - if pending { 1000 } else { 0 }
            );
        }
        assert_eq!(app.world().resource::<GameSession>().game, game);
        Ok(())
    }

    #[test]
    fn microscope_control_enters_the_technology_store() {
        let mut app = App::new();
        let game = crate::ui::test_support::beginning_of_game();
        app.add_plugins(MinimalPlugins)
            .add_plugins(bevy::state::app::StatesPlugin)
            .insert_state(AppState::StrategicMap)
            .insert_resource(GameSession::new(game));
        let control = app.world_mut().spawn_empty().id();
        app.world_mut()
            .entity_mut(control)
            .observe(on_open_technology_store);

        app.world_mut()
            .commands()
            .trigger(Activate { entity: control });
        app.world_mut().flush();
        app.update();

        assert_eq!(
            app.world().resource::<State<AppState>>().get(),
            &AppState::TechnologyStore
        );
    }

    #[test]
    fn technology_purchase_is_ignored_without_a_game_session() {
        let mut app = App::new();
        app.add_plugins(MinimalPlugins)
            .add_plugins(bevy::state::app::StatesPlugin)
            .insert_state(AppState::TechnologyStore)
            .add_plugins(TechnologyStorePlugin);
        let purchase = app
            .world_mut()
            .spawn((
                TechnologyPurchase(Technology::HighPressureSteamEngine),
                Text::new("$1,000"),
                HoverHelpText("Purchase".to_owned()),
            ))
            .id();

        app.world_mut().trigger(Activate { entity: purchase });
        assert_eq!(app.world().get::<Text>(purchase).unwrap().0, "$1,000");
        assert_eq!(
            app.world().get::<HoverHelpText>(purchase).unwrap().0,
            "Purchase"
        );
    }
}
