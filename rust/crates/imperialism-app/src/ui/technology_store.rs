use super::format_currency;
use super::game_shell::{bind_game_status_display, bind_native_game_screen_nav};
use super::generated;
use super::hover_help::HoverHelpText;
use super::linger::{bind_linger_dialog, spawn_linger_dialog};
use super::map_help;
use super::retail::resources::TechnologyRetailResources;
use super::retail::{RetailTree, RetailUiAssets, retail_text_style};
use super::session::{GameSession, screen_accepts_input};
use super::widgets::RetailPictureSwap;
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

#[derive(Component)]
struct TechnologyRow(Technology);

#[derive(Component, PartialEq, Eq)]
enum TechnologyAction {
    Purchase,
    History,
}

/// The generated page owns the research rows in retail order.
#[derive(Component)]
struct TechnologyStoreView {
    current_page: usize,
    previous: Entity,
    next: Entity,
}

impl TechnologyStoreView {
    fn last_page(rows: &[Entity]) -> usize {
        rows.len().saturating_sub(1) / TECHNOLOGIES_PER_PAGE
    }

    fn visible_rows<'a>(&self, rows: &'a [Entity]) -> &'a [Entity] {
        rows.chunks(TECHNOLOGIES_PER_PAGE)
            .nth(self.current_page)
            .unwrap_or_default()
    }
}

#[derive(Component)]
struct TechnologyHistoryRoot(Technology);

#[derive(Component)]
struct TechnologyNoticeRoot {
    cost: i32,
}

pub(crate) struct TechnologyStorePlugin;

impl Plugin for TechnologyStorePlugin {
    fn build(&self, app: &mut App) {
        app.add_observer(
            on_technology_action.run_if(
                in_state(AppState::TechnologyStore)
                    .and_then(resource_exists::<GameSession>)
                    .and_then(screen_accepts_input()),
            ),
        )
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
        .observe(on_technology_help.run_if(screen_accepts_input()));

    let page = tree.find(root, fourcc!("page"));
    nodes
        .get_mut(page)
        .expect("technology-store page node")
        .overflow = Overflow::clip();
    let nation = session.active_major_nation();
    let previous = tree.find(root, fourcc!("lcor"));
    let next = tree.find(root, fourcc!("rcor"));
    for (entity, delta) in [(previous, -1), (next, 1)] {
        let turn = move |_: On<Activate>, page: Single<(&mut TechnologyStoreView, &Children)>| {
            let (view, rows) = page.into_inner();
            let last = TechnologyStoreView::last_page(rows);
            let number = view.current_page.saturating_add_signed(delta).min(last);
            view.map_unchanged(|view| &mut view.current_page)
                .set_if_neq(number);
        };
        commands
            .entity(entity)
            .observe(turn.run_if(screen_accepts_input()));
    }
    let research = session.game.technology();
    let offers = Technology::all().rev().filter_map(|tech| {
        research
            .store_offer(nation, tech)
            .map(|offer| (tech, offer))
    });
    for (index, (technology, offer)) in offers.enumerate() {
        let y = (index % TECHNOLOGIES_PER_PAGE) as f32 * 63.0;
        let year = 1815 + i32::from(research.scheduled_unlock_turn_by_technology[technology]) / 4;
        let scene = technology_row_scene(&mut assets, y, technology, year, offer);
        commands
            .spawn_scene(scene)
            .insert((ChildOf(page), TechnologyRow(technology)));
    }
    commands.entity(page).insert(TechnologyStoreView {
        current_page: 0,
        previous,
        next,
    });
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
            template(|_context| Ok(TechnologyAction::Purchase))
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
            template(|_context| Ok(TechnologyAction::History))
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
            @retail_text_style(1, 0, 12, -2, None)
            --
            Node {
                position_type: PositionType::Absolute,
                left: px(left), top: px(top), width: px(83), height: px(height),
                justify_content: JustifyContent::Center,
                align_items: AlignItems::Center,
            }
            template(move |_context| Ok(Text::new(status.clone())))
            @retail_text_style(1, 0, 12, -2, None)
            @{purchase}
            --
            Node {
                position_type: PositionType::Absolute,
                left: px(295), top: px(0), width: px(269), height: px(63),
                align_items: AlignItems::Center,
            }
            template(move |_context| Ok(Text::new(description.clone())))
            @retail_text_style(1, 0, 12, -2, None)
        ]
    }
}

fn on_technology_action(
    activate: On<Activate>,
    buttons: Query<(&TechnologyAction, &ChildOf)>,
    rows: Query<(&TechnologyRow, &Visibility)>,
    page: Single<(&TechnologyStoreView, &Children)>,
    mut purchases: Query<(&mut Text, &mut HoverHelpText)>,
    mut session: ResMut<GameSession>,
    assets: Res<RetailAssetsResource>,
    mut commands: Commands,
) {
    let Ok((action, parent)) = buttons.get(activate.entity) else {
        return;
    };
    let (view, children) = page.into_inner();
    // Hidden controls can retain keyboard focus. A page turn also changes
    // eligibility immediately, before Bevy projects visibility in Update.
    let row = parent.parent();
    let (&TechnologyRow(technology), visibility) = rows.get(row).expect("technology row");
    if *visibility == Visibility::Hidden || !view.visible_rows(children).contains(&row) {
        return;
    }
    if matches!(action, TechnologyAction::History) {
        let (modal, _) = spawn_modal_window(&mut commands, generated::techstore_2370());
        commands.entity(modal).insert((
            TechnologyHistoryRoot(technology),
            DespawnOnExit(AppState::TechnologyStore),
        ));
        return;
    }
    let (mut caption, mut help) = purchases.get_mut(activate.entity).expect("research button");
    let nation = session.active_major_nation();
    // Rejecting a purchase leaves gameplay and every displayed row unchanged.
    match session
        .bypass_change_detection()
        .game
        .toggle_technology_research(nation, technology)
    {
        Ok(offer) => {
            session.set_changed();
            caption.0 = offer_text(offer, &assets);
            *help = purchase_help(offer, &assets).expect("a toggle returns a purchase or refund");
        }
        Err(TechnologyResearchRejection::InsufficientFunds { cost }) => {
            spawn_linger_dialog(
                &mut commands,
                TechnologyNoticeRoot { cost },
                AppState::TechnologyStore,
            );
        }
        Err(_) => {}
    }
}

fn render_technology_page(
    mut commands: Commands,
    page: Single<(&TechnologyStoreView, Option<&Children>), Changed<TechnologyStoreView>>,
    mut visibility: Query<&mut Visibility>,
) {
    let (view, children) = page.into_inner();
    let rows = children.map_or(&[][..], |rows| &rows[..]);
    let visible_rows = view.visible_rows(rows);
    for &row in rows {
        let visible = visible_rows.contains(&row);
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
        (
            view.next,
            view.current_page < TechnologyStoreView::last_page(rows),
        ),
    ] {
        *visibility.get_mut(entity).expect("page corner") = if enabled {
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

fn bind_technology_modals(
    mut commands: Commands,
    histories: Query<(Entity, &TechnologyHistoryRoot), Added<TechnologyHistoryRoot>>,
    notices: Query<(Entity, &TechnologyNoticeRoot), Added<TechnologyNoticeRoot>>,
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
        commands.entity(root).remove::<TechnologyHistoryRoot>();
    }
    for (root, notice) in &notices {
        let linger = bind_linger_dialog(&mut commands, root, &tree);
        let body = assets.fill_brackets(
            &assets.get_string(0x2745, 8),
            &[&format_currency(notice.cost)],
        );
        linger.set_notice(&mut commands, &assets, "", body);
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
            assets.fill_brackets(&assets.ui_string(0x274f, 1), &[&year])
        }
        TechnologyOffer::Pending => assets.ui_string(0x274f, 4),
        TechnologyOffer::Available { cost } => format_currency(cost),
        TechnologyOffer::Missing { first, second } => {
            let first = assets.string(first.name_string());
            if let Some(second) = second {
                let second = assets.string(second.name_string());
                assets.fill_brackets(&assets.ui_string(0x274f, 2), &[&first, &second])
            } else {
                assets.fill_brackets(&assets.ui_string(0x274f, 3), &[&first])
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

    use crate::ui::{self, test_support, window::ModalWindow};
    use imperialism_core::{GameState, MajorNationId, Nations, TechnologyResearchStatus};

    fn button(app: &mut App, tech: Technology, action: TechnologyAction) -> Option<Entity> {
        app.world_mut()
            .query::<(Entity, &TechnologyAction, &ChildOf)>()
            .iter(app.world())
            .find(|(_, kind, parent)| {
                **kind == action
                    && app.world().get::<TechnologyRow>(parent.parent()).unwrap().0 == tech
            })
            .map(|(id, _, _)| id)
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_visible_rows_accept_input_and_history_blocks_the_store() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        for tech in Technology::all() {
            parts.technology.global_unlocks_by_technology[tech] = true;
        }
        let tech = Technology::CottonGin;
        parts.technology.research_status_by_nation[nation][tech] =
            TechnologyResearchStatus::NotStarted;
        let game = GameState::from_parts(parts);
        let mut app = test_support::retail_app(AppState::TechnologyStore)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(TechnologyStorePlugin);
        app.update();
        let purchase = button(&mut app, tech, TechnologyAction::Purchase).unwrap();
        let history = button(&mut app, tech, TechnologyAction::History).unwrap();
        let row = app.world().get::<ChildOf>(purchase).unwrap().parent();
        let mut pages = app.world_mut().query::<(&TechnologyStoreView, &Children)>();
        let (view, rows) = pages.single(app.world())?;
        let (next, previous) = (view.next, view.previous);
        let target = rows
            .chunks(TECHNOLOGIES_PER_PAGE)
            .position(|page| page.contains(&row))
            .unwrap();
        assert!(target > 0);
        let mut modals = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>();
        app.world_mut().trigger(Activate { entity: history });
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert!(modals.iter(app.world()).next().is_none());
        assert!(app.world().resource::<GameSession>().game == game);
        for _ in 0..target {
            app.world_mut().trigger(Activate { entity: next });
            app.update();
        }
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Inherited)
        );
        app.world_mut().trigger(Activate { entity: history });
        app.update();
        let modal = modals.single(app.world())?;
        app.world_mut().trigger(Activate { entity: previous });
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert_eq!(pages.single(app.world())?.0.current_page, target);
        assert!(app.world().resource::<GameSession>().game == game);

        app.world_mut().despawn(modal);
        app.world_mut().trigger(Activate { entity: previous });
        // Focus is still on the old page until the next render.
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert_eq!(pages.single(app.world())?.0.current_page, target - 1);
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Hidden)
        );
        assert!(app.world().resource::<GameSession>().game == game);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn unaffordable_research_shows_the_price_without_charging() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        major.common.treasury = 999;
        major.economy.diplomacy_budget_base = 0;
        parts.nations = Nations::new([(nation, major)], indexmap::IndexMap::new());
        let tech = Technology::CottonGin;
        parts.technology.global_unlocks_by_technology[tech] = true;
        parts.technology.research_status_by_nation[nation][tech] =
            TechnologyResearchStatus::NotStarted;
        let game = GameState::from_parts(parts);
        let mut app = test_support::retail_app(AppState::TechnologyStore)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(TechnologyStorePlugin);
        app.update();

        let entity = button(&mut app, tech, TechnologyAction::Purchase).unwrap();
        app.world_mut().trigger(Activate { entity });
        app.update();

        assert_eq!(app.world().resource::<GameSession>().game, game);
        assert_eq!(app.world().get::<Text>(entity).unwrap().0, "$1,000");
        let assets = app.world().resource::<RetailAssetsResource>();
        let expected = assets.fill_brackets(&assets.get_string(0x2745, 8), &["$1,000"]);
        assert!(expected.contains("$1,000"));
        let mut labels = app.world_mut().query_filtered::<&Text, With<Label>>();
        assert!(labels.iter(app.world()).any(|text| text.0 == expected));
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn only_the_activated_research_button_changes_on_purchase_and_refund() -> anyhow::Result<()> {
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
        let mut find = |tech| button(&mut app, tech, TechnologyAction::Purchase);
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
        crate::ui::game_shell::bind_management_control(
            &mut app.world_mut().commands(),
            control,
            AppState::TechnologyStore,
        );
        let late = app.world_mut().spawn_empty().id();
        crate::ui::game_shell::bind_management_control(
            &mut app.world_mut().commands(),
            late,
            AppState::City,
        );

        app.world_mut()
            .commands()
            .trigger(Activate { entity: control });
        app.world_mut()
            .commands()
            .trigger(Activate { entity: late });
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
        let page = app
            .world_mut()
            .spawn(TechnologyStoreView {
                previous: Entity::PLACEHOLDER,
                next: Entity::PLACEHOLDER,
                current_page: 0,
            })
            .id();
        let row = app
            .world_mut()
            .spawn((
                ChildOf(page),
                TechnologyRow(Technology::HighPressureSteamEngine),
                Visibility::Inherited,
            ))
            .id();
        let purchase = app
            .world_mut()
            .spawn((
                ChildOf(row),
                TechnologyAction::Purchase,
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
