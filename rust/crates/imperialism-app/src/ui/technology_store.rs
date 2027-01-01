use super::game_shell::{bind_game_status_display, bind_management_nav};
use super::hover_help::HoverHelpText;
use super::input::{
    ScreenAction, bind_control_action, bind_screen_action, screen_control_accepts_input,
};
use super::linger::spawn_text_notice;
use super::retail::resources::TechnologyRetailResources;
use super::retail::{
    RetailTextAssets, RetailUiAssets, SceneParts, absolute_bounds, retail_text_style,
};
use super::widgets::{bind_paged_rows, retail_picture_swap};
use super::window::{bind_modal_keys, dismiss_on_activate, open_dialog};
use super::{format_currency, generated, map_help};
use crate::ui::game_shell::ManagementNav;
use crate::{AppState, RetailAssetsResource};
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Button;
use imperialism_formats::{PictureId, RetailTextStylePreset};
use imperialism_model::{
    CountryStatus, ManagementScreen, NationEntities, Technology, TechnologyOffer, TechnologyState,
    TurnState,
};
use imperialism_simulation::{ResearchRefused, TechnologyResearchRejection, ToggleResearch};

const TECHNOLOGIES_PER_PAGE: usize = 6;

#[derive(Component, Clone, Copy, PartialEq, Eq)]
enum TechnologyAction {
    Purchase(Technology),
    History(Technology),
}

pub(crate) struct TechnologyStorePlugin;

impl Plugin for TechnologyStorePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::TechnologyStore),
            (
                spawn_technology_store,
                bind_technology_store,
                bind_technology_buttons,
            )
                .chain(),
        )
        .add_systems(
            Update,
            render_research
                .run_if(in_state(AppState::TechnologyStore))
                .run_if(
                    resource_exists_and_changed::<TurnState>
                        .or_eager(resource_exists_and_changed::<TechnologyState>)
                        .or_eager(any_match_filter::<Added<TechnologyAction>>),
                ),
        )
        .add_observer(explain_refusal);
    }
}

fn spawn_technology_store(mut commands: Commands) {
    let root = commands.spawn_scene(generated::techstore_2300()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::TechnologyStore));
}

fn bind_technology_store(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Techstore2300), Added<generated::Techstore2300>>,
    assets: RetailTextAssets,
    turn: Res<TurnState>,
    technology_state: Res<TechnologyState>,
    mut nodes: Query<&mut Node>,
    _nations: Res<NationEntities>,
    _statuses: Query<&CountryStatus>,
) {
    let (root, scene) = *scene;
    bind_management_nav(
        &mut commands,
        root,
        &ManagementNav {
            toolbar: scene.topb,
            query: scene.quer,
            end: scene.end,
        },
        ManagementScreen::Technology,
        |i| assets.get_string(0x2730, i),
    );
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    let help = scene.quer;
    commands.entity(help).remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, help, on_technology_help);

    let page = scene.page;
    nodes
        .get_mut(page)
        .expect("technology-store page node")
        .overflow = Overflow::clip();
    let nation = turn.active_major_nation();
    let research = &*technology_state;
    let offers = Technology::all().rev().filter_map(|tech| {
        research
            .store_offer(nation, tech)
            .map(|offer| (tech, offer))
    });
    for (index, (technology, offer)) in offers.enumerate() {
        let y = (index % TECHNOLOGIES_PER_PAGE) as f32 * 63.0;
        let year = 1815 + i32::from(research.scheduled_unlock_turn_by_technology[technology]) / 4;
        let scene = technology_row_scene(&assets, y, technology, year, offer);
        commands.spawn_scene(scene).insert(ChildOf(page));
    }
    bind_paged_rows(
        &mut commands,
        root,
        [scene.lcor, scene.rcor],
        [page],
        TECHNOLOGIES_PER_PAGE,
    );
}

fn technology_caption(value: String) -> impl Scene {
    bsn! {
        Node { align_items: AlignItems::Center }
        Text(value)
        @retail_text_style(1, 0, 12, -2, None)
    }
}

fn technology_row_scene(
    assets: &RetailAssetsResource,
    y: f32,
    technology: Technology,
    year: i32,
    offer: TechnologyOffer,
) -> impl Scene + use<> {
    let [picture, active_picture] = technology.store_pictures().map(PictureId::get);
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
    let purchase = purchase_help(offer, assets).map(|help| {
        bsn! {
            Button
            template(move |_context| Ok(TechnologyAction::Purchase(technology)))
            template(move |_context| Ok(help.clone()))
            @retail_picture_swap(0x08ff, 0x0900)
        }
    });
    bsn! {
        @absolute_bounds(0, y, 562, 63)
        Children [
            @absolute_bounds(0, 0, 64, 63)
            Button
            template(move |_context| Ok(TechnologyAction::History(technology)))
            template(move |_context| Ok(history_help.clone()))
            @retail_picture_swap(picture, active_picture)
            --
            @absolute_bounds(77, 0, 105, 63)
            @technology_caption(name)
            --
            @absolute_bounds(left, top, 83, height)
            Node { justify_content: JustifyContent::Center }
            @technology_caption(status)
            @{purchase}
            --
            @absolute_bounds(295, 0, 269, 63)
            @technology_caption(description)
        ]
    }
}

fn bind_technology_buttons(
    mut commands: Commands,
    buttons: Query<(Entity, &ChildOf), Added<TechnologyAction>>,
) {
    for (button, parent) in &buttons {
        // The row changes visibility before its children on page turns.
        let row = parent.parent();
        bind_control_action(
            &mut commands,
            button,
            || screen_control_accepts_input(row),
            on_technology_action,
        );
    }
}

fn on_technology_action(
    activate: On<ScreenAction>,
    buttons: Query<&TechnologyAction>,
    mut commands: Commands,
) {
    let &action = buttons
        .get(activate.entity)
        .expect("bound technology button");
    let technology = match action {
        TechnologyAction::History(technology) => {
            open_dialog(
                &mut commands,
                AppState::TechnologyStore,
                generated::techstore_2370(),
                bind_history,
                |root| (root, technology),
            );
            return;
        }
        TechnologyAction::Purchase(technology) => technology,
    };
    commands.trigger(ToggleResearch(technology));
}

fn explain_refusal(
    refused: On<ResearchRefused>,
    assets: Res<RetailAssetsResource>,
    mut commands: Commands,
) {
    if let TechnologyResearchRejection::InsufficientFunds { cost } = refused.0 {
        let body = assets.fill_brackets(&assets.get_string(0x2745, 8), &[&format_currency(cost)]);
        spawn_text_notice(&mut commands, AppState::TechnologyStore, Some(""), body);
    }
}

fn render_research(
    turn: Res<TurnState>,
    technology_state: Res<TechnologyState>,
    assets: Res<RetailAssetsResource>,
    mut buttons: Query<(&TechnologyAction, &mut Text, &mut HoverHelpText)>,
) {
    let nation = turn.active_major_nation();
    let research = &*technology_state;
    for (action, mut caption, mut help) in &mut buttons {
        let TechnologyAction::Purchase(technology) = *action else {
            continue;
        };
        let Some(offer) = research.store_offer(nation, technology) else {
            continue;
        };
        caption.set_if_neq(Text::new(offer_text(offer, &assets)));
        if let Some(text) = purchase_help(offer, &assets) {
            help.set_if_neq(text);
        }
    }
}

fn bind_history(
    In((root, technology)): In<(Entity, Technology)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Techstore2370>,
    mut assets: RetailUiAssets,
) {
    let scene = scenes.of(root);
    let (title_font, title_layout, title_line_height, _) =
        assets.text_style(RetailTextStylePreset::explicit(1, 0, 18, 1));
    commands.entity(scene.titl).insert((
        Text::new(assets.string(technology.name_string())),
        title_font,
        title_layout,
        title_line_height,
        TextColor(Color::BLACK),
    ));
    let picture = assets.picture(technology.history_picture());
    commands.entity(scene.pict).insert(ImageNode::new(picture));

    // ScrollArea / ScrollPosition / overflow come from codegen for TScrollView.
    let scroll = scene.scvw;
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
    let okay = scene.okay;
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);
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

fn on_technology_help(_activate: On<ScreenAction>, mut commands: Commands) {
    map_help::spawn_technology(&mut commands);
}

#[cfg(test)]
mod tests {
    use super::*;
    use imperialism_model::NationRecords;
    use imperialism_model::{Credit, Treasury};
    use imperialism_simulation::StartGame;
    use imperialism_simulation::{WorldAccess, toggle_technology_research};

    use crate::ui::{self, test_support, window::ModalWindow};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::ui::Pressed;
    use bevy::ui_widgets::Activate;
    use imperialism_model::{
        GameSnapshot, MajorNationId, NationEntities, TechnologyResearchStatus,
    };

    fn store_app(game: &GameSnapshot) -> anyhow::Result<App> {
        let mut app = test_support::retail_app(AppState::TechnologyStore)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins(TechnologyStorePlugin);
        app.update();
        Ok(app)
    }

    fn button(app: &mut App, action: TechnologyAction) -> Option<Entity> {
        app.world_mut()
            .query::<(Entity, &TechnologyAction)>()
            .iter(app.world())
            .find_map(|(id, kind)| (*kind == action).then_some(id))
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
        let game = parts.with_loaded_stacks();
        let mut app = store_app(&game)?;
        let purchase = button(&mut app, TechnologyAction::Purchase(tech)).unwrap();
        let history = button(&mut app, TechnologyAction::History(tech)).unwrap();
        let row = app.world().get::<ChildOf>(purchase).unwrap().parent();
        let generated::Techstore2300 {
            page,
            rcor: next,
            lcor: previous,
            ..
        } = test_support::scene(app.world_mut());
        let rows = app.world().get::<Children>(page).unwrap();
        let target = rows
            .chunks(TECHNOLOGIES_PER_PAGE)
            .position(|page| page.contains(&row))
            .unwrap();
        assert!(target > 0);
        let previous_row = rows[(target - 1) * TECHNOLOGIES_PER_PAGE];
        let mut modals = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>();
        app.world_mut().trigger(Activate { entity: history });
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert!(modals.iter(app.world()).next().is_none());
        assert!(GameSnapshot::capture(app.world()) == game);
        for _ in 0..target {
            app.world_mut().trigger(Activate { entity: next });
            app.update();
        }
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Inherited)
        );
        for (disabled, entity) in [(row, purchase), (history, history), (purchase, purchase)] {
            let world = app.world_mut();
            world.entity_mut(disabled).insert(InteractionDisabled);
            world.trigger(Activate { entity });
            world.flush();
            assert!(modals.iter(world).next().is_none());
            assert_eq!(GameSnapshot::capture(world), game);
            world.entity_mut(disabled).remove::<InteractionDisabled>();
        }
        for entity in [history, purchase] {
            let idle = app.world().get::<ImageNode>(entity).unwrap().image.clone();
            app.world_mut().entity_mut(entity).insert(Pressed);
            assert_ne!(app.world().get::<ImageNode>(entity).unwrap().image, idle);
            app.world_mut().entity_mut(entity).remove::<Pressed>();
            assert_eq!(app.world().get::<ImageNode>(entity).unwrap().image, idle);
        }
        app.world_mut().trigger(Activate { entity: history });
        app.update();
        let modal = modals.single(app.world())?;
        app.world_mut().trigger(Activate { entity: previous });
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Inherited)
        );
        assert!(GameSnapshot::capture(app.world()) == game);

        app.world_mut().despawn(modal);
        app.world_mut().trigger(Activate { entity: previous });
        // Focus is still on the old page until the next render.
        app.world_mut().trigger(Activate { entity: purchase });
        app.update();
        assert_eq!(
            app.world().get::<Visibility>(previous_row),
            Some(&Visibility::Inherited)
        );
        assert_eq!(
            app.world().get::<Visibility>(row),
            Some(&Visibility::Hidden)
        );
        assert!(GameSnapshot::capture(app.world()) == game);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn unaffordable_research_shows_the_price_without_charging() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let mut major = parts.nations.major(nation).clone();
        major.common.treasury.0 = 999;
        major.economy.credit.diplomacy_budget_base = 0;
        parts.nations = NationRecords::new([(nation, major)], indexmap::IndexMap::new());
        let tech = Technology::CottonGin;
        parts.technology.global_unlocks_by_technology[tech] = true;
        parts.technology.research_status_by_nation[nation][tech] =
            TechnologyResearchStatus::NotStarted;
        let game = parts.with_loaded_stacks();
        let mut app = store_app(&game)?;

        let entity = button(&mut app, TechnologyAction::Purchase(tech)).unwrap();
        app.world_mut().trigger(Activate { entity });
        app.update();

        assert_eq!(GameSnapshot::capture(app.world()), game);
        assert_eq!(app.world().get::<Text>(entity).unwrap().0, "$1,000");
        let assets = app.world().resource::<RetailAssetsResource>();
        let expected = assets.fill_brackets(&assets.get_string(0x2745, 8), &["$1,000"]);
        assert!(expected.contains("$1,000"));
        let mut labels = app.world_mut().query_filtered::<&Text, With<Label>>();
        assert!(labels.iter(app.world()).any(|text| text.0 == expected));
        Ok(())
    }

    fn toggle_research(
        nation: MajorNationId,
        technology: Technology,
        world: &mut World,
    ) -> Result<TechnologyOffer, TechnologyResearchRejection> {
        world.access(
            |turn: Res<TurnState>,
             mut state: ResMut<TechnologyState>,
             nations: Res<NationEntities>,
             mut treasuries: Query<&mut Treasury>,
             credits: Query<&Credit>| {
                toggle_technology_research(
                    nation,
                    technology,
                    &turn,
                    &mut state,
                    &nations,
                    &mut treasuries,
                    &credits,
                )
            },
        )
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn history_and_funds_notices_block_same_flush_refunds_and_page_turns() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        let expensive = Technology::InternalCombustion;
        let pending = Technology::ImprovedRangeFinding;
        for tech in Technology::all() {
            parts.technology.global_unlocks_by_technology[tech] = true;
            parts.technology.research_status_by_nation[nation][tech] =
                TechnologyResearchStatus::Researched;
        }
        let status = &mut parts.technology.research_status_by_nation[nation];
        status[expensive] = TechnologyResearchStatus::NotStarted;
        status[pending] = TechnologyResearchStatus::Pending;
        let game = parts.with_loaded_stacks();
        assert!(matches!(
            toggle_research(nation, expensive, &mut game.clone().start()),
            Err(TechnologyResearchRejection::InsufficientFunds { .. })
        ));
        let mut app = store_app(&game)?;

        let history = button(&mut app, TechnologyAction::History(expensive)).unwrap();
        let buy = button(&mut app, TechnologyAction::Purchase(expensive)).unwrap();
        let refund = button(&mut app, TechnologyAction::Purchase(pending)).unwrap();
        let next = test_support::scene::<generated::Techstore2300>(app.world_mut()).rcor;
        let mut pages = app.world_mut().query::<&ui::widgets::PageIndex>();
        let mut modals = app
            .world_mut()
            .query_filtered::<Entity, With<ModalWindow>>();
        for open in [history, buy] {
            // The second press must not stack a dialog. Refunding would change
            // the treasury and turning the page would hide the active controls.
            for entity in [open, open, refund, next] {
                app.world_mut().trigger(Activate { entity });
            }
            app.update();
            let modal = modals.single(app.world())?;
            if open == buy {
                let body = test_support::linger_body(app.world_mut(), modal);
                assert!(!app.world().get::<Text>(body).unwrap().0.is_empty());
            } else {
                let title = test_support::scene::<generated::Techstore2370>(app.world_mut()).titl;
                assert_eq!(
                    app.world().get::<Text>(title).unwrap().0,
                    app.world()
                        .resource::<RetailAssetsResource>()
                        .string(expensive.name_string()),
                );
            }
            assert_eq!(pages.single(app.world())?.0, 0);
            assert_eq!(GameSnapshot::capture(app.world()), game);
            app.world_mut().despawn(modal);
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn research_buttons_follow_the_ledger_without_rewriting_unaffected_rows() -> anyhow::Result<()>
    {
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
        let game = parts.with_loaded_stacks();
        let mut app = store_app(&game)?;
        let mut find = |tech| button(&mut app, TechnologyAction::Purchase(tech));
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
        // A research order can change without activating this particular button.
        for pending in [true, false] {
            toggle_research(nation, Technology::CottonGin, app.world_mut()).unwrap();
            app.update();
            assert_eq!(
                app.world().get::<Text>(selected).unwrap().0 != initial_price,
                pending
            );
            assert_eq!(
                app.world().get::<HoverHelpText>(selected).unwrap().0 != initial_help,
                pending
            );
        }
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
            let session = GameSnapshot::capture(app.world());
            assert_eq!(
                session.nations.major(nation).common.treasury.0,
                game.nations.major(nation).common.treasury.0 - if pending { 1000 } else { 0 }
            );
        }
        assert_eq!(GameSnapshot::capture(app.world()), game);
        Ok(())
    }

    #[test]
    fn microscope_control_enters_the_technology_store() {
        let mut app = crate::ui::test_support::scene_app();
        crate::ui::test_support::beginning_of_game().install(app.world_mut());
        app.insert_state(AppState::StrategicMap);
        let [control, late] =
            [ManagementScreen::Technology, ManagementScreen::City].map(|screen| {
                let button = app.world_mut().spawn(Node::default()).id();
                crate::ui::game_shell::bind_management_control(
                    &mut app.world_mut().commands(),
                    button,
                    screen,
                    |i| i.to_string(),
                );
                button
            });
        app.update();
        app.world_mut()
            .entity_mut(control)
            .insert(InteractionDisabled);
        app.world_mut().trigger(Activate { entity: control });
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        app.world_mut()
            .entity_mut(control)
            .remove::<InteractionDisabled>();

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
        app.init_resource::<ButtonInput<KeyCode>>();
        app.add_plugins(MinimalPlugins)
            .add_plugins(bevy::state::app::StatesPlugin)
            .insert_state(AppState::TechnologyStore)
            .add_plugins(TechnologyStorePlugin);
        let row = app
            .world_mut()
            .spawn((Visibility::Inherited, InheritedVisibility::VISIBLE))
            .id();
        let purchase = app
            .world_mut()
            .spawn((
                ChildOf(row),
                TechnologyAction::Purchase(Technology::HighPressureSteamEngine),
                Visibility::Inherited,
                InheritedVisibility::VISIBLE,
                Text::new("$1,000"),
                HoverHelpText("Purchase".to_owned()),
            ))
            .id();

        app.world_mut()
            .run_system_once(bind_technology_buttons)
            .unwrap();
        app.world_mut().trigger(Activate { entity: purchase });
        app.world_mut().flush();
        assert_eq!(app.world().get::<Text>(purchase).unwrap().0, "$1,000");
        assert_eq!(
            app.world().get::<HoverHelpText>(purchase).unwrap().0,
            "Purchase"
        );
    }
}
