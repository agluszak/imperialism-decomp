use super::*;
use bevy::ecs::system::RunSystemOnce;
use imperialism_core::GameState;

fn controls(history: [Entity; 2], previous: Entity, next: Entity) -> DealBookControls {
    DealBookControls {
        home: BookHome::Report(history),
        category: [Entity::PLACEHOLDER; 2],
        background: Entity::PLACEHOLDER,
        bookmark: Entity::PLACEHOLDER,
        title_left: Entity::PLACEHOLDER,
        title_right: Entity::PLACEHOLDER,
        page_previous: previous,
        page_next: next,
        tabs: Entity::PLACEHOLDER,
    }
}

#[test]
fn shorter_side_hides_its_rows_and_shows_them_again_without_reconstruction() {
    let mut world = World::new();
    let sold = world.spawn(Visibility::Inherited).id();
    let bought = world.spawn(Visibility::Hidden).id();
    let previous = world.spawn(Visibility::Hidden).id();
    let next = world.spawn(Visibility::Hidden).id();
    let root = world
        .spawn((
            DealBookView::Home,
            PageIndex(1),
            controls([sold, bought], previous, next),
        ))
        .id();
    spawn_pages(
        &mut world.commands(),
        [sold, bought],
        DealBookPages {
            sold: vec![vec![1]],
            bought: vec![vec![2], vec![3]],
        },
        |commands, host, _, rows| {
            commands.spawn((Text::new(rows[0].to_string()), ChildOf(host)));
        },
    );
    world.flush();
    world.run_system_once(show_page).unwrap();
    let sold_page = world.get::<Children>(sold).unwrap()[0];
    let bought_pages = world.get::<Children>(bought).unwrap();
    let (first, last) = (bought_pages[0], bought_pages[1]);
    let visible =
        |world: &World, entity| *world.get::<Visibility>(entity).unwrap() == Visibility::Inherited;
    assert!(!visible(&world, sold));
    assert!(!visible(&world, sold_page));
    assert!(visible(&world, bought));
    assert!(!visible(&world, first));
    assert!(visible(&world, last));
    assert!(visible(&world, previous));
    assert!(!visible(&world, next));
    let row = world.get::<Children>(last).unwrap()[0];
    assert_eq!(world.get::<Text>(row).unwrap().0, "3");

    world.get_mut::<PageIndex>(root).unwrap().0 = 0;
    world.run_system_once(show_page).unwrap();
    assert!(visible(&world, sold));
    assert!(visible(&world, sold_page));
    assert!(visible(&world, first));
    assert!(!visible(&world, last));
    assert!(!visible(&world, previous));
    assert!(visible(&world, next));
}

#[test]
fn page_corners_respect_disabled_state_and_bound_repeated_activations_without_a_session() {
    let mut app = crate::ui::test_support::scene_app();
    let world = app.world_mut();
    world.init_resource::<NextState<AppState>>();
    let spread = world.spawn_empty().id();
    world.spawn(ChildOf(spread));
    world.spawn(ChildOf(spread));
    let previous = world.spawn(Node::default()).id();
    let next = world.spawn(Node::default()).id();
    // The history has a third page, so an old next click could advance
    // into it while waiting for the new projection.
    let sold = world.spawn_empty().id();
    for _ in 0..3 {
        world.spawn(ChildOf(sold));
    }
    let root = world
        .spawn((
            DealBookView::Category(TradeCommodity::Wool),
            PageIndex::default(),
            DealBookControls {
                category: [spread, Entity::PLACEHOLDER],
                ..controls([sold, Entity::PLACEHOLDER], previous, next)
            },
        ))
        .id();
    let history = world.spawn(Node::default()).id();
    bind_screen_action(&mut world.commands(), history, on_book_back);
    bind_page_button(&mut world.commands(), previous, false);
    bind_page_button(&mut world.commands(), next, true);
    world.flush();
    world.entity_mut(next).insert(Visibility::Inherited);
    app.update();
    let world = app.world_mut();

    world.trigger(Activate { entity: next });
    world.flush();
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 0);
    world.entity_mut(next).remove::<InteractionDisabled>();
    world.trigger(Activate { entity: next });
    world.trigger(Activate { entity: next });
    world.flush();
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
    world.trigger(Activate { entity: previous });
    world.flush();
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
    world.entity_mut(previous).remove::<InteractionDisabled>();
    // Direct activation also has to respect hidden corners.
    world.trigger(Activate { entity: previous });
    world.flush();
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
    world.entity_mut(previous).insert(Visibility::Inherited);
    app.update();
    let world = app.world_mut();
    world.trigger(Activate { entity: previous });
    world.trigger(Activate { entity: previous });
    world.flush();
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 0);

    world.trigger(Activate { entity: next });
    world.trigger(Activate { entity: history });
    world.trigger(Activate { entity: next });
    world.flush();
    assert_eq!(world.get::<DealBookView>(root), Some(&DealBookView::Home));
    assert_eq!(world.get::<PageIndex>(root).unwrap().0, 1);
    assert_eq!(world.get::<Visibility>(next), Some(&Visibility::Hidden));
}

#[test]
fn last_tab_crops_the_filled_bitmap_and_locked_commodities_are_not_selectable() {
    assert_eq!(tab_band(1), Rect::new(0.0, 25.0, 31.0, 50.0));
    assert_eq!(tab_band(16), Rect::new(0.0, 400.0, 31.0, 425.0));
    let y = 412.0 / TAB_STRIP_HEIGHT - 0.5;
    assert_eq!(tab_commodity(y, true), Some(TradeCommodity::Oil));
    assert_eq!(tab_commodity(y, false), None);
    assert_eq!(tab_commodity(-0.51, true), None);
}

#[test]
#[ignore = "requires IMPERIALISM_RETAIL_DIR"]
fn history_and_tab_images_survive_paging_hover_and_category_changes() -> anyhow::Result<()> {
    use crate::ui::{insert_game_session_world, test_support};
    let mut parts = test_support::beginning_of_game_parts();
    let majors = MajorNationTable::from_fn(|nation| {
        let mut major = parts.nations.major(nation).clone();
        major.economy.deal_book[TradeCommodity::Cotton] = (1..=12)
            .map(|amount| TradeDealBookEntry {
                kind: DealBookEntryKind::Accept,
                nation: NationId::new(1),
                amount,
                unit_price: 100,
            })
            .collect();
        major
    });
    parts.nations = Nations::new(majors, indexmap::IndexMap::new());
    let mut app = test_support::retail_app(AppState::DealBook)?;
    insert_game_session_world(app.world_mut(), GameState::from_parts(parts));
    app.world_mut().register_component::<Window>();
    app.add_plugins(DealBookPlugin);
    app.update();
    let (root, screen, view) = app
        .world_mut()
        .query::<(Entity, &DealBookControls, &DealBookView)>()
        .single(app.world())?;
    let category = screen.category[0];
    let (sold, next, history, tabs) = (
        screen.hosts(*view).unwrap()[0],
        screen.page_next,
        screen.bookmark,
        screen.tabs,
    );
    let highlight = app
        .world_mut()
        .query_filtered::<Entity, With<TabHighlight>>()
        .single(app.world())?;
    let pages = app.world().get::<Children>(sold).unwrap();
    assert_eq!(pages.len(), 2);
    let (first, last) = (pages[0], pages[1]);
    let row = app.world().get::<Children>(first).unwrap()[0];
    let visible = |app: &App, entity| {
        *app.world().get::<Visibility>(entity).unwrap() == Visibility::Inherited
    };
    let overlay = |app: &App| app.world().get::<ImageNode>(highlight).unwrap().rect;
    let image = app
        .world()
        .get::<ImageNode>(highlight)
        .unwrap()
        .image
        .clone();
    let pixels = app.world().resource::<Assets<Image>>().get(&image).unwrap();
    assert_eq!((pixels.width(), pixels.height()), (31, 425));
    assert!(visible(&app, first));
    assert!(!visible(&app, highlight));
    let section_tick = |app: &App| {
        app.world()
            .entity(root)
            .get_ref::<DealBookView>()
            .unwrap()
            .last_changed()
    };
    let original = section_tick(&app);
    app.world_mut().trigger(Activate { entity: next });
    app.update();
    assert_eq!(section_tick(&app), original);
    assert!(visible(&app, last));
    assert!(!visible(&app, first));
    app.world_mut()
        .entity_mut(tabs)
        .insert(RelativeCursorPosition {
            cursor_over: true,
            normalized: Some(Vec2::new(0., 30.0 / TAB_STRIP_HEIGHT - 0.5)),
        });
    app.update();
    assert!(visible(&app, highlight));
    assert_eq!(overlay(&app), Some(tab_band(1)));

    // The click hit, rather than the previous hover, selects the tab.
    app.world_mut()
        .trigger(test_support::primary_click(tabs, Vec2::new(0.0, -0.49)));
    app.world_mut()
        .entity_mut(tabs)
        .insert(RelativeCursorPosition::default());
    app.update();
    assert_eq!(
        app.world().get::<DealBookView>(root),
        Some(&DealBookView::Category(TradeCommodity::Clothing))
    );
    assert_eq!(overlay(&app), Some(tab_band(0)));
    assert_eq!(
        app.world().get::<ImageNode>(highlight).unwrap().image,
        image
    );
    assert!(!visible(&app, sold));
    let category_page = app.world().get::<Children>(category).unwrap()[0];
    assert!(visible(&app, category_page));
    let original = section_tick(&app);
    app.world_mut()
        .trigger(test_support::primary_click(tabs, Vec2::new(0.0, -0.49)));
    app.update();
    assert_eq!(section_tick(&app), original);
    assert_eq!(
        app.world().get::<Children>(category).unwrap()[0],
        category_page
    );
    app.world_mut().trigger(Activate { entity: history });
    app.update();
    assert!(app.world().get_entity(category_page).is_err());
    assert!(visible(&app, sold));
    assert!(visible(&app, first));
    assert!(!visible(&app, last));
    assert!(!visible(&app, highlight));
    assert_eq!(app.world().get::<Children>(first).unwrap()[0], row);
    Ok(())
}
