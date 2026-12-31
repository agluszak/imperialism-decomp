//! Right-hand navy command page (`unav` / `TNavyToolbarCluster`).

use super::map_modals::spawn_navy_roster;
use super::toolbar::{ToolbarWidgets, UnitRow, UnitRowParts};
use super::{MapInteraction, MapSelection};
use crate::ui::GameSession;
use crate::ui::generated::NavyToolbarCluster;
use crate::ui::input::{ScreenAction, bind_screen_action};
use crate::ui::retail::resources::ShipTypeRetailResources;
use crate::ui::session::GameOrders;
use bevy::prelude::*;
use bevy::ui::Checked;
use enum_map::EnumMap;
use imperialism_core::{
    GameState, NavalAggression, NavyRosterKind, NavyToolbarClass, StrategicSelection, TaskForceId,
};

pub(super) struct NavyToolbarView {
    pub(super) page: Entity,
    classes: EnumMap<NavyToolbarClass, UnitRow>,
    aggression: [(Entity, NavalAggression); 3],
}

pub(super) fn bind_navy_toolbar(
    commands: &mut Commands,
    scene: &NavyToolbarCluster,
    parts: &UnitRowParts,
) -> NavyToolbarView {
    let classes = EnumMap::from_fn(|class| {
        let cluster = match class {
            NavyToolbarClass::Class0 => scene.cls0,
            NavyToolbarClass::Class1 => scene.cls1,
            NavyToolbarClass::Class2 => scene.cls2,
            NavyToolbarClass::Class3 => scene.cls3,
        };
        let (row, [upper, lower]) = parts.bind(cluster.ship, cluster.arro);
        for (button, select) in [(upper, true), (lower, false)] {
            bind_screen_action(
                commands,
                button,
                move |_: On<ScreenAction>,
                      mut session: ResMut<GameSession>,
                      selection: Single<&MapSelection>| {
                    if let Some(force) = selection.navy_force() {
                        let _ = session.order(|game| {
                            game.select_task_force_toolbar_class(force, class, select)
                        });
                    }
                },
            );
        }
        row
    });
    let aggression = [
        (scene.agr0, NavalAggression::Cautious),
        (scene.agr1, NavalAggression::Balanced),
        (scene.agr2, NavalAggression::Aggressive),
    ]
    .map(|(button, level)| {
        bind_screen_action(
            commands,
            button,
            move |_: On<ScreenAction>,
                  mut session: ResMut<GameSession>,
                  selection: Single<&MapSelection>| {
                if let Some(force) = selection.navy_force() {
                    let _ = session.order(|game| game.set_task_force_aggression(force, level));
                }
            },
        );
        (button, level)
    });
    for (control, reserve_extra) in [
        (scene.dfnd, Some(false)),
        (scene.done, Some(true)),
        (scene.next, None),
    ] {
        bind_screen_action(
            commands,
            control,
            move |_: On<ScreenAction>,
                  mut commands: Commands,
                  mut session: ResMut<GameSession>,
                  mut map: MapInteraction| {
                // Cycling can retire this page before another activation is applied.
                let from = map.selection.0;
                if let Ok(cycle) = session.order(|game| game.finish_fleet(from, reserve_extra)) {
                    map.show_cycle(session.game(), &mut commands, cycle);
                }
            },
        );
    }
    bind_screen_action(
        commands,
        scene.bomb,
        |_: On<ScreenAction>,
         keys: Res<ButtonInput<KeyCode>>,
         mut commands: Commands,
         selection: Single<&MapSelection>| {
            if !matches!(selection.0, StrategicSelection::Navy(_)) {
                return;
            }
            let roster =
                if keys.pressed(KeyCode::ControlLeft) || keys.pressed(KeyCode::ControlRight) {
                    NavyRosterKind::Nation
                } else if let Some(force) = selection.navy_force() {
                    NavyRosterKind::TaskForce(force)
                } else {
                    return;
                };
            spawn_navy_roster(&mut commands, roster);
        },
    );
    NavyToolbarView {
        page: scene.node,
        classes,
        aggression,
    }
}

impl NavyToolbarView {
    pub(super) fn render(
        &self,
        commands: &mut Commands,
        widgets: &mut ToolbarWidgets,
        state: &GameState,
        force: Option<TaskForceId>,
    ) {
        let counts = state.navy_toolbar_counts(force);
        for (class, row) in &self.classes {
            let available = counts.available[class];
            let visible = available > 0;
            if visible && let Some(kind) = state.navy_toolbar_class_ship_type(class) {
                widgets.set_picture(row.placard, kind.navy_toolbar_picture());
            }
            widgets.set_visible(row.placard, visible);
            widgets.set_count(row.total, visible.then_some(i32::from(available)));
            widgets.set_arrow(
                row,
                visible.then_some(i32::from(counts.selected[class].max(0))),
            );
        }
        sync_navy_aggression(commands, &self.aggression, state, force);
    }
}

fn sync_navy_aggression(
    commands: &mut Commands,
    buttons: &[(Entity, NavalAggression); 3],
    state: &GameState,
    force: Option<TaskForceId>,
) {
    let aggression = force.and_then(|id| state.task_force(id).map(|f| f.aggression));
    for &(entity, level) in buttons {
        if aggression == Some(level) {
            commands.entity(entity).insert(Checked);
        } else {
            commands.entity(entity).remove::<Checked>();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::StrategicMapPlugin;

    use super::*;
    use crate::AppState;
    use crate::ui::{insert_game_session_world, test_support};

    use bevy::ui_widgets::Activate;
    use bevy::window::PrimaryWindow;
    use imperialism_core::*;
    use indexmap::IndexMap;

    fn two_forces() -> (GameState, TaskForceId, TaskForceId) {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = parts.turn.active_nation;
        let location = OceanZoneId::new(0);
        let ship = |name: &str, aggression: NavalAggression| ShipState {
            ship_type: ShipType::Frigate,
            location,
            aggression,
            nation,
            name: name.to_string(),
            strength: 900,
            experience: 0,
            selection: ShipSelection::Available,
        };
        let cautious_ship = parts.object_ids.ship();
        let aggressive_ship = parts.object_ids.ship();
        let cautious = parts.object_ids.task_force();
        let aggressive = parts.object_ids.task_force();
        parts
            .navy
            .insert_ship(cautious_ship, ship("Cautious", NavalAggression::Cautious));
        parts.navy.insert_ship(
            aggressive_ship,
            ship("Aggressive", NavalAggression::Aggressive),
        );
        parts
            .navy
            .insert_task_force(
                cautious,
                TaskForceState::from_parts(
                    NavalAggression::Cautious,
                    TaskForceOrder::None,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    [(cautious_ship, true)]
                        .into_iter()
                        .collect::<IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        parts
            .navy
            .insert_task_force(
                aggressive,
                TaskForceState::from_parts(
                    NavalAggression::Aggressive,
                    TaskForceOrder::None,
                    TaskForceTarget::None,
                    location,
                    nation,
                    false,
                    None,
                    [(aggressive_ship, true)]
                        .into_iter()
                        .collect::<IndexMap<_, _>>(),
                ),
            )
            .unwrap();
        (GameState::from_parts(parts), cautious, aggressive)
    }

    #[test]
    fn free_ships_hotkey_keeps_the_zone_after_removing_the_force() {
        let (game, first, selected) = two_forces();
        let zone = game.task_force(selected).unwrap().location;
        let mut app = App::new();
        app.insert_resource(State::new(AppState::StrategicMap))
            .init_resource::<NextState<AppState>>()
            .insert_resource(GameSession::new(game))
            .init_resource::<super::super::StrategicView>();
        let root = app
            .world_mut()
            .spawn(MapSelection(StrategicSelection::Navy(Some(
                NavyFocus::Force(selected),
            ))))
            .id();
        super::super::map_keys::register(&mut app);
        let world = app.world_mut();
        let window = world.spawn((PrimaryWindow, Window::default())).id();
        let free_ships = || super::super::tests::key_event(window, KeyCode::KeyA, "A");
        world.trigger(free_ships());
        world
            .resource_mut::<NextState<AppState>>()
            .set(AppState::Trade);
        world.flush();
        let game = world.resource::<GameSession>().game();
        assert!(game.task_force(first).is_some());
        assert!(game.task_force(selected).is_some());
        assert_eq!(
            world.get::<MapSelection>(root).unwrap().0,
            StrategicSelection::Navy(Some(NavyFocus::Force(selected)))
        );

        *world.resource_mut::<NextState<AppState>>() = NextState::Unchanged;
        world.trigger(free_ships());
        world.flush();

        let game = app.world().resource::<GameSession>().game();
        assert!(game.task_force(first).is_none());
        assert!(game.task_force(selected).is_none());
        assert_eq!(
            app.world().get::<MapSelection>(root).unwrap().0,
            StrategicSelection::Navy(Some(NavyFocus::Zone(zone)))
        );
    }

    #[test]
    fn aggression_radios_follow_selected_force_on_interaction_change() {
        let (state, cautious, aggressive) = two_forces();
        let mut world = World::new();
        let buttons = [
            NavalAggression::Cautious,
            NavalAggression::Balanced,
            NavalAggression::Aggressive,
        ]
        .map(|level| (world.spawn_empty().id(), level));

        for (force, checked) in [
            (Some(cautious), [true, false, false]),
            (Some(aggressive), [false, false, true]),
            (None, [false; 3]),
        ] {
            sync_navy_aggression(&mut world.commands(), &buttons, &state, force);
            world.flush();
            assert_eq!(
                buttons.map(|(entity, _)| world.entity(entity).contains::<Checked>()),
                checked
            );
        }
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn generated_aggression_buttons_change_only_the_selected_force() -> anyhow::Result<()> {
        let (state, cautious, aggressive) = two_forces();
        let mut app = test_support::retail_app(AppState::StrategicMap)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.init_resource::<ButtonInput<KeyCode>>()
            .add_plugins(StrategicMapPlugin);
        app.world_mut().spawn((PrimaryWindow, Window::default()));
        app.update();
        // Install both test forces after map entry has cleared old drafts.
        app.world_mut()
            .resource_mut::<GameSession>()
            .edit(|game| *game = state);
        let toolbar =
            test_support::scene::<crate::ui::generated::Mapview2013>(app.world_mut()).unav;
        let buttons = [toolbar.agr0, toolbar.agr1, toolbar.agr2];
        let checked =
            |app: &App| buttons.map(|button| app.world().entity(button).contains::<Checked>());
        let root = super::super::tests::map_root(&mut app);
        let select = |app: &mut App, force| {
            app.world_mut().get_mut::<MapSelection>(root).unwrap().0 =
                StrategicSelection::Navy(Some(NavyFocus::Force(force)));
            app.update();
        };
        select(&mut app, cautious);
        assert_eq!(checked(&app), [true, false, false]);
        select(&mut app, aggressive);
        assert_eq!(checked(&app), [false, false, true]);
        app.world_mut().trigger(Activate { entity: buttons[1] });
        app.update();
        assert_eq!(checked(&app), [false, true, false]);
        let game = app.world().resource::<GameSession>().game();
        assert_eq!(
            game.task_force(aggressive).unwrap().aggression,
            NavalAggression::Balanced
        );
        assert_eq!(
            game.task_force(cautious).unwrap().aggression,
            NavalAggression::Cautious
        );
        Ok(())
    }
}
