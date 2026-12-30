use super::game_shell::bind_game_status_display;
use super::generated;
use super::retail::resources::TechnologyRetailResources;
use super::retail::{RetailTextAssets, RetailTree, RetailUiAssets};
use super::session::{GameSession, TurnNavigation};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
use bevy::ui_widgets::Activate;
use imperialism_formats::fourcc;

#[derive(Component)]
struct TechnologyAdvanceRoot;

#[derive(Component)]
struct TechnologyAdvanceView {
    picture: Entity,
    text: Entity,
    ready: bool,
}

pub(crate) struct TechnologyAdvancePlugin;

impl Plugin for TechnologyAdvancePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::TechnologyAdvance),
            (spawn_technology_advance, bind_technology_advance).chain(),
        )
        .add_systems(
            Update,
            render_technology_advance.run_if(
                in_state(AppState::TechnologyAdvance).and_then(resource_exists::<GameSession>),
            ),
        );
    }
}

fn spawn_technology_advance(mut commands: Commands) {
    let root = commands.spawn_scene(generated::tech_2200()).id();
    commands.entity(root).insert((
        TechnologyAdvanceRoot,
        DespawnOnExit(AppState::TechnologyAdvance),
    ));
}

fn bind_technology_advance(
    mut commands: Commands,
    root: Single<Entity, Added<TechnologyAdvanceRoot>>,
    tree: RetailTree,
    assets: RetailTextAssets,
) {
    let root = *root;
    bind_game_status_display(&mut commands, &assets, root, &tree);
    commands.entity(root).insert(TechnologyAdvanceView {
        picture: tree.find(root, fourcc!("main")),
        text: tree.find(root, fourcc!("text")),
        ready: false,
    });
    commands
        .entity(tree.find(root, fourcc!("end ")))
        .remove::<InteractionDisabled>()
        .observe(on_technology_advance_activate);
}

fn render_technology_advance(
    session: Res<GameSession>,
    mut view: Single<&mut TechnologyAdvanceView>,
    mut assets: RetailUiAssets,
    mut pictures: Query<&mut ImageNode>,
    mut texts: Query<&mut Text>,
) {
    if view.ready {
        return;
    }
    let Some(tech) = session.game.current_technology_report() else {
        return;
    };
    let picture = assets.picture(tech.status_picture());
    let status = assets.string(tech.name_string());
    let prefix = assets.string(tech.description_string());
    let body = format!("{status}\n\n{prefix}");
    pictures
        .get_mut(view.picture)
        .expect("bound technology picture must exist")
        .image = picture;
    texts
        .get_mut(view.text)
        .expect("bound technology text must exist")
        .0 = body;
    view.ready = true;
}

fn on_technology_advance_activate(
    _activate: On<Activate>,
    mut view: Single<&mut TechnologyAdvanceView>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    // A second activation before the next render must not dismiss an
    // undisplayed report or resume an already completed turn phase.
    if !view.ready {
        return;
    }
    view.ready = false;
    let stop = session.game.acknowledge_technology_report();
    navigation.apply(&mut session.game, stop);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, retail::RetailTag, test_support};
    use imperialism_core::{
        GameState, MajorNationId, Technology, TechnologyResearchStatus, TurnContinuation,
    };

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_activation_acknowledges_only_the_visible_report() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        parts.continuation = TurnContinuation::TechnologyReport(Technology::SeedDrill);
        parts.technology.research_status_by_nation[nation][Technology::CottonGin] =
            TechnologyResearchStatus::Pending;
        let mut expected = GameState::from_parts(parts);
        expected.resume_retail_save_on_strategic_map();
        let mut app = test_support::retail_app(AppState::TechnologyAdvance)?;
        ui::insert_game_session_world(app.world_mut(), expected.clone());
        app.add_plugins(TechnologyAdvancePlugin);
        app.update();
        let end = app
            .world_mut()
            .query::<(Entity, &RetailTag)>()
            .iter(app.world())
            .find(|(_, tag)| tag.0 == fourcc!("end "))
            .unwrap()
            .0;
        for next in [Some(Technology::CottonGin), None] {
            expected.acknowledge_technology_report();
            assert_eq!(expected.current_technology_report(), next);
            for _ in 0..2 {
                app.world_mut().trigger(Activate { entity: end });
            }
            assert_eq!(app.world().resource::<GameSession>().game, expected);
            app.update();
        }
        Ok(())
    }
}
