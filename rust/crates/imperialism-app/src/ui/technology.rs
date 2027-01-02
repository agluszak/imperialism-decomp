use super::game_shell::bind_game_status_display;
use super::generated;
use super::input::{ScreenAction, bind_screen_action};
use super::retail::resources::TechnologyRetailResources;
use super::retail::{RetailTextAssets, RetailUiAssets};
use super::session::{TurnResponse, next_prompt};
use crate::AppState;
use bevy::prelude::*;
use bevy::ui::InteractionDisabled;
#[cfg(test)]
use bevy::ui_widgets::Activate;
use imperialism_model::TurnContinuation;
use imperialism_simulation::current_technology_report;

pub(crate) struct TechnologyAdvancePlugin;

impl Plugin for TechnologyAdvancePlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::TechnologyAdvance),
            (
                spawn_technology_advance,
                bind_technology_advance,
                render_technology_advance,
            )
                .chain(),
        )
        .add_systems(
            next_prompt(AppState::TechnologyAdvance),
            render_technology_advance,
        );
    }
}

fn spawn_technology_advance(mut commands: Commands) {
    let root = commands.spawn_scene(generated::tech_2200()).id();
    commands
        .entity(root)
        .insert(DespawnOnExit(AppState::TechnologyAdvance));
}

fn bind_technology_advance(
    mut commands: Commands,
    scene: Single<(Entity, &generated::Tech2200), Added<generated::Tech2200>>,
    assets: RetailTextAssets,
) {
    let (root, scene) = *scene;
    bind_game_status_display(&mut commands, &assets, root, [scene.seas, scene.trea]);
    let end = scene.end;
    commands.entity(end).remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, end, on_technology_advance_activate);
}

fn render_technology_advance(
    continuation: Res<TurnContinuation>,
    scene: Single<&generated::Tech2200>,
    mut assets: RetailUiAssets,
    mut pictures: Query<&mut ImageNode>,
    mut texts: Query<&mut Text>,
) {
    let tech = current_technology_report(&continuation).expect("technology report continuation");
    let picture = assets.picture(tech.status_picture());
    let status = assets.string(tech.name_string());
    let prefix = assets.string(tech.description_string());
    let body = format!("{status}\n\n{prefix}");
    pictures
        .get_mut(scene.main)
        .expect("bound technology picture must exist")
        .image = picture;
    texts
        .get_mut(scene.text)
        .expect("bound technology text must exist")
        .0 = body;
}

fn on_technology_advance_activate(_activate: On<ScreenAction>, turn: TurnResponse) {
    turn.answer(imperialism_simulation::TurnAnswer::AcknowledgeTechnology);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::test_support::OPTIONS;
    use crate::ui::{self, test_support};
    use imperialism_model::{
        GameSnapshot, MajorNationId, Technology, TechnologyResearchStatus, TurnContinuation,
        resume_retail_save_on_strategic_map,
    };
    use imperialism_simulation::StartGame;
    use imperialism_simulation::answer;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_activation_acknowledges_only_the_visible_report() -> anyhow::Result<()> {
        let mut parts = test_support::beginning_of_game_parts();
        let nation = MajorNationId::from_nation(parts.turn.active_nation).unwrap();
        parts.continuation = TurnContinuation::TechnologyReport(Technology::SeedDrill);
        parts.technology.research_status_by_nation[nation][Technology::CottonGin] =
            TechnologyResearchStatus::Pending;
        let mut expected = parts.with_loaded_stacks();
        resume_retail_save_on_strategic_map(&mut expected.turn);
        let mut app = test_support::retail_app(AppState::TechnologyAdvance)?;
        ui::insert_game_session_world(app.world_mut(), expected.clone());
        app.add_plugins(TechnologyAdvancePlugin);
        app.update();
        let generated::Tech2200 { end, text, .. } = test_support::scene(app.world_mut());
        let modal = app.world_mut().spawn(crate::ui::window::ModalWindow).id();
        app.world_mut().trigger(Activate { entity: end });
        app.update();
        assert!(GameSnapshot::capture(app.world()) == expected);
        app.world_mut().despawn(modal);
        let expected = &mut expected.start();
        for next in [Some(Technology::CottonGin), None] {
            let current = current_technology_report(expected.resource()).unwrap();
            let title = app
                .world()
                .resource::<crate::RetailAssetsResource>()
                .string(current.name_string());
            assert!(app.world().get::<Text>(text).unwrap().0.starts_with(&title));
            answer(
                imperialism_simulation::TurnAnswer::AcknowledgeTechnology,
                OPTIONS,
                expected,
            )
            .unwrap();
            assert_eq!(current_technology_report(expected.resource()), next);
            for _ in 0..2 {
                app.world_mut().trigger(Activate { entity: end });
            }
            app.world_mut().flush();
            assert_eq!(
                GameSnapshot::capture(app.world()),
                GameSnapshot::capture(expected)
            );
            app.update();
        }
        Ok(())
    }
}
