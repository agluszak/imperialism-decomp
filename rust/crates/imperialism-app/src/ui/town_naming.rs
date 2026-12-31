use crate::ui::GameSession;
use crate::ui::generated;
use crate::ui::retail::SceneParts;
use crate::ui::session::TurnNavigation;
use crate::ui::widgets::ResourceDialog;
use crate::ui::widgets::ResourceDialogControls;
use crate::ui::window::{DialogChoice, spawn_modal_window};
use crate::{AppState, RetailAssetsResource};
use bevy::input_focus::AutoFocus;
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter};
use bevy::ui_widgets::SelectAllOnFocus;
use imperialism_formats::{TOWN_NAME_LENGTH, is_save_text_character, normalize_town_name};

pub(crate) struct TownNamingPlugin;

impl Plugin for TownNamingPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(OnEnter(AppState::TownNaming), spawn_town_naming);
    }
}

fn spawn_town_naming(mut commands: Commands) {
    let root = spawn_modal_window(
        &mut commands,
        generated::mapview_3508(),
        AppState::TownNaming,
    );
    commands.run_system_cached_with(bind_town_naming, root);
}

fn bind_town_naming(
    In(root): In<Entity>,
    mut commands: Commands,
    scenes: SceneParts<generated::Mapview3508>,
    mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>,
    retail_assets: Res<RetailAssetsResource>,
    mut session: ResMut<GameSession>,
) {
    let scene = scenes.of(root);
    let Some((nation, tile)) = session.game.prepare_pending_town_naming() else {
        return;
    };
    let suggestion = retail_assets.ui_string(
        0x1c52,
        u16::from(session.game.roll_pending_town_name_suggestion()),
    );
    let yields = session.game.nations().major(nation).towns[&tile].resource_yield_by_type;
    let name = scene.name;
    commands.entity(name).insert((
        AutoFocus,
        SelectAllOnFocus,
        EditableTextFilter::new(is_save_text_character),
        EditableText {
            max_characters: Some(TOWN_NAME_LENGTH),
            allow_newlines: false,
            ..EditableText::new(normalize_town_name(&suggestion))
        },
    ));
    // Both buttons submit the current field. Only a successful naming
    // advances the turn and retires this screen.
    for button in ResourceDialog::TownList.bind(
        &mut commands,
        root,
        ResourceDialogControls {
            window: scene.wind,
            dialog: scene.dlog,
            buttons: [scene.okay, scene.cncl],
        },
        &mut nodes,
        yields,
    ) {
        commands.entity(button).observe(
            move |_: On<DialogChoice>,
                  fields: Query<&EditableText>,
                  mut session: ResMut<GameSession>,
                  mut navigation: TurnNavigation| {
                let field = fields.get(name).expect("bound town name");
                let name = normalize_town_name(&field.value().to_string());
                if session.game.name_pending_town(name) {
                    let stop = session.game.advance_turn();
                    navigation.apply(&mut session.game, stop);
                }
            },
        );
    }
}
