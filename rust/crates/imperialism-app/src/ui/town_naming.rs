use crate::ui::GameSession;
use crate::ui::generated;
use crate::ui::retail::RetailTree;
use crate::ui::session::TurnNavigation;
use crate::ui::widgets::ResourceDialog;
use crate::ui::window::spawn_modal_window;
use crate::{AppState, RetailAssetsResource};
use bevy::input_focus::AutoFocus;
use bevy::prelude::*;
use bevy::text::{EditableText, EditableTextFilter};
use bevy::ui_widgets::{Activate, SelectAllOnFocus};
use imperialism_formats::{TOWN_NAME_LENGTH, fourcc, is_save_text_character, normalize_town_name};

#[derive(Component)]
struct TownNamingRoot;

#[derive(Component)]
struct TownNameField;

pub(crate) struct TownNamingPlugin;

impl Plugin for TownNamingPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::TownNaming),
            (spawn_town_naming, bind_town_naming).chain(),
        );
    }
}

fn spawn_town_naming(mut commands: Commands) {
    let (modal, _window) = spawn_modal_window(&mut commands, generated::mapview_3508());
    commands
        .entity(modal)
        .insert((TownNamingRoot, DespawnOnExit(AppState::TownNaming)));
}

fn bind_town_naming(
    mut commands: Commands,
    root: Single<Entity, Added<TownNamingRoot>>,
    tree: RetailTree,
    mut nodes: Query<(&mut Node, Option<&mut ImageNode>)>,
    retail_assets: Res<RetailAssetsResource>,
    mut session: ResMut<GameSession>,
) {
    let root = *root;
    let Some((nation, tile)) = session.game.prepare_pending_town_naming() else {
        return;
    };
    let suggestion = retail_assets.ui_string(
        0x1c52,
        u16::from(session.game.roll_pending_town_name_suggestion()),
    );
    let yields = session.game.nations().major(nation).towns[&tile].resource_yield_by_type;
    for button in ResourceDialog::TownList.bind(&mut commands, &tree, root, &mut nodes, yields) {
        commands.entity(button).observe(commit_town_name);
    }

    let name = tree.find(root, fourcc!("name"));
    commands.entity(name).insert((
        TownNameField,
        AutoFocus,
        SelectAllOnFocus,
        EditableTextFilter::new(is_save_text_character),
        EditableText {
            max_characters: Some(TOWN_NAME_LENGTH),
            allow_newlines: false,
            ..EditableText::new(normalize_town_name(&suggestion))
        },
    ));
}

fn commit_town_name(
    _activate: On<Activate>,
    field: Single<&EditableText, With<TownNameField>>,
    mut session: ResMut<GameSession>,
    mut navigation: TurnNavigation,
) {
    if navigation.transition_pending() {
        return;
    }
    let name = normalize_town_name(&field.value().to_string());
    if !session.game.name_pending_town(name) {
        return;
    }
    let stop = session.game.advance_turn();
    navigation.apply(&mut session.game, stop);
}
