use crate::ui::generated;
use crate::ui::hover_help::bind_hover_help_texts;
use crate::ui::random_setup_map;
use crate::ui::retail::{RetailTree, RetailUiAssets, retail_built_text_style, retail_text_shadow};
use crate::ui::satellite_preview::SatellitePreview;
use crate::ui::session::{
    GameCatalog, ScreenAction, TurnNavigation, bind_screen_action, screen_accepts_input,
};
use crate::ui::widgets::{RADIO_CLUSTER_FRAME_PALETTE, retail_radio_text_fill};
use crate::ui::window::{
    DialogChoice, bind_dialog_choice, bind_modal_keys, spawn_modal_window, window_accepts_input,
};
use crate::ui::{GamePreferences, SaveDirectory};
use crate::{AppState, RandomGameNamesResource};
use bevy::ecs::system::SystemParam;
use bevy::input_focus::AutoFocus;
use bevy::input_focus::tab_navigation::TabIndex;
use bevy::prelude::*;
use bevy::text::{EditableText, TextCursorStyle};
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::{RadioButton, SelectAllOnFocus, radio_self_update};
use imperialism_core::*;
use imperialism_formats::{OKAY, fourcc};

const PLANET_SEED_MAX_CHARS: usize = 32;
/// Retail country-name edit limit used by Random Setup (`coun`).
pub(crate) const COUNTRY_NAME_MAX_CHARS: usize = 12;

/// Planet generation state and the last accepted options for a return from City Site.
/// While the options screen is open its widgets own the current edits.
#[derive(Resource)]
struct RandomGameSetup {
    clock_seed: u32,
    planet_seed: String,
    topology: MapTopology,
    country_name: String,
    difficulty: Difficulty,
    name_mode: NationNameMode,
    name_nation: NationId,
    name_rng: RetailLcg,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum NationNameMode {
    Historical,
    Random,
}

impl FromWorld for RandomGameSetup {
    fn from_world(world: &mut World) -> Self {
        let nation = world.resource::<RandomGameNamesResource>().0.name_nation;
        let mut setup = Self::from_seed(super::session::clock_seed(), nation);
        let prefs = world.resource::<GamePreferences>();
        setup.difficulty = prefs.setup_difficulty();
        setup.name_mode = prefs.name_mode();
        if let Some(country) = &prefs.country_name {
            setup.country_name.clone_from(country);
        }
        setup
    }
}

impl RandomGameSetup {
    fn from_seed(clock_seed: u32, name_nation: NationId) -> Self {
        let mut name_rng = RetailLcg::from_state(clock_seed);
        Self {
            clock_seed,
            planet_seed: generate_ethnic_name(&mut name_rng, name_nation),
            topology: MapTopology::Wrapping,
            country_name: generate_ethnic_name(&mut name_rng, name_nation),
            difficulty: Difficulty::Introductory,
            name_mode: NationNameMode::Historical,
            name_nation,
            name_rng,
        }
    }

    fn generate(&self, nation: MajorNationId, marker_rng: RetailCrtRng) -> RandomSetupPreview {
        let generated = generate_random_setup_preview_with_clock_seed(
            self.planet_seed.as_bytes(),
            self.topology,
            self.clock_seed,
            marker_rng,
        );
        let tiles = generated.map.tiles();
        let mut surface = SatellitePreview::compose(|tile| tiles[usize::from(tile.get())].owner);
        surface.enhance(nation.nation());
        RandomSetupPreview {
            generated,
            nation,
            surface,
        }
    }

    fn regenerate(&self, preview: &mut RandomSetupPreview) {
        *preview = self.generate(preview.nation, RetailCrtRng::from_state(self.clock_seed));
    }
}

/// Only a new planet or a different nation invalidates the displayed map.
#[derive(Resource)]
pub(super) struct RandomSetupPreview {
    generated: imperialism_core::RandomSetupPreview,
    pub(super) nation: MajorNationId,
    pub(super) surface: SatellitePreview,
}

impl FromWorld for RandomSetupPreview {
    fn from_world(world: &mut World) -> Self {
        let setup = world.resource::<RandomGameSetup>();
        // Opening the screen draws a nation before seeding the sea markers.
        // Subsequent planets start at the original seed without that draw.
        let mut rng = RetailCrtRng::from_state(setup.clock_seed);
        let nation = MajorNationId::new((rng.next_rand() % i32::from(MajorNationId::COUNT)) as u8);
        setup.generate(nation, rng)
    }
}

#[derive(Component)]
struct RandomSetupRoot;

#[derive(Component)]
struct CountryNameField;

#[derive(Component)]
struct SetupDifficulty(Difficulty);

#[derive(Component)]
struct SetupNameMode(NationNameMode);

#[derive(Component)]
struct PlanetSeedDialogRoot;

pub(crate) struct RandomSetupPlugin;

impl Plugin for RandomSetupPlugin {
    fn build(&self, app: &mut App) {
        app.add_systems(
            OnEnter(AppState::RandomSetup),
            (enter_random_setup, bind_random_setup).chain(),
        )
        .add_systems(
            Update,
            (bind_planet_seed_dialog, bind_country_form_dialog)
                .run_if(in_state(AppState::RandomSetup)),
        )
        .add_systems(OnExit(AppState::RandomSetup), finish_random_setup_step)
        .add_systems(OnExit(AppState::CitySite), finish_random_setup_step);
    }
}

fn finish_random_setup_step(
    mut commands: Commands,
    destination: Res<State<AppState>>,
    session: Option<Res<crate::ui::GameSession>>,
) {
    match destination.get() {
        AppState::CitySite => {}
        // The rejected capital placement belongs to a provisional session.
        // Keep only the setup draft when returning to the options screen.
        AppState::RandomSetup => crate::ui::remove_game_session(&mut commands),
        // Reports change screens without advancing capital selection.
        _ if session.is_some_and(|s| {
            crate::ui::session::player_map(&s.game) == Some(AppState::CitySite)
        }) => {}
        _ => {
            commands.remove_resource::<RandomGameSetup>();
            commands.remove_resource::<RandomSetupPreview>();
        }
    }
}

fn enter_random_setup(mut commands: Commands) {
    commands.init_resource::<RandomGameSetup>();
    commands.init_resource::<RandomSetupPreview>();
    let root = commands.spawn_scene(generated::startup_1501()).id();
    commands
        .entity(root)
        .insert((RandomSetupRoot, DespawnOnExit(AppState::RandomSetup)));
}

fn bind_random_setup(
    mut commands: Commands,
    root: Single<Entity, Added<RandomSetupRoot>>,
    tree: RetailTree,
    mut nodes: Query<&mut Node>,
    setup: Res<RandomGameSetup>,
    mut assets: RetailUiAssets,
) {
    bind_random_setup_controls(&mut commands, *root, &tree, &setup);
    bind_random_setup_labels(&mut commands, *root, &tree, &mut nodes, &mut assets);
    random_setup_map::bind_random_setup_map(&mut commands, *root, &tree, &mut assets);
    bind_random_setup_hover_help(&mut commands, *root, &tree, &mut assets);
}

/// Attach screen meanings only; Bevy widget semantics come from generated components.
fn bind_random_setup_controls(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    setup: &RandomGameSetup,
) {
    for tag in [fourcc!("diff"), fourcc!("name")] {
        commands
            .entity(tree.find(root, tag))
            .observe(radio_self_update.run_if(screen_accepts_input()));
    }
    for (tag, difficulty) in [
        (fourcc!("dif0"), Difficulty::Introductory),
        (fourcc!("dif1"), Difficulty::Easy),
        (fourcc!("dif2"), Difficulty::Normal),
        (fourcc!("dif3"), Difficulty::Hard),
        (fourcc!("dif4"), Difficulty::NighOnImpossible),
    ] {
        let entity = tree.find(root, tag);
        let mut entity_commands = commands.entity(entity);
        entity_commands.insert((Pickable::default(), SetupDifficulty(difficulty)));
        if setup.difficulty == difficulty {
            entity_commands.insert(Checked);
        } else {
            entity_commands.remove::<Checked>();
        }
    }

    for (tag, localized) in [
        (fourcc!("hist"), NationNameMode::Historical),
        (fourcc!("rand"), NationNameMode::Random),
    ] {
        let entity = tree.find(root, tag);
        let mut entity_commands = commands.entity(entity);
        entity_commands.insert((Pickable::default(), SetupNameMode(localized)));
        if setup.name_mode == localized {
            entity_commands.insert(Checked);
        } else {
            entity_commands.remove::<Checked>();
        }
    }

    let country = tree.find(root, fourcc!("coun"));
    commands.entity(country).insert((
        CountryNameField,
        SelectAllOnFocus,
        AutoFocus,
        Pickable::default(),
        TextCursorStyle {
            color: Color::BLACK,
            selected_text_color: Some(Color::BLACK),
            ..default()
        },
        EditableText {
            max_characters: Some(COUNTRY_NAME_MAX_CHARS),
            allow_newlines: false,
            ..EditableText::new(&setup.country_name)
        },
    ));

    let cancel = tree.find(root, fourcc!("cncl"));
    let key = tree.find(root, fourcc!("key "));
    commands.entity(cancel).remove::<InteractionDisabled>();
    commands.entity(key).remove::<InteractionDisabled>();
    bind_screen_action(commands, tree.find(root, OKAY), accept_random_setup);
    bind_screen_action(commands, cancel, cancel_random_setup);
    bind_screen_action(commands, key, open_planet_seed_dialog);
    bind_screen_action(
        commands,
        tree.find(root, fourcc!("glob")),
        on_random_setup_globe,
    );
}

fn cancel_random_setup(_: On<ScreenAction>, mut next: ResMut<NextState<AppState>>) {
    next.set(AppState::MainMenu);
}

fn bind_random_setup_labels(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    nodes: &mut Query<&mut Node>,
    assets: &mut RetailUiAssets,
) {
    // TSetupRandomMapPicture::DoPostCreate overwrites Mac STR# captions from
    // the Windows string tables and frames the two TRadioTextCluster groups.
    for (tag, group, index) in [
        (fourcc!("tcou"), 0x2737, 0x1e),
        (fourcc!("dift"), 0x2758, 2),
        (fourcc!("tnam"), 0x2758, 3),
        (fourcc!("hist"), 0x2758, 4),
        (fourcc!("rand"), 0x2758, 5),
        (fourcc!("dif0"), 0x2737, 0x0e),
        (fourcc!("dif1"), 0x2737, 0x0f),
        (fourcc!("dif2"), 0x2737, 0x10),
        (fourcc!("dif3"), 0x2737, 0x11),
        (fourcc!("dif4"), 0x2737, 0x12),
    ] {
        let entity = tree.find(root, tag);
        commands
            .entity(entity)
            .insert((Text::new(assets.ui_string(group, index)), Label));
    }
    let title_color = TextColor(assets.palette_color(0x5c));
    let title_shadow = TextShadow {
        offset: Vec2::new(-1.0, -1.0),
        color: assets.palette_color(0x28),
    };
    for tag in [fourcc!("tcou"), fourcc!("dift"), fourcc!("tnam")] {
        commands
            .entity(tree.find(root, tag))
            .insert((title_color, title_shadow));
    }
    let option_color = TextColor(assets.palette_color(0xd2));
    let option_shadow = TextShadow {
        offset: Vec2::new(-1.0, -1.0),
        color: assets.palette_color(0x28),
    };
    for tag in [
        fourcc!("hist"),
        fourcc!("rand"),
        fourcc!("dif0"),
        fourcc!("dif1"),
        fourcc!("dif2"),
        fourcc!("dif3"),
        fourcc!("dif4"),
    ] {
        commands
            .entity(tree.find(root, tag))
            .insert((option_color, option_shadow));
    }
    let frame = BorderColor::all(assets.palette_color(RADIO_CLUSTER_FRAME_PALETTE));
    for tag in [fourcc!("diff"), fourcc!("name")] {
        let entity = tree.find(root, tag);
        nodes
            .get_mut(entity)
            .expect("random-setup radio cluster has Node")
            .border = UiRect::all(px(1));
        commands.entity(entity).insert(frame);
    }
}

fn bind_random_setup_hover_help(
    commands: &mut Commands,
    root: Entity,
    tree: &RetailTree,
    assets: &mut RetailUiAssets,
) {
    // HoverHelpBar + recovered hot! style come from codegen / Windows deltas.
    let cancel = assets.ui_string(0x2737, 0x14);
    bind_hover_help_texts(
        commands,
        root,
        tree,
        [
            (fourcc!("main"), String::new()),
            (fourcc!("key "), String::new()),
            (fourcc!("stuf"), String::new()),
            (fourcc!("name"), assets.ui_string(0x2758, 0x1e)),
            (fourcc!("glob"), assets.ui_string(0x2737, 0x13)),
            (fourcc!("canc"), cancel.clone()),
            (fourcc!("cncl"), cancel),
            (OKAY, assets.ui_string(0x2737, 0x15)),
            (fourcc!("map "), assets.ui_string(0x2758, 0x13)),
            (fourcc!("diff"), assets.ui_string(0x2737, 0x17)),
            (fourcc!("coun"), assets.ui_string(0x2737, 0x1a)),
            (fourcc!("flag"), assets.ui_string(0x2737, 0x1b)),
            (fourcc!("coat"), assets.ui_string(0x2737, 0x1c)),
        ],
    );
}

fn on_random_setup_globe(
    _: On<ScreenAction>,
    mut setup: ResMut<RandomGameSetup>,
    mut preview: ResMut<RandomSetupPreview>,
) {
    let nation = setup.name_nation;
    setup.planet_seed = generate_ethnic_name(&mut setup.name_rng, nation);
    setup.regenerate(&mut preview);
}

#[derive(Component)]
struct CountryFormDialog {
    country: String,
    forms: Vec<(char, String)>,
}

#[derive(Component)]
struct CountryForm(char);

#[derive(SystemParam)]
struct RandomStart<'w, 's> {
    setup: ResMut<'w, RandomGameSetup>,
    preview: Res<'w, RandomSetupPreview>,
    names: Res<'w, RandomGameNamesResource>,
    catalog: Res<'w, GameCatalog>,
    navigation: TurnNavigation<'w, 's>,
    commands: Commands<'w, 's>,
}

fn accept_random_setup(
    _: On<ScreenAction>,
    retail: Res<crate::RetailAssetsResource>,
    country_field: Single<&EditableText, With<CountryNameField>>,
    difficulty: Single<&SetupDifficulty, With<Checked>>,
    name_mode: Single<&SetupNameMode, With<Checked>>,
    mut start: RandomStart,
) {
    start.setup.country_name = country_field.value().to_string();
    start.setup.difficulty = difficulty.into_inner().0;
    start.setup.name_mode = name_mode.into_inner().0;

    // TSetupRandomMapPicture resolves duplicate names before PickGender.
    let localized = &start.names.0.localized_nation_names;
    let selected = start.preview.nation.nation();
    let setup = &start.setup;
    let country = if setup.name_mode == NationNameMode::Historical
        && NationId::all().any(|id| id != selected && localized[id] == setup.country_name)
    {
        localized[selected].clone()
    } else {
        setup.country_name.clone()
    };
    let forms = retail.assets().country_name_forms(&country);
    if forms.is_empty() {
        start.commit(country, None);
    } else {
        let (root, _) = spawn_modal_window(&mut start.commands, generated::startup_966());
        start.commands.entity(root).insert((
            CountryFormDialog { country, forms },
            DespawnOnExit(AppState::RandomSetup),
        ));
    }
}

fn bind_country_form_dialog(
    root: Single<(Entity, &mut CountryFormDialog), Added<CountryFormDialog>>,
    retail: Res<crate::RetailAssetsResource>,
    tree: RetailTree,
    mut nodes: Query<&mut Node>,
    mut commands: Commands,
) {
    let (root, mut dialog) = root.into_inner();
    commands
        .entity(tree.find(root, fourcc!("ques")))
        .insert(Text::new(retail.get_string(0x2737, 0x34)));
    let group = tree.find(root, fourcc!("form"));
    nodes.get_mut(group).expect("country form cluster").border = UiRect::all(px(1));
    commands
        .entity(group)
        .insert(BorderColor::all(
            retail.palette_color(RADIO_CLUSTER_FRAME_PALETTE),
        ))
        .observe(radio_self_update.run_if(window_accepts_input(root)));
    for (index, (prefix, label)) in dialog.forms.drain(..).enumerate() {
        let mut option = commands.spawn_scene(bsn! {
            Node {
                position_type: PositionType::Absolute,
                top: px(2 + index as i32 * 15), left: px(2), right: px(2), height: px(15),
            }
            RadioButton
            @retail_radio_text_fill()
            @retail_built_text_style(12, 1, 0x28)
            @retail_text_shadow(0x5c, 1, 1)
        });
        option.insert((
            ChildOf(group),
            CountryForm(prefix),
            Text::new(label),
            Pickable::default(),
        ));
        if index == 0 {
            option.insert((Checked, AutoFocus));
        }
    }
    let okay = tree.find(root, OKAY);
    bind_dialog_choice(&mut commands, okay, root);
    commands.entity(okay).observe(confirm_country_form);
    bind_modal_keys(&mut commands, root, Some(okay), None);
}

fn confirm_country_form(
    _: On<DialogChoice>,
    dialog: Single<&mut CountryFormDialog>,
    selected: Single<&CountryForm, With<Checked>>,
    mut start: RandomStart,
) {
    if !start.navigation.transition_pending() {
        let country = std::mem::take(&mut dialog.into_inner().country);
        start.commit(country, Some(selected.into_inner().0));
    }
}

impl RandomStart<'_, '_> {
    fn commit(&mut self, country: String, prefix: Option<char>) {
        let Self {
            setup,
            preview,
            names,
            catalog,
            navigation,
            commands,
        } = self;
        let difficulty = setup.difficulty;
        let name_mode = setup.name_mode;
        let mut game_name = country.clone();
        if let Some(prefix) = prefix {
            game_name.insert(0, prefix);
        }
        let game = create_random_game(
            &preview.generated,
            preview.nation,
            setup.difficulty,
            &game_name,
            name_mode == NationNameMode::Historical,
            super::session::clock_seed(),
            &names.0,
        );
        commands.queue(move |world: &mut World| {
            world
                .resource_mut::<GamePreferences>()
                .remember_setup(difficulty, name_mode, &country);
            if let Some(directory) = world.get_resource::<SaveDirectory>() {
                world.resource::<GamePreferences>().persist(&directory.0);
            }
        });
        navigation.start_game(game, catalog);
    }
}

fn open_planet_seed_dialog(_: On<ScreenAction>, mut commands: Commands) {
    let (modal, _window) = spawn_modal_window(&mut commands, generated::linger_954());
    commands
        .entity(modal)
        .insert((PlanetSeedDialogRoot, DespawnOnExit(AppState::RandomSetup)));
}

fn bind_planet_seed_dialog(
    mut commands: Commands,
    root: Single<Entity, Added<PlanetSeedDialogRoot>>,
    tree: RetailTree,
    setup: Res<RandomGameSetup>,
) {
    let plan = tree.find(*root, fourcc!("plan"));
    commands.entity(plan).insert((
        SelectAllOnFocus,
        AutoFocus,
        EditableText {
            max_characters: Some(PLANET_SEED_MAX_CHARS),
            allow_newlines: false,
            ..EditableText::new(&setup.planet_seed)
        },
    ));

    let okay = tree.find(*root, OKAY);
    bind_dialog_choice(&mut commands, okay, *root);
    commands.entity(okay).insert(TabIndex(1)).observe(
        move |_: On<DialogChoice>,
              fields: Query<&EditableText>,
              mut setup: ResMut<RandomGameSetup>,
              mut preview: ResMut<RandomSetupPreview>| {
            let field = fields.get(plan).expect("bound planet name");
            let draft = field.value();
            if draft != "" && draft != setup.planet_seed.as_str() {
                setup.planet_seed = draft.to_string();
                setup.regenerate(&mut preview);
            }
        },
    );
    // Retail cancel control stays disabled; Escape does not dismiss.
    bind_modal_keys(&mut commands, *root, Some(okay), None);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailTag;

    use bevy::ui_widgets::{Activate, RadioGroup, ValueChange};

    fn tagged(world: &mut World, tag: imperialism_formats::FourCc) -> Entity {
        world
            .query::<(Entity, &RetailTag)>()
            .iter(world)
            .find_map(|(id, found)| (found.0 == tag).then_some(id))
            .expect("fixture tag")
    }

    fn spawn_binding_fixture(mut commands: Commands) {
        let root = commands.spawn((RandomSetupRoot, Node::default())).id();
        for (group, tags) in [
            (
                fourcc!("diff"),
                &["dif0", "dif1", "dif2", "dif3", "dif4"][..],
            ),
            (fourcc!("name"), &["hist", "rand"][..]),
        ] {
            let group = commands
                .spawn((RetailTag(group), RadioGroup, ChildOf(root)))
                .id();
            for tag in tags {
                commands.spawn((
                    RetailTag(imperialism_formats::FourCc::new(tag)),
                    RadioButton,
                    ChildOf(group),
                ));
            }
        }
        for tag in ["coun", "okay", "cncl", "glob", "key "] {
            commands.spawn((
                RetailTag(imperialism_formats::FourCc::new(tag)),
                Node::default(),
                ChildOf(root),
            ));
        }
    }

    #[test]
    fn random_setup_binds_native_radios_and_editable_text_to_typed_meanings() {
        let setup = RandomGameSetup {
            country_name: "Country".to_owned(),
            difficulty: Difficulty::Hard,
            name_mode: NationNameMode::Random,
            ..RandomGameSetup::from_seed(1, NationId::new(6))
        };
        let mut app = App::new();
        app.init_resource::<NextState<AppState>>()
            .insert_resource(setup)
            .add_systems(
                Startup,
                (
                    spawn_binding_fixture,
                    |mut commands: Commands,
                     root: Single<Entity, Added<RandomSetupRoot>>,
                     tree: RetailTree,
                     setup: Res<RandomGameSetup>| {
                        bind_random_setup_controls(&mut commands, *root, &tree, &setup);
                    },
                )
                    .chain(),
            );
        app.update();

        let world = app.world_mut();
        let hard = tagged(world, fourcc!("dif3"));
        let easy = tagged(world, fourcc!("dif1"));
        let group = tagged(world, fourcc!("diff"));
        let random = tagged(world, fourcc!("rand"));
        assert!(world.entity(hard).contains::<RadioButton>());
        assert!(world.entity(hard).contains::<Checked>());
        // The native radio widget notifies both the button and its group.
        world.trigger(ValueChange {
            source: easy,
            value: true,
            is_final: true,
        });
        world.trigger(ValueChange {
            source: group,
            value: easy,
            is_final: true,
        });
        world.flush();
        assert_eq!(
            world.get::<SetupDifficulty>(easy).unwrap().0,
            Difficulty::Easy
        );
        assert_eq!(
            world.resource::<RandomGameSetup>().difficulty,
            Difficulty::Hard
        );
        assert!(world.entity(easy).contains::<Checked>());
        assert!(!world.entity(hard).contains::<Checked>());
        assert!(world.entity(random).contains::<Checked>());

        let country = tagged(world, fourcc!("coun"));
        let field = world.get::<EditableText>(country).unwrap();
        assert_eq!(field.value(), "Country");
        assert_eq!(field.max_characters, Some(COUNTRY_NAME_MAX_CHARS));
        assert!(world.entity(country).contains::<AutoFocus>());
        assert_eq!(
            world
                .get::<TextCursorStyle>(country)
                .unwrap()
                .selected_text_color,
            Some(Color::BLACK)
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn repeated_planet_key_opens_one_bound_dialog_and_blocks_later_controls() -> anyhow::Result<()>
    {
        use bevy::ecs::system::RunSystemOnce;

        let mut app = crate::ui::test_support::retail_app(AppState::RandomSetup)?;
        let setup = RandomGameSetup::from_seed(1, NationId::new(6));
        let initial_seed = setup.planet_seed.clone();
        app.insert_resource(setup).add_plugins(RandomSetupPlugin);
        app.update();
        let world = app.world_mut();
        let controls = [
            fourcc!("key "),
            fourcc!("key "),
            fourcc!("glob"),
            fourcc!("cncl"),
            OKAY,
        ]
        .map(|tag| tagged(world, tag));
        for entity in controls {
            world.trigger(Activate { entity });
        }
        world.flush();
        app.update();

        let world = app.world_mut();
        assert_eq!(
            *world.resource::<State<AppState>>().get(),
            AppState::RandomSetup
        );
        assert_eq!(
            world.resource::<RandomGameSetup>().planet_seed,
            initial_seed
        );
        let root = world
            .query_filtered::<Entity, With<PlanetSeedDialogRoot>>()
            .single(world)?;
        let (plan, okay) = world
            .run_system_once(move |tree: RetailTree| {
                (tree.find(root, fourcc!("plan")), tree.find(root, OKAY))
            })
            .unwrap();
        assert_eq!(
            world.get::<EditableText>(plan).unwrap().value(),
            initial_seed.as_str()
        );
        world.entity_mut(plan).insert(EditableText::new("Another"));
        world.trigger(Activate { entity: okay });
        world.flush();
        assert!(world.get_entity(root).is_err());
        assert_eq!(world.resource::<RandomGameSetup>().planet_seed, "Another");
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn country_form_selection_qualifies_the_game_name_only() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::RandomSetup)?;
        let names = app
            .world()
            .resource::<crate::RetailAssetsResource>()
            .assets()
            .random_game_names()?;
        app.insert_resource(RandomGameNamesResource(names))
            .insert_resource(RandomGameSetup::from_seed(1, NationId::new(6)))
            .init_resource::<RandomSetupPreview>()
            .add_systems(Update, bind_country_form_dialog);
        let world = app.world_mut();
        let nation = world.resource::<RandomSetupPreview>().nation.nation();
        let mut commands = world.commands();
        let (root, _) = spawn_modal_window(&mut commands, generated::startup_966());
        commands.entity(root).insert(CountryFormDialog {
            country: "Atlantis".into(),
            forms: vec![('A', "La Atlantis".into()), ('B', "Le Atlantis".into())],
        });
        world.flush();
        app.update();
        let world = app.world_mut();
        let group = tagged(world, fourcc!("form"));
        let okay = tagged(world, OKAY);
        let options = world.get::<Children>(group).unwrap();
        let (first, second) = (options[0], options[1]);
        assert_eq!(world.get::<CountryForm>(first).unwrap().0, 'A');
        assert!(world.get::<Checked>(first).is_some());
        assert!(world.get::<Checked>(second).is_none());
        world.trigger(ValueChange {
            source: group,
            value: second,
            is_final: true,
        });
        world.trigger(Activate { entity: okay });
        world.trigger(Activate { entity: okay });
        world.flush();
        assert!(world.get_entity(root).is_err());
        let game = &world.resource::<crate::ui::GameSession>().game;
        assert_eq!(game.nations().display_name(nation), Some("BAtlantis"));
        assert_eq!(
            world.resource::<GamePreferences>().country_name.as_deref(),
            Some("Atlantis")
        );
        Ok(())
    }

    #[test]
    fn setup_draws_both_names_from_the_language_pack_nation() {
        let nation = NationId::new(1);
        let setup = RandomGameSetup::from_seed(1, nation);
        let mut rng = RetailLcg::from_state(1);
        assert_eq!(setup.planet_seed, generate_ethnic_name(&mut rng, nation));
        assert_eq!(setup.country_name, generate_ethnic_name(&mut rng, nation));
        assert_ne!(setup.planet_seed, "Woopnist");
    }

    #[test]
    fn activating_globe_advances_name_stream_and_rebuilds_preview() {
        let mut app = App::new();
        app.insert_resource(RandomGameSetup {
            name_rng: RetailLcg::from_state(1),
            ..RandomGameSetup::from_seed(1, NationId::new(6))
        })
        .init_resource::<RandomSetupPreview>();
        let preview = app.world().resource::<RandomSetupPreview>();
        let initial_preview = preview.generated.clone();
        let nation = preview.nation;
        let globe = app
            .world_mut()
            .spawn_empty()
            .observe(on_random_setup_globe)
            .id();
        app.world_mut().trigger(ScreenAction { entity: globe });
        assert_eq!(
            app.world().resource::<RandomGameSetup>().planet_seed,
            "Woopnist"
        );
        let preview = app.world().resource::<RandomSetupPreview>();
        assert_ne!(preview.generated, initial_preview);
        assert_eq!(preview.nation, nation);
        app.world_mut().trigger(ScreenAction { entity: globe });
        assert_eq!(
            app.world().resource::<RandomGameSetup>().planet_seed,
            "Purtast"
        );
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn cold_start_preserves_setup_through_reports_and_releases_it_on_commit() -> anyhow::Result<()>
    {
        let saves = tempfile::tempdir()?;
        let mut app = crate::ui::test_support::game_app(saves.path().to_owned())?;
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .press(KeyCode::Escape);
        app.update();
        app.world_mut()
            .resource_mut::<ButtonInput<KeyCode>>()
            .reset_all();
        app.update();

        let screen = |app: &App| *app.world().resource::<State<AppState>>().get();
        let press = |app: &mut App, tag| {
            let entity = tagged(app.world_mut(), tag);
            app.world_mut().trigger(Activate { entity });
            app.update();
        };
        assert_eq!(screen(&app), AppState::MainMenu);
        app.insert_resource(RandomGameSetup::from_seed(1, NationId::new(6)));
        press(&mut app, fourcc!("rand"));
        assert_eq!(screen(&app), AppState::RandomSetup);
        let preview = app
            .world()
            .get_resource_ref::<RandomSetupPreview>()
            .unwrap()
            .last_changed();
        // Replace the widget value directly, without any text-change notification.
        let country = tagged(app.world_mut(), fourcc!("coun"));
        app.world_mut()
            .entity_mut(country)
            .insert(EditableText::new("Atlantis"));
        let difficulty = tagged(app.world_mut(), fourcc!("diff"));
        let normal = tagged(app.world_mut(), fourcc!("dif2"));
        let names = tagged(app.world_mut(), fourcc!("name"));
        let random = tagged(app.world_mut(), fourcc!("rand"));
        for (source, value) in [(difficulty, normal), (names, random)] {
            app.world_mut().trigger(ValueChange {
                source,
                value,
                is_final: true,
            });
        }
        // A late globe or cancel activation belongs to the retiring setup.
        // Changing the planet here would detach the draft from this game.
        for tag in [OKAY, fourcc!("glob"), fourcc!("cncl")] {
            let entity = tagged(app.world_mut(), tag);
            app.world_mut().trigger(Activate { entity });
        }
        app.update();
        assert_eq!(screen(&app), AppState::CitySite);
        let saved = GamePreferences::load(saves.path());
        assert_eq!(saved.country_name.as_deref(), Some("Atlantis"));
        assert_eq!(saved.setup_difficulty(), Difficulty::Normal);
        assert_eq!(saved.name_mode(), NationNameMode::Random);
        assert!(!saved.automatic_help());
        // The intro owns input until its confirmation.
        press(&mut app, fourcc!("canc"));
        assert_eq!(screen(&app), AppState::CitySite);
        press(&mut app, OKAY);
        press(&mut app, fourcc!("quer"));
        press(&mut app, fourcc!("char"));
        assert_eq!(screen(&app), AppState::GameStatus);
        press(&mut app, fourcc!("end "));
        assert_eq!(screen(&app), AppState::CitySite);
        press(&mut app, OKAY);
        press(&mut app, fourcc!("canc"));
        assert_eq!(screen(&app), AppState::RandomSetup);
        assert_eq!(
            app.world().resource::<RandomGameSetup>().country_name,
            "Atlantis"
        );
        assert_eq!(
            app.world()
                .get_resource_ref::<RandomSetupPreview>()
                .unwrap()
                .last_changed(),
            preview
        );
        assert!(!app.world().contains_resource::<crate::ui::GameSession>());

        let country = tagged(app.world_mut(), fourcc!("coun"));
        assert_eq!(
            app.world().get::<EditableText>(country).unwrap().value(),
            "Atlantis"
        );
        for tag in [fourcc!("dif2"), fourcc!("rand")] {
            let option = tagged(app.world_mut(), tag);
            assert!(app.world().get::<Checked>(option).is_some());
        }
        let difficulty = tagged(app.world_mut(), fourcc!("diff"));
        let introductory = tagged(app.world_mut(), fourcc!("dif0"));
        app.world_mut().trigger(ValueChange {
            source: difficulty,
            value: introductory,
            is_final: true,
        });
        press(&mut app, OKAY);
        assert_eq!(screen(&app), AppState::Newspaper);
        assert!(GamePreferences::load(saves.path()).automatic_help());
        assert!(!app.world().contains_resource::<RandomSetupPreview>());
        assert!(!app.world().contains_resource::<RandomGameSetup>());
        press(&mut app, fourcc!("end "));
        assert_eq!(screen(&app), AppState::StrategicMap);
        press(&mut app, fourcc!("Flag"));
        press(&mut app, fourcc!("newg"));
        press(&mut app, OKAY);
        assert_eq!(screen(&app), AppState::MainMenu);
        assert!(!app.world().contains_resource::<crate::ui::GameSession>());
        assert!(
            !app.world()
                .contains_resource::<crate::ui::StrategicMapSession>()
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn generated_map_survives_city_site_cancel_and_releases_draft_when_committed()
    -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::RandomSetup)?;
        app.insert_resource(RandomGameSetup::from_seed(1, NationId::new(6)))
            .add_plugins((RandomSetupPlugin, random_setup_map::MapPreviewPlugin));
        app.update();
        let map = tagged(app.world_mut(), fourcc!("map "));
        let globe = tagged(app.world_mut(), fourcc!("glob"));
        let flag = tagged(app.world_mut(), fourcc!("flag"));
        let coat = tagged(app.world_mut(), fourcc!("coat"));
        let image = app.world().get::<ImageNode>(map).unwrap().image.clone();
        let pixels = |world: &World, handle: &Handle<Image>| {
            world
                .resource::<Assets<Image>>()
                .get(handle)
                .unwrap()
                .data
                .clone()
        };
        let initial = pixels(app.world(), &image);
        let ticks = |world: &World| {
            [coat, flag, map].map(|id| {
                world
                    .entity(id)
                    .get_ref::<ImageNode>()
                    .unwrap()
                    .last_changed()
            })
        };
        let before = ticks(app.world());
        let country = tagged(app.world_mut(), fourcc!("coun"));
        app.world_mut()
            .entity_mut(country)
            .insert(EditableText::new("New name"));
        app.update();
        assert_eq!(ticks(app.world()), before);
        app.world_mut().trigger(Activate { entity: globe });
        app.update();
        let regenerated = pixels(app.world(), &image);
        assert_ne!(regenerated, initial);
        assert_eq!(ticks(app.world()), before);

        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::CitySite);
        app.update();
        assert!(app.world().get_entity(map).is_err());
        assert!(app.world().contains_resource::<RandomSetupPreview>());
        crate::ui::insert_game_session_world(
            app.world_mut(),
            crate::ui::test_support::beginning_of_game(),
        );
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::RandomSetup);
        app.update();
        assert!(!app.world().contains_resource::<crate::ui::GameSession>());
        let new_map = tagged(app.world_mut(), fourcc!("map "));
        let restored = &app.world().get::<ImageNode>(new_map).unwrap().image;
        assert_ne!(restored, &image);
        assert_eq!(pixels(app.world(), restored), regenerated);

        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::CitySite);
        app.update();
        app.world_mut()
            .resource_mut::<NextState<AppState>>()
            .set(AppState::StrategicMap);
        app.update();
        assert!(!app.world().contains_resource::<RandomGameSetup>());
        assert!(!app.world().contains_resource::<RandomSetupPreview>());
        Ok(())
    }
}
