use super::SaveDirectory;
use super::generated;
use super::hover_help::{HoverHelpText, bind_hover_help_texts};
use super::query_floater::bind_query_floater_control;
use super::random_setup::{COUNTRY_NAME_MAX_CHARS, NationNameMode};
use super::retail::RetailTree;
use super::session::{
    GameSession, ScreenAction, bind_screen_action, menu_destination, screen_control_accepts_input,
};
use super::widgets::RetailTwoPicSliderParts;
use crate::AppState;
use crate::media::RetailAudioAssets;
use bevy::prelude::*;
use bevy::ui::{Checked, InteractionDisabled};
use bevy::ui_widgets::{
    SliderValue, ValueChange, checkbox_self_update, radio_self_update, slider_self_update,
};
use enum_map::{Enum, EnumMap};
use imperialism_core::Difficulty;
use imperialism_formats::{SavedSettings, SoundId, fourcc};
use std::fmt::Write;
use std::path::Path;

/// `g_anGamePreferenceIndexByRow` and the controls for each displayed row.
const PREFERENCE_ROWS: [(
    PreferenceSlot,
    imperialism_formats::FourCc,
    imperialism_formats::FourCc,
); 5] = [
    (
        PreferenceSlot::MusicVolume,
        fourcc!("opta"),
        fourcc!("txta"),
    ),
    (
        PreferenceSlot::SoundVolume,
        fourcc!("optb"),
        fourcc!("txtb"),
    ),
    (PreferenceSlot::TurnAlerts, fourcc!("optc"), fourcc!("txtc")),
    (
        PreferenceSlot::AutomaticHelp,
        fourcc!("optd"),
        fourcc!("txtd"),
    ),
    (
        PreferenceSlot::TacticalBattle,
        fourcc!("opte"),
        fourcc!("txte"),
    ),
];

/// Retail `TSimMgr::preferenceValues[14]`.
#[derive(Clone, Copy, Debug, Enum, Eq, PartialEq)]
enum PreferenceSlot {
    TacticalBattle,
    Unknown1,
    SoundVolume,
    MusicVolume,
    Unknown4,
    TacticalMovement,
    Unknown6,
    Unknown7,
    TurnAlerts,
    Unknown9,
    AutomaticHelp,
    Difficulty,
    Unknown12,
    HistoricalNames,
}

#[derive(Resource, Clone, Debug, Eq, PartialEq)]
pub(crate) struct GamePreferences {
    values: EnumMap<PreferenceSlot, i16>,
    language_code: u32,
    pub(crate) auto_resolution: bool,
    pub(crate) country_name: Option<String>,
}

impl Default for GamePreferences {
    fn default() -> Self {
        // `TSimMgr::UpdatePreferences(false)` before the INI overlay.
        Self {
            language_code: SavedSettings::default().language_code,
            country_name: None,
            auto_resolution: true,
            values: EnumMap::from_array([
                0, 0, 100, 0xff, 0x101, 0x101, 0x101, 0x101, 0x101, 0x101, 0, 0, 0, 0x101,
            ]),
        }
    }
}

impl GamePreferences {
    // MFC profile keys are scoped to this save directory on the portable client.
    pub(crate) fn load(directory: &Path) -> Self {
        let path = directory.join("settings.ini");
        let mut prefs = Self::default();
        let data = match std::fs::read_to_string(&path) {
            Ok(data) => data,
            Err(error) => {
                if error.kind() != std::io::ErrorKind::NotFound {
                    warn!("Could not read {}: {error}", path.display());
                }
                return prefs;
            }
        };
        let mut settings = false;
        for line in data.lines().map(str::trim) {
            if line.starts_with('[') {
                settings = line.eq_ignore_ascii_case("[Settings]");
                continue;
            }
            if !settings {
                continue;
            }
            let Some((key, value)) = line.split_once('=') else {
                continue;
            };
            let key = key.trim().to_ascii_lowercase();
            let value = value.trim();
            if key == "countryname" {
                prefs.country_name = Some(value.chars().take(COUNTRY_NAME_MAX_CHARS).collect());
            } else if let Ok(number) = value.parse::<i32>() {
                if key == "autores" {
                    prefs.auto_resolution = number != 0;
                } else if let Some(slot) = key
                    .strip_prefix("pref")
                    .and_then(|index| index.parse::<usize>().ok())
                    .and_then(|index| prefs.values.as_mut_slice().get_mut(index))
                {
                    *slot = number as i16;
                }
            }
        }
        let sound = &mut prefs.values[PreferenceSlot::SoundVolume];
        *sound = (*sound).clamp(0, 100);
        let music = &mut prefs.values[PreferenceSlot::MusicVolume];
        *music = (*music).clamp(0, 255);
        prefs.values[PreferenceSlot::Unknown1] = 0;
        prefs.values[PreferenceSlot::Unknown12] = 0;
        prefs
    }

    pub(crate) fn persist(&self, directory: &Path) {
        let mut data = String::from("[Settings]\n");
        for (index, value) in self.values.values().enumerate() {
            writeln!(data, "Pref{index}={value}").unwrap();
        }
        writeln!(data, "AutoRes={}", i16::from(self.auto_resolution)).unwrap();
        if let Some(name) = &self.country_name {
            writeln!(data, "CountryName={name}").unwrap();
        }
        let path = directory.join("settings.ini");
        if let Err(error) = imperialism_formats::write_save_file(
            &path,
            data.as_bytes(),
            imperialism_formats::OverwritePolicy::Replace,
        ) {
            warn!("Could not write {}: {error}", path.display());
        }
    }

    pub(crate) fn setup_difficulty(&self) -> Difficulty {
        u8::try_from(self.values[PreferenceSlot::Difficulty])
            .ok()
            .and_then(|index| Difficulty::try_from(index).ok())
            .unwrap_or(Difficulty::Introductory)
    }

    pub(crate) fn name_mode(&self) -> NationNameMode {
        if self.values[PreferenceSlot::HistoricalNames] == 0 {
            NationNameMode::Random
        } else {
            NationNameMode::Historical
        }
    }

    pub(crate) fn remember_setup(
        &mut self,
        difficulty: Difficulty,
        mode: NationNameMode,
        name: &str,
    ) {
        self.values[PreferenceSlot::Difficulty] = i16::from(difficulty.retail());
        self.values[PreferenceSlot::HistoricalNames] =
            i16::from(mode == NationNameMode::Historical);
        self.values[PreferenceSlot::AutomaticHelp] =
            i16::from(difficulty == Difficulty::Introductory);
        self.country_name = Some(name.to_owned());
    }

    pub(crate) fn automatic_help(&self) -> bool {
        self.values[PreferenceSlot::AutomaticHelp] != 0
    }

    pub(crate) fn restore_settings(&mut self, settings: SavedSettings) {
        self.language_code = settings.language_code;
        if let Some(enabled) = settings.automatic_help {
            self.values[PreferenceSlot::AutomaticHelp] = i16::from(enabled);
        }
    }

    pub(crate) fn saved_settings(&self) -> SavedSettings {
        SavedSettings {
            language_code: self.language_code,
            automatic_help: Some(self.automatic_help()),
        }
    }

    /// Preference slot 2: DirectSound master percent, 0..=100.
    pub(crate) fn sound_volume_percent(&self) -> i16 {
        self.values[PreferenceSlot::SoundVolume]
    }

    /// Preference slot 3: CD/aux music scalar, 0..=255.
    pub(crate) fn music_volume(&self) -> i16 {
        self.values[PreferenceSlot::MusicVolume]
    }

    /// Preference slot 8 gates `ShowTurnAlertsForActiveNation`.
    pub(crate) fn turn_alerts_enabled(&self) -> bool {
        self.values[PreferenceSlot::TurnAlerts] != 0
    }

    /// Preference slot 5 gates `TTacticalBattleView::GlideUnit`.
    pub(crate) fn tactical_movement_animations_enabled(&self) -> bool {
        self.values[PreferenceSlot::TacticalMovement] != 0
    }

    /// Preference slot 0 controls whether human-participant land battles open tactically.
    pub(crate) fn tactical_battles_enabled(&self) -> bool {
        self.values[PreferenceSlot::TacticalBattle] != 0
    }

    #[cfg(test)]
    pub(crate) fn set_tactical_battles_enabled(&mut self, enabled: bool) {
        self.values[PreferenceSlot::TacticalBattle] = i16::from(enabled);
    }
}

#[derive(Component)]
struct PreferencesRoot;

#[derive(Component)]
struct PreferencesView {
    music: Entity,
    sound: Entity,
    auto_resolution: Entity,
    /// Dialog-local checkbox draft state; slot captured at bind time.
    checkboxes: Vec<(Entity, PreferenceSlot)>,
}

#[derive(EntityEvent)]
struct PreviewVolume {
    entity: Entity,
    slot: PreferenceSlot,
}

pub(crate) struct PreferencesPlugin;

impl Plugin for PreferencesPlugin {
    fn build(&self, app: &mut App) {
        app.init_resource::<GamePreferences>().add_systems(
            OnEnter(AppState::Preferences),
            (spawn_preferences, bind_preferences).chain(),
        );
    }
}

fn spawn_preferences(mut commands: Commands) {
    let root = commands.spawn_scene(generated::linger_4150()).id();
    commands
        .entity(root)
        .insert((PreferencesRoot, DespawnOnExit(AppState::Preferences)));
}

fn bind_preferences(
    mut commands: Commands,
    root: Single<Entity, Added<PreferencesRoot>>,
    tree: RetailTree,
    prefs: Res<GamePreferences>,
    assets: Res<crate::RetailAssetsResource>,
    slider_parts: Query<&RetailTwoPicSliderParts>,
) {
    let root = *root;
    bind_query_floater_control(&mut commands, root, &tree);
    // HoverHelpBar + recovered curs style come from codegen / Windows deltas.
    bind_hover_help_texts(
        &mut commands,
        root,
        &tree,
        [
            (fourcc!("okay"), assets.ui_string(0x2743, 0x25)),
            (fourcc!("quer"), assets.ui_string(0x2730, 3)),
        ],
    );

    let mut checkboxes = Vec::new();
    for (row, &(slot, checkbox_tag, label_tag)) in PREFERENCE_ROWS.iter().enumerate() {
        let checkbox = tree.try_find(root, checkbox_tag);
        // Missing opta/optb: label-only row always uses the "on" caption.
        let enabled = prefs.values[slot] != 0;
        let caption = preference_caption(&assets, row, checkbox.is_none() || enabled);
        let label = tree.find(root, label_tag);
        commands
            .entity(label)
            .insert((Text::new(caption.clone()), AccessibleLabel::new(caption)));
        let Some(checkbox) = checkbox else {
            continue;
        };
        let hover = assets.ui_string(0x2743, row as u16 + 0x26);
        let update_caption =
            move |change: On<ValueChange<bool>>,
                  mut commands: Commands,
                  mut texts: Query<&mut Text>,
                  assets: Res<crate::RetailAssetsResource>| {
                let caption = preference_caption(&assets, row, change.value);
                if let Ok(mut text) = texts.get_mut(label) {
                    text.0.clone_from(&caption);
                }
                commands.entity(label).insert(AccessibleLabel::new(caption));
            };
        let mut entity = commands.entity(checkbox);
        entity
            .insert(HoverHelpText(hover))
            .observe(checkbox_self_update.run_if(screen_control_accepts_input(checkbox)))
            .observe(update_caption.run_if(screen_control_accepts_input(checkbox)))
            .remove::<InteractionDisabled>();
        if enabled {
            entity.insert(Checked);
        } else {
            entity.remove::<Checked>();
        }
        checkboxes.push((checkbox, slot));
    }

    let [music, sound] = [
        (fourcc!("musi"), 0x27u16, PreferenceSlot::MusicVolume),
        (fourcc!("soun"), 0x26, PreferenceSlot::SoundVolume),
    ]
    .map(|(tag, hover, slot)| {
        let slider_root = tree.find(root, tag);
        let input = slider_parts
            .get(slider_root)
            .expect("bound two-pic slider")
            .input;
        commands
            .entity(slider_root)
            .insert(HoverHelpText(assets.ui_string(0x2743, hover)))
            .remove::<InteractionDisabled>();
        let change_volume = move |change: On<ValueChange<f32>>, mut commands: Commands| {
            let preview = slot == PreferenceSlot::MusicVolume || change.is_final;
            // Keep the live preview in command order with the widget write and OK.
            slider_self_update(change, commands.reborrow());
            if preview {
                commands.trigger(PreviewVolume {
                    entity: input,
                    slot,
                });
            }
        };
        commands
            .entity(input)
            .insert(SliderValue(f32::from(prefs.values[slot])))
            .observe(change_volume.run_if(screen_control_accepts_input(input)))
            .observe(on_volume_preview.run_if(screen_control_accepts_input(input)))
            .remove::<InteractionDisabled>();
        input
    });
    commands.entity(root).insert(PreferencesView {
        music,
        sound,
        auto_resolution: tree.find(root, fourcc!("yess")),
        checkboxes,
    });

    let okay = tree.find(root, fourcc!("okay"));
    commands.entity(okay).remove::<InteractionDisabled>();
    bind_screen_action(&mut commands, okay, on_preferences_activate);

    commands
        .entity(tree.find(root, fourcc!("tpca")))
        .insert(Text::new(assets.ui_string(0x2763, 0x18)));
    let resolution = tree.find(root, fourcc!("opca"));
    commands
        .entity(resolution)
        .observe(radio_self_update.run_if(screen_control_accepts_input(resolution)));
    for (tag, index, enabled) in [
        (fourcc!("yess"), 0x16, true),
        (fourcc!("nooo"), 0x17, false),
    ] {
        let mut option = commands.entity(tree.find(root, tag));
        option.insert((
            Text::new(assets.ui_string(0x2763, index)),
            Pickable::default(),
        ));
        if prefs.auto_resolution == enabled {
            option.insert(Checked);
        } else {
            option.remove::<Checked>();
        }
    }
}

fn on_volume_preview(
    preview: On<PreviewVolume>,
    values: Query<&SliderValue>,
    mut commands: Commands,
    mut sound: ParamSet<(ResMut<GamePreferences>, RetailAudioAssets)>,
) {
    let value = values.get(preview.entity).expect("bound volume slider").0;
    // Playback reads the volume from preferences. Finish the write before
    // accessing that same resource through RetailAudioAssets.
    sound
        .p0()
        .map_unchanged(|prefs| &mut prefs.values[preview.slot])
        .set_if_neq(value as i16);
    if preview.slot == PreferenceSlot::SoundVolume {
        sound.p1().play(&mut commands, SoundId::UI_CLICK);
    }
}

fn preference_caption(assets: &crate::RetailAssetsResource, row: usize, is_on: bool) -> String {
    assets.get_string(0x2743, row as u16 * 2 + 0x10 + u16::from(!is_on))
}

fn on_preferences_activate(
    _activate: On<ScreenAction>,
    view: Single<&PreferencesView>,
    checked: Query<(), With<Checked>>,
    values: Query<&SliderValue>,
    mut prefs: ResMut<GamePreferences>,
    session: Option<Res<GameSession>>,
    directory: Res<SaveDirectory>,
    mut next_state: ResMut<NextState<AppState>>,
) {
    // `TGamePreferencesPicture::DoEvent` writes `preferenceValues[row] = IsOn`
    // for each present opta+row checkbox, then overwrites [3]/[2] from the sliders.
    for &(entity, slot) in &view.checkboxes {
        prefs.values[slot] = i16::from(checked.contains(entity));
    }
    prefs.values[PreferenceSlot::MusicVolume] =
        values.get(view.music).expect("bound music slider").0 as i16;
    prefs.values[PreferenceSlot::SoundVolume] =
        values.get(view.sound).expect("bound sound slider").0 as i16;
    prefs.auto_resolution = checked.contains(view.auto_resolution);
    prefs.persist(&directory.0);
    next_state.set(menu_destination(session.as_deref()));
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::retail::RetailTag;
    use bevy::ui_widgets::Activate;

    fn control(world: &mut World, tag: imperialism_formats::FourCc) -> Entity {
        world
            .query::<(Entity, &RetailTag)>()
            .iter(world)
            .find_map(|(id, found)| (found.0 == tag).then_some(id))
            .expect("preference control")
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn volume_controls_apply_music_live_but_preview_sound_only_on_release() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::Preferences)?;
        app.add_plugins(PreferencesPlugin);
        app.update();
        let view = app
            .world_mut()
            .query::<&PreferencesView>()
            .single(app.world())?;
        let (music, sound) = (view.music, view.sound);
        let change = |app: &mut App, source, value: f32, is_final| {
            app.world_mut().trigger(ValueChange {
                source,
                value,
                is_final,
            });
            app.world_mut().flush();
        };
        change(&mut app, music, 128., false);
        assert_eq!(
            app.world().resource::<GamePreferences>().music_volume(),
            128
        );
        change(&mut app, sound, 25., false);
        assert_eq!(app.world().get::<SliderValue>(sound).unwrap().0, 25.);
        assert_eq!(
            app.world()
                .resource::<GamePreferences>()
                .sound_volume_percent(),
            100
        );
        let mut previews = app.world_mut().query::<&PlaybackSettings>();
        assert!(previews.iter(app.world()).next().is_none());
        change(&mut app, sound, 25., true);
        assert_eq!(
            app.world()
                .resource::<GamePreferences>()
                .sound_volume_percent(),
            25
        );
        assert_eq!(previews.single(app.world())?.volume.to_decibels(), -9.92);
        change(&mut app, sound, 0., true);
        assert_eq!(
            app.world()
                .resource::<GamePreferences>()
                .sound_volume_percent(),
            0
        );
        app.update();
        // A zero setting suppresses the new preview and attenuates the old one.
        assert_eq!(previews.single(app.world())?.volume.to_decibels(), -98.97);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn confirming_preferences_persists_the_checked_resolution_option() -> anyhow::Result<()> {
        use crate::ui::{insert_game_session_world, test_support};

        let directory = tempfile::tempdir()?;
        let mut app = test_support::retail_app(AppState::Preferences)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.add_plugins(PreferencesPlugin)
            .insert_resource(SaveDirectory(directory.path().to_owned()));
        app.update();
        let world = app.world_mut();
        let [group, disabled, okay] =
            [fourcc!("opca"), fourcc!("nooo"), fourcc!("okay")].map(|tag| control(world, tag));
        world.trigger(ValueChange {
            source: group,
            value: disabled,
            is_final: true,
        });
        world.flush();
        assert!(!directory.path().join("settings.ini").exists());
        world.trigger(Activate { entity: okay });
        world.flush();
        assert!(!GamePreferences::load(directory.path()).auto_resolution);
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::StrategicMap
        );
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn confirmation_saves_only_changes_before_okay_in_the_same_flush() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let mut app = crate::ui::test_support::retail_app(AppState::Preferences)?;
        app.add_plugins(PreferencesPlugin)
            .insert_resource(SaveDirectory(directory.path().to_owned()));
        app.update();
        let world = app.world_mut();
        let [help, group, disabled, okay] = [
            fourcc!("optd"),
            fourcc!("opca"),
            fourcc!("nooo"),
            fourcc!("okay"),
        ]
        .map(|tag| control(world, tag));
        let view = world.query::<&PreferencesView>().single(world)?;
        let (music, sound) = (view.music, view.sound);

        world.trigger(ValueChange {
            source: help,
            value: true,
            is_final: true,
        });
        world.trigger(ValueChange {
            source: group,
            value: disabled,
            is_final: true,
        });
        for (source, value) in [(music, 128.0_f32), (sound, 25.0)] {
            world.trigger(ValueChange {
                source,
                value,
                is_final: false,
            });
        }
        world.trigger(Activate { entity: okay });
        for source in [music, sound] {
            world.trigger(ValueChange {
                source,
                value: 42.0_f32,
                is_final: true,
            });
        }
        world.flush();

        let persisted = GamePreferences::load(directory.path());
        assert!(persisted.automatic_help());
        assert!(!persisted.auto_resolution);
        assert_eq!(persisted.music_volume(), 128);
        assert_eq!(persisted.sound_volume_percent(), 25);
        assert_eq!(*world.resource::<GamePreferences>(), persisted);
        // Only the OK button clicked. The late slider release must stay silent.
        assert_eq!(world.query::<&PlaybackSettings>().iter(world).count(), 1);
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn late_slider_events_cannot_change_confirmed_preferences() -> anyhow::Result<()> {
        let directory = tempfile::tempdir()?;
        let mut app = crate::ui::test_support::retail_app(AppState::Preferences)?;
        app.add_plugins(PreferencesPlugin)
            .insert_resource(SaveDirectory(directory.path().to_owned()));
        app.update();
        let world = app.world_mut();
        let view = world.query::<&PreferencesView>().single(world)?;
        let sliders = [view.music, view.sound];
        let okay = control(world, fourcc!("okay"));
        world.trigger(Activate { entity: okay });
        world.flush();
        let mut previews = world.query::<&PlaybackSettings>();
        let after_confirmation = previews.iter(world).count();
        for source in sliders {
            world.commands().trigger(ValueChange {
                source,
                value: 42.0_f32,
                is_final: true,
            });
        }
        world.flush();
        let persisted = GamePreferences::load(directory.path());
        assert_eq!(persisted.music_volume(), 255);
        assert_eq!(persisted.sound_volume_percent(), 100);
        assert_eq!(*world.resource::<GamePreferences>(), persisted);
        assert_eq!(previews.iter(world).count(), after_confirmation);
        app.update();
        assert_eq!(
            *app.world().resource::<State<AppState>>().get(),
            AppState::MainMenu
        );
        Ok(())
    }

    #[test]
    fn missing_automatic_help_preserves_the_live_setting_until_an_explicit_override() {
        let mut prefs = GamePreferences::default();
        for enabled in [true, false] {
            prefs.values[PreferenceSlot::AutomaticHelp] = i16::from(enabled);
            prefs.restore_settings(SavedSettings {
                automatic_help: None,
                ..default()
            });
            assert_eq!(prefs.saved_settings().automatic_help, Some(enabled));
            prefs.restore_settings(SavedSettings {
                automatic_help: Some(!enabled),
                ..default()
            });
            assert_eq!(prefs.automatic_help(), !enabled);
        }
    }

    #[test]
    fn settings_round_trip_and_clip_volume_like_sim_mgr() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path();
        std::fs::write(
            path.join("settings.ini"),
            "[Settings]\nPref2=301\nPref3=-2\nPref8=0\nPref1=1\nPref12=1\nAutoRes=0\n",
        )
        .unwrap();
        let mut prefs = GamePreferences::load(path);
        assert_eq!(prefs.sound_volume_percent(), 100);
        assert_eq!(prefs.music_volume(), 0);
        assert!(!prefs.turn_alerts_enabled());
        assert!(!prefs.auto_resolution);
        assert_eq!(prefs.values[PreferenceSlot::Unknown1], 0);
        assert_eq!(prefs.values[PreferenceSlot::Unknown12], 0);
        prefs.remember_setup(Difficulty::Hard, NationNameMode::Random, "Éire");
        prefs.persist(path);
        let saved = GamePreferences::load(path);
        assert_eq!(saved, prefs);
        assert_eq!(saved.setup_difficulty(), Difficulty::Hard);
        assert_eq!(saved.name_mode(), NationNameMode::Random);
        assert_eq!(saved.country_name.as_deref(), Some("Éire"));
    }
}
