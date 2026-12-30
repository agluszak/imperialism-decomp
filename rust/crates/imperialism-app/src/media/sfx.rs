//! One-shot retail WAVE playback through Bevy audio.
//!
//! `TSoundPlayer::PlayLocalizedSound` rotates six DirectSound channels. A missing
//! resource advances the cursor without interrupting the previous sound.

use crate::AppState;
use crate::RetailAssetsResource;
use crate::ui::GamePreferences;
use bevy::audio::{
    AudioPlayer, AudioSink, AudioSinkPlayback, AudioSource, PlaybackSettings, Volume,
};
use bevy::ecs::system::SystemParam;
use bevy::prelude::*;
use bevy::ui_widgets::{Activate, Button};
use imperialism_formats::{RetailAssets, SoundId};
use std::collections::HashMap;

#[derive(Component)]
struct SoundEffect;

/// Per-button clickSoundId. Buttons without an override use the shared UI click.
#[derive(Component, Clone, Copy)]
pub(crate) struct ButtonClickSound(pub SoundId);

#[derive(Resource, Default)]
struct SoundEffects {
    handles: HashMap<SoundId, Handle<AudioSource>>,
    channels: [Option<Entity>; 6],
    next_channel: usize,
}

#[derive(SystemParam)]
pub(crate) struct RetailAudioAssets<'w> {
    retail_assets: Res<'w, RetailAssetsResource>,
    sources: ResMut<'w, Assets<AudioSource>>,
    effects: ResMut<'w, SoundEffects>,
    prefs: Res<'w, GamePreferences>,
    app_state: Option<Res<'w, State<AppState>>>,
}

impl RetailAudioAssets<'_> {
    pub(crate) fn play(&mut self, commands: &mut Commands, sound: SoundId) {
        if movie_blocks_sfx(self.app_state.as_ref().map(|state| *state.get())) {
            return;
        }
        play_cached_or_retail_sound(
            commands,
            Some(self.retail_assets.assets()),
            &mut self.sources,
            &mut self.effects,
            self.prefs.sound_volume_percent(),
            sound,
        );
    }
}

/// Retail tears DirectSound down for AVI audio. Keep game WAVE silent while a movie plays.
fn movie_blocks_sfx(state: Option<AppState>) -> bool {
    state == Some(AppState::OpeningCinematic)
}

fn stop_sfx_for_movie(mut commands: Commands, playback: Query<Entity, With<SoundEffect>>) {
    for entity in &playback {
        commands.entity(entity).despawn();
    }
}

pub(super) fn register(app: &mut App) {
    app.init_resource::<SoundEffects>()
        .add_observer(on_picture_button_activate)
        .add_systems(
            PostUpdate,
            apply_effect_volume.run_if(resource_changed::<GamePreferences>),
        )
        .add_systems(OnEnter(AppState::OpeningCinematic), stop_sfx_for_movie);
}

// SetMasterVolumeFromPercent affects all channels, including a sound already
// playing and one waiting for Bevy to attach its sink.
fn apply_effect_volume(
    prefs: Res<GamePreferences>,
    mut channels: Query<(&mut PlaybackSettings, Option<&mut AudioSink>), With<SoundEffect>>,
) {
    let volume = effect_volume(prefs.sound_volume_percent());
    for (mut playback, sink) in &mut channels {
        playback.volume = volume;
        if let Some(mut sink) = sink {
            sink.set_volume(volume);
        }
    }
}

fn play_cached_or_retail_sound(
    commands: &mut Commands,
    retail: Option<&RetailAssets>,
    sources: &mut Assets<AudioSource>,
    effects: &mut SoundEffects,
    volume_percent: i16,
    sound: SoundId,
) {
    if volume_percent <= 0 {
        return;
    }
    let slot = effects.next_channel;
    effects.next_channel = (slot + 1) % effects.channels.len();
    let Some(source) = audio_source(retail, sources, &mut effects.handles, sound) else {
        return;
    };
    if let Some(previous) = effects.channels[slot] {
        // DESPAWN may have already reclaimed the finished voice.
        commands.entity(previous).try_despawn();
    }
    effects.channels[slot] = Some(
        commands
            .spawn((
                SoundEffect,
                AudioPlayer::new(source),
                PlaybackSettings::DESPAWN.with_volume(effect_volume(volume_percent)),
            ))
            .id(),
    );
}

pub(crate) fn on_picture_button_activate(
    activate: On<Activate>,
    buttons: Query<Option<&ButtonClickSound>, With<Button>>,
    mut commands: Commands,
    mut audio: RetailAudioAssets,
) {
    let Ok(sound) = buttons.get(activate.entity) else {
        return;
    };
    audio.play(
        &mut commands,
        sound.map_or(SoundId::UI_CLICK, |sound| sound.0),
    );
}

fn audio_source(
    retail: Option<&RetailAssets>,
    sources: &mut Assets<AudioSource>,
    handles: &mut HashMap<SoundId, Handle<AudioSource>>,
    sound: SoundId,
) -> Option<Handle<AudioSource>> {
    if let Some(handle) = handles.get(&sound) {
        return Some(handle.clone());
    }
    let bytes = retail?.sound(sound).ok()?;
    let handle = sources.add(AudioSource {
        bytes: bytes.into(),
    });
    handles.insert(sound, handle.clone());
    Some(handle)
}

fn effect_volume(percent: i16) -> Volume {
    // At 0x005e5020 the x87 multiplies by log2(e) before exponentiation,
    // then truncates to the DirectSound integer in hundredths of a dB.
    let attenuation = ((100.0 - f64::from(percent)) * 0.092).exp() as i32;
    Volume::Decibels(-attenuation.min(9999) as f32 / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bevy::asset::AssetPlugin;

    fn pcm_wav() -> Vec<u8> {
        let mut wav = Vec::new();
        wav.extend_from_slice(b"RIFF");
        wav.extend_from_slice(&36u32.to_le_bytes());
        wav.extend_from_slice(b"WAVE");
        wav.extend_from_slice(b"fmt ");
        wav.extend_from_slice(&16u32.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&1u16.to_le_bytes());
        wav.extend_from_slice(&8000u32.to_le_bytes());
        wav.extend_from_slice(&16000u32.to_le_bytes());
        wav.extend_from_slice(&2u16.to_le_bytes());
        wav.extend_from_slice(&16u16.to_le_bytes());
        wav.extend_from_slice(b"data");
        wav.extend_from_slice(&4u32.to_le_bytes());
        wav.extend_from_slice(&[0, 0, 0, 0]);
        wav
    }

    fn seed_click(world: &mut World) {
        let source = world
            .resource_mut::<Assets<AudioSource>>()
            .add(AudioSource {
                bytes: pcm_wav().into(),
            });
        world
            .resource_mut::<SoundEffects>()
            .handles
            .insert(SoundId::UI_CLICK, source);
    }

    fn audio_app() -> App {
        let mut app = App::new();
        app.add_plugins((MinimalPlugins, AssetPlugin::default()))
            .init_asset::<AudioSource>()
            .init_resource::<SoundEffects>()
            .init_resource::<GamePreferences>();
        app
    }

    fn play_click(app: &mut App, volume_percent: i16) {
        let mut sources = app
            .world_mut()
            .remove_resource::<Assets<AudioSource>>()
            .unwrap();
        let mut effects = app.world_mut().remove_resource::<SoundEffects>().unwrap();
        play_cached_or_retail_sound(
            &mut app.world_mut().commands(),
            None,
            &mut sources,
            &mut effects,
            volume_percent,
            SoundId::UI_CLICK,
        );
        app.world_mut().insert_resource(sources);
        app.world_mut().insert_resource(effects);
        app.world_mut().flush();
    }

    fn spawned_volumes(world: &mut World) -> Vec<f32> {
        world
            .query::<(&PlaybackSettings, &SoundEffect)>()
            .iter(world)
            .map(|(settings, _)| settings.volume.to_linear())
            .collect()
    }

    #[test]
    fn direct_sound_attenuation_truncates_to_hundredths_of_a_decibel() {
        for (percent, expected) in [(1, -90.27), (25, -9.92), (50, -0.99), (100, -0.01)] {
            assert_eq!(effect_volume(percent).to_decibels(), expected);
        }
    }

    #[test]
    fn silent_requests_and_channel_wrap_preserve_the_retail_play_order() {
        let mut app = audio_app();
        seed_click(app.world_mut());
        play_click(&mut app, 0);
        assert_eq!(app.world().resource::<SoundEffects>().next_channel, 0);
        for _ in 0..6 {
            play_click(&mut app, 50);
        }
        let channels = app.world().resource::<SoundEffects>().channels;
        assert_eq!(
            spawned_volumes(app.world_mut()),
            [effect_volume(50).to_linear(); 6]
        );

        app.world_mut()
            .resource_mut::<SoundEffects>()
            .handles
            .clear();
        play_click(&mut app, 100);
        assert_eq!(app.world().resource::<SoundEffects>().channels, channels);

        seed_click(app.world_mut());
        play_click(&mut app, 100);
        assert!(
            app.world()
                .get::<AudioPlayer>(channels[0].unwrap())
                .is_some()
        );
        assert!(
            app.world()
                .get::<AudioPlayer>(channels[1].unwrap())
                .is_none()
        );
        assert_eq!(spawned_volumes(app.world_mut()).len(), 6);

        app.world_mut().despawn(channels[2].unwrap());
        play_click(&mut app, 100);
        assert_eq!(spawned_volumes(app.world_mut()).len(), 6);
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn optional_management_visits_play_their_own_waves() -> anyhow::Result<()> {
        use crate::ui::{GameShellPlugin, insert_game_session_world, test_support};

        let mut app = test_support::retail_app(AppState::TechnologyStore)?;
        insert_game_session_world(app.world_mut(), test_support::beginning_of_game());
        app.add_plugins(GameShellPlugin);
        app.update();
        assert!(app.world().resource::<SoundEffects>().handles.is_empty());
        for (index, (screen, wave)) in [
            (AppState::Trade, 7003),
            (AppState::Diplomacy, 7004),
            (AppState::City, 7005),
            (AppState::Transport, 7006),
        ]
        .into_iter()
        .enumerate()
        {
            app.world_mut()
                .resource_mut::<NextState<AppState>>()
                .set(screen);
            app.update();
            let effects = app.world().resource::<SoundEffects>();
            let channel = effects.channels[index].expect("screen started one effect");
            let playing = app.world().get::<AudioPlayer>(channel).unwrap();
            assert_eq!(playing.0, effects.handles[&SoundId::new(wave)]);
        }
        Ok(())
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn button_click_override_replaces_the_default_wave() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::Diplomacy)?;
        let world = app.world_mut();
        let wave = SoundId::new(5000);
        let button = world.spawn((Button, ButtonClickSound(wave))).id();
        world.trigger(Activate { entity: button });
        world.flush();
        let mut playing = world.query_filtered::<&AudioPlayer, With<SoundEffect>>();
        let player = playing.single(world)?;
        assert_eq!(player.0, world.resource::<SoundEffects>().handles[&wave]);

        world.entity_mut(button).remove::<ButtonClickSound>();
        world.trigger(Activate { entity: button });
        world.flush();
        let default = &world.resource::<SoundEffects>().handles[&SoundId::UI_CLICK];
        assert_eq!(playing.iter(world).count(), 2);
        assert!(playing.iter(world).any(|player| &player.0 == default));
        Ok(())
    }

    #[test]
    fn movie_enter_despawns_existing_one_shots() {
        let mut app = audio_app();
        seed_click(app.world_mut());
        play_click(&mut app, 100);
        assert_eq!(spawned_volumes(app.world_mut()).len(), 1);
        app.add_systems(Update, stop_sfx_for_movie);
        app.update();
        assert!(spawned_volumes(app.world_mut()).is_empty());
    }
}
