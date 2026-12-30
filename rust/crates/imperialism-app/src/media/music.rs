//! Retail CD-cue policy above one Bevy sink.
//!
//! `TSoundPlayer` is game policy: active/pending cues, fade-before-switch, a pool, and a
//! remaining list sampled without replacement. Core turn boundaries consume retail's shared
//! gameplay CRT draw; this director keeps only the presentation-side cue selection state.

use crate::AppState;
use crate::RetailAssetsResource;
use crate::ui::GamePreferences;
use bevy::audio::{
    AudioPlayer, AudioSink, AudioSinkPlayback, AudioSource, PlaybackSettings, Volume,
};
use bevy::prelude::*;
use imperialism_core::NationId;
use imperialism_formats::{MusicTrack, RetailAssets};
use std::collections::HashMap;
use std::fs;

const MUSIC_VOLUME_SCALE: f32 = 255.0;
const TICK16_MS: u128 = 16;
const TURN_FLOW_POOL: &[MusicTrack] = &[MusicTrack::TURN_FLOW_2, MusicTrack::TURN_FLOW_3];

#[derive(Component)]
struct MusicPlayback {
    track: MusicTrack,
}

#[derive(Resource, Default)]
struct MusicTrackHandles(HashMap<MusicTrack, Handle<AudioSource>>);

#[derive(Clone, Copy, Debug)]
struct MusicFade {
    start_tick16: u32,
    next: MusicTrack,
}

#[derive(Resource, Debug)]
pub(crate) struct MusicDirector {
    active: Option<MusicTrack>,
    pool: Vec<MusicTrack>,
    remaining: Vec<MusicTrack>,
    fade: Option<MusicFade>,
    /// Presentation-side cue selection after core has consumed retail's gameplay draw.
    rng: u32,
}

impl Default for MusicDirector {
    fn default() -> Self {
        Self {
            active: None,
            pool: Vec::new(),
            remaining: Vec::new(),
            fade: None,
            rng: 1,
        }
    }
}

impl MusicDirector {
    /// TArmyBattle::SetUpBattle requests one track per watched encounter.
    pub(crate) fn cue_land_battle(&mut self) {
        let track = 6 + (presentation_rand(&mut self.rng) % 3) as u8;
        self.request_preset(MusicTrack::new(track), false, 0);
    }

    /// Tactical results switch immediately, without replacing the current pool.
    pub(crate) fn cue_tactical_result(&mut self, player: NationId, winner: Option<NationId>) {
        let Some(winner) = winner else { return };
        let cue = if winner == player {
            MusicTrack::BATTLE_VICTORY
        } else {
            MusicTrack::BATTLE_DEFEAT
        };
        self.request_preset(cue, false, 0);
    }

    pub(crate) fn output_volume(&self, now_tick16: u32, preference: i16) -> i16 {
        if preference <= 0 {
            return 0;
        }
        match self.fade {
            Some(fade) => fade_remaining(fade.start_tick16, now_tick16, preference),
            None => preference,
        }
    }

    /// `ResetDualAudioCuePools` then `PushCueToDualAudioCuePools` for each cue.
    pub(crate) fn set_pool(&mut self, cues: &[MusicTrack]) {
        self.pool.clear();
        self.remaining.clear();
        self.pool.extend_from_slice(cues);
        self.remaining.extend_from_slice(cues);
    }

    /// `SetActiveAudioCueAndResetQueue`.
    pub(crate) fn set_active_cue(&mut self, cue: MusicTrack, fade: bool, now_tick16: u32) {
        if self.active == Some(cue) {
            return;
        }
        self.set_pool(&[cue]);
        self.queue_cue(cue, fade, now_tick16);
    }

    /// `RequestAudioPresetChangeWithDeferredApply` — does not replace the pool.
    pub(crate) fn request_preset(&mut self, cue: MusicTrack, fade: bool, now_tick16: u32) {
        if self.active == Some(cue) {
            return;
        }
        self.queue_cue(cue, fade, now_tick16);
    }

    /// Load/save and the player-orders map use the same 2+3 pool. Re-entering the map
    /// while that pool is already playing must not reshuffle (city/trade overlays).
    pub(crate) fn start_turn_flow_pool(&mut self, now_tick16: u32) {
        if self.pool.as_slice() == TURN_FLOW_POOL && self.active.is_some() {
            return;
        }
        self.set_pool(TURN_FLOW_POOL);
        self.schedule_random(now_tick16);
    }

    /// `SelectAndScheduleRandomAudioCue`.
    pub(crate) fn schedule_random(&mut self, now_tick16: u32) {
        if self.remaining.is_empty() {
            if self.pool.is_empty() {
                return;
            }
            self.remaining.clone_from(&self.pool);
            self.active = None;
        }
        let pick = presentation_rand(&mut self.rng) as usize % self.remaining.len();
        let chosen = self.remaining.remove(pick);
        if self.active == Some(chosen) {
            return;
        }
        self.queue_cue(chosen, self.active.is_some(), now_tick16);
    }

    /// Retail calls StopMusic(false) for movies and at the end of a land battle.
    pub(crate) fn stop_all(&mut self) {
        self.active = None;
        self.pool.clear();
        self.remaining.clear();
        self.fade = None;
    }

    fn queue_cue(&mut self, cue: MusicTrack, fade: bool, now_tick16: u32) {
        if fade && self.active.is_some() {
            // A second request changes the destination without restarting the fade.
            self.fade = Some(MusicFade {
                start_tick16: self.fade.map_or(now_tick16, |fade| fade.start_tick16),
                next: cue,
            });
        } else {
            self.fade = None;
            self.active = Some(cue);
        }
    }
}

fn fade_remaining(start_tick16: u32, now_tick16: u32, preference: i16) -> i16 {
    let remaining = i32::from(preference) - now_tick16 as i32 + start_tick16 as i32;
    remaining.clamp(0, i32::from(preference)) as i16
}

fn tick16(time: &Time) -> u32 {
    u32::try_from(time.elapsed().as_millis() / TICK16_MS).unwrap_or(u32::MAX)
}

fn linear_volume(scalar: i16) -> f32 {
    (f32::from(scalar.max(0)) / MUSIC_VOLUME_SCALE).clamp(0.0, 1.0)
}

/// Presentation-side selection; gameplay-stream consumption happens at core turn boundaries.
fn presentation_rand(state: &mut u32) -> u32 {
    *state = state.wrapping_mul(1664525).wrapping_add(1013904223);
    *state >> 16
}

fn start_diplomacy_music(mut music: ResMut<MusicDirector>, time: Option<Res<Time>>) {
    let now = time.as_ref().map_or(0, |time| tick16(time));
    music.set_active_cue(MusicTrack::DIPLOMACY, true, now);
}

fn start_offer_sheet_music(mut music: ResMut<MusicDirector>, time: Option<Res<Time>>) {
    let now = time.as_ref().map_or(0, |time| tick16(time));
    music.request_preset(MusicTrack::DIPLOMACY, true, now);
}

fn start_turn_flow_music(mut music: ResMut<MusicDirector>, time: Option<Res<Time>>) {
    let now = time.as_ref().map_or(0, |time| tick16(time));
    music.start_turn_flow_pool(now);
}

pub(crate) fn register(app: &mut App) {
    for (state, pool) in [
        (AppState::LoadGame, TURN_FLOW_POOL),
        (AppState::SaveGame, TURN_FLOW_POOL),
        (AppState::MainMenu, &[MusicTrack::MAIN_MENU]),
        (AppState::BattleReport, &[MusicTrack::BATTLE_REPORT]),
        (AppState::GameScore, &[MusicTrack::HIGH_SCORE]),
        (AppState::HighScore, &[MusicTrack::HIGH_SCORE]),
        (AppState::Credits, &[MusicTrack::CREDITS]),
    ] {
        app.add_systems(
            OnEnter(state),
            move |mut music: ResMut<MusicDirector>, time: Option<Res<Time>>| {
                music.set_pool(pool);
                music.schedule_random(time.as_deref().map_or(0, tick16));
            },
        );
    }
    app.init_resource::<MusicDirector>()
        .init_resource::<MusicTrackHandles>()
        .add_systems(OnEnter(AppState::Diplomacy), start_diplomacy_music)
        .add_systems(OnEnter(AppState::DealBook), start_diplomacy_music)
        .add_systems(OnEnter(AppState::OfferSheet), start_offer_sheet_music)
        .add_systems(OnEnter(AppState::StrategicMap), start_turn_flow_music)
        .add_systems(Update, sync_music.run_if(playback_needs_update));
}

// PlaybackSettings::REMOVE leaves the cue marker when Bevy finishes a track.
// An AudioPlayer without a sink is still waiting for its source or audio device.
type PlaybackChanged = (
    With<MusicPlayback>,
    Or<(Without<AudioPlayer>, Added<AudioSink>)>,
);

fn playback_needs_update(
    music: Res<MusicDirector>,
    prefs: Res<GamePreferences>,
    playback: Query<(), PlaybackChanged>,
) -> bool {
    music.is_changed()
        || prefs.is_changed()
        || (music.fade.is_some() && prefs.music_volume() > 0)
        || !playback.is_empty()
}

fn sync_music(
    mut commands: Commands,
    mut music: ResMut<MusicDirector>,
    time: Option<Res<Time>>,
    prefs: Res<GamePreferences>,
    retail: Option<Res<RetailAssetsResource>>,
    sources: Option<ResMut<Assets<AudioSource>>>,
    mut handles: ResMut<MusicTrackHandles>,
    mut playback: Query<(
        Entity,
        &MusicPlayback,
        Has<AudioPlayer>,
        Option<&mut AudioSink>,
    )>,
) {
    let now = time.as_ref().map_or(0, |time| tick16(time));
    let preference = prefs.music_volume();
    let playing = playback.single_mut().ok();
    if preference > 0 {
        if let Some(fade) = music.fade
            && music.output_volume(now, preference) == 0
        {
            music.active = Some(fade.next);
            music.fade = None;
        }
        // A completed old cue cannot cancel a new one requested this frame.
        if music.fade.is_none()
            && playing.as_ref().is_some_and(|(_, current, queued, _)| {
                !queued && music.active == Some(current.track)
            })
        {
            music.active = None;
        }
        if music.active.is_none() && !music.pool.is_empty() {
            music.schedule_random(now);
        }
    }
    let desired = if preference <= 0 { None } else { music.active };
    let volume = Volume::Linear(linear_volume(music.output_volume(now, preference)));
    if let Some((entity, current, queued, sink)) = playing {
        if desired == Some(current.track) && (queued || music.fade.is_some()) {
            if let Some(mut sink) = sink
                && sink.volume() != volume
            {
                sink.set_volume(volume);
            }
            return;
        }
        commands.entity(entity).despawn();
    }
    if let (Some(track), Some(retail), Some(mut sources)) = (desired, retail, sources)
        && let Some(source) = music_source(retail.assets(), &mut sources, &mut handles, track)
    {
        commands.spawn((
            MusicPlayback { track },
            AudioPlayer::new(source),
            PlaybackSettings::REMOVE.with_volume(volume),
        ));
    }
}

fn music_source(
    retail: &RetailAssets,
    sources: &mut Assets<AudioSource>,
    handles: &mut MusicTrackHandles,
    track: MusicTrack,
) -> Option<Handle<AudioSource>> {
    if let Some(handle) = handles.0.get(&track) {
        return Some(handle.clone());
    }
    let path = retail.music_track_path(track).ok()?;
    let bytes = fs::read(path).ok()?;
    let handle = sources.add(AudioSource {
        bytes: bytes.into(),
    });
    handles.0.insert(track, handle.clone());
    Some(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn director_with_rng(seed: u32) -> MusicDirector {
        MusicDirector {
            rng: seed,
            ..Default::default()
        }
    }

    #[test]
    fn watched_land_battles_request_immediate_tracks_without_replacing_the_pool() {
        let mut music = MusicDirector::default();
        music.start_turn_flow_pool(0);
        let mut heard = [false; 3];
        for _ in 0..24 {
            music.cue_land_battle();
            let track = music.active.unwrap().get();
            assert!((6..=8).contains(&track));
            heard[usize::from(track - 6)] = true;
            assert!(music.fade.is_none());
            assert_eq!(music.pool, TURN_FLOW_POOL);
        }
        assert_eq!(heard, [true; 3]);
    }

    #[test]
    fn only_a_decisive_tactical_result_changes_the_cue() {
        let player = NationId::new(0);
        let mut music = MusicDirector::default();
        music.cue_tactical_result(player, Some(player));
        assert_eq!(music.active, Some(MusicTrack::BATTLE_VICTORY));
        music.cue_tactical_result(player, None);
        assert_eq!(music.active, Some(MusicTrack::BATTLE_VICTORY));
        music.cue_tactical_result(player, Some(NationId::new(1)));
        assert_eq!(music.active, Some(MusicTrack::BATTLE_DEFEAT));
    }

    #[test]
    fn set_active_cue_fades_before_switching() {
        let mut music = MusicDirector::default();
        music.set_active_cue(MusicTrack::MAIN_MENU, false, 0);
        music.set_active_cue(MusicTrack::DIPLOMACY, true, 10);
        assert_eq!(music.active, Some(MusicTrack::MAIN_MENU));
        assert_eq!(music.fade.unwrap().next, MusicTrack::DIPLOMACY);
        assert!(music.fade.is_some());
        assert_eq!(music.output_volume(10, 255), 255);
        assert_eq!(music.output_volume(10 + 128, 255), 127);

        let mut time = Time::<()>::default();
        time.advance_by(std::time::Duration::from_millis((10 + 255) * 16));
        let mut app = App::new();
        app.insert_resource(time)
            .init_resource::<GamePreferences>()
            .init_resource::<MusicTrackHandles>()
            .insert_resource(music)
            .add_systems(Update, sync_music.run_if(playback_needs_update));
        app.update();
        let music = app.world().resource::<MusicDirector>();
        assert!(music.fade.is_none());
        assert_eq!(music.active, Some(MusicTrack::DIPLOMACY));
    }

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn playback_waits_for_the_device_and_restarts_a_completed_single_track() -> anyhow::Result<()> {
        let mut app = crate::ui::test_support::retail_app(AppState::MainMenu)?;
        app.update();
        let mut playback = app
            .world_mut()
            .query_filtered::<Entity, With<MusicPlayback>>();
        let first = playback.single(app.world())?;
        let source = app.world().get::<AudioPlayer>(first).unwrap().0.clone();
        let tick = app.world().resource_ref::<MusicDirector>().last_changed();
        app.update();
        assert_eq!(playback.single(app.world())?, first);
        assert_eq!(
            app.world().resource_ref::<MusicDirector>().last_changed(),
            tick
        );

        // Model the component removal performed by Bevy audio at end of track.
        app.world_mut()
            .entity_mut(first)
            .remove::<(AudioPlayer, PlaybackSettings)>();
        app.update();
        let next = playback.single(app.world())?;
        assert_ne!(first, next);
        assert_eq!(app.world().get::<AudioPlayer>(next).unwrap().0, source);
        assert!(app.world().get_entity(first).is_err());
        Ok(())
    }

    #[test]
    fn random_pool_samples_without_replacement_then_replenishes() {
        let mut music = director_with_rng(1);
        music.set_pool(&[MusicTrack::TURN_FLOW_2, MusicTrack::TURN_FLOW_3]);
        music.schedule_random(0);
        let first = music.active.unwrap();
        assert!(music.remaining.len() == 1);
        assert_ne!(music.remaining[0], first);

        music.active = None;
        music.schedule_random(0);
        let second = music.active.unwrap();
        assert_ne!(first, second);
        assert!(music.remaining.is_empty());

        music.active = None;
        music.schedule_random(0);
        assert!(music.active.is_some());
        assert_eq!(music.remaining.len(), 1);
        assert_eq!(
            music.pool,
            [MusicTrack::TURN_FLOW_2, MusicTrack::TURN_FLOW_3]
        );
    }

    #[test]
    fn movie_stop_clears_active_and_queued_music() {
        let mut music = MusicDirector::default();
        music.set_pool(&[MusicTrack::MAIN_MENU, MusicTrack::TURN_FLOW_2]);
        music.schedule_random(0);
        music.request_preset(MusicTrack::DIPLOMACY, true, 1);
        music.stop_all();
        assert!(music.active.is_none());
        assert!(music.pool.is_empty());
        assert!(music.remaining.is_empty());
        assert!(music.fade.is_none());
    }
}
