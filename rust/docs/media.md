# Retail media

Playback is a modern presentation layer in `imperialism-app`. The 1997 MCI / DirectSound /
Video for Windows devices are not reconstructed. File discovery and WAVE extraction live on
`RetailAssets`.

## Movies

`TAssetMgr::PlayMovieClipAndDispatchTurnStateFollowup` builds `Movies/<name>.avi` and continues
immediately when the file cannot be opened. `kTurnEventOpeningCinematic` is the shared cinematic
dispatcher; `TViewMgr::HandleTurnEventDialogFactorySlotF4` picks the stem from `TSimMgr::mode`:

| Mode | Clip | When |
| --- | --- | --- |
| 1 | `open` | Startup opening |
| `0x0e` | `vote` | Decade / quarter-gate |
| `0x16` | `win` | Council victory |
| `0x17` | `lose` | Council defeat |
| `0x19` | `win` or `lose` | Elimination, from nation eligibility |

Natural EOS and skip share `HandleTurnStateExitAndPostFollowupEventCode(0)`. Mouse down on
`TMovieView` and Escape / Space / Enter through `TGameWindow::DoKeyEvent` all call
`StopMovieIfActive` (MCI_STOP). Missing movies never enter that wait; they post followup
immediately.

A movie also stops CD/music, tears down DirectSound so AVI audio can open the wave device, and
paints the host frame black (`PALETTEINDEX(0)`). Destruction restores the tiled BITMAP `0x119`
surround and DirectSound. Rust stops `MusicDirector`, despawns in-flight WAVE one-shots, and
skips new SFX while `AppState::OpeningCinematic` is active.

On case-sensitive filesystems, the reader checks the GOG path (`MOVIES/OPEN.AVI`, for
example) before trying the spelling used by the executable. With `IMPERIALISM_RETAIL_DIR`
set, the ignored `decodes_untouched_gog_cinematics` test opens all four clips and converts
the first decoded RGBA frame of each to a Bevy image.

After the vote clip, the council reveals flags in ballot order. The simulation computes
the reveal tiers while drawing the original random numbers. Reopening the tally after
the victory or defeat clip displays all flags immediately. Winning a regular election
offers the player a choice to keep playing. The final election has a binding result.

## Music

Retail music is CD-DA through `TCdAudioDevice` using TMSF range `[cue, cue+1)`. GOG replaces the
CD with ripped files. The synthetic-install negative test already names `MUSIC/Track06.ogg`,
which matches ogg-winmm's `TrackNN` spelling for cue 6 (main menu).

Known cue ids from `TSoundPlayer` call sites:

| Cue | Use |
| --- | --- |
| 2, 3 | Load/save, credits, turn-flow pool |
| 4 | Diplomacy / deal book (`SetActiveAudioCueAndResetQueue(4, true)`) |
| 5 | Battle report |
| 6 | Main menu |
| 6, 7, 8 | One immediate request per watched land encounter (`TArmyBattle::SetUpBattle`) |
| 9 / 10 | Tactical victory / defeat |
| 11 | High score / game score |
| 12 | Credits |

`TSoundPlayer` is game policy, not an OS wrapper: active and pending cues, fade-before-switch
(`GetTickCountDiv16` + 6-tick timer), a cue pool, and a remaining pool sampled without
replacement. Volume is preference slot 3 (0..=255). Rust keeps that policy in `MusicDirector`
and drives one Bevy `AudioSink`. Presentation RNG is independent of the gameplay CRT stream;
native semantic captures do not pump `SelectAndScheduleRandomAudioCue`. Screen wiring today:
main menu cue 6, diplomacy/deal book `set_cue(4, fade)`, offer sheet `request_preset(4, fade)`,
load/save pool 2+3, player-orders map pool 2+3 (does not reshuffle if that pool is already
playing), battle report cue 5, game/high score cue 11, tactical result 9/10, credits cue 12.
The watched battle pick at `0x005a48b7` uses the presentation RNG in Rust. This preserves
the cue range without claiming an identical sequence to the Windows process. Leaving the
land result stops playback before the next encounter or report. Missing GOG `MUSIC/TrackNN`
files are skipped.

## Sound effects

WAVE resources live in `Data/wave.gob` (language IRG string `0x80` / `ImperialismApp::field_DC`),
not in `Imperialism.exe`. Load is `<id>.wav` on disk first, then `FindResourceA(..., "WAVE")`.
Like `TSoundPlayer::PlayLocalizedSound` (`0x005e50c0`), Rust rotates six channels. A successful
load replaces that channel's Bevy `AudioPlayer`. Missing waves advance the cursor without
replacing anything. Preference slot 2 at zero skips the request before channel selection.
`SetMasterVolumeFromPercent` (`0x005e5020`) applies the slider to all six channels. The x87
`fldl2e` and `f2xm1` sequence computes `exp((100 - percent) * 0.092)`, truncated to whole
hundredths of a decibel of attenuation before converting to Bevy volume.

Shared UI click is WAVE 7000 / `0x1b58`, fired from generated `Button` `Activate` and from the
sound slider's track-end (`TTwoPicSlider` mode 2). Trade bid and offer tabs substitute WAVE
17001. Optional visits to trade, diplomacy, city and transport play WAVEs 7003–7006 respectively.
Accepted army moves play `0x3aa7`. Tactical fire indexes the 30 unit entries at `0x00669dc0`.

## Chrome

`CMainFrame::OnEraseBkgnd` tiles `Imperialism.exe` BITMAP `0x119` in 128×128 chunks when the
background color is the tiled sentinel. Confirmed on the GOG exe: 128×128, 8 bpp, 17448-byte
DIB. Movie construction replaces that with black.
