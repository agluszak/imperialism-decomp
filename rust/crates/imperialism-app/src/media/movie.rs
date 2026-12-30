//! GStreamer playbin adapter for retail AVI cinematics.

use bevy::asset::AssetMut;
use bevy::image::ImageSampler;
use bevy::prelude::*;
use bevy::render::render_resource::Extent3d;
use gstreamer as gst;
use gstreamer::prelude::*;
use gstreamer_app as gst_app;
use gstreamer_video as gst_video;
use gstreamer_video::VideoFrameExt;
use std::path::Path;
use std::sync::Once;
use std::time::Duration;

static GST_INIT: Once = Once::new();

pub(crate) fn ensure_initialized() {
    GST_INIT.call_once(|| {
        gst::init().expect("GStreamer initialization");
    });
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum MovieError {
    #[error("movie file is missing or unreadable: {}", path.display())]
    Missing { path: std::path::PathBuf },
    #[error("GStreamer failed to open {}: {detail}", path.display())]
    Unplayable {
        path: std::path::PathBuf,
        detail: String,
    },
}

/// The movie node owns the player. Despawning it stops both audio and video.
#[derive(Component)]
pub(crate) struct MovieBackend {
    playbin: gst::Element,
    video_sink: gst_app::AppSink,
    path: std::path::PathBuf,
}

impl MovieBackend {
    pub(crate) fn open(path: impl AsRef<Path>) -> Result<Self, MovieError> {
        let path = path.as_ref();
        ensure_initialized();
        if !path.is_file() {
            return Err(MovieError::Missing {
                path: path.to_owned(),
            });
        }
        let uri =
            gst::glib::filename_to_uri(path, None).map_err(|error| MovieError::Unplayable {
                path: path.to_owned(),
                detail: error.to_string(),
            })?;

        let video_sink = gst_app::AppSink::builder()
            .caps(
                &gst::Caps::builder("video/x-raw")
                    .field("format", "RGBA")
                    .build(),
            )
            .max_buffers(4)
            .drop(true)
            .sync(true)
            .wait_on_eos(false)
            .build();
        let playbin = gst::ElementFactory::make("playbin")
            .property("uri", uri.as_str())
            .property("video-sink", &video_sink)
            .build()
            .map_err(|error| MovieError::Unplayable {
                path: path.to_owned(),
                detail: error.to_string(),
            })?;

        Ok(Self {
            playbin,
            video_sink,
            path: path.to_owned(),
        })
    }

    pub(crate) fn play(&self) -> Result<(), MovieError> {
        self.playbin
            .set_state(gst::State::Playing)
            .map_err(|error| MovieError::Unplayable {
                path: self.path.clone(),
                detail: error.to_string(),
            })?;
        Ok(())
    }

    /// Poll before borrowing the image mutably. A tick without a decoded
    /// frame must not mark the texture modified for Bevy's renderer.
    pub(crate) fn update_image(
        &self,
        image: AssetMut<'_, Image>,
        timeout: Duration,
    ) -> Result<bool, MovieError> {
        self.fail_if_error()?;
        let Some(sample) = self.video_sink.try_pull_sample(clock_time(timeout)) else {
            return Ok(false);
        };
        write_sample(sample, &self.path, image.into_inner())?;
        Ok(true)
    }

    pub(crate) fn reached_eos(&self) -> bool {
        self.video_sink.is_eos()
            || self.playbin.bus().is_some_and(|bus| {
                bus.timed_pop_filtered(gst::ClockTime::ZERO, &[gst::MessageType::Eos])
                    .is_some()
            })
    }

    fn fail_if_error(&self) -> Result<(), MovieError> {
        if let Some(bus) = self.playbin.bus()
            && let Some(message) =
                bus.timed_pop_filtered(gst::ClockTime::ZERO, &[gst::MessageType::Error])
            && let gst::MessageView::Error(error) = message.view()
        {
            return Err(MovieError::Unplayable {
                path: self.path.clone(),
                detail: error.error().to_string(),
            });
        }
        Ok(())
    }
}

impl Drop for MovieBackend {
    fn drop(&mut self) {
        let _ = self.playbin.set_state(gst::State::Null);
    }
}

fn clock_time(timeout: Duration) -> gst::ClockTime {
    gst::ClockTime::from_nseconds(timeout.as_nanos() as u64)
}

fn write_sample(sample: gst::Sample, path: &Path, image: &mut Image) -> Result<(), MovieError> {
    let caps = sample.caps().ok_or_else(|| MovieError::Unplayable {
        path: path.to_owned(),
        detail: "video sample has no caps".to_owned(),
    })?;
    let info = gst_video::VideoInfo::from_caps(caps).map_err(|error| MovieError::Unplayable {
        path: path.to_owned(),
        detail: error.to_string(),
    })?;
    let buffer = sample
        .buffer_owned()
        .ok_or_else(|| MovieError::Unplayable {
            path: path.to_owned(),
            detail: "video sample has no buffer".to_owned(),
        })?;
    let frame = gst_video::VideoFrame::from_buffer_readable(buffer, &info).map_err(|_| {
        MovieError::Unplayable {
            path: path.to_owned(),
            detail: "video buffer is not readable".to_owned(),
        }
    })?;
    let plane = frame.plane_data(0).map_err(|_| MovieError::Unplayable {
        path: path.to_owned(),
        detail: "RGBA plane is missing".to_owned(),
    })?;
    copy_rgba(
        image,
        frame.width(),
        frame.height(),
        frame.plane_stride()[0] as usize,
        plane,
    );
    Ok(())
}

fn copy_rgba(image: &mut Image, width: u32, height: u32, stride: usize, plane: &[u8]) {
    if (image.width(), image.height()) != (width, height) {
        image.resize(Extent3d {
            width,
            height,
            depth_or_array_layers: 1,
        });
        image.sampler = ImageSampler::nearest();
    }
    // GStreamer rows can include padding. Bevy expects tightly packed RGBA.
    let pixels = image.data.as_mut().expect("CPU-backed movie image");
    let row_bytes = width as usize * 4;
    if stride == row_bytes {
        pixels.copy_from_slice(&plane[..row_bytes * height as usize]);
    } else {
        for (row, source) in pixels.chunks_exact_mut(row_bytes).zip(plane.chunks(stride)) {
            row.copy_from_slice(&source[..row_bytes]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR and GStreamer Cinepak"]
    fn decodes_untouched_gog_cinematics() -> anyhow::Result<()> {
        use imperialism_formats::{MovieId, RetailAssets};

        let root = std::env::var("IMPERIALISM_RETAIL_DIR")?;
        let assets = RetailAssets::open(root)?;
        for movie in [MovieId::Open, MovieId::Vote, MovieId::Win, MovieId::Lose] {
            let backend = MovieBackend::open(assets.movie_path(movie))?;
            // Decode the original audio stream without opening a host sound device.
            let audio_sink = gst_app::AppSink::builder()
                .caps(&gst::Caps::builder("audio/x-raw").build())
                .max_buffers(1)
                .drop(true)
                .wait_on_eos(false)
                .build();
            backend.playbin.set_property("audio-sink", &audio_sink);
            backend.play()?;
            let timeout = Duration::from_secs(5);
            let mut images = Assets::<Image>::default();
            let handle = images.add(Image::default());
            assert!(
                backend.update_image(images.get_mut(&handle).unwrap(), timeout)?,
                "no first frame for {movie}"
            );
            let audio = audio_sink
                .try_pull_sample(clock_time(timeout))
                .unwrap_or_else(|| panic!("no audio for {movie}"));
            assert!(audio.buffer().is_some_and(|buffer| buffer.size() > 0));
            let image = images.get(&handle).unwrap();
            assert_eq!((image.width(), image.height()), (452, 340));
            assert_eq!(image.data.as_ref().unwrap().len(), 452 * 340 * 4);
        }
        Ok(())
    }

    #[test]
    fn padded_and_packed_frames_share_the_same_pixel_buffer() {
        let mut image = Image::default();
        copy_rgba(&mut image, 1, 2, 8, &[1, 2, 3, 4, 0, 0, 0, 0, 5, 6, 7, 8]);
        let pixels = image.data.as_ref().unwrap();
        assert_eq!(pixels, &[1, 2, 3, 4, 5, 6, 7, 8]);
        let storage = pixels.as_ptr();
        copy_rgba(&mut image, 1, 2, 4, &[8, 7, 6, 5, 4, 3, 2, 1]);
        let pixels = image.data.as_ref().unwrap();
        assert_eq!(pixels.as_ptr(), storage);
        assert_eq!(pixels, &[8, 7, 6, 5, 4, 3, 2, 1]);
    }

    #[test]
    fn missing_movie_is_unplayable_without_stranding() {
        let dir = TempDir::new().unwrap();
        match MovieBackend::open(dir.path().join("missing.avi")) {
            Err(error) => assert!(matches!(error, MovieError::Missing { .. })),
            Ok(_) => panic!("missing AVI must not open"),
        }
    }
}
