//! Own the lifetime and file layout of one isolated oracle invocation.

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::value::RawValue;
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

const SEED: u32 = 1;
const TRANSITION: &str = "native_transition_oracle";

#[derive(Deserialize)]
struct RunResult {
    name: String,
    seed: u32,
    status: String,
    captures_path: PathBuf,
    host: Option<Host>,
}

#[derive(Deserialize)]
struct Host {
    game_dir: PathBuf,
}

pub struct RuntimeRun {
    // The same sidecar also contains large observations for the retail checkpoint
    // suite. Decode just the requested captures, skipping unused nested fields.
    captures: HashMap<String, Box<RawValue>>,
    game_dir: PathBuf,
    output_dir: TempDir,
}

impl RuntimeRun {
    pub(crate) fn read(dir: TempDir, scenario: &str) -> Result<Self> {
        let root = dir.path().canonicalize()?;
        let path = if scenario == TRANSITION {
            root.join("result.json")
        } else {
            root.join(format!("{scenario}.json"))
        };
        let result: RunResult = read_json(&path)?;
        ensure!(
            result.name == scenario,
            "requested {scenario}, got {}",
            result.name
        );
        ensure!(
            result.seed == SEED,
            "{scenario} returned seed {}, requested {SEED}",
            result.seed
        );
        ensure!(
            result.status == "passed",
            "{scenario} status {}",
            result.status
        );

        // Native transitions publish directly into the requested directory.
        // runtime-run publishes a summary pointing at the primary attempt.
        let game_dir = if scenario == TRANSITION {
            root.join("game")
        } else {
            let game = result
                .host
                .context("missing runtime host.game_dir")?
                .game_dir;
            let game = game
                .canonicalize()
                .with_context(|| format!("locating {}", game.display()))?;
            ensure!(game.starts_with(&root), "game directory outside this run");
            game
        };
        let captures_path = root.join(result.captures_path);
        let captures_path = captures_path
            .canonicalize()
            .with_context(|| format!("locating {}", captures_path.display()))?;
        ensure!(
            captures_path.parent() == game_dir.parent(),
            "captures and game directory belong to different runs"
        );
        Ok(Self {
            captures: read_json(&captures_path)?,
            game_dir,
            output_dir: dir,
        })
    }

    pub fn capture<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        let value = self
            .captures
            .get(name)
            .with_context(|| format!("runtime captures.json is missing {name}"))?;
        serde_json::from_str(value.get())
            .with_context(|| format!("decoding runtime {name} capture"))
    }

    pub(crate) fn read_save(&self, name: &str, filename: &str) -> Result<Vec<u8>> {
        ensure!(
            filename == format!("{name}.imp"),
            "unexpected {name} save {filename:?}"
        );
        let path = match name {
            "before" | "after" => self.output_dir.path().join(filename),
            "game_state" => self.game_dir.join("Save/rt_native_game_state.imp"),
            _ => anyhow::bail!("unknown save capture {name:?}"),
        };
        fs::read(&path).with_context(|| format!("reading save-backed capture {}", path.display()))
    }

    pub fn game_dir(&self) -> &Path {
        &self.game_dir
    }
}

fn read_json<T: DeserializeOwned>(path: &Path) -> Result<T> {
    let bytes = fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    serde_json::from_slice(&bytes).with_context(|| format!("parsing {}", path.display()))
}

pub fn run_runtime(scenario: &str) -> Result<RuntimeRun> {
    RuntimeRun::read(launch("runtime-run", scenario)?, scenario)
        .with_context(|| format!("reading runtime scenario {scenario}"))
}

pub(crate) fn run_transition(case: &str) -> Result<RuntimeRun> {
    RuntimeRun::read(launch("native-oracle", case)?, TRANSITION)
        .with_context(|| format!("reading native run for {case}"))
}

fn launch(recipe: &str, case: &str) -> Result<TempDir> {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .context("could not locate the repository root")?;
    let dir = tempfile::Builder::new()
        .prefix("imperialism-runtime-")
        .tempdir()?;
    // The canonical results are in files. Keep Wine diagnostics on stderr.
    let output = Command::new("just")
        .current_dir(root.join("decomp"))
        .args([recipe, case, "--seed", &SEED.to_string()])
        .env("IMPERIALISM_RUNTIME_RESULT_DIR", dir.path())
        .env("IMPERIALISM_RUNTIME_PARALLEL", "1")
        .stdout(Stdio::null())
        .output()
        .with_context(|| format!("launching {recipe} {case}"))?;
    ensure!(
        output.status.success(),
        "{recipe} {case} failed ({}):\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(dir)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn rejects_inconsistent_native_result_metadata() -> Result<()> {
        for (field, invalid) in [
            ("name", json!("different_scenario")),
            ("seed", json!(2)),
            ("status", json!("skipped")),
            ("captures_path", json!(null)),
        ] {
            let dir = tempfile::tempdir()?;
            let mut result = json!({
                "name": TRANSITION, "seed": SEED, "status": "passed",
                "captures_path": "captures.json"
            });
            result[field] = invalid;
            fs::write(dir.path().join("result.json"), result.to_string())?;
            fs::write(dir.path().join("captures.json"), "{}")?;
            assert!(
                RuntimeRun::read(dir, TRANSITION).is_err(),
                "accepted invalid {field}"
            );
        }
        Ok(())
    }

    #[test]
    fn runtime_uses_the_primary_attempt_for_captures_and_saves() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        let primary = root.join("load-123");
        let game = primary.join("game");
        fs::create_dir_all(game.join("Save"))?;
        fs::write(game.join("Save/rt_native_game_state.imp"), b"primary")?;
        fs::write(primary.join("captures.json"), r#"{"result":null}"#)?;
        fs::write(
            root.join("load.json"),
            json!({
                "name": "load", "seed": SEED, "status": "passed",
                "captures_path": primary.join("captures.json"), "host": {"game_dir": game}
            })
            .to_string(),
        )?;

        let run = RuntimeRun::read(dir, "load")?;
        run.capture::<()>("result")?;
        assert!(run.capture::<Option<u8>>("missing").is_err());
        assert_eq!(run.read_save("game_state", "game_state.imp")?, b"primary");
        assert!(run.read_save("game_state", "../other.imp").is_err());
        Ok(())
    }

    #[test]
    fn cannot_mix_captures_and_saves_from_separate_attempts() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let root = dir.path();
        fs::create_dir_all(root.join("primary/game"))?;
        fs::write(root.join("captures.json"), "{}")?;
        fs::write(
            root.join("load.json"),
            json!({
                "name": "load", "seed": SEED, "status": "passed",
                "captures_path": "captures.json", "host": {"game_dir": root.join("primary/game")}
            })
            .to_string(),
        )?;
        let Err(error) = RuntimeRun::read(dir, "load") else {
            panic!("accepted unrelated captures")
        };
        assert!(error.to_string().contains("different runs"));
        Ok(())
    }
}
