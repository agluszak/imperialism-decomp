use anyhow::{Context, Result, bail};
use serde::de::DeserializeOwned;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn repository_root() -> Result<&'static Path> {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .ancestors()
        .nth(3)
        .context("could not locate the repository root")
}

/// One native runtime invocation and the unique output directory it wrote.
pub struct RuntimeRun {
    captures: serde_json::Value,
    capture_dir: PathBuf,
    game_dir: PathBuf,
    _output_dir: tempfile::TempDir,
}

impl RuntimeRun {
    pub fn capture<T: DeserializeOwned>(&self, name: &str) -> Result<T> {
        let value = self
            .captures
            .get(name)
            .with_context(|| format!("runtime captures.json is missing {name}"))?;
        T::deserialize(value).with_context(|| format!("decoding runtime {name} capture"))
    }

    pub(crate) fn read_save(&self, name: &str, filename: &str) -> Result<Vec<u8>> {
        let published = self.capture_dir.join(filename);
        let path = if published.is_file() {
            published
        } else {
            self.game_dir
                .join("Save")
                .join(format!("rt_native_{name}.imp"))
        };
        fs::read(&path).with_context(|| format!("reading save-backed capture {}", path.display()))
    }

    pub fn game_dir(&self) -> &Path {
        &self.game_dir
    }
}

/// Run one catalogued native runtime scenario into a unique output directory.
pub fn run_runtime(scenario: &str) -> Result<RuntimeRun> {
    let dir = launch("runtime-run", scenario)?;
    let result = read_result(&dir.path().join(format!("{scenario}.json")))?;
    let game_dir = result
        .pointer("/host/game_dir")
        .and_then(|value| value.as_str())
        .map(PathBuf::from)
        .context("native runtime result is missing host.game_dir")?;
    load_run(dir, game_dir, &result)
}

pub(crate) fn run_transition(case: &str) -> Result<RuntimeRun> {
    let dir = launch("native-oracle", case)?;
    let result = read_result(&dir.path().join("result.json"))?;
    let game_dir = dir.path().join("game");
    load_run(dir, game_dir, &result)
}

fn launch(recipe: &str, case: &str) -> Result<tempfile::TempDir> {
    let dir = tempfile::Builder::new()
        .prefix("imperialism-runtime-")
        .tempdir()
        .context("creating a unique native result directory")?;
    // Capture diagnostics even on cold Wine startup failures. The canonical
    // results are in files, so the console JSON need not be buffered as well.
    let output = Command::new("just")
        .current_dir(repository_root()?.join("decomp"))
        .args([recipe, case, "--seed", "1"])
        .env("IMPERIALISM_RUNTIME_RESULT_DIR", dir.path())
        .stdout(Stdio::null())
        .output()
        .with_context(|| format!("launching {recipe} {case}"))?;
    if !output.status.success() {
        let detail = String::from_utf8_lossy(&output.stderr);
        bail!(
            "{recipe} {case} failed ({}):\n{}",
            output.status,
            detail.trim()
        );
    }
    Ok(dir)
}

fn read_result(path: &Path) -> Result<serde_json::Value> {
    let result: serde_json::Value = serde_json::from_slice(
        &fs::read(path).with_context(|| format!("reading native result {}", path.display()))?,
    )
    .with_context(|| format!("parsing native result {}", path.display()))?;
    let status = result.get("status").and_then(|value| value.as_str());
    if status != Some("passed") {
        bail!(
            "native result {} status {}",
            path.display(),
            status.unwrap_or("missing")
        );
    }
    Ok(result)
}

fn load_run(
    output_dir: tempfile::TempDir,
    game_dir: PathBuf,
    result_json: &serde_json::Value,
) -> Result<RuntimeRun> {
    let captures_name = result_json
        .get("captures_path")
        .and_then(|value| value.as_str())
        .unwrap_or("captures.json");
    let captures_path = output_dir.path().join(captures_name);
    let captures: serde_json::Value = serde_json::from_slice(
        &fs::read(&captures_path)
            .with_context(|| format!("reading native captures {}", captures_path.display()))?,
    )
    .with_context(|| format!("parsing native captures {}", captures_path.display()))?;
    let capture_dir = captures_path
        .parent()
        .context("native captures path has no parent directory")?
        .to_owned();

    Ok(RuntimeRun {
        captures,
        capture_dir,
        game_dir,
        _output_dir: output_dir,
    })
}
