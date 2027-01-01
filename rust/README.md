# Imperialism Rust port

This directory is an independent Cargo workspace and a first-class sibling of the C++
reconstruction in `../decomp/`. Run Rust commands from this directory.

- `imperialism-model` owns game state as [ECS components and resources](docs/ecs-migration.md),
  with the calculations that need only those values.
- `imperialism-simulation` owns the rules: systems, the turn schedule, player commands and the AI.
  `SimulationPlugin` runs with or without the app. It exposes non-state effects only when a
  current consumer requires them; there is no universal command bus.
- `imperialism-formats` parses retail files and accesses retail assets directly, including movie
  paths, GOG music-track files, WAVE resources, and the host-frame chrome bitmap.
- `imperialism-app` is the only crate that depends on the Bevy engine. It owns presentation,
  lifecycle, and media playback. WAVE effects use Bevy audio; GStreamer stays behind
  `media::MovieBackend`. There is no MCI/DirectSound/VfW reconstruction. See
  [docs/media.md](docs/media.md).
- `imperialism-testkit` reads named semantic captures and runs process-isolated differential
  checks.

Evidence classifications are retained: `retail_fixture_oracle` means Rust agrees with the current C++
reconstruction from a retail-derived fixture; it is not direct original-executable equivalence.
`retail_differential` is the classification for behavior checked against the original executable.

Simulation APIs distinguish malformed external input (`Result`), legal gameplay rejection (a typed outcome
or narrow domain error), and broken internal invariants (structure, assertion, or `expect`).

## Verification

The [toolchain file](../rust-toolchain.toml) selects the compiler, Clippy and rustfmt for local
builds, CI and UI generation. On Ubuntu, install `pkg-config`, `libasound2-dev`,
`libgstreamer1.0-dev` and `libgstreamer-plugins-base1.0-dev` to build and test the workspace.

```sh
cargo fmt --all -- --check
cargo clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo check --locked -p imperialism-app
RUSTDOCFLAGS="-D warnings" cargo doc --locked --workspace --all-features --no-deps
cargo test --locked --workspace
```

Checking the app separately catches accidental use of the `oracle` feature that
`imperialism-testkit` enables during workspace builds. CI also runs the UI generator tests
with PyYAML and checks `Cargo.lock` with `cargo audit` on lockfile changes and weekly.

```sh
(cd ../decomp && uv run python -m unittest discover -s tests/tools -p 'test_ui*.py')
```

### Live tests on GitHub Actions

The regular Ubuntu test job can also run the retail asset and C++ parity tests.
The licensed English installer `setup_imperialism_2.1.0.11.exe` belongs in the
`gog-2.1.0.11` release of the private repository `agluszak/imperialism-decomp-inputs`.
Set the Actions secret `IMPERIALISM_INPUTS_TOKEN` to a fine-grained token with
read-only Contents access to just that repository. Only the download step receives it.
The [extraction script](../decomp/scripts/extract-retail.sh) verifies the installer's
SHA-256 before unpacking it in the runner's temporary directory.
The game files stay out of caches and workflow artifacts.

On `main` and pull requests from this repository, CI caches only the reconstructed
test executable from the native build, keyed by the Git tree of `decomp/`. A cache
hit skips both Docker and MSVC. On a miss, the build uses tracked sources and skips
the reccmp symbol table, which requires the retail executable. Only after saving
the harness does CI unpack the game and run `cargo test --locked --workspace -- --ignored`.
Forks and runs without the secret still run the regular workspace tests.

### Local retail asset tests

Movie playback also needs `gstreamer1.0-plugins-good` for AVI and `gstreamer1.0-libav` for Cinepak.
To check the media inventory, decode the cinematics and test the council dialog, point the
asset tests at an English GOG installation.

```sh
IMPERIALISM_RETAIL_DIR=/path/to/Imperialism cargo test -p imperialism-formats inventories_gog -- --ignored
IMPERIALISM_RETAIL_DIR=/path/to/Imperialism cargo test -p imperialism-app --lib -- --ignored
IMPERIALISM_RETAIL_DIR=/path/to/Imperialism cargo test -p imperialism-formats --test scenario_turns -- --ignored
```

## C++ parity tests

The testkit owns one Cargo integration target, with domain modules under
`crates/imperialism-testkit/tests/native/`. Every case has its own libtest name, game process
and temporary directory. Up to two comparisons run together using separate Wine prefixes.
Run `just runtime-clean` in `../decomp` to stop the warm servers and remove both prefixes.
The regular workspace tests exercise the harness on checked-in saves without launching Wine.

For live comparisons, configure the retail installation as described in
[the reconstruction setup](../decomp/README.md) and build the instrumented executable.
Rebuild it after changing C++ cases. From here, run the suite, a domain or one case by name.

```sh
(cd ../decomp && just runtime-test-build)
cargo test -p imperialism-testkit --test native -- --ignored
cargo test -p imperialism-testkit --test native -- --ignored diplomacy::
cargo test -p imperialism-testkit --test native -- --ignored --exact city::city_item_order_increase
```

Use the C++ case identifier once. For example, these two fixtures apply the same Rust
operation. Each is still reported and filtered independently.

```rust
native!(
    [rolling_stock, rolling_stock_insufficient_resources],
    |state, case: NationCase| state.increase_rolling_stock(case.nation)
);
```

`native!` calls `compare_native` with that identifier. The launcher checks the registry name
reported by C++ in `native_case` before publishing either save. The `case` capture holds the
operation arguments. The testkit restores the `before` save and runtime-only fields, applies
the operation and checks both its typed result and the complete semantic post-state,
including ordered effects and RNG streams.

Use `()` for JSON null and `EmptyCase` for an empty argument object. Derive `Deserialize` for
case inputs and `Deserialize, Serialize, PartialEq` for result types. Serialization provides
paths to mismatches.

For inputs selected during play, see the interactive army battles in `battle.rs`.
They use `run_native` to read the selected targets and finish with the same
`NativeTransition::compare` checks. The map and save tests use `oracle!` to run catalogued
scenarios through `just runtime-run`. To inspect a transition's files outside Cargo, run
`just native-oracle city_item_order_increase` from `../decomp` and open the printed directory.

## Normal retail launch

Pass the installation directory on each launch. The app reads the first `Data/*.irg` language
pack to locate its string, picture, table and sound libraries. Installations without a selector
use the English library names. An optional `Data/preplut.<language>` selects newspaper
resources, name generation and grammatical forms for country names and messages.
Western scenario text, names and save labels use Windows-1252.
The English GOG release is the tested installation.

```sh
cargo run -p imperialism-app -- --retail-dir /path/to/Imperialism
```

The scenario chooser scans installed scenarios in slots 0 through 63. Use **More** to page
through the list and click a playable country on the preview to change the starting nation.
Each game selects its own map artwork. Accepted preferences and random-game setup choices
are stored in `settings.ini` in the save directory.

The game reads single-player save versions 35 through 62. Saving an imported game writes
version 62. The loader still rejects unsupported turn phases and nonempty polymorphic
turn-start event queues.

The game writes manual slots `slot0.imp` through `slot7.imp` and the autosave `slotA.imp`
in the installation’s `Save/` directory. A new newspaper triggers the autosave after the
turn’s rewards are applied. During the initial cooldown it only saves on turns where the
low four bits equal 10. Opening a back issue leaves the autosave untouched. A failed
write leaves the previous file in place.

High scores use the installation’s `Data/scores.dat`. A separate `--save-dir` keeps
`scores.dat` alongside the test saves and leaves the installed leaderboard untouched.

```sh
cargo run -p imperialism-app -- \
  --retail-dir /path/to/Imperialism \
  --save-dir /tmp/imperialism-saves
```

Load Game on the main menu and Save/Load on the in-game Flag menu use that directory. The `.imp`
file does not store RNG. Retail `DoRead` leaves the process CRT `rand()`, map-generation LCG, and
zone-status LCG alone: an in-game load keeps the live session streams, and a main-menu load seeds
CRT from `time(0)` like `TSimMgr::ISimMgr`, leaves the map LCG at BSS zero, and seeds the zone LCG
from the 16 ms tick clock like `GetTickCountDiv16()`.

To start from a retail save, also provide the runtime state that the `.imp` file does not store:

```sh
cargo run -p imperialism-app -- \
  --retail-dir /path/to/Imperialism \
  --load-save ../fixtures/retail/beginning_of_game.imp \
  --game-state CRT_RAND MAP_LCG ZONE_LCG
```

Use all three RNG values from the same native capture. In particular, the zone-status RNG state is
process-derived and must not be replaced with a fixture-wide default.

## Game shortcuts

On the strategic map, press **P** to locate a province or **O** to locate a sea zone.
Enter the exact name, including capitalization, then press **Enter**.
**Escape** opens the flag menu. In the save and load windows, **Enter** confirms the
selected slot and **Escape** cancels.

Press **H** on the map to open the query window. **Status** compares the major powers on ten
tabs, starting with the council projection. **Newspaper**, **Deal Book** and **Battle Report**
reopen available reports without advancing the turn. The current issue stays in memory
until you leave the session. Loading a save restores the story catalog and the next
issue becomes available when the turn ends. Scroll over a newspaper column to read
stories that extend past the page.

From the map or an optional management screen, use **1** for transport, **2** for city
production, **3** for trade, **4** for diplomacy and **5** for technology.
On a management screen, **H** opens the minister's briefing. **Enter**, **Space** or
**Escape** returns to the map. A modal dialog takes priority over these shortcuts.

## Recovered native UI

The existing UI generator emits deterministic native Bevy scenes into `imperialism-app`:

```sh
(cd ../decomp && uv run python -m tools.ui_cpp_codegen --check)
(cd ../decomp && uv run python -m tools.ui_rust_codegen --check)
(cd ../decomp && uv run python -m tools.ui_rust_codegen --write)
```

The generated source is compiled from the committed Mac View IR plus declared Windows deltas. It
describes `Node`, `Children`, native widget, text, and image components with code-defined BSN;
handwritten retail scene helpers centralize repeated geometry and asset-backed templates. Callers
spawn each concrete scene with `Commands::spawn_scene`. The scene's root carries a generated component
with one `Entity` field per recovered control; `Entity` and `ChildOf` are the runtime identity and
hierarchy. Do not add another generic UI representation, generated imperative spawner, or loader.
The [recovered UI architecture](docs/ui-architecture.md) defines the binding, semantic ownership,
input, rendering, and migration boundaries for handwritten UI code.
