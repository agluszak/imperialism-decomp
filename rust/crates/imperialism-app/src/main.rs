#![forbid(unsafe_code)]

use anyhow::Context;
use clap::Parser;
use imperialism_formats::{RetailAssets, load_game_from_bytes};
use imperialism_model::{RetailCrtRng, RetailLcg, SimulationRng};
use std::path::PathBuf;

#[derive(Debug, Parser)]
struct Args {
    #[arg(long)]
    retail_dir: PathBuf,
    #[arg(long)]
    save_dir: Option<PathBuf>,
    #[arg(long, requires = "game_state")]
    load_save: Option<PathBuf>,
    #[arg(
        long = "game-state",
        num_args = 3,
        value_names = ["CRT_RAND", "MAP_LCG", "ZONE_LCG"],
        requires = "load_save"
    )]
    game_state: Option<Vec<u32>>,
}

fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    let save_directory = args
        .save_dir
        .unwrap_or_else(|| args.retail_dir.join("Save"));
    let assets = RetailAssets::open(args.retail_dir)?;
    let initial_game = match (args.load_save, args.game_state) {
        (Some(path), Some(context)) => {
            let bytes = std::fs::read(&path)
                .with_context(|| format!("failed to read retail save {}", path.display()))?;
            Some(load_game_from_bytes(
                &bytes,
                SimulationRng {
                    crt_rand: RetailCrtRng::from_state(context[0]),
                    map_generation: RetailLcg::from_state(context[1]),
                    zone_status: RetailLcg::from_state(context[2]),
                },
            )?)
        }
        (None, None) => None,
        _ => unreachable!("clap enforces the paired load-save and game-state arguments"),
    };
    imperialism_app::run(assets, initial_game, save_directory)
}
