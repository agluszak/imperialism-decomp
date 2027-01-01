//! TViewMgr::BuildAndShowTurnOverlayByMode, Minister.rsrc:9480.

use super::generated;
use super::linger::{Minister, insert_linger_text};
use super::retail::{RetailUiAssets, SceneParts};
use super::window::{bind_modal_keys, dismiss_on_activate, open_dialog};
use crate::{AppState, media::RetailAudioAssets};
use bevy::prelude::*;
use imperialism_formats::{PictureId, SoundId};
use imperialism_model::{
    CountryName, MilitaryUnitKind, NationEntities, ProvinceEntities, ProvinceName, ShipType,
    TurnReward, TurnState,
};

pub(super) fn spawn(commands: &mut Commands, reward: TurnReward) {
    open_dialog(
        commands,
        AppState::Newspaper,
        generated::minister_9480(),
        bind,
        |root| (root, reward),
    );
}

fn bind(
    In((root, reward)): In<(Entity, TurnReward)>,
    mut commands: Commands,
    scenes: SceneParts<generated::Minister9480>,
    mut assets: RetailUiAssets,
    mut audio: RetailAudioAssets,
    turn: Res<TurnState>,
    provinces: Res<ProvinceEntities>,
    province_names: Query<&ProvinceName>,
    nations: Res<NationEntities>,
    names: Query<&CountryName>,
) {
    let scene = scenes.of(root);
    let okay = scene.okay;
    dismiss_on_activate(&mut commands, okay, root);
    bind_modal_keys(&mut commands, root, Some(okay), None);

    let (minister, illustration, sound) = presentation(reward);
    let player = turn.active_major_nation();
    for (control, id) in [
        (scene.dlog, 9514 + minister.context()),
        (scene.coat, 9500 + i16::from(player.get())),
        (scene.rewa, illustration),
    ] {
        commands
            .entity(control)
            .insert(ImageNode::new(assets.picture(PictureId::new(id))));
    }
    let body = reward_text(
        reward,
        &assets,
        &provinces,
        &province_names,
        &nations,
        &names,
    );
    insert_linger_text(&mut commands, &assets, scene.info, body, 0);
    audio.play(&mut commands, sound);
}

fn reward_text(
    reward: TurnReward,
    assets: &RetailUiAssets,
    provinces: &ProvinceEntities,
    province_names: &Query<&ProvinceName>,
    nations: &NationEntities,
    names: &Query<&CountryName>,
) -> String {
    use TurnReward::*;
    let template = assets.get_string(0x273a, reward.kind().retail().into());
    let insert = match reward {
        NavyGrowthReward(ship) => assets.get_string(0x2716, ship.retail().into()),
        VillageDevelopment(id) | TownDevelopment(id) => {
            provinces.read(id, province_names).0.clone()
        }
        ConqueredCapitalArmoryUpgrade(id) | ColonyMonumentMerchantCapacity(id) => nations
            .get(id, names)
            .map(|name| name.0.as_str())
            .unwrap_or_default()
            .to_owned(),
        _ => return template,
    };
    assets.fill_brackets(&template, &[&insert])
}

fn presentation(reward: TurnReward) -> (Minister, i16, SoundId) {
    use Minister::*;
    use TurnReward::*;
    let (minister, picture, sound) = match reward {
        NavyGrowthReward(ship) => {
            let picture = match ship {
                ShipType::Ironclad => 9493,
                ShipType::AdvancedIronclad => 9494,
                ShipType::Dreadnought => 9495,
                _ => 9480,
            };
            (Military, picture, 3020)
        }
        ArmyGrowthReward(general) => {
            let picture = match general {
                MilitaryUnitKind::GeneralEra2 => 9496,
                MilitaryUnitKind::GeneralEra3 => 9497,
                _ => 9481,
            };
            (Military, picture, 3021)
        }
        OverseasDeveloperReward => (Foreign, 9482, 3022),
        VillageDevelopment(_) => (Interior, 9483, 3023),
        TownDevelopment(_) => (Interior, 9484, 3024),
        ShipyardIronworkingUpgrade => (Military, 9485, 3010),
        ConqueredCapitalArmoryUpgrade(_) => (Military, 9486, 3026),
        UniversityExpansion { second } => (Interior, if second { 9498 } else { 9487 }, 3027),
        RailyardExpansion => (Interior, 9488, 3029),
        AnnexedGreatPowerCapitalExpansion => (Foreign, 9489, 3030),
        ColonyMonumentMerchantCapacity(_) => (Military, 9490, 3031),
        CouncilLeadMonument => (Foreign, 9491, 3031),
        ConquestMonumentArmory => (Military, 9492, 3033),
    };
    (minister, picture, SoundId::new(sound))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::{self, test_support};
    use bevy::ecs::system::RunSystemOnce;
    use bevy::ui_widgets::Activate;
    use imperialism_model::{GameSnapshot, PhaseCode, ProvinceId, TurnState};

    #[test]
    #[ignore = "requires IMPERIALISM_RETAIL_DIR"]
    fn awards_use_their_own_art_and_wait_for_each_dismissal() -> anyhow::Result<()> {
        use TurnReward::*;
        let mut parts = test_support::beginning_of_game_parts();
        let t = parts.turn;
        parts.turn = TurnState::new(
            t.scenario_map,
            5,
            t.diplomacy_year_term_raw,
            t.selected_asset_set,
            PhaseCode::RETURN_TO_MAP,
            0,
            t.phase_state_by_decade,
            t.difficulty,
            t.active_nation,
        );
        let province = ProvinceId::all()
            .find(|&id| !parts.provinces[id].name.is_empty())
            .unwrap();
        let rewards = [
            ShipyardIronworkingUpgrade,
            ConqueredCapitalArmoryUpgrade(t.active_nation),
            UniversityExpansion { second: false },
            UniversityExpansion { second: true },
            RailyardExpansion,
            AnnexedGreatPowerCapitalExpansion,
            ColonyMonumentMerchantCapacity(t.active_nation),
            CouncilLeadMonument,
            ConquestMonumentArmory,
            NavyGrowthReward(ShipType::Frigate),
            NavyGrowthReward(ShipType::Ironclad),
            NavyGrowthReward(ShipType::AdvancedIronclad),
            NavyGrowthReward(ShipType::Dreadnought),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra1),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra2),
            ArmyGrowthReward(MilitaryUnitKind::GeneralEra3),
            OverseasDeveloperReward,
            VillageDevelopment(province),
            TownDevelopment(province),
        ];
        parts.continuation = imperialism_model::TurnContinuation::Newspaper { advice: Vec::new() };
        parts.news.rewards.extend(rewards);
        let game = parts.with_loaded_stacks();
        let mut app = test_support::retail_app(AppState::Newspaper)?;
        ui::insert_game_session_world(app.world_mut(), game.clone());
        app.add_plugins((ui::NewspaperPlugin, ui::TurnMessagesPlugin));
        let mut notices = app.world_mut().query::<&ui::window::ModalWindow>();
        let mut pictures = std::collections::HashSet::new();
        for reward in rewards {
            app.update();
            assert_eq!(notices.iter(app.world()).count(), 1);
            let art = presentation(reward).1;
            let expected = app
                .world_mut()
                .run_system_once(move |mut assets: RetailUiAssets| {
                    assets.picture(PictureId::new(art))
                })
                .unwrap();
            let generated::Minister9480 {
                info,
                rewa: award,
                okay,
                ..
            } = test_support::scene(app.world_mut());
            let body = &app.world().get::<Text>(info).unwrap().0;
            assert!(!body.is_empty() && !body.contains('['));
            let picture = &app.world().get::<ImageNode>(award).unwrap().image;
            assert_eq!(picture, &expected);
            assert!(pictures.insert(picture.id()));
            app.world_mut().trigger(Activate { entity: okay });
        }
        app.update();
        assert_eq!(notices.iter(app.world()).count(), 0);
        assert_eq!(GameSnapshot::capture(app.world()), game);
        Ok(())
    }
}
