//! Native interruption boundaries for the outer turn state machine.

use super::{NewspaperCase, turn_options};
use imperialism_core::{
    GameData, GameState, NationId, PhaseCode, TurnAnswer, TurnStop, differential,
};
use serde::{Deserialize, Serialize};

native!(
    [turn_stop_deal_book, turn_stop_technology],
    |state, (): ()| { stop_name(state.advance_turn(turn_options(state))) }
);

native!(turn_stop_city_and_transport, |state, (): ()| {
    assert_eq!(state.turn().phase(), PhaseCode::CITY_AND_TRANSPORT);
    state.apply_city_and_transport_case();
});

native!(turn_stop_newspaper, |state, case: NewspaperCase| {
    state.set_game_data(GameData::from_news_story_ids(case.story_ids));
    stop_name(state.advance_turn(turn_options(state)))
});

fn stop_name(stop: TurnStop) -> String {
    match stop {
        TurnStop::Newspaper => "newspaper",
        TurnStop::DealBook => "deal_book",
        TurnStop::TechnologyAdvance => "technology_advance",
        TurnStop::PlayerOrders => "player_orders",
        TurnStop::TradeOffer => "trade_offer",
        _ => panic!("unexpected turn stop {stop:?}"),
    }
    .to_owned()
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct SecondTurnSequenceResult {
    stops: Vec<String>,
    rng_states: Vec<u32>,
    economic_turn: i32,
}

#[derive(Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ConsecutiveTurnSequenceResult {
    stops: Vec<String>,
    rng_states: Vec<u32>,
    economic_turns: Vec<i32>,
}

native!(second_turn_sequence, |state, case: NewspaperCase| {
    let sequence = play_turns(state, case, 1);
    SecondTurnSequenceResult {
        stops: sequence.stops,
        rng_states: sequence.rng_states,
        economic_turn: sequence.economic_turns[0],
    }
});

native!(consecutive_turn_sequence, |state, case: NewspaperCase| {
    play_turns(state, case, 12)
});

fn play_turns(
    state: &mut GameState,
    case: NewspaperCase,
    count: usize,
) -> ConsecutiveTurnSequenceResult {
    state.set_game_data(GameData::from_news_story_ids(case.story_ids));
    let mut result = ConsecutiveTurnSequenceResult::default();
    let mut options = turn_options(state);
    for _ in 0..count {
        let mut stop = state.answer(TurnAnswer::EndOrders, options).unwrap();
        loop {
            stop = match stop {
                TurnStop::DiplomacyOffer | TurnStop::DiplomacyWarJoin => state
                    .answer(TurnAnswer::Diplomacy { accept: false }, options)
                    .unwrap(),
                _ => break,
            };
        }
        while stop == TurnStop::TradeOffer {
            let answer = TurnAnswer::Trade {
                quantity: 0,
                stop_buying: false,
            };
            stop = state.answer(answer, options).unwrap();
        }
        // The native runner dismisses synchronous minister dialogs inline.
        while stop == TurnStop::DebtNotice {
            stop = state.answer(TurnAnswer::AcknowledgeDebt, options).unwrap();
        }
        assert_eq!(stop, TurnStop::DealBook);
        result.stops.push(stop_name(stop));
        result.rng_states.push(state.rng().crt_rand.state());

        stop = state.answer(TurnAnswer::CloseDealBook, options).unwrap();
        while stop == TurnStop::TechnologyAdvance {
            stop = state
                .answer(TurnAnswer::AcknowledgeTechnology, options)
                .unwrap();
        }
        assert_eq!(stop, TurnStop::Newspaper);
        result.stops.push(stop_name(stop));
        result.rng_states.push(state.rng().crt_rand.state());

        options.music = true;
        stop = state.answer(TurnAnswer::CloseNewspaper, options).unwrap();
        assert_eq!(stop, TurnStop::PlayerOrders);
        result.stops.push(stop_name(stop));
        result.rng_states.push(state.rng().crt_rand.state());
        result.economic_turns.push(state.turn().economic_turn);
    }
    result
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct TradeBoundaryResult {
    stop: String,
    phase: i32,
    category_index: usize,
    entry_ordinal: usize,
    buyer: NationId,
    seller: NationId,
    amount: i16,
    price: i16,
    commodity: i16,
    deals: Vec<DealRow>,
}

#[derive(Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct DealRow {
    source: NationId,
    target: NationId,
    delta: i16,
    standing: i16,
    score: i32,
}

native!(turn_stop_trade, |state, (): ()| {
    let stop = state.advance_turn(turn_options(state));
    assert_eq!(stop, TurnStop::TradeOffer);
    let pending = state
        .pending_trade_offer()
        .expect("trade stop requires a pending offer");
    let (category_index, entry_ordinal) = state
        .pending_trade_offer_cursor()
        .expect("trade stop requires an active deal cursor");
    TradeBoundaryResult {
        stop: stop_name(stop),
        phase: state.turn().phase().retail(),
        category_index,
        entry_ordinal,
        buyer: pending.buyer,
        seller: pending.seller,
        amount: pending.amount,
        price: pending.price,
        commodity: pending.commodity.resource() as i16,
        deals: differential::take_first_category_deals(state)
            .into_iter()
            .map(|deal| DealRow {
                source: deal.buyer,
                target: deal.seller,
                delta: deal.offer_amount,
                standing: deal.standing,
                score: deal.price,
            })
            .collect(),
    }
});
