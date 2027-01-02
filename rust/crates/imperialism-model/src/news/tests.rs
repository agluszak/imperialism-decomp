use crate::{NEWS_TEMPLATE_COUNT, NewsState};

#[test]
fn usage_history_requires_a_tick_for_every_template() {
    let news = NewsState::default();
    let mut value = serde_json::to_value(&news).unwrap();
    assert_eq!(
        serde_json::from_value::<NewsState>(value.clone()).unwrap(),
        news
    );
    for length in [NEWS_TEMPLATE_COUNT - 1, NEWS_TEMPLATE_COUNT + 1] {
        value["last_used_turn_by_nation_and_template"][0] = serde_json::json!(vec![0; length]);
        assert!(serde_json::from_value::<NewsState>(value.clone()).is_err());
    }
}
