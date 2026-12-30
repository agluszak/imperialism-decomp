//! Run process-isolated C++ scenarios and compare their semantic captures.
#![forbid(unsafe_code)]

mod runtime_capture;
mod save;
mod state;
mod transition;

pub use runtime_capture::{RuntimeRun, run_runtime};
pub use state::assert_game_state_eq;
pub use transition::{NativeTransition, compare_native, run_native};

use serde::Serialize;
use std::collections::BTreeSet;

/// Check a typed observation, serializing only on failure to locate the first difference.
pub fn assert_capture_eq<T: PartialEq + Serialize>(
    label: &str,
    expected: &T,
    actual: &T,
) -> anyhow::Result<()> {
    if expected == actual {
        return Ok(());
    }
    let expected = serde_json::to_value(expected)?;
    let actual = serde_json::to_value(actual)?;
    match difference_at(label.to_owned(), Some(&expected), Some(&actual)) {
        Some(error) => Err(error),
        None => anyhow::bail!("{label} differs despite identical serialized values"),
    }
}

fn difference_at(
    path: String,
    original: Option<&serde_json::Value>,
    reimplementation: Option<&serde_json::Value>,
) -> Option<anyhow::Error> {
    if original == reimplementation {
        return None;
    }
    match (original, reimplementation) {
        (Some(serde_json::Value::Object(left)), Some(serde_json::Value::Object(right))) => left
            .keys()
            .chain(right.keys())
            .map(String::as_str)
            .collect::<BTreeSet<_>>()
            .into_iter()
            .find_map(|key| {
                let child = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                difference_at(child, left.get(key), right.get(key))
            }),
        (Some(serde_json::Value::Array(left)), Some(serde_json::Value::Array(right))) => {
            (0..left.len().max(right.len())).find_map(|index| {
                difference_at(
                    format!("{path}[{index}]"),
                    left.get(index),
                    right.get(index),
                )
            })
        }
        _ => {
            let display = |value: Option<&serde_json::Value>| {
                value.map_or_else(|| "<missing>".to_owned(), ToString::to_string)
            };
            Some(anyhow::anyhow!(
                "{path} differs: C++ {}, Rust {}",
                display(original),
                display(reimplementation)
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn reports_the_first_serialized_path() {
        let expected = json!({"cities": [{"stock": [2, 4, 6]}]});
        let actual = json!({"cities": [{"stock": [2, 5, 6]}]});
        let error = assert_capture_eq("result", &expected, &actual).unwrap_err();
        assert_eq!(
            error.to_string(),
            "result.cities[0].stock[1] differs: C++ 4, Rust 5"
        );
    }

    #[test]
    fn distinguishes_null_from_a_missing_effect() {
        let error = assert_capture_eq("result", &json!([1, null]), &json!([1])).unwrap_err();
        assert_eq!(
            error.to_string(),
            "result[1] differs: C++ null, Rust <missing>"
        );
    }
}
