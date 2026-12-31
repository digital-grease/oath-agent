//! Examples of calls of the host's own tools whose arguments nest: a model given
//! one gets the shape right the first time more often than one given the schema
//! alone, and a call got wrong costs a whole call more.
//!
//! Each is given in its tool's schema, where JSON Schema has a place for them, and
//! an adapter puts it where its provider wants it. A server's own are not taken:
//! what a model is told by one is bounded as its listing is recorded.

use oath_inference::contract::ToolDescriptor;
use serde_json::{Value, json};

/// Give each of `tools` the examples the host has of its calls.
pub(crate) fn give(tools: &mut [ToolDescriptor]) {
    for tool in tools {
        let examples = of(&tool.name);
        if !examples.is_empty() {
            tool.input_schema["examples"] = Value::Array(examples);
        }
    }
}

/// Examples of calls of `tool`, for one whose arguments nest or lean on what
/// another call returned.
fn of(tool: &str) -> Vec<Value> {
    match tool {
        "patch" => vec![
            json!({
                "path": "src/price.py",
                "expected_hash": "blake3:3f1a9c",
                "operations": [
                    { "op": "REPLACE_RANGE", "first_line": 12, "last_line": 13,
                      "content": "def total(items):\n    return sum(i.price for i in items)\n" },
                    { "op": "INSERT", "before_line": 1, "content": "import math\n" },
                ],
            }),
            json!({
                "path": "tests/test_price.py",
                "operations": [{ "op": "CREATE_FILE", "content": "def test_total():\n    ...\n" }],
            }),
        ],
        "task.update" => vec![json!({
            "task_id": "task_0190a1b2",
            "expected_task_state_version": 3,
            "status": "RUNNING",
            "completed": ["found where the total is computed"],
            "current": ["correcting its rounding"],
        })],
        "agents.delegate" => vec![
            json!({
                "profile": "explorer",
                "objective": "Find every caller of `total` and say which pass a list of prices.",
                "deliverable": "Each caller, its file and line, and what it passes.",
                "files": ["src/price.py"],
            }),
            json!({
                "profile": "verifier",
                "objective": "Check that the change set corrects the rounding and breaks nothing.",
                "success_criteria": ["the tests under tests/ pass"],
                "inputs": [{ "kind": "CHANGESET", "id": "changeset_0190a1b2" }],
            }),
        ],
        _ => Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use oath_inference::validation::{JsonSchemaValidator, SchemaValidator as _};

    // Every example holds by the schema of the tool it is of, and names nothing
    // the host does not offer, so a model is never shown a call that would be
    // refused for its shape.
    #[test]
    fn every_example_is_a_call_its_tool_takes() {
        let mut tools = crate::tools::ToolCatalog::descriptors();
        tools.extend(crate::tools::ToolCatalog::agent_descriptors());
        let bare = tools.clone();
        give(&mut tools);
        let mut shown = 0;
        for (tool, bare) in tools.iter().zip(&bare) {
            for example in tool.input_schema["examples"]
                .as_array()
                .into_iter()
                .flatten()
            {
                JsonSchemaValidator::new()
                    .validate(&bare.input_schema, example)
                    .unwrap_or_else(|error| panic!("{}: {error}", tool.name));
                shown += 1;
            }
        }
        assert_eq!(shown, 5);
        for name in ["patch", "task.update", "agents.delegate"] {
            assert!(
                bare.iter().any(|tool| tool.name == name),
                "{name} is offered"
            );
        }
    }
}
