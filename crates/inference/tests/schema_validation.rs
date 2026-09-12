//! What the harness relies on Draft 2020-12 to do, and what it relies on the
//! validator to refuse.
//!
//! The design names the dialect at the architecture layer so that a library's
//! defaults cannot define it by omission. These are the cases that would tell us
//! a replacement library had changed the contract: the keyword subset a task
//! `result_schema` actually uses, the dialect being pinned rather than sniffed
//! from `$schema`, `format` staying an annotation, and external references
//! failing closed instead of reaching the network.

use oath_inference::validation::{JsonSchemaValidator, SchemaValidator, ValidationError};
use serde_json::json;

fn validator() -> JsonSchemaValidator {
    JsonSchemaValidator::new()
}

/// The shape a task `result_schema` takes in practice: an object with required
/// fields, typed properties, and nothing exotic.
fn deliverable_schema() -> serde_json::Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {
            "summary": { "type": "string", "minLength": 1 },
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": {
                        "file": { "type": "string" },
                        "line": { "type": "integer", "minimum": 1 }
                    },
                    "required": ["file", "line"],
                    "additionalProperties": false
                }
            },
            "confidence": { "type": "number", "minimum": 0, "maximum": 1 }
        },
        "required": ["summary", "findings"],
        "additionalProperties": false
    })
}

#[test]
fn the_keyword_subset_a_deliverable_uses_is_enforced() {
    let v = validator();
    let schema = deliverable_schema();

    v.validate(
        &schema,
        &json!({
            "summary": "two problems",
            "findings": [{ "file": "a.rs", "line": 12 }],
            "confidence": 0.5
        }),
    )
    .expect("a conforming value passes");

    // Each of these exercises one keyword the harness leans on. A library that
    // quietly stopped enforcing any of them would let an invalid deliverable
    // through as though it had been checked.
    for (why, value) in [
        ("a missing required field", json!({ "findings": [] })),
        (
            "a wrongly typed field",
            json!({ "summary": 1, "findings": [] }),
        ),
        (
            "an unexpected property, because additionalProperties is false",
            json!({ "summary": "s", "findings": [], "extra": true }),
        ),
        (
            "a violated minLength",
            json!({ "summary": "", "findings": [] }),
        ),
        (
            "a violated numeric bound",
            json!({ "summary": "s", "findings": [], "confidence": 2 }),
        ),
        (
            "a nested required field",
            json!({ "summary": "s", "findings": [{ "file": "a.rs" }] }),
        ),
        (
            "a nested numeric bound",
            json!({ "summary": "s", "findings": [{ "file": "a.rs", "line": 0 }] }),
        ),
    ] {
        let outcome = v.validate(&schema, &value);
        assert!(
            matches!(outcome, Err(ValidationError::ValueRejected { .. })),
            "{why} should be rejected, got {outcome:?}"
        );
    }
}

#[test]
fn a_rejection_says_where_in_the_value_it_was() {
    let v = validator();
    let outcome = v.validate(
        &deliverable_schema(),
        &json!({ "summary": "s", "findings": [{ "file": "a.rs", "line": 0 }] }),
    );
    let Err(ValidationError::ValueRejected { instance_path, .. }) = outcome else {
        panic!("expected a rejection, got {outcome:?}");
    };
    assert!(
        instance_path.contains("findings"),
        "a person diagnosing a failed deliverable needs the location: {instance_path}"
    );
}

#[test]
fn a_malformed_schema_is_reported_as_a_schema_problem() {
    // Not as a value that failed. The two have different culprits: one is
    // whoever supplied the schema, the other is the model that answered, and
    // conflating them sends a diagnosis in the wrong direction.
    let v = validator();
    let outcome = v.check_schema(&json!({ "type": "not-a-type" }));
    assert!(
        matches!(outcome, Err(ValidationError::InvalidSchema { .. })),
        "got {outcome:?}"
    );

    let outcome = v.validate(&json!({ "type": 7 }), &json!({}));
    assert!(
        matches!(outcome, Err(ValidationError::InvalidSchema { .. })),
        "the schema is checked before the value is judged against it: {outcome:?}"
    );
}

#[test]
fn the_dialect_is_pinned_rather_than_taken_from_the_schema() {
    // The design makes Draft 2020-12 the host's dialect. If the validator
    // honoured `$schema`, whoever wrote the schema would choose the semantics
    // their own value is judged under, which is untrusted input deciding the
    // contract.
    //
    // `exclusiveMinimum` is the tell: a boolean modifier in draft-04, a number
    // in 2020-12. Under 2020-12 semantics `{"exclusiveMinimum": 5}` excludes 5.
    let v = validator();
    let schema = json!({
        "$schema": "http://json-schema.org/draft-04/schema#",
        "type": "integer",
        "exclusiveMinimum": 5
    });
    assert!(
        v.validate(&schema, &json!(5)).is_err(),
        "2020-12 semantics apply whatever the schema claims to be"
    );
    v.validate(&schema, &json!(6))
        .expect("and a value above the bound passes");
}

#[test]
fn format_is_an_annotation_and_not_forced_into_an_assertion() {
    // Draft 2020-12 makes `format` annotation-only unless a vocabulary says
    // otherwise, does not globally force assertion behaviour. Forcing it would
    // reject values the dialect calls valid, arriving at a different contract
    // through a configuration flag rather than a decision.
    let v = validator();
    let schema = json!({ "type": "string", "format": "email" });
    v.validate(&schema, &json!("definitely not an email"))
        .expect("format does not assert by default");
}

#[test]
fn an_external_reference_fails_closed_rather_than_being_fetched() {
    // The load-bearing one. With the crate's default features, validating this
    // would attempt an HTTP request from inside the host, chosen by whoever
    // wrote the schema. The dependency is declared `default-features = false`
    // for exactly this reason, external resources, if ever supported, come
    // through an explicit host-controlled resolver.
    let v = validator();
    for remote in [
        json!({ "$ref": "https://example.invalid/schema.json" }),
        json!({ "$ref": "http://169.254.169.254/latest/meta-data/" }),
        json!({ "$ref": "file:///etc/passwd" }),
    ] {
        let outcome = v.validate(&remote, &json!({}));
        assert!(
            matches!(outcome, Err(ValidationError::InvalidSchema { .. })),
            "an external reference must fail rather than resolve: {remote} gave {outcome:?}"
        );
    }
}

#[test]
fn a_local_reference_still_works() {
    // Refusing remote resolution must not break `$ref` within one document,
    // which is how any non-trivial deliverable schema avoids repeating itself.
    let v = validator();
    let schema = json!({
        "$defs": {
            "finding": {
                "type": "object",
                "properties": { "file": { "type": "string" } },
                "required": ["file"]
            }
        },
        "type": "array",
        "items": { "$ref": "#/$defs/finding" }
    });
    v.validate(&schema, &json!([{ "file": "a.rs" }]))
        .expect("an internal reference resolves");
    assert!(
        v.validate(&schema, &json!([{}])).is_err(),
        "and is actually enforced"
    );
}
