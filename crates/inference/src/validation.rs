//! Structural validation of a model's structured output.
//!
//! The design settles the contract this implements:
//!
//! - both production paths, provider-constrained and fallback-parsed, converge
//!   on **one** host-side validation step, so the mechanism a value came from is
//!   a diagnostic fact rather than a measure of how far it can be trusted;
//!   provider-native constrained decoding is not sufficient on its own, because
//!   providers advertise it and return values that do not satisfy the schema;
//! - the canonical dialect is **JSON Schema Draft 2020-12**, named at the
//!   architecture layer so that a library's defaults cannot define it by
//!   omission;
//! - a value that fails is not a [`StructuredOutput`](crate::contract::InferenceOutputItem::StructuredOutput) at
//!   all, does not satisfy a task deliverable, and fails the turn.
//!
//! # The seam
//!
//! [`SchemaValidator`] is the interface, and it is small on purpose. The design decides the *dialect and the
//! behaviour*; it does not decide the crate, and the crate is not promoted to an architecture decision by being
//! used. The first implementation is [`JsonSchemaValidator`], over the `jsonschema` crate. Replacing it should
//! mean writing one more implementation of this trait and changing one constructor call.
//!
//! # What this refuses to do
//!
//! **No implicit `$ref` resolution.** The `jsonschema` crate is declared with
//! `default-features = false` precisely because its defaults include
//! `resolve-http` and `resolve-file`. With those on, validating a schema could
//! fetch a URL or read a path chosen by whoever wrote the schema, at validation
//! time, from inside the host. A schema that arrives over a provider boundary is
//! untrusted input, and a validator that dereferences it is a request forgery
//! primitive.
//!
//! If external schema resources are ever supported, they arrive through an
//! explicit host-controlled registry or resolver, with the host deciding what
//! may be reached. That is a decision nobody has taken, so nothing here
//! anticipates it beyond leaving the door closed.
//!
//! **No extra `format` strictness.** Draft 2020-12 makes `format` an annotation
//! rather than an assertion unless a vocabulary says otherwise, and this does not
//! globally force assertion behaviour. Forcing it would make the harness reject
//! values the dialect calls valid, which is a different contract from the one, arrived at by a configuration
//! flag rather than by a decision.

use serde_json::Value;

/// Why a schema could not be used, or a value did not satisfy one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ValidationError {
    /// The schema is not a valid Draft 2020-12 schema.
    ///
    /// Checked before the schema is used, so a malformed contract is reported as
    /// what it is rather than as a value that failed to satisfy it. The two have
    /// different culprits: one is the caller that supplied the schema, the other
    /// is the model that answered.
    #[error("the output schema is not valid JSON Schema Draft 2020-12: {detail}")]
    InvalidSchema {
        /// What the meta-schema objected to.
        detail: String,
    },
    /// The value did not satisfy the schema.
    #[error("the structured output did not satisfy its schema: {detail}")]
    ValueRejected {
        /// The first violation, by document order.
        detail: String,
        /// Where in the value it was found, as a JSON pointer.
        instance_path: String,
    },
}

/// Structural validation against an output schema.
///
/// The seam leaves open. Implementations validate against JSON Schema Draft
/// 2020-12 and nothing else; a validator for a different dialect is a different
/// decision, not a different implementation of this.
pub trait SchemaValidator: Send + Sync + std::fmt::Debug {
    /// Check that `schema` is a usable Draft 2020-12 schema.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidSchema`] if it is not.
    fn check_schema(&self, schema: &Value) -> Result<(), ValidationError>;

    /// Check `value` against `schema`.
    ///
    /// Implementations validate the schema first: a value judged against a
    /// schema nobody checked is a judgement with no authority behind it.
    ///
    /// # Errors
    ///
    /// Returns [`ValidationError::InvalidSchema`] if the schema is unusable, and
    /// [`ValidationError::ValueRejected`] if the value does not satisfy it.
    fn validate(&self, schema: &Value, value: &Value) -> Result<(), ValidationError>;
}

/// [`SchemaValidator`] over the `jsonschema` crate.
///
/// Draft 2020-12 is selected explicitly rather than inferred from a `$schema`
/// keyword. Inference would let the schema's author choose the dialect, which
/// would make the host's contract depend on untrusted input: a schema declaring
/// an older draft would be validated under older semantics, quietly.
#[derive(Debug, Default, Clone, Copy)]
pub struct JsonSchemaValidator;

impl JsonSchemaValidator {
    /// A validator for the canonical dialect.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl SchemaValidator for JsonSchemaValidator {
    fn check_schema(&self, schema: &Value) -> Result<(), ValidationError> {
        // Against the Draft 2020-12 meta-schema, before the schema is used for
        // anything. `jsonschema::draft202012::meta::validate` is the crate's own
        // meta-validation entry point and needs no network: the meta-schema and
        // its vocabularies are compiled in.
        jsonschema::draft202012::meta::validate(schema).map_err(|error| {
            ValidationError::InvalidSchema {
                detail: error.to_string(),
            }
        })?;
        // And compiled, because a schema the meta-schema accepts can still be
        // unusable: a `$ref` to a definition that does not exist, or to an
        // external resource this validator will not fetch. Checking only the
        // meta-schema would accept such a contract and discover the problem
        // after a model had been called to answer it.
        jsonschema::draft202012::new(schema)
            .map(|_| ())
            .map_err(|error| ValidationError::InvalidSchema {
                detail: error.to_string(),
            })
    }

    fn validate(&self, schema: &Value, value: &Value) -> Result<(), ValidationError> {
        self.check_schema(schema)?;
        // `draft202012::new` pins the dialect regardless of what the schema's
        // `$schema` says. Compilation can still fail for a schema the
        // meta-schema accepts, an unresolvable `$ref` being the ordinary case,
        // and with remote resolution off that is exactly what an external
        // reference does: it fails here rather than reaching the network.
        let compiled = jsonschema::draft202012::new(schema).map_err(|error| {
            ValidationError::InvalidSchema {
                detail: error.to_string(),
            }
        })?;
        if let Some(error) = compiled.iter_errors(value).next() {
            return Err(ValidationError::ValueRejected {
                detail: error.to_string(),
                instance_path: error.instance_path().to_string(),
            });
        }
        Ok(())
    }
}
