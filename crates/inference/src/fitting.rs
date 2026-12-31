//! A schema as a provider can hold a model's output to it.
//!
//! A provider that constrains what its model writes takes a part of JSON Schema
//! and refuses a request that uses the rest. So a schema is written again in what
//! its provider takes, wherever that leaves every value the provider can give
//! still a value: an object that names its keys is closed; one of several is any
//! of them; a field the provider wants named always is named and may be null; and
//! a bound it cannot hold to is said in words. The host judges what comes back by
//! the schema as it was given, whichever way it came, so what is loosened is still
//! checked and what the provider can hold to is never got wrong.
//!
//! What cannot be written so is not constrained at all, and is asked for in words:
//! an object of any keys, a value of any kind, one that refers outside itself.
//!
//! [`without_absent`] is the way back: a null that stands for a field left out,
//! which the schema as given may not allow, is taken out before the value is
//! judged.

use std::borrow::Cow;

use serde_json::{Map, Value, json};

use crate::error::{ErrorClass, ProviderError};
use crate::wire::refused_as_asked;

/// What a provider can hold its model to.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Rules {
    /// Whether every field of an object must be named as required, one that may
    /// be left out then allowed to be null.
    names_every_field: bool,
    /// Whether the whole must be an object, and not one of several.
    whole_is_an_object: bool,
    /// Whether a definition may refer to itself.
    recursion: bool,
    /// Whether an object may have fields nobody named, each of one kind.
    maps: bool,
    /// The bounds on a value it holds to, by name.
    bounds: &'static [&'static str],
    /// The formats of text it holds to.
    formats: &'static [&'static str],
}

/// Anthropic's, for an answer and for a tool's arguments alike.
///
/// **Provisional**: as its page of schema rules says, read 2026-12-28. It takes
/// the lengths of text and does not hold to them.
pub(crate) const ANTHROPIC: Rules = Rules {
    names_every_field: false,
    whole_is_an_object: false,
    recursion: false,
    maps: false,
    bounds: &["minLength", "maxLength", "pattern"],
    formats: &[
        "date-time",
        "time",
        "date",
        "duration",
        "email",
        "hostname",
        "uri",
        "ipv4",
        "ipv6",
        "uuid",
    ],
};

/// OpenAI's, and what a compatible server that has the same takes.
///
/// **Provisional**: as its page of structured outputs says, read 2026-12-28.
pub(crate) const OPENAI: Rules = Rules {
    names_every_field: true,
    whole_is_an_object: true,
    recursion: true,
    maps: false,
    bounds: &[
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minItems",
        "maxItems",
        "minLength",
        "maxLength",
        "pattern",
    ],
    formats: &[
        "date-time",
        "time",
        "date",
        "duration",
        "email",
        "hostname",
        "ipv4",
        "ipv6",
        "uuid",
    ],
};

/// Google's, which drops what it does not hold to without a word, so that is said
/// in words here.
///
/// **Provisional**: as its page of structured outputs says, read 2026-12-28.
pub(crate) const GOOGLE: Rules = Rules {
    names_every_field: false,
    whole_is_an_object: false,
    recursion: true,
    maps: true,
    bounds: &["minimum", "maximum", "minItems", "maxItems"],
    formats: &["date-time", "time", "date"],
};

/// The most of a schema OpenAI takes: how deep it nests, how many fields it
/// names, and how many values it lists.
const DEEPEST: usize = 10;
const MOST_FIELDS: usize = 5_000;
const MOST_VALUES: usize = 1_000;

/// How deep a schema is followed at all, so that none runs the host out of
/// stack.
const FOLLOWED: usize = 64;

/// `schema` as a provider of `rules` takes it, every value of which is held to
/// as far as the provider can hold a model to it; nothing where it cannot be
/// written so.
pub(crate) fn fitted(schema: &Value, rules: &Rules) -> Option<Value> {
    let mut fitting = Fitting {
        rules: *rules,
        root: schema,
        used: Vec::new(),
        fields: 0,
        values: 0,
    };
    if rules.whole_is_an_object && !is_object(schema.as_object()?) {
        return None;
    }
    let mut whole = fitting.fit(schema, 0)?;
    // Each definition met on the way, and those they lead to in turn.
    let mut definitions = Map::new();
    let mut at = 0;
    while let Some(name) = fitting.used.get(at).cloned() {
        let definition = definition(schema, &name)?;
        definitions.insert(name.clone(), fitting.fit(definition, 0)?);
        at += 1;
    }
    if !rules.recursion && circular(&definitions) {
        return None;
    }
    if !definitions.is_empty() {
        whole["$defs"] = Value::Object(definitions);
    }
    (fitting.fields <= MOST_FIELDS && fitting.values <= MOST_VALUES).then_some(whole)
}

/// The schemas a server refused to hold its model to, though they were written as
/// its pages say: it is asked for none of them again, so its deployment is one that
/// cannot hold to them, and routing says what then becomes of a call that asks.
#[derive(Debug, Default)]
pub(crate) struct Refused(std::sync::Mutex<std::collections::HashSet<String>>);

impl Refused {
    fn held(&self) -> std::sync::MutexGuard<'_, std::collections::HashSet<String>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether `schema` is one of them.
    pub(crate) fn holds(&self, schema: &Value) -> bool {
        let held = self.held();
        !held.is_empty() && held.contains(&schema.to_string())
    }

    /// `error`, a call's that asked for `schema`: where it is the schema its
    /// server refused, noted, and worth trying again, routed as one that this
    /// deployment cannot hold to.
    pub(crate) fn noting(&self, schema: Option<&Value>, error: ProviderError) -> ProviderError {
        let about = |said: &str| {
            let said = said.to_lowercase();
            [
                "schema",
                "output_config",
                "text.format",
                "response_format",
                "grammar",
            ]
            .iter()
            .any(|word| said.contains(word))
        };
        let tools = |said: &str| said.contains("tools") || said.contains("function");
        let named = error.param().unwrap_or_default();
        let of_the_answer = about(named) && !tools(named)
            || named.is_empty() && about(&error.message) && !tools(&error.message);
        match schema.filter(|_| refused_as_asked(&error) && of_the_answer) {
            Some(schema) => {
                self.held().insert(schema.to_string());
                ProviderError {
                    class: ErrorClass::UnsupportedParameter,
                    ..error
                }
                .with_should_retry(true)
            }
            None => error,
        }
    }
}

/// `arguments`, a call's of a tool of `schema`, as the tool takes them: each null
/// that stands for a field left out taken out, and otherwise as the model wrote
/// them.
pub(crate) fn arguments_given(arguments: String, schema: &Value) -> String {
    let Ok(given @ Value::Object(_)) = serde_json::from_str::<Value>(&arguments) else {
        return arguments;
    };
    let judged = without_absent(given.clone(), schema);
    if judged == given {
        arguments
    } else {
        judged.to_string()
    }
}

/// The most examples of a call a tool is sent with, each being read at every
/// call.
///
/// **Provisional.**
const MOST_EXAMPLES: usize = 3;

/// `schema` without the examples it gives of itself, and those of them that
/// hold: a provider refuses a request that shows its model a call its own schema
/// would not take.
pub(crate) fn exemplified(schema: &Value) -> (Cow<'_, Value>, Vec<Value>) {
    use crate::validation::SchemaValidator as _;
    let Some(given) = schema.get("examples") else {
        return (Cow::Borrowed(schema), Vec::new());
    };
    let mut bare = schema.clone();
    if let Some(map) = bare.as_object_mut() {
        map.remove("examples");
    }
    let judge = crate::validation::JsonSchemaValidator::new();
    let held = given
        .as_array()
        .into_iter()
        .flatten()
        .filter(|example| example.is_object() && judge.validate(&bare, example).is_ok())
        .take(MOST_EXAMPLES)
        .cloned()
        .collect();
    (Cow::Owned(bare), held)
}

/// `tool`'s description and schema for a provider with no place of its own for
/// examples of a call: they are said after what the tool does.
pub(crate) fn told(tool: &crate::contract::ToolDescriptor) -> (String, Cow<'_, Value>) {
    let (schema, examples) = exemplified(&tool.input_schema);
    let mut said = tool.description.clone();
    for example in examples {
        said.push_str(&format!("\nFor example: {example}"));
    }
    (said, schema)
}

/// The definition `name` of `root`, under either name JSON Schema has given
/// them.
fn definition<'s>(root: &'s Value, name: &str) -> Option<&'s Value> {
    ["$defs", "definitions"]
        .into_iter()
        .find_map(|place| root[place].get(name))
}

/// The definition `reference` names, where it names one of its own schema's.
fn named(reference: &str) -> Option<&str> {
    let name = reference
        .strip_prefix("#/$defs/")
        .or_else(|| reference.strip_prefix("#/definitions/"))?;
    // One written with an escape, or a path within a definition, is no name.
    (!name.is_empty() && !name.contains(['/', '~', '%'])).then_some(name)
}

/// Whether any of `definitions` leads back to itself.
fn circular(definitions: &Map<String, Value>) -> bool {
    fn refers(value: &Value, found: &mut Vec<String>) {
        match value {
            Value::Object(map) => {
                if let Some(name) = map.get("$ref").and_then(Value::as_str).and_then(named) {
                    found.push(name.to_owned());
                }
                map.values().for_each(|value| refers(value, found));
            }
            Value::Array(items) => items.iter().for_each(|value| refers(value, found)),
            _ => {}
        }
    }
    definitions.keys().any(|start| {
        let mut seen: Vec<String> = Vec::new();
        let mut ahead = vec![start.clone()];
        while let Some(name) = ahead.pop() {
            let mut next = Vec::new();
            if let Some(definition) = definitions.get(&name) {
                refers(definition, &mut next);
            }
            if next.contains(start) {
                return true;
            }
            for name in next {
                if !seen.contains(&name) {
                    seen.push(name.clone());
                    ahead.push(name);
                }
            }
        }
        false
    })
}

/// Whether `map` is an object's schema.
fn is_object(map: &Map<String, Value>) -> bool {
    match map.get("type") {
        Some(Value::String(kind)) => kind == "object",
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "object"),
        _ => map.contains_key("properties"),
    }
}

/// One schema on its way to being fitted.
struct Fitting<'s> {
    rules: Rules,
    root: &'s Value,
    /// The definitions referred to so far, each once.
    used: Vec<String>,
    fields: usize,
    values: usize,
}

impl Fitting<'_> {
    fn fit(&mut self, schema: &Value, depth: usize) -> Option<Value> {
        // `true` takes any value and `false` none.
        let map = schema.as_object()?;
        if depth > FOLLOWED || self.rules.names_every_field && depth > DEEPEST {
            return None;
        }
        let mut words: Vec<String> = Vec::new();
        if let Some(said) = map.get("description").and_then(Value::as_str) {
            words.push(said.to_owned());
        }
        if let Some(reference) = map.get("$ref") {
            return self.refer(reference.as_str()?, map);
        }
        // One of several is any of them, and where only one holds the host says
        // so.
        if let Some(branches) = map.get("anyOf").or_else(|| map.get("oneOf")) {
            return self.any_of(branches.as_array()?, map, words, depth);
        }
        if let Some(parts) = map.get("allOf") {
            let merged = merged(parts.as_array()?, map)?;
            return self.fit(&merged, depth + 1);
        }
        let mut out = Map::new();
        let kinds = self.kinds(map, &mut out)?;
        let is = |kind: &str| kinds.iter().any(|held| held == kind);
        if is("object") {
            self.object(map, &mut out, &mut words, depth)?;
        }
        if is("array") {
            out.insert("items".into(), self.fit(map.get("items")?, depth + 1)?);
            // A list of parts each of its own kind has no form here.
            if map.contains_key("prefixItems") {
                return None;
            }
        }
        self.bounds(map, &mut out, &mut words);
        if !words.is_empty() {
            out.insert("description".into(), Value::String(words.join(" ")));
        }
        if let Some(title) = map.get("title").filter(|title| title.is_string()) {
            out.insert("title".into(), title.clone());
        }
        Some(Value::Object(out))
    }

    /// The kinds of value `map` takes, written into `out` with the values it
    /// lists; nothing where it takes any.
    fn kinds(
        &mut self,
        map: &Map<String, Value>,
        out: &mut Map<String, Value>,
    ) -> Option<Vec<String>> {
        let listed: Option<Vec<Value>> = match (map.get("enum"), map.get("const")) {
            (Some(values), _) => Some(values.as_array()?.clone()),
            (None, Some(value)) => Some(vec![value.clone()]),
            (None, None) => None,
        };
        if let Some(values) = &listed {
            // A value of parts is not one a provider lists.
            if values.is_empty() || values.iter().any(|v| v.is_object() || v.is_array()) {
                return None;
            }
            self.values += values.len();
            out.insert("enum".into(), Value::Array(values.clone()));
        }
        let kinds: Vec<String> = match map.get("type") {
            Some(Value::String(kind)) => vec![kind.clone()],
            Some(Value::Array(kinds)) => kinds
                .iter()
                .map(|kind| kind.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            Some(_) => return None,
            None => match &listed {
                Some(values) => {
                    let mut kinds: Vec<String> = Vec::new();
                    for value in values {
                        let kind = kind_of(value).to_owned();
                        if !kinds.contains(&kind) {
                            kinds.push(kind);
                        }
                    }
                    kinds
                }
                None if map.contains_key("properties") => vec!["object".to_owned()],
                None if map.contains_key("items") => vec!["array".to_owned()],
                None => return None,
            },
        };
        out.insert(
            "type".into(),
            match kinds.as_slice() {
                [] => return None,
                [kind] => json!(kind),
                kinds => json!(kinds),
            },
        );
        Some(kinds)
    }

    /// A reference, by itself: what else its schema says of the value is the
    /// host's to check, but for a word on it.
    fn refer(&mut self, reference: &str, map: &Map<String, Value>) -> Option<Value> {
        if reference == "#" {
            return (self.rules.recursion && self.rules.whole_is_an_object)
                .then(|| json!({ "$ref": "#" }));
        }
        let name = named(reference)?;
        definition(self.root, name)?;
        if map.keys().any(|key| key == "properties" || key == "items") {
            return None;
        }
        if !self.used.iter().any(|used| used == name) {
            self.used.push(name.to_owned());
        }
        Some(json!({ "$ref": format!("#/$defs/{name}") }))
    }

    fn any_of(
        &mut self,
        branches: &[Value],
        map: &Map<String, Value>,
        words: Vec<String>,
        depth: usize,
    ) -> Option<Value> {
        // Beside an object's own fields, the branches only say more of it: which
        // fields go together, as a rule. The fields are held to, and the rule is
        // the host's to check.
        if map.contains_key("properties") {
            let mut alone = map.clone();
            alone.remove("anyOf");
            alone.remove("oneOf");
            return self.fit(&Value::Object(alone), depth);
        }
        let kind = map.get("type");
        let fitted: Vec<Value> = branches
            .iter()
            .map(|branch| match (kind, branch.as_object()) {
                (Some(kind), Some(branch))
                    if !branch.contains_key("type") && !branch.contains_key("$ref") =>
                {
                    let mut branch = branch.clone();
                    branch.insert("type".into(), kind.clone());
                    self.fit(&Value::Object(branch), depth + 1)
                }
                _ => self.fit(branch, depth + 1),
            })
            .collect::<Option<_>>()?;
        let mut out = Map::new();
        out.insert("anyOf".into(), Value::Array(fitted));
        if !words.is_empty() {
            out.insert("description".into(), Value::String(words.join(" ")));
        }
        Some(Value::Object(out))
    }

    /// An object's fields, each held to, and no other allowed.
    fn object(
        &mut self,
        map: &Map<String, Value>,
        out: &mut Map<String, Value>,
        words: &mut Vec<String>,
        depth: usize,
    ) -> Option<()> {
        let none = Map::new();
        let properties = match map.get("properties") {
            Some(properties) => properties.as_object()?,
            None => &none,
        };
        // Keys no one named may be asked for: a map from anything, or fields
        // beside those named.
        let mut others = Value::Bool(false);
        let closed = match map.get("additionalProperties") {
            Some(Value::Bool(false)) => true,
            None => !properties.is_empty(),
            Some(kind @ Value::Object(_)) if self.rules.maps => {
                others = self.fit(kind, depth + 1)?;
                true
            }
            Some(_) => false,
        };
        if !closed || map.contains_key("patternProperties") {
            return None;
        }
        self.fields += properties.len();
        let required: Vec<&str> = map
            .get("required")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        // One said to be required that is named nowhere can never be given.
        if required.iter().any(|name| !properties.contains_key(*name)) {
            return None;
        }
        let mut fields = Map::new();
        for (name, field) in properties {
            let mut fitted = self.fit(field, depth + 1)?;
            if self.rules.names_every_field && !required.contains(&name.as_str()) {
                fitted = or_null(fitted);
            }
            fields.insert(name.clone(), fitted);
        }
        let named: Vec<Value> = properties
            .keys()
            .filter(|name| self.rules.names_every_field || required.contains(&name.as_str()))
            .map(|name| json!(name))
            .collect();
        out.insert("properties".into(), Value::Object(fields));
        out.insert("required".into(), Value::Array(named));
        out.insert("additionalProperties".into(), others);
        for (bound, said) in [("minProperties", "at least"), ("maxProperties", "at most")] {
            if let Some(count) = map.get(bound).and_then(Value::as_u64) {
                words.push(format!("Has {said} {count} fields."));
            }
        }
        Some(())
    }

    /// The bounds `map` puts on a value: held to where the provider can, and said
    /// in words where it cannot.
    fn bounds(
        &self,
        map: &Map<String, Value>,
        out: &mut Map<String, Value>,
        words: &mut Vec<String>,
    ) {
        for (bound, said) in [
            ("minimum", "At least"),
            ("maximum", "At most"),
            ("exclusiveMinimum", "More than"),
            ("exclusiveMaximum", "Less than"),
            ("multipleOf", "A multiple of"),
        ] {
            if let Some(value) = map.get(bound).filter(|value| value.is_number()) {
                if self.rules.bounds.contains(&bound) {
                    out.insert(bound.into(), value.clone());
                } else {
                    words.push(format!("{said} {value}."));
                }
            }
        }
        for (bound, said) in [("minItems", "At least"), ("maxItems", "At most")] {
            if let Some(count) = map.get(bound).and_then(Value::as_u64) {
                if self.rules.bounds.contains(&bound) || bound == "minItems" && count < 2 {
                    out.insert(bound.into(), json!(count));
                } else {
                    words.push(format!("{said} {count} items."));
                }
            }
        }
        for (bound, said) in [("minLength", "At least"), ("maxLength", "At most")] {
            if let Some(count) = map.get(bound).filter(|count| count.is_u64()) {
                if self.rules.bounds.contains(&bound) {
                    out.insert(bound.into(), count.clone());
                } else {
                    words.push(format!("{said} {count} characters."));
                }
            }
        }
        if let Some(pattern) = map.get("pattern").and_then(Value::as_str) {
            if self.rules.bounds.contains(&"pattern") && plain(pattern) {
                out.insert("pattern".into(), json!(pattern));
            } else {
                words.push(format!("Matches the regular expression {pattern}"));
            }
        }
        if let Some(format) = map.get("format").and_then(Value::as_str) {
            if self.rules.formats.contains(&format) {
                out.insert("format".into(), json!(format));
            } else {
                words.push(format!("In the form of a {format}."));
            }
        }
        if map.get("uniqueItems") == Some(&Value::Bool(true)) {
            words.push("No two the same.".to_owned());
        }
    }
}

/// The name JSON Schema gives the kind of `value`.
const fn kind_of(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// Whether a provider's grammar takes `pattern`: no reference back, no looking
/// ahead or behind, and no word's edge.
fn plain(pattern: &str) -> bool {
    let mut escaped = false;
    for c in pattern.chars() {
        if escaped {
            if c.is_ascii_digit() || matches!(c, 'b' | 'B' | 'k' | 'p' | 'P') {
                return false;
            }
            escaped = false;
        } else {
            escaped = c == '\\';
        }
    }
    !pattern.contains("(?")
}

/// `schema`, or null.
fn or_null(schema: Value) -> Value {
    let null = json!({ "type": "null" });
    let Value::Object(mut map) = schema else {
        return schema;
    };
    if let Some(Value::Array(branches)) = map.get_mut("anyOf") {
        if !branches.contains(&null) {
            branches.push(null);
        }
        return Value::Object(map);
    }
    // A reference stands by itself, and what it says is not this field's to
    // change.
    if map.contains_key("$ref") {
        return json!({ "anyOf": [map, null] });
    }
    if let Some(Value::Array(values)) = map.get_mut("enum")
        && !values.contains(&Value::Null)
    {
        values.push(Value::Null);
    }
    let kinds = match map.get("type") {
        Some(Value::String(kind)) if kind != "null" => json!([kind, "null"]),
        Some(Value::Array(kinds)) if !kinds.iter().any(|kind| kind == "null") => {
            let mut kinds = kinds.clone();
            kinds.push(json!("null"));
            Value::Array(kinds)
        }
        _ => return Value::Object(map),
    };
    map.insert("type".into(), kinds);
    Value::Object(map)
}

/// `parts`, every one of which holds, as one schema with what `map` says beside
/// them; nothing where they are not all plain objects, or say different things of
/// the same.
fn merged(parts: &[Value], map: &Map<String, Value>) -> Option<Value> {
    let mut whole = map.clone();
    whole.remove("allOf");
    let alone = whole
        .keys()
        .all(|key| matches!(key.as_str(), "title" | "description" | "default"));
    if let ([part], true) = (parts, alone) {
        let mut part = part.as_object()?.clone();
        for (key, value) in whole {
            part.entry(key).or_insert(value);
        }
        return Some(Value::Object(part));
    }
    for part in parts {
        for (key, value) in part.as_object()? {
            match (key.as_str(), whole.get_mut(key)) {
                ("$ref" | "anyOf" | "oneOf" | "allOf", _) => return None,
                (_, None) => {
                    whole.insert(key.clone(), value.clone());
                }
                ("properties", Some(held)) => {
                    let held = held.as_object_mut()?;
                    for (name, field) in value.as_object()? {
                        if held.get(name).is_some_and(|was| was != field) {
                            return None;
                        }
                        held.insert(name.clone(), field.clone());
                    }
                }
                ("required", Some(held)) => {
                    let held = held.as_array_mut()?;
                    for name in value.as_array()? {
                        if !held.contains(name) {
                            held.push(name.clone());
                        }
                    }
                }
                ("title" | "description" | "default", Some(_)) => {}
                (_, Some(held)) if held == value => {}
                (_, Some(_)) => return None,
            }
        }
    }
    Some(Value::Object(whole))
}

/// `value`, written to `schema` as a provider that names every field was given it,
/// with each null that stands for a field left out taken out: one of a field
/// `schema` does not require, and does not let be null.
pub(crate) fn without_absent(mut value: Value, schema: &Value) -> Value {
    leave_out(&mut value, schema, schema, 0);
    value
}

/// What `schema`'s reference names, or itself.
fn resolved<'s>(schema: &'s Value, root: &'s Value) -> &'s Value {
    match schema["$ref"].as_str() {
        Some("#") => root,
        Some(reference) => named(reference)
            .and_then(|name| definition(root, name))
            .unwrap_or(schema),
        None => schema,
    }
}

fn leave_out(value: &mut Value, schema: &Value, root: &Value, depth: usize) {
    if depth > FOLLOWED {
        return;
    }
    let schema = resolved(schema, root);
    for part in schema["allOf"].as_array().into_iter().flatten() {
        leave_out(value, part, root, depth + 1);
    }
    match value {
        Value::Object(fields) => {
            // Of several, the one whose fields these are.
            let several = schema["anyOf"]
                .as_array()
                .or_else(|| schema["oneOf"].as_array());
            let of_these = several.into_iter().flatten().find(|branch| {
                let branch = resolved(branch, root);
                fields
                    .keys()
                    .all(|name| branch["properties"].get(name).is_some())
            });
            let required = |name: &str| {
                schema["required"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|required| required == name))
            };
            let named = schema["properties"].as_object();
            fields.retain(|name, held| {
                let Some(field) = named.and_then(|named| named.get(name)) else {
                    return true;
                };
                if held.is_null() && !required(name) && !takes_null(field, root, 0) {
                    return false;
                }
                leave_out(held, field, root, depth + 1);
                true
            });
            if let Some(branch) = of_these {
                leave_out(value, branch, root, depth + 1);
            }
        }
        Value::Array(items) => {
            for item in items {
                leave_out(item, &schema["items"], root, depth + 1);
            }
        }
        _ => {}
    }
}

/// Whether `schema` lets a value be null.
fn takes_null(schema: &Value, root: &Value, depth: usize) -> bool {
    if depth > FOLLOWED {
        return true;
    }
    let schema = resolved(schema, root);
    let Some(map) = schema.as_object() else {
        return schema != &Value::Bool(false);
    };
    if let Some(values) = map.get("enum").and_then(Value::as_array) {
        return values.contains(&Value::Null);
    }
    if let Some(value) = map.get("const") {
        return value.is_null();
    }
    for several in ["anyOf", "oneOf"] {
        if let Some(branches) = map.get(several).and_then(Value::as_array) {
            return branches
                .iter()
                .any(|branch| takes_null(branch, root, depth + 1));
        }
    }
    if let Some(parts) = map.get("allOf").and_then(Value::as_array) {
        return parts.iter().all(|part| takes_null(part, root, depth + 1));
    }
    match map.get("type") {
        Some(Value::String(kind)) => kind == "null",
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind == "null"),
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::validation::{JsonSchemaValidator, SchemaValidator as _};

    fn object(properties: Value, required: Value) -> Value {
        json!({ "type": "object", "properties": properties, "required": required,
                "additionalProperties": false })
    }

    // An object's keys are closed where it names them and left alone where any
    // may be asked for, and what else a provider wants said of it is said.
    #[test]
    fn an_object_is_closed_where_it_names_its_keys() {
        let open = json!({ "type": "object", "properties": { "n": { "type": "integer" } } });
        assert_eq!(
            fitted(&open, &ANTHROPIC),
            Some(object(json!({ "n": { "type": "integer" } }), json!([])))
        );
        assert_eq!(
            fitted(&open, &OPENAI),
            Some(object(
                json!({ "n": { "type": ["integer", "null"] } }),
                json!(["n"])
            ))
        );
        for any in [
            json!({ "type": "object" }),
            json!({ "type": "object", "additionalProperties": { "type": "string" } }),
            json!({ "type": "object", "properties": { "n": { "type": "integer" } },
                    "additionalProperties": true }),
            json!({ "type": "object", "properties": { "n": {} } }),
            json!({ "type": "object", "properties": { "n": true } }),
            json!({ "type": "object", "properties": { "n": { "type": "array" } } }),
            json!({ "type": "object", "properties": { "n": { "type": "string" } },
                    "required": ["m"] }),
        ] {
            assert_eq!(fitted(&any, &ANTHROPIC), None, "{any}");
            assert_eq!(fitted(&any, &OPENAI), None, "{any}");
        }
        // A name is no keyword, and data is no schema.
        let named = object(
            json!({ "minimum": { "type": "integer" },
                    "k": { "type": "string", "enum": ["$ref", "not"] } }),
            json!(["minimum", "k"]),
        );
        assert_eq!(fitted(&named, &ANTHROPIC), Some(named.clone()));
        assert_eq!(fitted(&named, &OPENAI), Some(named));
    }

    // A bound a provider cannot hold to is said in words, and one it can is kept.
    #[test]
    fn a_bound_is_held_to_or_said_in_words() {
        let schema = object(
            json!({
                "n": { "type": "integer", "minimum": 1, "description": "How many." },
                "s": { "type": "string", "maxLength": 9, "format": "uri", "pattern": "^a(?=b)" },
                "l": { "type": "array", "items": { "type": "string" }, "minItems": 1,
                       "maxItems": 3, "uniqueItems": true },
            }),
            json!(["n", "s", "l"]),
        );
        let anthropic = fitted(&schema, &ANTHROPIC).unwrap();
        let fields = &anthropic["properties"];
        assert_eq!(
            fields["n"],
            json!({ "type": "integer", "description": "How many. At least 1." })
        );
        assert_eq!(fields["s"]["format"], "uri");
        assert_eq!(fields["s"]["maxLength"], 9);
        assert!(fields["s"].get("pattern").is_none());
        assert_eq!(fields["l"]["minItems"], 1);
        assert_eq!(
            fields["l"]["description"],
            "At most 3 items. No two the same."
        );
        let openai = fitted(&schema, &OPENAI).unwrap();
        assert_eq!(openai["properties"]["n"]["minimum"], 1);
        assert_eq!(openai["properties"]["l"]["maxItems"], 3);
        assert_eq!(
            openai["properties"]["s"]["description"],
            "Matches the regular expression ^a(?=b) In the form of a uri."
        );
    }

    // One of several is any of them; several that all hold are one; a definition
    // is followed, and one that leads back to itself only where a provider follows
    // it too.
    #[test]
    fn one_of_several_and_what_is_defined_apart_are_written_as_each_takes_them() {
        let choice = object(
            json!({ "at": { "oneOf": [{ "$ref": "#/definitions/place" }, { "type": "null" }] } }),
            json!(["at"]),
        );
        let mut choice = choice;
        choice["definitions"] = json!({ "place": object(json!({ "x": { "type": "number" } }),
                                                        json!(["x"])) });
        let fit = fitted(&choice, &ANTHROPIC).unwrap();
        assert_eq!(
            fit["properties"]["at"]["anyOf"][0],
            json!({ "$ref": "#/$defs/place" })
        );
        assert_eq!(fit["$defs"]["place"]["required"], json!(["x"]));
        assert!(fit.get("definitions").is_none());

        let both = json!({ "allOf": [
            { "type": "object", "properties": { "a": { "type": "string" } }, "required": ["a"] },
            { "type": "object", "properties": { "b": { "type": "string" } }, "required": ["b"] },
        ]});
        let fit = fitted(&both, &ANTHROPIC).unwrap();
        assert_eq!(fit["required"], json!(["a", "b"]));

        let mut tree = object(
            json!({ "of": { "type": "array", "items": { "$ref": "#/$defs/node" } } }),
            json!(["of"]),
        );
        tree["$defs"] = json!({ "node": object(
            json!({ "next": { "anyOf": [{ "$ref": "#/$defs/node" }, { "type": "null" }] } }),
            json!(["next"]),
        )});
        assert_eq!(fitted(&tree, &ANTHROPIC), None);
        assert!(fitted(&tree, &OPENAI).is_some());
        for outside in [
            "https://example.com/a.json",
            "#/$defs/missing",
            "#/properties/of",
        ] {
            let schema = object(json!({ "a": { "$ref": outside } }), json!(["a"]));
            assert_eq!(fitted(&schema, &OPENAI), None, "{outside}");
        }
        // Rules on which fields go together are the host's to check.
        let rule = json!({ "type": "object", "properties": { "a": { "type": "string" },
                           "b": { "type": "string" } },
                           "oneOf": [{ "required": ["a"] }, { "required": ["b"] }] });
        assert!(fitted(&rule, &OPENAI).is_some());
    }

    // The whole of what OpenAI is asked for is an object, no deeper and with no
    // more in it than it takes.
    #[test]
    fn what_is_past_a_providers_size_is_not_sent() {
        let list = json!({ "type": "array", "items": { "type": "string" } });
        assert!(fitted(&list, &ANTHROPIC).is_some());
        assert_eq!(fitted(&list, &OPENAI), None);
        let mut deep = json!({ "type": "string" });
        for _ in 0..11 {
            deep = object(json!({ "a": deep }), json!(["a"]));
        }
        assert!(fitted(&deep, &ANTHROPIC).is_some());
        assert_eq!(fitted(&deep, &OPENAI), None);
        let many: Vec<String> = (0..1_001).map(|n| n.to_string()).collect();
        let wide = object(
            json!({ "a": { "type": "string", "enum": many } }),
            json!(["a"]),
        );
        assert_eq!(fitted(&wide, &OPENAI), None);
    }

    // What comes back to a schema so written is judged by the one given: a null
    // that stands for a field left out goes, one the schema allows stays, and then
    // the value holds.
    #[test]
    fn a_null_for_a_field_left_out_is_taken_out_before_a_value_is_judged() {
        let mut schema = json!({
            "type": "object",
            "properties": {
                "name": { "type": "string" },
                "note": { "type": "string" },
                "until": { "type": ["string", "null"] },
                "of": { "type": "array", "items": { "$ref": "#/$defs/part" } },
                "at": { "anyOf": [{ "$ref": "#/$defs/part" },
                                  { "type": "object", "properties": { "y": { "type": "integer" } } }] },
            },
            "required": ["name"],
        });
        schema["$defs"] = json!({ "part": { "type": "object", "properties": {
            "n": { "type": "integer" }, "k": { "type": "string", "enum": ["a"] } } } });
        assert!(fitted(&schema, &OPENAI).is_some());
        let given = json!({ "name": "x", "note": null, "until": null,
                            "of": [{ "n": 1, "k": null }], "at": { "y": null } });
        let judged = without_absent(given, &schema);
        assert_eq!(
            judged,
            json!({ "name": "x", "until": null, "of": [{ "n": 1 }], "at": {} })
        );
        JsonSchemaValidator.validate(&schema, &judged).unwrap();
        // One the schema requires is wrong, and stays to be found so.
        let wrong = without_absent(json!({ "name": null }), &schema);
        assert_eq!(wrong, json!({ "name": null }));
    }
}
