//! A question a program asks part way through its work: a form of a few
//! fields, put in words for whoever answers, and an answer in words put back in
//! the form.
//!
//! The one who answers is an agent or a person writing a line, never someone
//! filling a form in, so the words say what each answer may be and the answer
//! is read as leniently as it can be without guessing: a choice by its title,
//! its number or its value, and any other words where the form has room for
//! them.

use serde_json::{Map, Value};

/// The most fields read of one form. **Provisional**: a question is one or a
/// few, and what is past them is said to have been left out.
pub const MAX_FIELDS: usize = 16;

/// The most choices read of one field. **Provisional**.
pub const MAX_CHOICES: usize = 64;

/// The longest address of a page put to a person. **Provisional**: a sign-in's
/// is a few hundred bytes.
pub const MAX_ADDRESS: usize = 4096;

/// The one field of a question whether a page was opened.
const OPENED: &str = "opened";

/// One choice of a field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Choice {
    /// What the program is sent when it is chosen.
    pub value: String,
    /// What it is called.
    pub title: String,
}

/// What a field takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldKind {
    /// One of these, or as many as apply.
    Choice {
        /// The choices.
        choices: Vec<Choice>,
        /// Whether more than one may be chosen.
        many: bool,
    },
    /// Any words.
    Text,
    /// Yes or no.
    YesNo,
    /// A number, whole or not.
    Number {
        /// Whether only a whole one.
        whole: bool,
    },
}

/// One field of a question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Field {
    /// The form's name for it.
    pub key: String,
    /// What it asks.
    pub title: String,
    /// What it takes.
    pub kind: FieldKind,
    /// The form's name for the field that takes other words in place of one of
    /// this one's choices, where the form has one.
    pub other: Option<String>,
}

/// A question, as the program's form asks it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Question {
    /// What the program says above its form.
    pub message: String,
    /// Its fields, in the form's order.
    pub fields: Vec<Field>,
}

impl Question {
    /// Read a form: its message, and the flat schema that describes it.
    #[must_use]
    pub fn read(message: &str, schema: &Value) -> Self {
        let mut fields: Vec<Field> = Vec::new();
        let properties = schema.get("properties").and_then(Value::as_object);
        for (key, field) in properties.into_iter().flatten().take(MAX_FIELDS * 2) {
            // A field for other words belongs to the choice it is named
            // after, and is no question of its own.
            if let Some(base) = key.strip_suffix("_other")
                && let Some(asked) = fields
                    .iter_mut()
                    .find(|f| f.key == base && matches!(f.kind, FieldKind::Choice { .. }))
            {
                asked.other = Some(key.clone());
                continue;
            }
            if fields.len() == MAX_FIELDS {
                break;
            }
            let title = ["title", "description"]
                .iter()
                .find_map(|name| field.get(*name).and_then(Value::as_str))
                .filter(|title| !title.trim().is_empty())
                .unwrap_or(key);
            fields.push(Field {
                key: key.clone(),
                title: title.trim().to_owned(),
                kind: kind(field),
                other: None,
            });
        }
        Self {
            message: message.trim().to_owned(),
            fields,
        }
    }

    /// That its person open the page `url` as it works: put as a question of yes
    /// or no, since only a person opens one, having read where it leads. `None`
    /// for an address that is no page's.
    #[must_use]
    pub fn page(message: &str, url: &str) -> Option<Self> {
        let is_a_page = ["https://", "http://"].iter().any(|web| {
            url.get(..web.len())
                .is_some_and(|scheme| scheme.eq_ignore_ascii_case(web))
        });
        if !is_a_page
            || url.len() > MAX_ADDRESS
            || url.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return None;
        }
        let message = message.trim();
        let said = if message.is_empty() {
            String::new()
        } else {
            format!("What it says of it: {message}\n")
        };
        Some(Self {
            message: String::new(),
            fields: vec![Field {
                key: OPENED.to_owned(),
                title: format!(
                    "It asks that its person open a page in their browser: {url}\n{said}Only a \
                     person can: ask yours, showing them the whole address, and say that signing \
                     in there, or allowing something, may give it to this program. Has it been \
                     opened?"
                ),
                kind: FieldKind::YesNo,
                other: None,
            }],
        })
    }

    /// Whether `filled`, the answer to a question [`Question::page`] put, says
    /// that it was opened.
    #[must_use]
    pub fn opened(filled: &Value) -> bool {
        filled.get(OPENED).and_then(Value::as_bool) == Some(true)
    }

    /// The question in words, with what each part of it takes: what an agent or
    /// a person is asked.
    #[must_use]
    pub fn words(&self) -> String {
        let mut out = String::new();
        let numbered = self.fields.len() > 1;
        // What a program says above a form of one question is seldom more than
        // that it has one.
        if self.fields.is_empty() || numbered {
            out.push_str(&self.message);
            out.push('\n');
        }
        for (at, field) in self.fields.iter().enumerate() {
            if numbered {
                out.push_str(&format!("{}. ", at + 1));
            }
            out.push_str(&field.title);
            out.push('\n');
            match &field.kind {
                FieldKind::Choice { choices, many } => {
                    for (n, choice) in choices.iter().enumerate() {
                        out.push_str(&format!("   {}) {}\n", letter(n), choice.title));
                    }
                    out.push_str(match (many, field.other.is_some()) {
                        (true, true) => "   (any of these, separated by commas, or other words)\n",
                        (true, false) => "   (any of these, separated by commas)\n",
                        (false, true) => "   (one of these, or other words)\n",
                        (false, false) => "   (one of these)\n",
                    });
                }
                FieldKind::YesNo => out.push_str("   (yes or no)\n"),
                FieldKind::Number { .. } => out.push_str("   (a number)\n"),
                FieldKind::Text => {}
            }
        }
        if numbered {
            out.push_str("Answer each on a line of its own, as `1. ...`.\n");
        }
        out.trim_end().to_owned()
    }

    /// The form filled in from `answer`, or why it cannot be, for whoever
    /// answered to answer again.
    ///
    /// # Errors
    ///
    /// Returns what an answer that does not fit should have been.
    pub fn fill(&self, answer: &str) -> Result<Value, String> {
        let answer = answer.trim();
        if answer.is_empty() {
            return Err("an answer has words".to_owned());
        }
        let mut content = Map::new();
        match self.fields.as_slice() {
            [] => {}
            [field] => fill_one(field, answer, &mut content)?,
            fields => {
                let lines = numbered_lines(answer, fields.len());
                if lines.iter().all(Option::is_none) {
                    return Err(format!(
                        "it asked {} things: answer each on a line of its own, as `1. ...`",
                        fields.len()
                    ));
                }
                for (at, (field, line)) in fields.iter().zip(&lines).enumerate() {
                    let Some(line) = line else {
                        return Err(format!("{}. {} was not answered", at + 1, field.title));
                    };
                    fill_one(field, line, &mut content)
                        .map_err(|why| format!("{}. {why}", at + 1))?;
                }
            }
        }
        Ok(Value::Object(content))
    }
}

fn letter(n: usize) -> char {
    // Past the alphabet the choices are named by their titles alone.
    char::from_u32('a' as u32 + u32::try_from(n).unwrap_or(26))
        .filter(char::is_ascii_lowercase)
        .unwrap_or('-')
}

fn choices(field: &Value) -> Vec<Choice> {
    let text = |value: &Value| match value {
        Value::String(text) => Some(text.clone()),
        Value::Number(number) => Some(number.to_string()),
        _ => None,
    };
    let titled = ["oneOf", "anyOf"]
        .iter()
        .find_map(|name| field.get(*name).and_then(Value::as_array));
    if let Some(titled) = titled {
        return titled
            .iter()
            .filter_map(|choice| {
                let value = choice.get("const").and_then(text)?;
                let title = choice
                    .get("title")
                    .and_then(Value::as_str)
                    .map_or_else(|| value.clone(), str::to_owned);
                Some(Choice { value, title })
            })
            .take(MAX_CHOICES)
            .collect();
    }
    field
        .get("enum")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(text)
        .take(MAX_CHOICES)
        .map(|value| Choice {
            title: value.clone(),
            value,
        })
        .collect()
}

fn kind(field: &Value) -> FieldKind {
    match field.get("type").and_then(Value::as_str) {
        Some("boolean") => FieldKind::YesNo,
        Some("integer") => FieldKind::Number { whole: true },
        Some("number") => FieldKind::Number { whole: false },
        Some("array") => {
            let choices = field.get("items").map(choices).unwrap_or_default();
            if choices.is_empty() {
                FieldKind::Text
            } else {
                FieldKind::Choice {
                    choices,
                    many: true,
                }
            }
        }
        _ => {
            let choices = choices(field);
            if choices.is_empty() {
                FieldKind::Text
            } else {
                FieldKind::Choice {
                    choices,
                    many: false,
                }
            }
        }
    }
}

/// The choice `answer` names: by its title or its value, or by its letter or
/// its number in the list as shown, whatever the case.
fn chosen<'a>(choices: &'a [Choice], answer: &str) -> Option<&'a Choice> {
    let said = answer
        .trim()
        .trim_end_matches(['.', ')'])
        .trim_matches(['`', '"', '\'']);
    let same = |a: &str| a.trim().eq_ignore_ascii_case(said);
    choices
        .iter()
        .find(|choice| same(&choice.title))
        .or_else(|| {
            let mut letters = said.chars();
            let (Some(only), None) = (letters.next(), letters.next()) else {
                return None;
            };
            (0..choices.len())
                .find(|n| letter(*n) == only.to_ascii_lowercase())
                .and_then(|n| choices.get(n))
        })
        .or_else(|| choices.iter().find(|choice| same(&choice.value)))
        .or_else(|| {
            said.parse::<usize>()
                .ok()
                .and_then(|n| choices.get(n.checked_sub(1)?))
        })
}

fn fill_one(field: &Field, answer: &str, content: &mut Map<String, Value>) -> Result<(), String> {
    let answer = answer.trim();
    match &field.kind {
        FieldKind::Text => {
            content.insert(field.key.clone(), answer.into());
        }
        FieldKind::YesNo => {
            let said = answer.trim_end_matches('.').to_ascii_lowercase();
            let yes = match said.as_str() {
                "yes" | "y" | "true" => true,
                "no" | "n" | "false" => false,
                _ => return Err(format!("{} takes yes or no", field.title)),
            };
            content.insert(field.key.clone(), yes.into());
        }
        FieldKind::Number { whole } => {
            let number = if *whole {
                answer.parse::<i64>().ok().map(Value::from)
            } else {
                answer
                    .parse::<f64>()
                    .ok()
                    .and_then(serde_json::Number::from_f64)
                    .map(Value::Number)
            };
            let number = number.ok_or_else(|| format!("{} takes a number", field.title))?;
            content.insert(field.key.clone(), number);
        }
        FieldKind::Choice { choices, many } => {
            let named = if *many {
                // The whole answer may itself be the title of one with a comma.
                chosen(choices, answer).map_or_else(
                    || {
                        answer
                            .split([',', '\n'])
                            .filter(|part| !part.trim().is_empty())
                            .map(|part| chosen(choices, part))
                            .collect::<Option<Vec<_>>>()
                    },
                    |one| Some(vec![one]),
                )
            } else {
                chosen(choices, answer).map(|one| vec![one])
            };
            match (named, &field.other) {
                (Some(named), _) if *many => {
                    content.insert(
                        field.key.clone(),
                        named
                            .iter()
                            .map(|choice| Value::from(choice.value.clone()))
                            .collect(),
                    );
                }
                (Some(named), _) if !named.is_empty() => {
                    content.insert(field.key.clone(), named[0].value.clone().into());
                }
                (_, Some(other)) => {
                    content.insert(other.clone(), answer.into());
                }
                _ => {
                    let titles: Vec<&str> = choices.iter().map(|c| c.title.as_str()).collect();
                    return Err(format!(
                        "{} takes one of: {}",
                        field.title,
                        titles.join("; ")
                    ));
                }
            }
        }
    }
    Ok(())
}

/// The lines of an answer to several questions, each by the number it starts
/// with; what follows a line up to the next number belongs to it.
fn numbered_lines(answer: &str, count: usize) -> Vec<Option<String>> {
    let mut out: Vec<Option<String>> = vec![None; count];
    let mut current: Option<usize> = None;
    for line in answer.lines() {
        let digits = line.trim_start();
        let end = digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len());
        let numbered = digits[..end]
            .parse::<usize>()
            .ok()
            .filter(|n| (1..=count).contains(n))
            .and_then(|n| {
                digits[end..]
                    .strip_prefix(['.', ')', ':'])
                    .map(|rest| (n - 1, rest.trim()))
            });
        if let Some((at, rest)) = numbered {
            out[at] = Some(rest.to_owned());
            current = Some(at);
        } else if let Some(text) = current.and_then(|at| out[at].as_mut()) {
            text.push('\n');
            text.push_str(line);
        }
    }
    out.into_iter()
        .map(|line| line.map(|l| l.trim().to_owned()).filter(|l| !l.is_empty()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The form Antigravity's program sends for one question with choices.
    fn colour() -> Question {
        Question::read(
            "The agent has a question.",
            &json!({"type": "object", "properties": {
                "q1": {"type": "string", "title": "Which colour?", "oneOf": [
                    {"const": "1", "title": "red"}, {"const": "2", "title": "green"},
                    {"const": "3", "title": "blue"}]},
                "q1_other": {"type": "string", "title": "Other",
                             "description": "Optional free-form answer"}}}),
        )
    }

    #[test]
    fn a_question_is_put_in_words_with_its_choices() {
        assert_eq!(
            colour().words(),
            "Which colour?\n   a) red\n   b) green\n   c) blue\n   (one of these, or other words)"
        );
    }

    #[test]
    fn a_choice_is_named_by_its_title_its_letter_or_its_number() {
        for said in ["green", " Green. ", "`green`", "b", "B)", "2"] {
            assert_eq!(colour().fill(said).unwrap(), json!({"q1": "2"}), "{said:?}");
        }
    }

    // An answer is never both a choice and other words: a program asked
    // about both, and asked again which was meant.
    #[test]
    fn other_words_go_where_the_form_has_room_and_never_beside_a_choice() {
        assert_eq!(
            colour().fill("a dark teal").unwrap(),
            json!({"q1_other": "a dark teal"})
        );
        let mut closed = colour();
        closed.fields[0].other = None;
        let why = closed.fill("a dark teal").unwrap_err();
        assert_eq!(why, "Which colour? takes one of: red; green; blue");
    }

    #[test]
    fn several_questions_are_answered_by_number_and_none_is_skipped() {
        let asked = Question::read(
            "Before I start:",
            &json!({"type": "object", "properties": {
                "a_name": {"type": "string", "title": "What is it called?"},
                "b_keep": {"type": "boolean", "title": "Keep the old one?"},
                "c_parts": {"type": "array", "title": "Which parts?", "items":
                    {"type": "string", "enum": ["cli", "tui", "docs"]}},
                "d_tries": {"type": "integer", "title": "How many tries?"}}}),
        );
        assert!(
            asked
                .words()
                .starts_with("Before I start:\n1. What is it called?\n2. Keep")
        );
        assert_eq!(
            asked
                .fill("1. oath\nand more\n2) no\n3: docs, a\n4. 3")
                .unwrap(),
            json!({"a_name": "oath\nand more", "b_keep": false,
                   "c_parts": ["docs", "cli"], "d_tries": 3})
        );
        for (said, why) in [
            ("oath, no, docs", "it asked 4 things"),
            ("1. oath\n2. no\n4. 3", "3. Which parts? was not answered"),
            (
                "1. oath\n2. maybe\n3. docs\n4. 3",
                "2. Keep the old one? takes yes or no",
            ),
            (
                "1. oath\n2. no\n3. gui\n4. 3",
                "3. Which parts? takes one of: cli; tui; docs",
            ),
            (
                "1. oath\n2. no\n3. docs\n4. some",
                "4. How many tries? takes a number",
            ),
        ] {
            let refused = asked.fill(said).unwrap_err();
            assert!(refused.starts_with(why), "{said:?}: {refused}");
        }
    }

    #[test]
    fn a_form_without_fields_is_a_question_still_and_an_empty_answer_is_none() {
        let bare = Question::read("Shall I go on?", &json!({}));
        assert_eq!(bare.words(), "Shall I go on?");
        assert_eq!(bare.fill("yes").unwrap(), json!({}));
        assert!(bare.fill("  \n").is_err());
        assert!(colour().fill("").is_err());
    }

    #[test]
    fn a_form_is_read_only_so_far() {
        let many: Map<String, Value> = (0..100)
            .map(|n| (format!("f{n:03}"), json!({"type": "string"})))
            .collect();
        let read = Question::read("", &json!({"properties": many}));
        assert_eq!(read.fields.len(), MAX_FIELDS);
        let choices: Vec<String> = (0..200).map(|n| format!("c{n}")).collect();
        let read = Question::read("", &json!({"properties": {"a": {"enum": choices}}}));
        let FieldKind::Choice { choices, .. } = &read.fields[0].kind else {
            panic!("a choice");
        };
        assert_eq!(choices.len(), MAX_CHOICES);
        assert!(read.words().contains("   -) c40"), "past the alphabet");
        assert_eq!(read.fill("c40").unwrap(), json!({"a": "c40"}));
    }
}
