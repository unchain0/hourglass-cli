//! Localized Telegram messages and date formatting.
//!
//! Message bundles are the TOML files shared with the previous Go service.
//! Their bodies use the small subset of Go template syntax present in those
//! files (`{{.Field}}`, `{{if eq ...}}...{{else}}...{{end}}` and
//! `{{range ...}}...{{end}}`).

use std::collections::HashMap;
use std::sync::LazyLock;

use chrono::NaiveDate;
use serde_json::Value;

pub const SUPPORTED_LOCALES: [&str; 4] = ["en", "pt-BR", "es", "fr"];

const EN: &str = include_str!("../locales/en.toml");
const PT_BR: &str = include_str!("../locales/pt-BR.toml");
const ES: &str = include_str!("../locales/es.toml");
const FR: &str = include_str!("../locales/fr.toml");

type Bundle = HashMap<String, HashMap<String, String>>;

fn parse_bundle(raw: &str) -> Bundle {
    let mut bundle = Bundle::new();
    let Ok(parsed) = toml::from_str::<toml::Value>(raw) else {
        return bundle;
    };
    let Some(table) = parsed.as_table() else {
        return bundle;
    };
    for (key, value) in table {
        let Some(entry) = value.as_table() else {
            continue;
        };
        if let Some(other) = entry.get("other").and_then(toml::Value::as_str) {
            bundle.insert(key.clone(), HashMap::from([("other".into(), other.into())]));
        }
    }
    bundle
}

static BUNDLES: LazyLock<HashMap<&'static str, Bundle>> = LazyLock::new(|| {
    HashMap::from([
        ("en", parse_bundle(EN)),
        ("pt-BR", parse_bundle(PT_BR)),
        ("es", parse_bundle(ES)),
        ("fr", parse_bundle(FR)),
    ])
});

fn bundles() -> &'static HashMap<&'static str, Bundle> {
    &BUNDLES
}

/// Resolves a message id for the requested language, falling back to English
/// and then to the id itself.
#[must_use]
pub fn localize(lang: &str, message_id: &str, data: Option<&Value>) -> String {
    let all = bundles();
    let template = all
        .get(lang)
        .and_then(|bundle| bundle.get(message_id))
        .and_then(|entry| entry.get("other"))
        .or_else(|| {
            all.get("en")
                .and_then(|bundle| bundle.get(message_id))
                .and_then(|entry| entry.get("other"))
        });
    let Some(template) = template else {
        return message_id.to_string();
    };
    let fallback = Value::Object(serde_json::Map::new());
    let context = data.unwrap_or(&fallback);
    let tokens = tokenize(template);
    let mut cursor = 0;
    match parse_block(&tokens, &mut cursor, &[]) {
        Ok((nodes, _)) if cursor == tokens.len() => {
            render_nodes(&nodes, context).unwrap_or_else(|()| message_id.to_string())
        }
        _ => message_id.to_string(),
    }
}

#[derive(Debug, Clone)]
enum Token {
    Text(String),
    Tag(String),
}

fn tokenize(template: &str) -> Vec<Token> {
    let mut tokens = Vec::new();
    let mut rest = template;
    while let Some(open) = rest.find("{{") {
        if open > 0 {
            tokens.push(Token::Text(rest[..open].to_string()));
        }
        let after = &rest[open + 2..];
        let Some(close) = after.find("}}") else {
            tokens.push(Token::Text(rest[open..].to_string()));
            return tokens;
        };
        tokens.push(Token::Tag(after[..close].trim().to_string()));
        rest = &after[close + 2..];
    }
    if !rest.is_empty() {
        tokens.push(Token::Text(rest.to_string()));
    }
    tokens
}

#[derive(Debug, Clone)]
enum Node {
    Text(String),
    Field(String),
    IfEq {
        field: String,
        expected: String,
        then_nodes: Vec<Self>,
        else_nodes: Vec<Self>,
    },
    Range {
        field: String,
        body: Vec<Self>,
    },
}

fn field_name(tag: &str) -> Option<String> {
    tag.strip_prefix('.').map(ToString::to_string)
}

fn parse_string_literal(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        return Some(raw[1..raw.len() - 1].to_string());
    }
    None
}

/// Parses nodes until one of `stops` (or EOF). Returns the stop tag that ended
/// the block, or `None` at EOF.
fn parse_block(
    tokens: &[Token],
    cursor: &mut usize,
    stops: &[&str],
) -> Result<(Vec<Node>, Option<String>), ()> {
    let mut nodes = Vec::new();
    while *cursor < tokens.len() {
        match &tokens[*cursor] {
            Token::Text(text) => {
                nodes.push(Node::Text(text.clone()));
                *cursor += 1;
            }
            Token::Tag(tag) => {
                let tag_trimmed = tag.trim();
                if stops.contains(&tag_trimmed) {
                    *cursor += 1;
                    return Ok((nodes, Some(tag_trimmed.to_string())));
                }
                if tag_trimmed == "else" || tag_trimmed == "end" {
                    // Unexpected terminator for this block.
                    return Err(());
                }
                if let Some(rest) = tag_trimmed.strip_prefix("if eq ") {
                    *cursor += 1;
                    let mut parts = rest.split_whitespace();
                    let field_tag = parts.next().ok_or(())?;
                    let expected_raw = parts.next().ok_or(())?;
                    if parts.next().is_some() {
                        return Err(());
                    }
                    let field = field_name(field_tag).ok_or(())?;
                    let expected = parse_string_literal(expected_raw).ok_or(())?;
                    let (then_nodes, stop) = parse_block(tokens, cursor, &["else", "end"])?;
                    let else_nodes = if stop.as_deref() == Some("else") {
                        let (nodes, stop) = parse_block(tokens, cursor, &["end"])?;
                        if stop.as_deref() != Some("end") {
                            return Err(());
                        }
                        nodes
                    } else {
                        Vec::new()
                    };
                    nodes.push(Node::IfEq {
                        field,
                        expected,
                        then_nodes,
                        else_nodes,
                    });
                } else if let Some(rest) = tag_trimmed.strip_prefix("range ") {
                    *cursor += 1;
                    let field = field_name(rest.trim()).ok_or(())?;
                    let (body, stop) = parse_block(tokens, cursor, &["end"])?;
                    if stop.as_deref() != Some("end") {
                        return Err(());
                    }
                    nodes.push(Node::Range { field, body });
                } else if let Some(field) = field_name(tag_trimmed) {
                    nodes.push(Node::Field(field));
                    *cursor += 1;
                } else {
                    return Err(());
                }
            }
        }
    }
    Ok((nodes, None))
}

fn field_value(current: &Value, field: &str) -> Value {
    current
        .as_object()
        .and_then(|object| object.get(field))
        .cloned()
        .unwrap_or(Value::Null)
}

fn scalar(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        Value::Bool(flag) => flag.to_string(),
        Value::Number(number) => number.to_string(),
        Value::Null => String::new(),
        Value::Array(_) | Value::Object(_) => value.to_string(),
    }
}

fn render_nodes(nodes: &[Node], current: &Value) -> Result<String, ()> {
    let mut out = String::new();
    for node in nodes {
        match node {
            Node::Text(text) => out.push_str(text),
            Node::Field(field) => out.push_str(&scalar(&field_value(current, field))),
            Node::IfEq {
                field,
                expected,
                then_nodes,
                else_nodes,
            } => {
                let value = field_value(current, field);
                if value.as_str() == Some(expected.as_str()) || scalar(&value) == *expected {
                    out.push_str(&render_nodes(then_nodes, current)?);
                } else {
                    out.push_str(&render_nodes(else_nodes, current)?);
                }
            }
            Node::Range { field, body } => {
                let value = field_value(current, field);
                let Some(items) = value.as_array() else {
                    continue;
                };
                for item in items {
                    out.push_str(&render_nodes(body, item)?);
                }
            }
        }
    }
    Ok(out)
}

/// Formats an ISO date (`YYYY-MM-DD`) according to the language locale.
#[must_use]
pub fn format_date(iso_date: &str, lang: &str) -> String {
    let Ok(date) = NaiveDate::parse_from_str(iso_date, "%Y-%m-%d") else {
        return iso_date.to_string();
    };
    let format = match lang {
        "pt-BR" | "es" | "fr" => "%d/%m/%Y",
        _ => "%m/%d/%Y",
    };
    date.format(format).to_string()
}
