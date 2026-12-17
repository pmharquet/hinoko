//! Reads the JSON object a model wrote, leniently. Models asked for JSON
//! still wrap it in a code fence, put a sentence before or after it, think
//! aloud first (`<think>…</think>`) or leave a trailing comma.

use serde_json::{Map, Value};

/// The JSON object `text` holds, if any.
pub fn object(text: &str) -> Option<Map<String, Value>> {
    let text = without_thinking(text);
    let text = text.trim();
    let candidates = [Some(text), unfenced(text), braced(text)];
    for candidate in candidates.into_iter().flatten() {
        if let Some(object) =
            parse(candidate).or_else(|| parse(&without_trailing_commas(candidate)))
        {
            return Some(object);
        }
    }
    None
}

fn parse(text: &str) -> Option<Map<String, Value>> {
    match serde_json::from_str(text).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

/// The text without the reasoning blocks some models write first; an
/// unclosed one hides everything after it.
fn without_thinking(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find("<think>") {
        out.push_str(&rest[..start]);
        match rest[start..].find("</think>") {
            Some(end) => rest = &rest[start + end + "</think>".len()..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

/// The inside of the first code fence (```json … ```).
fn unfenced(text: &str) -> Option<&str> {
    let start = text.find("```")?;
    let inside = &text[start + 3..];
    // The fence's language, up to the end of its line.
    let inside = match inside.find('\n') {
        Some(line) if !inside[..line].contains('{') => &inside[line + 1..],
        _ => inside,
    };
    let end = inside.find("```").unwrap_or(inside.len());
    Some(inside[..end].trim())
}

/// From the first `{` to the last `}`.
fn braced(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    (start < end).then(|| &text[start..=end])
}

/// The text without the commas just before a `}` or `]`, outside strings.
fn without_trailing_commas(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut in_string = false;
    let mut escaped = false;
    for (at, c) in text.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
        } else if c == '"' {
            in_string = true;
        } else if c == ',' {
            let next = text[at + 1..].trim_start().chars().next();
            if matches!(next, Some('}' | ']')) {
                continue;
            }
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(text: &str) -> Option<Value> {
        object(text).map(Value::Object)
    }

    #[test]
    fn reads_a_plain_object() {
        assert_eq!(read(r#"{"ok": true}"#), Some(json!({"ok": true})));
        assert_eq!(read("  \n{\"ok\":1}\n"), Some(json!({"ok": 1})));
    }

    #[test]
    fn reads_an_object_in_a_code_fence() {
        let text = "```json\n{\"cause\": \"disk full\"}\n```";
        assert_eq!(read(text), Some(json!({"cause": "disk full"})));
        let bare = "Here it is:\n```\n{\"cause\": \"oom\"}\n```\nHope it helps.";
        assert_eq!(read(bare), Some(json!({"cause": "oom"})));
    }

    #[test]
    fn reads_an_object_among_sentences() {
        let text = "Sure! The answer is {\"steps\": [\"a\", \"b\"]} as asked.";
        assert_eq!(read(text), Some(json!({"steps": ["a", "b"]})));
    }

    #[test]
    fn skips_the_reasoning_first() {
        let text = "<think>The user wants {json}. Let me think.</think>\n{\"ok\": true}";
        assert_eq!(read(text), Some(json!({"ok": true})));
        // Still thinking when the output cap cut it.
        assert_eq!(read("<think>{\"ok\": true} maybe"), None);
    }

    #[test]
    fn forgives_trailing_commas_outside_strings() {
        let text = r#"{"steps": ["a", "b",], "note": "x,}",}"#;
        assert_eq!(
            read(text),
            Some(json!({"steps": ["a", "b"], "note": "x,}"}))
        );
        let escaped = r#"{"a": "say \",]\"",}"#;
        assert_eq!(read(escaped), Some(json!({"a": "say \",]\""})));
    }

    #[test]
    fn finds_no_object_where_there_is_none() {
        assert_eq!(read(""), None);
        assert_eq!(read("No idea."), None);
        assert_eq!(read("[1, 2]"), None);
        assert_eq!(read("\"text\""), None);
        assert_eq!(read("{\"cut\": \"in the midd"), None);
        assert_eq!(read("} {"), None);
    }
}
