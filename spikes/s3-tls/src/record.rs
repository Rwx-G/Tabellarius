//! One JSON object per line on standard output: the evidence of every cell.
//! Keys keep their insertion order so the run scripts can match fragments
//! such as `"attempt":"hybrid"` with grep.

use std::fmt::Write as _;

enum Value {
    Str(String),
    Null,
    Bool(bool),
    Num(u64),
    List(Vec<String>),
}

#[derive(Default)]
pub struct Record(Vec<(&'static str, Value)>);

impl Record {
    pub fn str(mut self, key: &'static str, value: impl Into<String>) -> Self {
        self.0.push((key, Value::Str(value.into())));
        self
    }

    pub fn opt(mut self, key: &'static str, value: Option<String>) -> Self {
        self.0.push((key, value.map_or(Value::Null, Value::Str)));
        self
    }

    pub fn bool(mut self, key: &'static str, value: bool) -> Self {
        self.0.push((key, Value::Bool(value)));
        self
    }

    pub fn num(mut self, key: &'static str, value: u64) -> Self {
        self.0.push((key, Value::Num(value)));
        self
    }

    pub fn list(mut self, key: &'static str, value: Vec<String>) -> Self {
        self.0.push((key, Value::List(value)));
        self
    }

    pub fn emit(&self) {
        println!("{}", self.to_json());
    }

    pub fn to_json(&self) -> String {
        let mut out = String::from("{");
        for (index, (key, value)) in self.0.iter().enumerate() {
            if index > 0 {
                out.push(',');
            }
            quote(&mut out, key);
            out.push(':');
            match value {
                Value::Str(text) => quote(&mut out, text),
                Value::Null => out.push_str("null"),
                Value::Bool(flag) => out.push_str(if *flag { "true" } else { "false" }),
                Value::Num(number) => {
                    let _ = write!(out, "{number}");
                }
                Value::List(items) => {
                    out.push('[');
                    for (position, item) in items.iter().enumerate() {
                        if position > 0 {
                            out.push(',');
                        }
                        quote(&mut out, item);
                    }
                    out.push(']');
                }
            }
        }
        out.push('}');
        out
    }
}

fn quote(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 || c == '\u{7f}' => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_escaped_and_ordered() {
        let json = Record::default()
            .str("peer", "a\"b\\c\r\n\u{1}")
            .opt("group", None)
            .bool("final", true)
            .num("messages", 2)
            .list("offered", vec!["X25519MLKEM768".into(), "X25519".into()])
            .to_json();
        assert_eq!(
            json,
            r#"{"peer":"a\"b\\c\r\n\u0001","group":null,"final":true,"messages":2,"offered":["X25519MLKEM768","X25519"]}"#
        );
    }
}
