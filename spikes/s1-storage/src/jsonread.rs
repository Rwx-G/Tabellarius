//! A minimal JSON reader for the spike's own output (the kill log), so a
//! resumed or re-summarized run reads fields, not substrings. It accepts
//! what `json.rs` writes: objects, arrays, strings with `\"`, `\\`, `\n`
//! and `\uXXXX` escapes, integers, decimals, booleans and null.

use crate::json::Json;

pub fn parse(text: &str) -> Result<Json, String> {
    let mut parser = Parser {
        bytes: text.as_bytes(),
        at: 0,
    };
    let value = parser.value()?;
    parser.blanks();
    if parser.at != parser.bytes.len() {
        return Err(format!("trailing bytes at {}", parser.at));
    }
    Ok(value)
}

/// The member `key` of an object.
pub fn member<'a>(json: &'a Json, key: &str) -> Option<&'a Json> {
    match json {
        Json::Obj(members) => members
            .iter()
            .find(|(name, _)| name == key)
            .map(|(_, value)| value),
        _ => None,
    }
}

pub fn member_u64(json: &Json, key: &str) -> Option<u64> {
    match member(json, key) {
        Some(Json::Int(value)) => u64::try_from(*value).ok(),
        _ => None,
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn blanks(&mut self) {
        while self.at < self.bytes.len() && self.bytes[self.at].is_ascii_whitespace() {
            self.at += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.blanks();
        if self.bytes.get(self.at) == Some(&byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(format!("expected {:?} at {}", byte as char, self.at))
        }
    }

    fn literal(&mut self, word: &str, value: Json) -> Result<Json, String> {
        if self.bytes[self.at..].starts_with(word.as_bytes()) {
            self.at += word.len();
            Ok(value)
        } else {
            Err(format!("bad literal at {}", self.at))
        }
    }

    fn value(&mut self) -> Result<Json, String> {
        self.blanks();
        match self.bytes.get(self.at) {
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string().map(Json::Str),
            Some(b't') => self.literal("true", Json::Bool(true)),
            Some(b'f') => self.literal("false", Json::Bool(false)),
            Some(b'n') => self.literal("null", Json::Null),
            Some(_) => self.number(),
            None => Err("unexpected end".to_owned()),
        }
    }

    fn object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut members = Vec::new();
        self.blanks();
        if self.bytes.get(self.at) == Some(&b'}') {
            self.at += 1;
            return Ok(Json::Obj(members));
        }
        loop {
            self.blanks();
            let key = self.string()?;
            self.expect(b':')?;
            members.push((key, self.value()?));
            self.blanks();
            match self.bytes.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(Json::Obj(members));
                }
                _ => return Err(format!("bad object at {}", self.at)),
            }
        }
    }

    fn array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.blanks();
        if self.bytes.get(self.at) == Some(&b']') {
            self.at += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.value()?);
            self.blanks();
            match self.bytes.get(self.at) {
                Some(b',') => self.at += 1,
                Some(b']') => {
                    self.at += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(format!("bad array at {}", self.at)),
            }
        }
    }

    fn string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let rest = std::str::from_utf8(&self.bytes[self.at..]).map_err(|e| e.to_string())?;
            let mut chars = rest.char_indices();
            let Some((_, character)) = chars.next() else {
                return Err("unterminated string".to_owned());
            };
            self.at += character.len_utf8();
            match character {
                '"' => return Ok(out),
                '\\' => {
                    let escape = *self.bytes.get(self.at).ok_or("unterminated escape")?;
                    self.at += 1;
                    match escape {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'n' => out.push('\n'),
                        b't' => out.push('\t'),
                        b'r' => out.push('\r'),
                        b'u' => {
                            let hex = std::str::from_utf8(
                                self.bytes.get(self.at..self.at + 4).ok_or("short \\u")?,
                            )
                            .map_err(|e| e.to_string())?;
                            let code = u32::from_str_radix(hex, 16).map_err(|e| e.to_string())?;
                            out.push(char::from_u32(code).unwrap_or('\u{fffd}'));
                            self.at += 4;
                        }
                        other => return Err(format!("bad escape {:?}", other as char)),
                    }
                }
                other => out.push(other),
            }
        }
    }

    fn number(&mut self) -> Result<Json, String> {
        let start = self.at;
        while self.at < self.bytes.len()
            && matches!(
                self.bytes[self.at],
                b'-' | b'+' | b'.' | b'e' | b'E' | b'0'..=b'9'
            )
        {
            self.at += 1;
        }
        let text = std::str::from_utf8(&self.bytes[start..self.at]).map_err(|e| e.to_string())?;
        if let Ok(integer) = text.parse::<i64>() {
            return Ok(Json::Int(integer));
        }
        text.parse::<f64>()
            .map(Json::Num)
            .map_err(|_| format!("bad number {text:?} at {start}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_json_rs_writes_reads_back() {
        let written = Json::obj()
            .with("pass", true)
            .with("acks", 3u64)
            .with("ms", 1.5)
            .with("note", "a \"quoted\"\nline\u{1}")
            .with("nested", Json::obj().with("pass", false))
            .with("list", vec![1u64, 2])
            .with("none", Json::Null)
            .render();
        let read = parse(&written.replace('\n', " ")).unwrap();
        assert_eq!(read.get_bool("pass"), Some(true));
        assert_eq!(member_u64(&read, "acks"), Some(3));
        assert!(matches!(member(&read, "ms"), Some(Json::Num(value)) if *value == 1.5));
        assert!(
            matches!(member(&read, "note"), Some(Json::Str(text)) if text == "a \"quoted\"\nline\u{1}")
        );
        assert_eq!(
            member(&read, "nested").and_then(|n| n.get_bool("pass")),
            Some(false)
        );
        assert!(matches!(member(&read, "list"), Some(Json::Arr(items)) if items.len() == 2));
        assert!(matches!(member(&read, "none"), Some(Json::Null)));
        assert!(parse("{\"a\": 1} x").is_err());
    }
}
