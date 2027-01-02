// Based on open-rmbt-server by RTR-NetTest (Apache-2.0), modified. See NOTICE.

//! JSON for the events and the HTTP answers.

use serde_json::Value;
use std::fmt::Display;

/// A JSON object. Unlike that of `serde_json`, it keeps the order of its fields.
pub struct Json(String);

impl Json {
    pub fn new() -> Self {
        Self(String::new())
    }

    /// `value` is JSON already.
    fn field(mut self, key: &str, value: impl Display) -> Self {
        let before = if self.0.is_empty() { '{' } else { ',' };
        self.0.push_str(&format!("{before}\"{key}\":{value}"));
        self
    }

    pub fn str(self, key: &str, value: &str) -> Self {
        self.field(key, Value::from(value))
    }

    pub fn int(self, key: &str, value: u64) -> Self {
        self.field(key, value)
    }

    pub fn bool(self, key: &str, value: bool) -> Self {
        self.field(key, value)
    }

    pub fn float(self, key: &str, value: f64) -> Self {
        self.field(key, format!("{value:.3}"))
    }

    pub fn done(self) -> String {
        self.0 + "}"
    }
}
