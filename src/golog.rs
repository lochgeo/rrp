use crate::locks::LockExt;
use crate::timeutil;
use std::io::Write;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Mutex;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Debug = 0,
    Info = 1,
    Warn = 2,
    Error = 3,
}

#[derive(Clone, Debug)]
pub enum LogVal {
    Str(String),
    Int(i64),
    UInt(u64),
    Float(f64),
    Bool(bool),
}

impl From<&str> for LogVal {
    fn from(s: &str) -> Self {
        LogVal::Str(s.to_string())
    }
}
impl From<String> for LogVal {
    fn from(s: String) -> Self {
        LogVal::Str(s)
    }
}
impl From<i64> for LogVal {
    fn from(v: i64) -> Self {
        LogVal::Int(v)
    }
}
impl From<u64> for LogVal {
    fn from(v: u64) -> Self {
        LogVal::UInt(v)
    }
}
impl From<f64> for LogVal {
    fn from(v: f64) -> Self {
        LogVal::Float(v)
    }
}
impl From<bool> for LogVal {
    fn from(v: bool) -> Self {
        LogVal::Bool(v)
    }
}

#[derive(Debug)]
pub struct Logger {
    level: AtomicU8,
    out: Mutex<std::io::Stdout>,
    silenced: bool,
}

impl Logger {
    pub fn new(level: Level) -> Self {
        Logger {
            level: AtomicU8::new(level as u8),
            out: Mutex::new(std::io::stdout()),
            silenced: false,
        }
    }

    pub fn discard() -> Self {
        Logger {
            level: AtomicU8::new(Level::Error as u8),
            out: Mutex::new(std::io::stdout()),
            silenced: true,
        }
    }

    pub fn enabled(&self, level: Level) -> bool {
        (level as u8) >= self.level.load(Ordering::Relaxed)
    }

    pub fn log(&self, level: Level, msg: &str, fields: &[(&str, LogVal)]) {
        if self.silenced || !self.enabled(level) {
            return;
        }
        let level_name = match level {
            Level::Debug => "DEBUG",
            Level::Info => "INFO",
            Level::Warn => "WARN",
            Level::Error => "ERROR",
        };
        let mut line = String::with_capacity(128 + fields.len() * 24);
        line.push_str("{\"time\":");
        line.push_str(
            &serde_json::to_string(&timeutil::format_rfc3339_nano(timeutil::now_unix_nanos()))
                .unwrap(),
        );
        line.push_str(",\"level\":");
        line.push_str(&serde_json::to_string(level_name).unwrap());
        line.push_str(",\"msg\":");
        line.push_str(&serde_json::to_string(msg).unwrap());
        for (k, v) in fields {
            line.push(',');
            line.push_str(&serde_json::to_string(k).unwrap());
            line.push(':');
            match v {
                LogVal::Str(s) => line.push_str(&serde_json::to_string(s).unwrap()),
                LogVal::Int(i) => line.push_str(&i.to_string()),
                LogVal::UInt(u) => line.push_str(&u.to_string()),
                LogVal::Float(f) => {
                    if f.is_finite() {
                        line.push_str(&format!("{f}"));
                    } else {
                        line.push_str("null");
                    }
                }
                LogVal::Bool(b) => line.push_str(if *b { "true" } else { "false" }),
            }
        }
        line.push_str("}\n");
        let mut w = self.out.lock_recover();
        let _ = w.write_all(line.as_bytes());
        let _ = w.flush();
    }

    pub fn info(&self, msg: &str, fields: &[(&str, LogVal)]) {
        self.log(Level::Info, msg, fields);
    }
    pub fn warn(&self, msg: &str, fields: &[(&str, LogVal)]) {
        self.log(Level::Warn, msg, fields);
    }
    pub fn error(&self, msg: &str, fields: &[(&str, LogVal)]) {
        self.log(Level::Error, msg, fields);
    }
    #[allow(dead_code)]
    pub fn debug(&self, msg: &str, fields: &[(&str, LogVal)]) {
        self.log(Level::Debug, msg, fields);
    }
}
