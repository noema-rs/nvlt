use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};

const CLEAR_AFTER: Duration = Duration::from_secs(20);

pub struct Clipboard {
    handle: Option<arboard::Clipboard>,
    copied: Option<(SecretString, Instant)>,
}

impl Clipboard {
    pub fn new() -> Self {
        Self {
            handle: None,
            copied: None,
        }
    }

    pub fn copy(&mut self, value: &str) -> Result<(), String> {
        if self.handle.is_none() {
            self.handle = arboard::Clipboard::new().ok();
        }
        let Some(handle) = self.handle.as_mut() else {
            return Err("clipboard unavailable (no display or clipboard service)".into());
        };
        handle
            .set_text(value.to_owned())
            .map_err(|e| format!("clipboard error: {e}"))?;
        self.copied = Some((SecretString::new(value.to_owned()), Instant::now()));
        Ok(())
    }

    pub fn tick(&mut self) {
        let mut clear = false;
        if let Some((value, copied_at)) = &self.copied {
            if copied_at.elapsed() >= CLEAR_AFTER {
                if let Some(handle) = self.handle.as_mut() {
                    if handle.get_text().ok().as_deref() == Some(value.expose_secret().as_str()) {
                        let _ = handle.set_text(String::new());
                    }
                }
                clear = true;
            }
        }
        if clear {
            self.copied = None;
        }
    }
}
