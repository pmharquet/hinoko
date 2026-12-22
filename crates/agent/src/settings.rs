//! The agent's settings that are on unless turned off.

/// Whether the setting `name` is on: only `0`, `false` or `no`, in any case,
/// turns it off.
pub fn is_on(name: &str) -> bool {
    on(std::env::var(name).ok().as_deref())
}

fn on(value: Option<&str>) -> bool {
    !value.is_some_and(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "0" | "false" | "no"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_are_on_unless_turned_off() {
        assert!(on(None));
        for value in ["", "true", "1", "off"] {
            assert!(on(Some(value)), "{value}");
        }
        for value in ["0", "false", "no", "FALSE", " No "] {
            assert!(!on(Some(value)), "{value}");
        }
    }
}
