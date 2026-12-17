// SPDX-License-Identifier: GPL-3.0-or-later
//! Hides the user's home folder in every event the agent sends to GlitchTip.
//!
//! An error text can hold a path, and a path in the home folder names the user.
//! Events are built in many places: messages, breadcrumbs, panics, stack
//! frames. One filter on the finished event covers all of them, and covers
//! code that someone adds later.

use sentry::protocol::Event;
use serde_json::Value;

/// `event` with the home folder of the user who runs the agent written as `~`.
///
/// The filter turns the event into JSON, so it reaches every text in it. It
/// drops the event when the event does not turn back: an event that the filter
/// cannot read is an event that the filter cannot clean.
pub fn hide_home_in_event(event: Event<'static>) -> Option<Event<'static>> {
    let home = dirs::home_dir().map(|h| h.to_string_lossy().into_owned());
    hide_home_in_event_of(event, home.as_deref())
}

fn hide_home_in_event_of(event: Event<'static>, home: Option<&str>) -> Option<Event<'static>> {
    let cleaned = serde_json::to_value(&event).and_then(|mut json| {
        hide_home_in_json(&mut json, home);
        serde_json::from_value(json)
    });
    match cleaned {
        Ok(event) => Some(event),
        Err(e) => {
            log::warn!("an event was not sent, because its home folder could not be hidden: {e}");
            None
        }
    }
}

fn hide_home_in_json(value: &mut Value, home: Option<&str>) {
    match value {
        Value::String(text) => *text = hide_home_in_text(text, home),
        Value::Array(items) => items
            .iter_mut()
            .for_each(|item| hide_home_in_json(item, home)),
        Value::Object(map) => map
            .values_mut()
            .for_each(|item| hide_home_in_json(item, home)),
        _ => {}
    }
}

/// `text` with the home folder as `~`, in each form a path takes in a text.
/// A Windows path shows each backslash twice when a program prints it with
/// `{:?}`, as the lock path text does. Some programs write it with slashes.
fn hide_home_in_text(text: &str, home: Option<&str>) -> String {
    let mut clean = super::redact_home(text, home);
    if let Some(home) = home.filter(|h| h.contains('\\')) {
        clean = super::redact_home(&clean, Some(&home.replace('\\', "\\\\")));
        clean = super::redact_home(&clean, Some(&home.replace('\\', "/")));
    }
    clean
}

#[cfg(test)]
mod tests {
    use super::*;
    use sentry::protocol::{Breadcrumb, Exception, Frame, Stacktrace};

    fn event_with(text: &str) -> Event<'static> {
        let mut event = Event {
            message: Some(text.to_string()),
            ..Default::default()
        };
        event.breadcrumbs.values.push(Breadcrumb {
            message: Some(text.to_string()),
            data: [("stderr".to_string(), text.into())].into(),
            ..Default::default()
        });
        event.exception.values.push(Exception {
            ty: "panic".to_string(),
            value: Some(text.to_string()),
            stacktrace: Some(Stacktrace {
                frames: vec![Frame {
                    abs_path: Some(text.to_string()),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        });
        event.extra.insert("path".to_string(), text.into());
        event
    }

    #[test]
    fn the_message_the_breadcrumb_the_panic_and_the_extra_data_lose_the_home_folder() {
        let text = "\"/Users/alex/Library/com.klaay.app/lock\": denied";
        let clean = hide_home_in_event_of(event_with(text), Some("/Users/alex")).unwrap();
        let sent = serde_json::to_string(&clean).unwrap();
        assert!(!sent.contains("alex"), "{sent}");
        assert_eq!(
            clean.message.as_deref(),
            Some("\"~/Library/com.klaay.app/lock\": denied")
        );
        assert_eq!(
            clean.breadcrumbs.values[0].message.as_deref(),
            clean.message.as_deref()
        );
        assert_eq!(
            clean.exception.values[0].value.as_deref(),
            clean.message.as_deref()
        );
    }

    #[test]
    fn a_windows_path_printed_with_debug_loses_the_home_folder() {
        let text = r#""C:\\Users\\alex\\AppData\\x": denied, C:\Users\alex\y, C:/Users/alex/z"#;
        let clean = hide_home_in_event_of(event_with(text), Some(r"C:\Users\alex")).unwrap();
        let sent = serde_json::to_string(&clean).unwrap();
        assert!(!sent.contains("alex"), "{sent}");
        assert_eq!(
            clean.message.as_deref(),
            Some(r#""~\\AppData\\x": denied, ~\y, ~/z"#)
        );
    }

    #[test]
    fn a_text_with_no_home_folder_stays_as_it_is() {
        let event = event_with("keychain_token_load_failed: no entry");
        let clean = hide_home_in_event_of(event.clone(), Some("/Users/alex")).unwrap();
        assert_eq!(sent_text(&clean), sent_text(&event));
    }

    #[test]
    fn no_home_folder_changes_nothing() {
        let event = event_with("/Users/alex/x");
        let none = hide_home_in_event_of(event.clone(), None).unwrap();
        let root = hide_home_in_event_of(event.clone(), Some("/")).unwrap();
        assert_eq!(sent_text(&none), sent_text(&event));
        assert_eq!(sent_text(&root), sent_text(&event));
    }

    // The round trip through JSON cuts a time stamp to the microsecond, so
    // compare what the event sends, not the struct.
    fn sent_text(event: &Event<'static>) -> String {
        serde_json::to_string(event).unwrap()
    }
}
