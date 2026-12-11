//! What the plugin sends to one key, dial or settings panel. In the plugin
//! that is an openaction `Instance`; an `Instance` can only come from
//! OpenDeck, so tests record the calls on a `testing::RecordingSurface`.

use async_trait::async_trait;
use openaction::{Instance, OpenActionResult};
use serde_json::Value;

#[async_trait]
pub trait Surface: Send + Sync {
    fn instance_id(&self) -> &str;
    /// Sets the native title drawn over the key image.
    async fn set_title(&self, title: String) -> OpenActionResult<()>;
    /// Sets the key image (an SVG data URL).
    async fn set_image(&self, image: String) -> OpenActionResult<()>;
    /// Sets a dial's touch-strip feedback.
    async fn set_feedback(&self, feedback: &Value) -> OpenActionResult<()>;
    /// Sends a message to the instance's open settings panel.
    async fn send_to_property_inspector(&self, message: Value) -> OpenActionResult<()>;
}

#[async_trait]
impl Surface for Instance {
    fn instance_id(&self) -> &str {
        &self.instance_id
    }

    async fn set_title(&self, title: String) -> OpenActionResult<()> {
        Instance::set_title(self, Some(title), None).await
    }

    async fn set_image(&self, image: String) -> OpenActionResult<()> {
        Instance::set_image(self, Some(image), None).await
    }

    async fn set_feedback(&self, feedback: &Value) -> OpenActionResult<()> {
        Instance::set_feedback(self, feedback).await
    }

    async fn send_to_property_inspector(&self, message: Value) -> OpenActionResult<()> {
        Instance::send_to_property_inspector(self, message).await
    }
}

#[cfg(test)]
pub mod testing {
    use super::*;
    use std::sync::Mutex;

    /// One call made on a `RecordingSurface`.
    #[derive(Debug, Clone, PartialEq)]
    pub enum Sent {
        Title(String),
        Image(String),
        Feedback(Value),
        Panel(Value),
    }

    /// Records every call; with `failing` each call is recorded and then
    /// fails, like a dropped OpenDeck connection.
    #[derive(Default)]
    pub struct RecordingSurface {
        id: String,
        failing: bool,
        sent: Mutex<Vec<Sent>>,
    }

    impl RecordingSurface {
        pub fn new(id: &str) -> Self {
            Self {
                id: id.into(),
                ..Self::default()
            }
        }

        pub fn failing(id: &str) -> Self {
            Self {
                failing: true,
                ..Self::new(id)
            }
        }

        pub fn sent(&self) -> Vec<Sent> {
            self.sent.lock().unwrap().clone()
        }

        fn record(&self, s: Sent) -> OpenActionResult<()> {
            self.sent.lock().unwrap().push(s);
            if self.failing {
                let e = serde_json::from_str::<Value>("connection lost").unwrap_err();
                return Err(e.into());
            }
            Ok(())
        }
    }

    #[async_trait]
    impl Surface for RecordingSurface {
        fn instance_id(&self) -> &str {
            &self.id
        }

        async fn set_title(&self, title: String) -> OpenActionResult<()> {
            self.record(Sent::Title(title))
        }

        async fn set_image(&self, image: String) -> OpenActionResult<()> {
            self.record(Sent::Image(image))
        }

        async fn set_feedback(&self, feedback: &Value) -> OpenActionResult<()> {
            self.record(Sent::Feedback(feedback.clone()))
        }

        async fn send_to_property_inspector(&self, message: Value) -> OpenActionResult<()> {
            self.record(Sent::Panel(message))
        }
    }
}
