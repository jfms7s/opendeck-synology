//! The settings panel's side channel. The panel saves a key's own settings
//! directly (`setSettings`). Anything plugin-wide or secret - connection,
//! password, 2FA code, certificate trust, temperature unit - comes through
//! here, so the password never lands in a settings file.
//!
//! Payloads are never logged: they can carry the password.

use crate::dsm::session::{OTP_MAX_DIGITS, OTP_MIN_DIGITS, is_otp_code};
use crate::metric::{Fields, Metric};
use crate::metrics;
use crate::secrets::{Stored, in_flatpak};
use crate::services::Services;
use crate::settings::{Connection, TempUnit};
use crate::status::ConnStatus;
use crate::surface::Surface;
use futures::FutureExt;
use openaction::OpenActionResult;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

// Debug only in tests: a derived Debug would print the password.
#[derive(Deserialize, PartialEq)]
#[cfg_attr(test, derive(Debug))]
#[serde(tag = "event", rename_all = "camelCase")]
pub enum Request {
    GetState,
    SaveConnection {
        host: String,
        /// Checked by `port()`, so a bad value gets an answer instead of
        /// failing the whole message.
        port: Value,
        // A panel from before 0.7.0 also sends `https`; serde ignores it:
        // every saved connection is HTTPS.
        account: String,
        #[serde(default)]
        password: Option<String>,
    },
    SubmitOtp {
        code: String,
    },
    /// The fingerprint the panel showed - the one the user compared.
    TrustCertificate {
        fingerprint: String,
    },
    SetTempUnit {
        unit: TempUnit,
    },
}

/// Drops whatever surrounds a pasted 2FA code: " 123 456\n" -> "123456".
pub fn normalise_otp(code: &str) -> String {
    code.chars().filter(|c| !c.is_whitespace()).collect()
}

/// A TCP port: a whole number from 1 to 65535.
fn port(v: &Value) -> Option<u16> {
    v.as_u64()
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p != 0)
}

/// The `state` message the settings panel renders. The JSON shape is the
/// panel's contract (`assets/propertyInspector/index.html`).
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StateMessage<'a> {
    event: &'static str,
    connection: PanelConnection,
    has_password: bool,
    /// Where the password really is, so the panel never claims a keyring
    /// it couldn't use (`Stored::name`).
    password_storage: Option<&'static str>,
    flatpak: bool,
    temp_unit: TempUnit,
    status: PanelStatus,
    notice: Option<&'a str>,
    fields: Fields,
    targets: Vec<PanelTarget>,
    defaults: PanelDefaults,
    limits: PanelLimits,
}

#[derive(Serialize)]
struct PanelConnection {
    host: String,
    port: u16,
    account: String,
}

#[derive(Serialize)]
struct PanelStatus {
    /// `ConnStatus::kind`; the panel switches on some of these.
    kind: &'static str,
    severity: &'static str,
    text: String,
    fingerprint: Option<String>,
    changed: bool,
    firmware: Option<String>,
}

#[derive(Serialize)]
struct PanelTarget {
    id: Option<String>,
    label: String,
}

#[derive(Serialize)]
struct PanelDefaults {
    warn: Option<f64>,
    crit: Option<f64>,
}

/// The rules the panel checks input against before sending it, from the
/// same constants the plugin checks with.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PanelLimits {
    /// [fewest, most] digits of a 2FA code (`is_otp_code`).
    otp_digits: [usize; 2],
    /// The port an empty port field means.
    default_port: u16,
}

pub fn state_message(services: &Services, metric: Metric, notice: Option<&str>) -> Value {
    serde_json::to_value(state(services, metric, notice)).expect("the state message serialises")
}

fn state<'a>(services: &Services, metric: Metric, notice: Option<&'a str>) -> StateMessage<'a> {
    // Not `global()`: that would clone the fallback secrets on every push.
    let (connection, temp_unit) = services.panel_settings();
    let status = services.current_status();
    let targets = services
        .poller(metric.endpoint())
        .latest()
        .value
        .as_deref()
        .map(|p| metrics::target_options(metric, p))
        .unwrap_or_default()
        .into_iter()
        .map(|(id, label)| PanelTarget { id, label })
        .collect();
    let (fingerprint, changed) = match &status {
        ConnStatus::Certificate {
            fingerprint,
            changed,
        } => (Some(fingerprint.clone()), *changed),
        _ => (None, false),
    };
    let firmware = matches!(status, ConnStatus::Connected { .. })
        .then(|| services.firmware())
        .flatten();
    let defaults = metric.default_thresholds();
    StateMessage {
        event: "state",
        connection: PanelConnection {
            host: connection.host,
            port: connection.port,
            account: connection.account,
        },
        has_password: services.has_password(),
        password_storage: services.password_stored().map(Stored::name),
        flatpak: in_flatpak(),
        temp_unit,
        status: PanelStatus {
            kind: status.kind(),
            severity: status.severity(),
            text: status.describe(),
            fingerprint,
            changed,
            firmware,
        },
        notice,
        fields: metric.fields(),
        targets,
        defaults: PanelDefaults {
            warn: defaults.map(|d| d.0),
            crit: defaults.map(|d| d.1),
        },
        limits: PanelLimits {
            otp_digits: [OTP_MIN_DIGITS, OTP_MAX_DIGITS],
            default_port: Connection::DEFAULT_PORT,
        },
    }
}

pub async fn send_state(
    services: &Services,
    metric: Metric,
    instance: &impl Surface,
    notice: Option<&str>,
) -> OpenActionResult<()> {
    instance
        .send_to_property_inspector(state_message(services, metric, notice))
        .await
}

/// Pushes the panel's state whenever something it shows may have changed:
/// the connection status, the temperature unit, the DSM version, or the
/// metric's data (its target list). Builds the state on each wake-up and
/// calls `send` only when it differs from the last one sent, so a CPU poll
/// every 5 s doesn't resend an unchanged panel. Ends when aborted.
///
/// Subscribes when called, not when the future first runs: a change between
/// the panel's first state and the task starting must not be lost.
pub fn watch_panel<F, Fut>(
    services: Arc<Services>,
    metric: Metric,
    mut send: F,
) -> impl Future<Output = ()> + Send + 'static
where
    F: FnMut(Value) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send,
{
    let mut status = services.status();
    let mut display = services.display();
    let mut firmware = services.firmware_changes();
    // `watch`, not `subscribe`: the panel must not start or speed up a poll.
    let mut data = services.poller(metric.endpoint()).watch();
    // The panel asked for (and got) the current state when it opened.
    let mut last = Some(state_message(&services, metric, None));
    async move {
        loop {
            tokio::select! {
                r = status.changed() => if r.is_err() { return },
                r = display.changed() => if r.is_err() { return },
                r = firmware.changed() => if r.is_err() { return },
                r = data.changed() => if r.is_err() { return },
            }
            let state = state_message(&services, metric, None);
            if last.as_ref() != Some(&state) {
                send(state.clone()).await;
                last = Some(state);
            }
        }
    }
}

/// One `watch_panel` task per open settings panel, by instance id.
#[derive(Default)]
pub struct PanelWatchers(std::sync::Mutex<std::collections::HashMap<String, JoinHandle<()>>>);

impl PanelWatchers {
    /// Starts pushing state to the panel of `instance_id`, replacing (and
    /// stopping) a watcher it already had.
    pub fn start(&self, services: &Arc<Services>, metric: Metric, instance_id: &str) {
        let id = instance_id.to_string();
        let task = tokio::spawn(watch_panel(services.clone(), metric, move |state| {
            let id = id.clone();
            async move {
                if let Some(instance) = openaction::get_instance(id).await
                    && let Err(e) = instance.send_to_property_inspector(state).await
                {
                    log::warn!("updating the settings panel failed: {e}");
                }
            }
        }));
        let old = self.0.lock().unwrap().insert(instance_id.to_string(), task);
        if let Some(old) = old {
            old.abort();
        }
    }

    /// The panel closed: stop pushing to it.
    pub fn stop(&self, instance_id: &str) {
        if let Some(task) = self.0.lock().unwrap().remove(instance_id) {
            task.abort();
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// Answers `getState` (and anything unrecognised) at once; every other
/// request goes to `panel`, which applies them in order.
pub async fn handle(
    services: &Arc<Services>,
    panel: &PanelInbox,
    metric: Metric,
    instance: &impl Surface,
    payload: &Value,
) -> OpenActionResult<()> {
    let req = match serde_json::from_value::<Request>(payload.clone()) {
        Ok(Request::GetState) => return send_state(services, metric, instance, None).await,
        Ok(req) => req,
        Err(_) => {
            log::warn!("ignoring an unrecognised settings-panel message");
            let notice = "The plugin didn't understand that request - is the plugin up to date?";
            return send_state(services, metric, instance, Some(notice)).await;
        }
    };
    panel.send(metric, instance.instance_id().to_string(), req);
    Ok(())
}

/// Runs each job sent to the returned sender to completion before starting
/// the next, in the order they were sent, on a task of its own. A job that
/// panics is logged and the worker carries on with the next one.
fn ordered_worker<J, F, Fut>(run: F) -> mpsc::UnboundedSender<J>
where
    J: Send + 'static,
    F: Fn(J) -> Fut + Send + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (tx, mut rx) = mpsc::unbounded_channel::<J>();
    tokio::spawn(async move {
        while let Some(job) = rx.recv().await {
            if AssertUnwindSafe(run(job)).catch_unwind().await.is_err() {
                log::error!("a settings-panel request failed unexpectedly; carrying on");
            }
        }
    });
    tx
}

struct PanelJob {
    metric: Metric,
    instance_id: String,
    req: Request,
}

/// Panel requests that change something, waiting to be applied. openaction
/// handles one event at a time, so a login against a slow NAS or a keyring
/// prompt must not run on its loop and freeze every key and dial meanwhile;
/// but the requests are still applied one after another, in the order the
/// user sent them (two quick unit changes must end on the last one), like
/// settings from OpenDeck (`Services::receive_global`).
#[derive(Clone)]
pub struct PanelInbox(mpsc::UnboundedSender<PanelJob>);

impl PanelInbox {
    /// Starts the worker; needs a running tokio runtime.
    pub fn new(services: Arc<Services>) -> Self {
        Self::answering_with(services, |services, metric, id, notice| async move {
            if let Some(instance) = openaction::get_instance(id).await
                && let Err(e) = send_state(&services, metric, &*instance, notice.as_deref()).await
            {
                log::warn!("updating the settings panel failed: {e}");
            }
        })
    }

    /// `answer` tells the panel of `instance_id` the outcome of each request.
    fn answering_with<A, Fut>(services: Arc<Services>, answer: A) -> Self
    where
        A: Fn(Arc<Services>, Metric, String, Option<String>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let answer = Arc::new(answer);
        Self(ordered_worker(move |job: PanelJob| {
            let (services, answer) = (services.clone(), answer.clone());
            async move {
                let notice = apply(&services, job.req).await;
                answer(services, job.metric, job.instance_id, notice).await;
            }
        }))
    }

    fn send(&self, metric: Metric, instance_id: String, req: Request) {
        // The worker only stops once every sender is gone.
        let _ = self.0.send(PanelJob {
            metric,
            instance_id,
            req,
        });
    }
}

/// The answer to a host that could name another site than the NAS.
const HOST_NOTICE: &str =
    "The host must be the NAS's name or address only, without @, ?, #, %, \\ or spaces.";

/// Carries out a panel request; `Some` is a message for the panel.
async fn apply(services: &Arc<Services>, req: Request) -> Option<String> {
    match req {
        Request::GetState => None,
        Request::SaveConnection {
            host,
            port: p,
            account,
            password,
        } => {
            let Some(port) = port(&p) else {
                return Some("The port must be a whole number from 1 to 65535.".into());
            };
            let conn = Connection {
                host,
                port,
                https: true,
                account,
                pinned_sha256: None,
            };
            if !conn.host_is_valid() {
                return Some(HOST_NOTICE.into());
            }
            services
                .save_connection(conn, password.filter(|p| !p.is_empty()))
                .await;
            None
        }
        Request::SubmitOtp { code } => {
            let code = normalise_otp(&code);
            if !is_otp_code(&code) {
                return Some(format!(
                    "Enter the {OTP_MIN_DIGITS} to {OTP_MAX_DIGITS} digit code from your authenticator app."
                ));
            }
            if let Err(e) = services.submit_otp(&code).await {
                log::info!("2FA sign-in failed: {e}");
            }
            None
        }
        Request::TrustCertificate { fingerprint } => {
            if services.trust_certificate(&fingerprint).await {
                None
            } else {
                Some(
                    "The NAS presents a different certificate now. Compare the new fingerprint before trusting it."
                        .into(),
                )
            }
        }
        Request::SetTempUnit { unit } => {
            services.set_temp_unit(unit).await;
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsm::fake::FakeDsm;
    use crate::metric::Endpoint;
    use crate::secrets::MemoryStore;
    use crate::services::testing::{RecordingSink, eventually, healthy_nas, services_with};
    use crate::settings::GlobalSettings;
    use crate::surface::testing::{RecordingSurface, Sent};
    use serde_json::json;

    fn req(v: Value) -> Request {
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn parses_panel_requests() {
        assert_eq!(req(json!({ "event": "getState" })), Request::GetState);
        assert_eq!(
            req(json!({ "event": "trustCertificate", "fingerprint": "ab" })),
            Request::TrustCertificate {
                fingerprint: "ab".into()
            }
        );
        assert_eq!(
            req(json!({ "event": "setTempUnit", "unit": "fahrenheit" })),
            Request::SetTempUnit {
                unit: TempUnit::Fahrenheit
            }
        );
        assert_eq!(
            req(json!({ "event": "submitOtp", "code": "123456" })),
            Request::SubmitOtp {
                code: "123456".into()
            }
        );
        let save = req(
            json!({ "event": "saveConnection", "host": "nas.lan", "port": 5001, "account": "jf", "password": null }),
        );
        assert_eq!(
            save,
            Request::SaveConnection {
                host: "nas.lan".into(),
                port: json!(5001),
                account: "jf".into(),
                password: None
            }
        );
        // An old panel page still sends `https`: accepted and ignored.
        for https in [true, false] {
            assert_eq!(
                req(
                    json!({ "event": "saveConnection", "host": "nas.lan", "port": 5001, "https": https, "account": "jf", "password": null })
                ),
                save
            );
        }
        assert!(serde_json::from_value::<Request>(json!({ "event": "reboot" })).is_err());
        assert!(
            serde_json::from_value::<Request>(json!({ "event": "trustCertificate" })).is_err(),
            "trusting needs the fingerprint the user saw"
        );
    }

    #[test]
    fn otp_code_is_normalised() {
        assert_eq!(normalise_otp(" 123 456\n"), "123456");
    }

    #[test]
    fn ports_are_whole_numbers_from_1_to_65535() {
        assert_eq!(port(&json!(5001)), Some(5001));
        assert_eq!(port(&json!(65535)), Some(65535));
        for bad in [
            json!(0),
            json!(70000),
            json!(5001.5),
            json!("5001"),
            json!(-1),
        ] {
            assert_eq!(port(&bad), None, "{bad}");
        }
    }

    fn save_on(port: Value, password: Option<&str>) -> Request {
        Request::SaveConnection {
            host: "nas.lan".into(),
            port,
            account: "jf".into(),
            password: password.map(str::to_string),
        }
    }

    fn save(password: Option<&str>) -> Request {
        save_on(json!(5001), password)
    }

    /// Services over a fake NAS and keyring, with default global settings
    /// loaded.
    async fn loaded(
        fake: Arc<FakeDsm>,
        secrets: Arc<MemoryStore>,
    ) -> (Arc<Services>, Arc<RecordingSink>) {
        let (s, sink) = services_with(fake, secrets);
        s.load_global(GlobalSettings::default()).await;
        (s, sink)
    }

    /// Two quick requests: the first takes longer, yet the second must not
    /// overtake it.
    #[tokio::test(flavor = "multi_thread")]
    async fn queued_jobs_finish_in_the_order_they_were_sent() {
        let done = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (tx, mut rx) = mpsc::unbounded_channel();
        let worker = ordered_worker({
            let done = done.clone();
            move |(n, ms): (u32, u64)| {
                let (done, tx) = (done.clone(), tx.clone());
                async move {
                    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
                    done.lock().unwrap().push(n);
                    let _ = tx.send(());
                }
            }
        });
        worker.send((1, 50)).unwrap();
        worker.send((2, 0)).unwrap();
        for _ in 0..2 {
            tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .expect("both jobs ran");
        }
        assert_eq!(*done.lock().unwrap(), [1, 2]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_panicking_job_does_not_stop_later_ones() {
        let (tx, mut rx) = mpsc::unbounded_channel();
        let worker = ordered_worker(move |n: u32| {
            let tx = tx.clone();
            async move {
                assert_ne!(n, 1, "job 1 panics");
                let _ = tx.send(n);
            }
        });
        worker.send(1).unwrap();
        worker.send(2).unwrap();
        let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await;
        assert_eq!(got.expect("the worker carried on"), Some(2));
    }

    /// Arrow keys on the unit `<select>` send one change per step. While a
    /// slow keyring write holds the settings lock, both changes queue up;
    /// the last one sent must win, and every request is answered in order.
    #[tokio::test(flavor = "multi_thread")]
    async fn panel_requests_are_applied_in_the_order_they_arrive() {
        let secrets = Arc::new(MemoryStore::slow_writes(std::time::Duration::from_millis(
            200,
        )));
        let (s, sink) = loaded(healthy_nas(), secrets).await;
        let (tx, mut answers) = mpsc::unbounded_channel();
        let panel = PanelInbox::answering_with(s.clone(), move |_, _, id, notice| {
            let tx = tx.clone();
            async move {
                let _ = tx.send((id, notice));
            }
        });
        panel.send(Metric::SysTemp, "save".into(), save(Some("pw")));
        panel.send(
            Metric::SysTemp,
            "to-f".into(),
            Request::SetTempUnit {
                unit: TempUnit::Fahrenheit,
            },
        );
        panel.send(
            Metric::SysTemp,
            "to-c".into(),
            Request::SetTempUnit {
                unit: TempUnit::Celsius,
            },
        );
        let mut order = Vec::new();
        for _ in 0..3 {
            let (id, notice) =
                tokio::time::timeout(std::time::Duration::from_secs(5), answers.recv())
                    .await
                    .expect("every request answered")
                    .unwrap();
            assert_eq!(notice, None, "{id}");
            order.push(id);
        }
        assert_eq!(order, ["save", "to-f", "to-c"]);
        assert_eq!(s.global().temp_unit, TempUnit::Celsius);
        assert_eq!(sink.last().temp_unit, TempUnit::Celsius);
        assert!(s.has_password());
    }

    /// A panel whose answers go to a channel: (instance id, notice).
    fn answered_panel(
        s: &Arc<Services>,
    ) -> (
        PanelInbox,
        mpsc::UnboundedReceiver<(String, Option<String>)>,
    ) {
        let (tx, answers) = mpsc::unbounded_channel();
        let panel = PanelInbox::answering_with(s.clone(), move |_, _, id, notice| {
            let tx = tx.clone();
            async move {
                let _ = tx.send((id, notice));
            }
        });
        (panel, answers)
    }

    /// Queues a marker request and checks it is the first one answered.
    async fn nothing_queued_before(
        panel: &PanelInbox,
        answers: &mut mpsc::UnboundedReceiver<(String, Option<String>)>,
    ) {
        panel.send(Metric::Cpu, "marker".into(), Request::GetState);
        let first = tokio::time::timeout(std::time::Duration::from_secs(5), answers.recv())
            .await
            .expect("the marker was answered");
        assert_eq!(first, Some(("marker".to_string(), None)), "nothing queued");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn get_state_is_answered_at_once_without_queueing() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let (panel, mut answers) = answered_panel(&s);
        let p = RecordingSurface::new("k1");
        handle(&s, &panel, Metric::Cpu, &p, &json!({ "event": "getState" }))
            .await
            .unwrap();
        assert_eq!(
            p.sent(),
            [Sent::Panel(state_message(&s, Metric::Cpu, None))]
        );
        nothing_queued_before(&panel, &mut answers).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_unrecognised_panel_message_is_answered_with_a_notice() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let (panel, mut answers) = answered_panel(&s);
        let p = RecordingSurface::new("k1");
        handle(
            &s,
            &panel,
            Metric::Cpu,
            &p,
            &json!({ "event": "selfDestruct" }),
        )
        .await
        .unwrap();
        let notice = "The plugin didn't understand that request - is the plugin up to date?";
        assert_eq!(
            p.sent(),
            [Sent::Panel(state_message(&s, Metric::Cpu, Some(notice)))]
        );
        nothing_queued_before(&panel, &mut answers).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_change_from_the_panel_is_queued_and_answered_for_its_instance() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let (panel, mut answers) = answered_panel(&s);
        let p = RecordingSurface::new("k1");
        let to_f = json!({ "event": "setTempUnit", "unit": "fahrenheit" });
        handle(&s, &panel, Metric::SysTemp, &p, &to_f)
            .await
            .unwrap();
        let answer = tokio::time::timeout(std::time::Duration::from_secs(5), answers.recv())
            .await
            .expect("the request was answered");
        assert_eq!(answer, Some(("k1".to_string(), None)));
        assert_eq!(s.global().temp_unit, TempUnit::Fahrenheit);
        assert!(p.sent().is_empty(), "the queue answers, not `handle`");
    }

    /// The plugin's own inbox applies requests in order even when the
    /// instance that sent them is gone and can't be answered.
    #[tokio::test(flavor = "multi_thread")]
    async fn the_plugin_inbox_applies_requests_for_an_instance_that_is_gone() {
        let (s, sink) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let saved = || sink.0.lock().unwrap().len();
        let before = saved();
        let panel = PanelInbox::new(s.clone());
        let units = [
            TempUnit::Fahrenheit,
            TempUnit::Celsius,
            TempUnit::Fahrenheit,
        ];
        for unit in units {
            panel.send(
                Metric::SysTemp,
                "gone".into(),
                Request::SetTempUnit { unit },
            );
        }
        eventually("all three applied", || saved() == before + 3).await;
        let applied: Vec<_> = sink.0.lock().unwrap()[before..]
            .iter()
            .map(|g| g.temp_unit)
            .collect();
        assert_eq!(applied, units);
        assert_eq!(s.global().temp_unit, TempUnit::Fahrenheit);
    }

    /// After an upgrade from an unencrypted (`https: false`) setup the panel shows
    /// `HttpsRequired`; saving from it always gives an HTTPS connection.
    #[tokio::test(flavor = "multi_thread")]
    async fn saving_from_the_panel_replaces_a_plain_http_connection_with_https() {
        let (s, sink) = services_with(healthy_nas(), Arc::new(MemoryStore::default()));
        let mut g = GlobalSettings::default();
        g.connection.host = "nas.lan".into();
        g.connection.account = "jf".into();
        g.connection.port = 5000;
        g.connection.https = false;
        s.load_global(g).await;
        assert_eq!(s.current_status(), ConnStatus::HttpsRequired);
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(msg["status"]["kind"], "httpsRequired");
        assert!(msg["connection"].get("https").is_none());
        apply(&s, save(Some("pw"))).await;
        assert!(s.global().connection.https);
        assert!(sink.last().connection.https);
        assert_eq!(s.global().connection.port, 5001);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_password_is_never_echoed_or_saved_in_settings() {
        let (s, sink) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        assert_eq!(apply(&s, save(Some("pw-secret"))).await, None);
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(msg["hasPassword"], true);
        assert_eq!(msg["passwordStorage"], "keyring");
        assert!(!msg.to_string().contains("pw-secret"));
        assert!(
            !serde_json::to_string(&sink.last())
                .unwrap()
                .contains("pw-secret")
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_panel_is_told_when_the_password_is_in_the_settings_file() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::broken())).await;
        apply(&s, save(Some("pw"))).await;
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(msg["passwordStorage"], "settingsFile");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_panel_is_told_when_a_refused_keyring_left_the_password_in_memory() {
        let (s, sink) = loaded(healthy_nas(), Arc::new(MemoryStore::refusing(&[]))).await;
        apply(&s, save(Some("pw-secret"))).await;
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(msg["hasPassword"], true);
        assert_eq!(msg["passwordStorage"], "memory");
        assert!(!msg.to_string().contains("pw-secret"));
        assert!(
            !serde_json::to_string(&sink.last())
                .unwrap()
                .contains("pw-secret")
        );
    }

    #[test]
    fn the_panel_has_text_for_every_password_storage_and_keyring_state() {
        let html = include_str!("../assets/propertyInspector/index.html");
        for name in ["keyring", "settingsFile", "memory"] {
            assert!(
                html.contains(&format!("{name}: \"")),
                "no placeholder for {name}"
            );
            assert!(
                html.contains(&format!("st.passwordStorage === \"{name}\"")) || name == "keyring",
                "no storage warning for {name}"
            );
        }
        assert!(html.contains("st.status.kind === \"keyringRefused\""));
    }

    #[test]
    fn the_panel_refuses_a_bad_host_with_the_plugins_words() {
        let html = include_str!("../assets/propertyInspector/index.html");
        let in_js = HOST_NOTICE.replace('\\', "\\\\");
        assert!(html.contains(&format!("\"{in_js}\"")), "{in_js}");
        assert!(html.contains("if (!hostLooksValid($(\"host\").value))"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_invalid_port_is_answered_and_nothing_is_saved() {
        let (s, sink) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let notice = apply(&s, save_on(json!(70000), Some("pw"))).await;
        assert!(notice.unwrap().contains("port"));
        assert!(sink.0.lock().unwrap().is_empty(), "nothing saved");
        assert!(!s.has_password());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_host_with_userinfo_is_answered_and_nothing_is_saved_or_sent() {
        let nas = healthy_nas();
        let (s, sink) = loaded(nas.clone(), Arc::new(MemoryStore::default())).await;
        let req = Request::SaveConnection {
            host: "nas.lan@other.example".into(),
            port: json!(5001),
            account: "jf".into(),
            password: Some("pw".into()),
        };
        let notice = apply(&s, req).await;
        assert!(notice.unwrap().contains("host"));
        assert!(sink.0.lock().unwrap().is_empty(), "nothing saved");
        assert!(!s.has_password());
        assert!(nas.requests().is_empty(), "nothing sent to DSM");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_2fa_code_makes_no_request() {
        let nas = FakeDsm::new(|r| match r.get("method").map(String::as_str) {
            Some("login") => Err(403),
            _ => Ok(json!({})),
        });
        let (s, _) = loaded(nas.clone(), Arc::new(MemoryStore::default())).await;
        apply(&s, save(Some("pw"))).await;
        let _rx = s.poller(Endpoint::Utilization).subscribe("k");
        eventually("asks for a code", || s.current_status().kind() == "needOtp").await;
        let sent = nas.requests().len();
        let notice = apply(&s, Request::SubmitOtp { code: " ".into() }).await;
        assert!(notice.is_some());
        assert_eq!(nas.requests().len(), sent, "nothing sent to DSM");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn an_empty_password_keeps_the_stored_one() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        apply(&s, save(Some("pw"))).await;
        apply(&s, save(Some(""))).await;
        assert!(s.has_password());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn state_lists_targets_fields_and_defaults() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        apply(&s, save(Some("pw"))).await;
        let _rx = s.poller(Endpoint::Storage).subscribe("k");
        eventually("storage polled", || {
            s.poller(Endpoint::Storage).latest().value.is_some()
        })
        .await;
        let msg = state_message(&s, Metric::DiskTemp, Some("hello"));
        assert_eq!(
            msg["targets"][0],
            json!({ "id": null, "label": "Hottest disk" })
        );
        assert_eq!(
            msg["targets"][1],
            json!({ "id": "sata1", "label": "Drive 1" })
        );
        assert_eq!(msg["defaults"], json!({ "warn": 50.0, "crit": 60.0 }));
        assert_eq!(
            msg["fields"],
            json!({ "target": "Disk", "cpuView": false, "direction": false, "amount": false, "thresholdBasis": false, "ioView": false, "thresholdUnit": "°C" })
        );
        assert_eq!(msg["connection"]["host"], "nas.lan");
        assert_eq!(msg["notice"], "hello");
        let io = serde_json::to_value(Metric::StorageIo.fields()).unwrap();
        assert_eq!(
            io,
            json!({ "target": "Disk or volume", "cpuView": false, "direction": false, "amount": false, "thresholdBasis": false, "ioView": true, "thresholdUnit": "%" })
        );
        let volume = serde_json::to_value(Metric::Volume.fields()).unwrap();
        assert_eq!(
            volume,
            json!({ "target": "Volume", "cpuView": false, "direction": false, "amount": true, "thresholdBasis": true, "ioView": false, "thresholdUnit": "%" })
        );
    }

    /// The panel switches on these values as string literals; renaming one
    /// in Rust must fail here, not silently hide the 2FA or certificate box.
    #[test]
    fn the_panel_knows_every_status_kind_and_storage_name_it_switches_on() {
        use crate::dsm::error::AuthError;
        const PANEL: &str = include_str!("../assets/propertyInspector/index.html");
        let kinds = [
            ConnStatus::Auth(AuthError::NeedOtp),
            ConnStatus::Certificate {
                fingerprint: String::new(),
                changed: false,
            },
            ConnStatus::Keyring(String::new()),
            ConnStatus::KeyringRefused(String::new()),
        ]
        .map(|s| s.kind());
        let storage = [Stored::Keyring, Stored::SettingsFile, Stored::Memory].map(Stored::name);
        for kind in kinds {
            assert!(
                PANEL.contains(&format!("\"{kind}\"")),
                "the panel lacks {kind:?}"
            );
        }
        for name in storage {
            assert!(
                PANEL.contains(&format!("\"{name}\"")) || PANEL.contains(&format!("{name}: ")),
                "the panel lacks {name:?}"
            );
        }
    }

    #[test]
    fn the_state_carries_the_input_limits() {
        let (s, _) = services_with(healthy_nas(), Arc::new(MemoryStore::default()));
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(
            msg["limits"],
            json!({ "otpDigits": [6, 8], "defaultPort": 5001 })
        );
        assert!(is_otp_code("123456") && is_otp_code("12345678") && !is_otp_code("1234567890"));
    }

    /// An open panel is pushed the status and the DSM version as they
    /// change, without polling anything itself, and stops once aborted.
    #[tokio::test(flavor = "multi_thread")]
    async fn an_open_panel_is_pushed_changes_until_it_closes() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        let opened = state_message(&s, Metric::Cpu, None);
        assert_eq!(opened["status"]["kind"], "notConfigured");
        let (tx, mut rx) = mpsc::unbounded_channel::<Value>();
        let watcher = tokio::spawn(watch_panel(s.clone(), Metric::Cpu, move |state| {
            let tx = tx.clone();
            async move {
                let _ = tx.send(state);
            }
        }));
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(rx.try_recv().is_err(), "nothing changed, nothing sent");
        assert_eq!(
            s.poller(Endpoint::Utilization).effective_interval(),
            None,
            "the panel doesn't start a poll"
        );

        // Waits for a pushed state that passes `check`.
        async fn pushed(
            rx: &mut mpsc::UnboundedReceiver<Value>,
            what: &str,
            check: impl Fn(&Value) -> bool,
        ) {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !check(&rx.recv().await.unwrap()) {}
            })
            .await
            .unwrap_or_else(|_| panic!("never pushed: {what}"));
        }
        apply(&s, save(Some("pw"))).await;
        pushed(&mut rx, "the new status", |m| {
            m["status"]["kind"] != "notConfigured"
        })
        .await;
        let _key = s.poller(Endpoint::Utilization).subscribe("k");
        pushed(&mut rx, "the DSM version", |m| {
            m["status"]["firmware"] == "DSM 7.2.2-72806 Update 3"
        })
        .await;

        // A new poll with nothing new for the panel pushes nothing.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        while rx.try_recv().is_ok() {}
        let mut data = s.poller(Endpoint::Utilization).watch();
        data.borrow_and_update();
        s.poller(Endpoint::Utilization).refresh_now();
        tokio::time::timeout(std::time::Duration::from_secs(5), data.changed())
            .await
            .expect("polled again")
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(rx.try_recv().is_err(), "an unchanged state is not resent");

        watcher.abort();
        assert!(watcher.await.unwrap_err().is_cancelled());
        // The watcher (and its sender) is gone: the channel drains and ends.
        while let Ok(Some(_)) =
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv()).await
        {}
        assert!(rx.is_closed());
    }

    #[tokio::test]
    async fn reopening_a_panel_replaces_its_watcher_and_closing_stops_it() {
        let (s, _) = services_with(healthy_nas(), Arc::new(MemoryStore::default()));
        let w = PanelWatchers::default();
        w.start(&s, Metric::Cpu, "k1");
        w.start(&s, Metric::Cpu, "k1");
        w.start(&s, Metric::Cpu, "k2");
        assert_eq!(w.len(), 2);
        w.stop("k1");
        w.stop("k1");
        assert_eq!(w.len(), 1);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_status_line_names_the_dsm_version_with_only_a_cpu_key() {
        let (s, _) = loaded(healthy_nas(), Arc::new(MemoryStore::default())).await;
        apply(&s, save(Some("pw"))).await;
        let _rx = s.poller(Endpoint::Utilization).subscribe("k");
        eventually("firmware in the status", || {
            state_message(&s, Metric::Cpu, None)["status"]["firmware"] == "DSM 7.2.2-72806 Update 3"
        })
        .await;
        assert!(s.poller(Endpoint::SystemInfo).latest().value.is_none());
        let msg = state_message(&s, Metric::Cpu, None);
        assert_eq!(msg["status"]["severity"], "ok");
    }
}
