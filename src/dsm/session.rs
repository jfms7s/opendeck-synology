//! One DSM login shared by every poller.
//!
//! - A single async `Mutex` around the session state serialises logins:
//!   when several pollers find the session expired at once, the first logs
//!   in again and the rest reuse its sid (they see a newer `generation`).
//! - Credential failures are remembered (`blocked`) and returned without
//!   contacting DSM until the settings change or a 2FA code is submitted -
//!   retrying a wrong password is what trips DSM's auto-block.
//! - `logout` closes a session for good: a request still on its way when the
//!   connection was replaced can't sign it in again and leak a DSM session.
//! - An API method that still says 105 after a fresh login is denied to
//!   this account: that is believed for `DENIAL_MEMORY`, so a poll of it doesn't
//!   sign in and out again each time.

use crate::dsm::api::{AUTH, ApiInfo, ApiMap, discover};
use crate::dsm::error::{AuthError, DsmError};
use crate::dsm::transport::Transport;
use serde_json::Value;
use std::collections::HashMap;
use std::fmt;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::sync::Mutex as StdMutex;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::time::Duration;
use tokio::sync::Mutex;
use tokio::time::Instant;

/// DSM lists sessions by this name (Control Panel › Security › Account activity).
pub const SESSION_NAME: &str = "OpenDeck";

/// Codes meaning "your session is gone", worth one silent re-login.
pub(crate) const SESSION_LOST: [i64; 3] = [106, 107, 119];
/// "No permission" - also what a just-expired session can look like, so it
/// gets one re-login before being believed.
const NO_PERMISSION: i64 = 105;
/// DSM's "API does not exist".
const NO_SUCH_API: i64 = 102;
/// How long a denial confirmed on a fresh login is believed without another
/// re-login; afterwards one more round picks up a permission granted in DSM.
const DENIAL_MEMORY: Duration = Duration::from_secs(60 * 60);

#[derive(Clone)]
pub struct Credentials {
    pub account: String,
    pub password: String,
    /// 2FA device token from an earlier OTP login.
    pub did: Option<String>,
    /// How this device appears in DSM's trusted-device list.
    pub device_name: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("account", &self.account)
            .field("password", &"<redacted>")
            .field("did", &self.did.as_ref().map(|_| "<redacted>"))
            .field("device_name", &self.device_name)
            .finish()
    }
}

/// Told about a new device token (`Some`) or one DSM stopped honouring (`None`).
pub type DidListener = Arc<dyn Fn(Option<String>) + Send + Sync>;

struct State {
    apis: Option<Arc<ApiMap>>,
    sid: Option<String>,
    generation: u64,
    blocked: Option<AuthError>,
    creds: Credentials,
}

pub struct Session {
    transport: Arc<dyn Transport>,
    state: Mutex<State>,
    on_did: DidListener,
    /// Set by `logout`: a replaced session must never sign in again, or a
    /// request still on its way would leave a session behind in DSM.
    closed: AtomicBool,
    /// APIs that answered 105 again on a fresh login, and when. Outside
    /// `state`, whose lock is held across logins: a successful call clears
    /// its entry without waiting for one. Never held across an await.
    denied: StdMutex<HashMap<String, Instant>>,
}

/// The `denied` map's key for one API method.
fn denial_key(api: &str, method: &str) -> String {
    format!("{api}.{method}")
}

impl Session {
    pub fn new(transport: Arc<dyn Transport>, creds: Credentials, on_did: DidListener) -> Self {
        Self {
            transport,
            state: Mutex::new(State {
                apis: None,
                sid: None,
                generation: 0,
                blocked: None,
                creds,
            }),
            on_did,
            closed: AtomicBool::new(false),
            denied: StdMutex::new(HashMap::new()),
        }
    }

    /// Calls `api`.`method` with the current session, logging in first if
    /// needed and once more if DSM says the session is gone.
    pub async fn call(
        &self,
        api: &str,
        method: &str,
        params: &[(&str, &str)],
    ) -> Result<Value, DsmError> {
        let (apis, sid, generation) = self.ensure_login().await?;
        let info = apis.get(api).ok_or_else(|| api_error(api, NO_SUCH_API))?;
        let first = self.request(info, api, method, &sid, params).await?;
        let code = match self.judge_first(api, method, first) {
            ControlFlow::Break(done) => return done,
            ControlFlow::Continue(code) => code,
        };
        let (sid, superseded) = self.relogin(generation).await?;
        if code == NO_PERMISSION {
            self.logout_superseded(&apis, &sid, superseded).await;
        }
        let second = self.request(info, api, method, &sid, params).await?;
        self.judge_second(api, method, second)
    }

    /// Reads the first answer: done (`Break`), or the code that earns the one
    /// silent re-login (`Continue`).
    fn judge_first(
        &self,
        api: &str,
        method: &str,
        answer: Result<Value, i64>,
    ) -> ControlFlow<Result<Value, DsmError>, i64> {
        match answer {
            Ok(data) => {
                self.forget_denial(api, method);
                ControlFlow::Break(Ok(data))
            }
            // Denied on a fresh login not long ago: believe it this time,
            // rather than sign in and out again on every poll.
            Err(NO_PERMISSION) if self.recently_denied(api, method) => {
                ControlFlow::Break(Err(DsmError::Permission { api: api.into() }))
            }
            Err(code) if SESSION_LOST.contains(&code) || code == NO_PERMISSION => {
                ControlFlow::Continue(code)
            }
            Err(code) => ControlFlow::Break(Err(api_error(api, code))),
        }
    }

    /// Reads the answer after the re-login: a 105 here is a confirmed denial.
    fn judge_second(
        &self,
        api: &str,
        method: &str,
        answer: Result<Value, i64>,
    ) -> Result<Value, DsmError> {
        match answer {
            Ok(data) => {
                self.forget_denial(api, method);
                Ok(data)
            }
            Err(NO_PERMISSION) => {
                self.remember_denial(api, method);
                Err(DsmError::Permission { api: api.into() })
            }
            Err(code) => Err(api_error(api, code)),
        }
    }

    /// After 105 the old session may well still be alive in DSM: end it, or
    /// every backoff period would leave one more behind. (After 106, 107 or
    /// 119 DSM has already ended it, so this is only called for 105.)
    async fn logout_superseded(&self, apis: &ApiMap, sid: &str, superseded: Option<String>) {
        if let Some(old) = superseded.filter(|old| old != sid)
            && let Some(auth) = apis.get(AUTH)
        {
            self.send_logout(auth, &old).await;
        }
    }

    /// Whether `api`.`method` answered 105 on a fresh login within
    /// `DENIAL_MEMORY`. Keyed per method, not per API: DSM can allow one
    /// method of an API and deny another (`SYNO.Core.ISCSI.LUN` `list`
    /// vs. `list_snapshot`), and a success of one must not erase the
    /// other's denial, or every poll would sign in and out again.
    fn recently_denied(&self, api: &str, method: &str) -> bool {
        let denied = self.denied.lock().unwrap();
        denied
            .get(&denial_key(api, method))
            .is_some_and(|at| at.elapsed() < DENIAL_MEMORY)
    }

    fn remember_denial(&self, api: &str, method: &str) {
        let now = Instant::now();
        self.denied
            .lock()
            .unwrap()
            .insert(denial_key(api, method), now);
    }

    fn forget_denial(&self, api: &str, method: &str) {
        self.denied.lock().unwrap().remove(&denial_key(api, method));
    }

    /// Logs in with a 2FA code, asking DSM to remember this device; the new
    /// device token goes to `on_did` for safekeeping.
    ///
    /// Only when DSM asked for a code: a code sent while signed in (a stale
    /// settings panel, a double submit) would replace a working session with
    /// a failed login. A code that can't be one (empty, not digits) never
    /// reaches DSM, where it would count as a failed sign-in.
    pub async fn submit_otp(&self, code: &str) -> Result<(), DsmError> {
        if !is_otp_code(code) {
            return Err(AuthError::BadOtp.into());
        }
        let mut st = self.state.lock().await;
        if self.closed.load(SeqCst) {
            return Err(DsmError::NotConfigured);
        }
        match st.blocked {
            Some(AuthError::NeedOtp | AuthError::BadOtp) => st.blocked = None,
            Some(other) => return Err(other.into()), // a code can't fix a wrong password
            None => return Ok(()),
        }
        let result = match self.discover_once(&mut st).await {
            Ok(()) => self.login(&mut st, Some(code)).await,
            Err(e) => Err(e),
        };
        // The code never reached DSM's verdict (network, API error): still
        // waiting for one, rather than logging in again without it.
        if matches!(&result, Err(e) if !matches!(e, DsmError::Auth(_))) {
            st.blocked = Some(AuthError::NeedOtp);
        }
        result
    }

    /// Ends the session for good: best effort, never more than a second.
    /// Forgets the sid whether or not the logout request itself succeeds,
    /// and any later `call()` fails with `NotConfigured` instead of signing
    /// in again - a new connection gets a new `Session`.
    pub async fn logout(&self) {
        self.closed.store(true, SeqCst);
        let _ = tokio::time::timeout(Duration::from_secs(1), async {
            let (info, sid) = {
                let mut st = self.state.lock().await;
                let Some(sid) = st.sid.take() else { return };
                st.generation += 1;
                let Some(info) = st.apis.as_ref().and_then(|apis| apis.get(AUTH)) else {
                    return;
                };
                (info.clone(), sid)
            };
            self.send_logout(&info, &sid).await;
        })
        .await;
    }

    /// Ends DSM session `sid`; best effort, at most a second. Never call it
    /// while holding the state lock.
    async fn send_logout(&self, auth: &ApiInfo, sid: &str) {
        let version = auth.version.to_string();
        let form = [
            ("api", AUTH),
            ("version", version.as_str()),
            ("method", "logout"),
            ("session", SESSION_NAME),
            ("_sid", sid),
        ];
        let _ = tokio::time::timeout(
            Duration::from_secs(1),
            self.transport.call(&auth.path, &form),
        )
        .await;
    }

    async fn request(
        &self,
        info: &ApiInfo,
        api: &str,
        method: &str,
        sid: &str,
        params: &[(&str, &str)],
    ) -> Result<Result<Value, i64>, DsmError> {
        let version = info.version.to_string();
        let mut form = vec![
            ("api", api),
            ("version", version.as_str()),
            ("method", method),
            ("_sid", sid),
        ];
        form.extend_from_slice(params);
        self.transport.call(&info.path, &form).await
    }

    async fn discover_once(&self, st: &mut State) -> Result<(), DsmError> {
        if st.apis.is_none() {
            st.apis = Some(Arc::new(discover(self.transport.as_ref()).await?));
        }
        Ok(())
    }

    /// The state, locked, unless the session was closed or a failed login
    /// blocks it until the user acts.
    async fn usable_state(&self) -> Result<tokio::sync::MutexGuard<'_, State>, DsmError> {
        let st = self.state.lock().await;
        if self.closed.load(SeqCst) {
            return Err(DsmError::NotConfigured);
        }
        if let Some(e) = st.blocked {
            return Err(e.into());
        }
        Ok(st)
    }

    /// (apis, sid, generation), logging in first if there is no session.
    async fn ensure_login(&self) -> Result<(Arc<ApiMap>, String, u64), DsmError> {
        let mut st = self.usable_state().await?;
        self.discover_once(&mut st).await?;
        if st.sid.is_none() {
            self.login(&mut st, None).await?;
        }
        let apis = st.apis.clone().expect("discovered above");
        let sid = st.sid.clone().expect("logged in above");
        Ok((apis, sid, st.generation))
    }

    /// Replaces the session the caller saw expire - unless another caller
    /// already did (the generation moved on), in which case its sid is reused.
    /// Returns the new sid and, if this call replaced one, the old sid.
    async fn relogin(&self, seen_generation: u64) -> Result<(String, Option<String>), DsmError> {
        let mut st = self.usable_state().await?;
        let mut superseded = None;
        if st.generation == seen_generation || st.sid.is_none() {
            superseded = st.sid.take();
            self.login(&mut st, None).await?;
        }
        Ok((st.sid.clone().expect("logged in above"), superseded))
    }

    async fn login(&self, st: &mut State, otp: Option<&str>) -> Result<(), DsmError> {
        let apis = st.apis.clone().expect("discover before login");
        let info = apis.get(AUTH).expect("discover guarantees SYNO.API.Auth");
        let version = info.version.to_string();
        let creds = st.creds.clone();
        let form = login_form(&creds, &version, otp);
        match self.transport.call(&info.path, &form).await? {
            Ok(data) => self.on_login_ok(st, &data, otp.is_some()),
            Err(code) => self.on_login_error(st, code, otp.is_some(), creds.did.is_some()),
        }
    }

    /// Keeps the new sid; a device token only comes with a code login.
    fn on_login_ok(&self, st: &mut State, data: &Value, sent_otp: bool) -> Result<(), DsmError> {
        let sid = data["sid"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| DsmError::Parse {
                api: AUTH.into(),
                detail: "login returned no session id".into(),
            })?;
        st.sid = Some(sid.to_string());
        st.generation += 1;
        if sent_otp && let Some(did) = data["did"].as_str().filter(|d| !d.is_empty()) {
            st.creds.did = Some(did.to_string());
            (self.on_did)(Some(did.to_string()));
        }
        Ok(())
    }

    /// A credentials failure blocks the session until the user acts; any
    /// other code leaves the state alone.
    fn on_login_error(
        &self,
        st: &mut State,
        code: i64,
        sent_otp: bool,
        sent_did: bool,
    ) -> Result<(), DsmError> {
        let Some(err) = AuthError::from_login_code(code) else {
            return Err(api_error(AUTH, code));
        };
        if err == AuthError::NeedOtp && !sent_otp && sent_did {
            // DSM no longer honours the device token we sent.
            st.creds.did = None;
            (self.on_did)(None);
        }
        st.sid = None;
        st.blocked = Some(err);
        Err(err.into())
    }
}

/// The login form: a 2FA code, else the stored device token, else neither.
fn login_form<'a>(
    creds: &'a Credentials,
    version: &'a str,
    otp: Option<&'a str>,
) -> Vec<(&'a str, &'a str)> {
    let mut form = vec![
        ("api", AUTH),
        ("version", version),
        ("method", "login"),
        ("account", creds.account.as_str()),
        ("passwd", creds.password.as_str()),
        ("session", SESSION_NAME),
        ("format", "sid"),
    ];
    match (otp, creds.did.as_deref()) {
        (Some(code), _) => form.extend([
            ("otp_code", code),
            ("enable_device_token", "yes"),
            ("device_name", creds.device_name.as_str()),
        ]),
        (None, Some(did)) => form.extend([
            ("device_id", did),
            ("device_name", creds.device_name.as_str()),
        ]),
        (None, None) => {}
    }
    form
}

fn api_error(api: &str, code: i64) -> DsmError {
    DsmError::Api {
        api: api.into(),
        code,
    }
}

/// How many digits a TOTP code has (the settings panel gets these too).
pub const OTP_MIN_DIGITS: usize = 6;
pub const OTP_MAX_DIGITS: usize = 8;

/// What a TOTP code can look like once whitespace is gone: 6-8 digits.
pub fn is_otp_code(code: &str) -> bool {
    (OTP_MIN_DIGITS..=OTP_MAX_DIGITS).contains(&code.len())
        && code.chars().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsm::api::UTILIZATION;
    use crate::dsm::fake::{Drops, FakeDsm, Req};
    use serde_json::json;
    use std::sync::Mutex as StdMutex;
    use std::sync::atomic::AtomicU32;

    fn creds(did: Option<&str>) -> Credentials {
        Credentials {
            account: "jf".into(),
            password: "p&ss=w+rd%ü".into(),
            did: did.map(str::to_string),
            device_name: "OpenDeck-desk".into(),
        }
    }

    fn get(r: &Req, k: &str) -> Option<String> {
        r.get(k).cloned()
    }

    /// Records every `on_did` call.
    fn did_log() -> (DidListener, Arc<StdMutex<Vec<Option<String>>>>) {
        let log = Arc::new(StdMutex::new(Vec::new()));
        let l = log.clone();
        (Arc::new(move |d| l.lock().unwrap().push(d)), log)
    }

    type DidLog = Arc<StdMutex<Vec<Option<String>>>>;

    fn session_over(transport: Arc<dyn Transport>, creds: Credentials) -> (Session, DidLog) {
        let (on_did, dids) = did_log();
        (Session::new(transport, creds, on_did), dids)
    }

    fn session_with(fake: &Arc<FakeDsm>, creds: Credentials) -> (Session, DidLog) {
        session_over(fake.clone(), creds)
    }

    /// A session without a device token, whose device tokens nobody checks.
    fn session(fake: &Arc<FakeDsm>) -> Session {
        session_with(fake, creds(None)).0
    }

    /// A NAS where login always fails with `code` and the rest answers `{}`.
    fn login_refused(code: i64) -> Arc<FakeDsm> {
        FakeDsm::new(move |r| match get(r, "method").as_deref() {
            Some("login") => Err(code),
            _ => Ok(json!({})),
        })
    }

    /// A NAS where login gives sid `s1` and everything else answers `reply`.
    fn signed_in(reply: Result<Value, i64>) -> Arc<FakeDsm> {
        FakeDsm::new(move |r| match get(r, "method").as_deref() {
            Some("login") => Ok(json!({ "sid": "s1" })),
            _ => reply.clone(),
        })
    }

    /// A NAS that numbers its sids (`s1`, `s2`, ...), answers logout, and
    /// answers every other request with `answer(request)`.
    fn numbered(
        answer: impl Fn(&Req) -> Result<Value, i64> + Send + Sync + 'static,
    ) -> Arc<FakeDsm> {
        let logins = AtomicU32::new(0);
        FakeDsm::new(move |r| match get(r, "method").as_deref() {
            Some("login") => Ok(json!({ "sid": format!("s{}", logins.fetch_add(1, SeqCst) + 1) })),
            Some("logout") => Ok(json!({})),
            _ => answer(r),
        })
    }

    /// `numbered`, answering by the API asked.
    fn numbered_sids(
        answer: impl Fn(&str) -> Result<Value, i64> + Send + Sync + 'static,
    ) -> Arc<FakeDsm> {
        numbered(move |r| answer(get(r, "api").as_deref().unwrap_or_default()))
    }

    /// `numbered`, answering by the sid used.
    fn numbered_sids_by_sid(
        answer: impl Fn(&str) -> Result<Value, i64> + Send + Sync + 'static,
    ) -> Arc<FakeDsm> {
        numbered(move |r| answer(get(r, "_sid").as_deref().unwrap_or_default()))
    }

    /// The first session expires (119); the second one works.
    fn first_session_expires() -> Arc<FakeDsm> {
        numbered_sids_by_sid(|sid| match sid {
            "s2" => Ok(json!({ "ok": true })),
            _ => Err(119),
        })
    }

    /// Four callers at once on the same `UTILIZATION` call.
    async fn four_concurrent_calls(s: &Arc<Session>) -> Vec<Result<Value, DsmError>> {
        let calls = (0..4).map(|_| {
            let s = s.clone();
            tokio::spawn(async move { s.call(UTILIZATION, "get", &[]).await })
        });
        futures::future::join_all(calls)
            .await
            .into_iter()
            .map(|r| r.unwrap())
            .collect()
    }

    /// The `_sid` of every request that used `method`.
    fn sids_of(fake: &FakeDsm, method: &str) -> Vec<Option<String>> {
        fake.requests()
            .iter()
            .filter(|r| get(r, "method").as_deref() == Some(method))
            .map(|r| get(r, "_sid"))
            .collect()
    }

    #[tokio::test]
    async fn logs_in_once_and_reuses_the_sid() {
        let fake = FakeDsm::new(|r| match get(r, "method").as_deref() {
            Some("login") => Ok(json!({ "sid": "s1" })),
            _ if get(r, "_sid").as_deref() == Some("s1") => Ok(json!({ "cpu": 1 })),
            _ => Err(119),
        });
        let s = session(&fake);
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await.unwrap(),
            json!({ "cpu": 1 })
        );
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await.unwrap(),
            json!({ "cpu": 1 })
        );
        assert_eq!(fake.count("login"), 1);
        let login = fake
            .requests()
            .into_iter()
            .find(|r| get(r, "method").as_deref() == Some("login"))
            .unwrap();
        assert_eq!(
            get(&login, "passwd").as_deref(),
            Some("p&ss=w+rd%ü"),
            "password passed through untouched"
        );
        assert_eq!(get(&login, "session").as_deref(), Some(SESSION_NAME));
        assert_eq!(get(&login, "version").as_deref(), Some("6"));
        assert_eq!(get(&login, "device_id"), None, "no device token yet");
    }

    #[tokio::test]
    async fn two_factor_flow_stores_the_device_token() {
        let fake =
            FakeDsm::new(
                |r| match (get(r, "method").as_deref(), get(r, "otp_code").as_deref()) {
                    (Some("login"), Some("123456"))
                        if get(r, "enable_device_token").as_deref() == Some("yes") =>
                    {
                        Ok(json!({ "sid": "s1", "did": "dev-1" }))
                    }
                    (Some("login"), Some(_)) => Err(404),
                    (Some("login"), None) => Err(403),
                    _ => Ok(json!({ "ok": true })),
                },
            );
        let (s, dids) = session_with(&fake, creds(None));
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp))
        );
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp))
        );
        assert_eq!(
            fake.count("login"),
            1,
            "waits for the user instead of retrying"
        );

        assert_eq!(
            s.submit_otp("000000").await,
            Err(DsmError::Auth(AuthError::BadOtp))
        );
        s.submit_otp("123456").await.unwrap();
        assert_eq!(
            dids.lock().unwrap().as_slice(),
            &[Some("dev-1".to_string())]
        );
        assert!(s.call(UTILIZATION, "get", &[]).await.is_ok());
        let last_login = fake
            .requests()
            .into_iter()
            .rev()
            .find(|r| get(r, "method").as_deref() == Some("login"))
            .unwrap();
        assert_eq!(
            get(&last_login, "device_name").as_deref(),
            Some("OpenDeck-desk")
        );
    }

    #[tokio::test]
    async fn an_otp_submit_that_never_arrives_still_waits_for_a_code() {
        let fake = login_refused(403);
        let (s, _) = session_over(Arc::new(Drops(fake.clone(), "otp_code")), creds(None));
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp))
        );
        assert!(matches!(
            s.submit_otp("123456").await,
            Err(DsmError::Transport(_))
        ));
        let sent = fake.requests().len();
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp)),
            "still waiting for a code"
        );
        assert_eq!(fake.requests().len(), sent, "without contacting DSM");
    }

    #[tokio::test]
    async fn a_stored_device_token_skips_the_code() {
        let fake = FakeDsm::new(|r| match get(r, "method").as_deref() {
            Some("login") if get(r, "device_id").as_deref() == Some("dev-1") => {
                Ok(json!({ "sid": "s1" }))
            }
            Some("login") => Err(403),
            _ => Ok(json!({ "ok": true })),
        });
        let (s, dids) = session_with(&fake, creds(Some("dev-1")));
        assert!(s.call(UTILIZATION, "get", &[]).await.is_ok());
        assert!(dids.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_rejected_device_token_is_dropped() {
        let fake = login_refused(403);
        let (s, dids) = session_with(&fake, creds(Some("revoked")));
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp))
        );
        assert_eq!(dids.lock().unwrap().as_slice(), &[None]);
    }

    #[tokio::test]
    async fn never_retries_a_wrong_password() {
        let fake = login_refused(400);
        let s = session(&fake);
        for _ in 0..3 {
            assert_eq!(
                s.call(UTILIZATION, "get", &[]).await,
                Err(DsmError::Auth(AuthError::BadCredentials))
            );
        }
        assert_eq!(fake.count("login"), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_callers_share_one_relogin() {
        let fake = first_session_expires();
        let s = Arc::new(session(&fake));
        for r in four_concurrent_calls(&s).await {
            assert!(r.is_ok());
        }
        assert_eq!(
            fake.count("login"),
            2,
            "initial login + exactly one re-login"
        );
    }

    #[tokio::test]
    async fn persistent_105_is_a_permission_error() {
        let fake = signed_in(Err(105));
        let s = session(&fake);
        assert_eq!(
            s.call(crate::dsm::api::STORAGE, "load_info", &[]).await,
            Err(DsmError::Permission {
                api: "SYNO.Storage.CGI.Storage".into()
            })
        );
        assert_eq!(
            fake.count("login"),
            2,
            "one re-login to rule out a lost session"
        );
    }

    #[tokio::test]
    async fn a_relogin_after_105_logs_out_the_superseded_session() {
        let fake = numbered(|_| Err(105));
        let s = session(&fake);
        assert!(matches!(
            s.call(crate::dsm::api::STORAGE, "load_info", &[]).await,
            Err(DsmError::Permission { .. })
        ));
        assert_eq!(
            sids_of(&fake, "logout"),
            [Some("s1".to_string())],
            "the replaced sid, only"
        );
    }

    fn denied(api: &str) -> Result<Value, DsmError> {
        Err(DsmError::Permission { api: api.into() })
    }

    /// A NAS that answers 105 to every API, after one storage poll: its
    /// re-login confirmed the denial.
    async fn denied_once_after_a_relogin() -> (Arc<FakeDsm>, Session) {
        let fake = numbered_sids(|_| Err(105));
        let s = session(&fake);
        let storage = crate::dsm::api::STORAGE;
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        (fake, s)
    }

    #[tokio::test]
    async fn a_confirmed_denial_skips_the_relogin_on_the_next_poll() {
        let (fake, s) = denied_once_after_a_relogin().await;
        let storage = crate::dsm::api::STORAGE;
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        assert_eq!(
            fake.count("login"),
            2,
            "the second poll believes the denial"
        );
        assert_eq!(fake.count("logout"), 1, "and replaces no session");
    }

    #[tokio::test]
    async fn a_denied_method_stays_denied_when_another_method_of_its_api_works() {
        use crate::dsm::api::LUN;
        let fake = numbered(|r| match get(r, "method").as_deref() {
            Some("list_snapshot") => Err(105),
            _ => Ok(json!({ "ok": true })),
        });
        let s = session(&fake);
        assert_eq!(s.call(LUN, "list_snapshot", &[]).await, denied(LUN));
        assert_eq!(fake.count("login"), 2, "the first 105 gets its re-login");
        for _ in 0..3 {
            assert_eq!(s.call(LUN, "list", &[]).await, Ok(json!({ "ok": true })));
            assert_eq!(s.call(LUN, "list_snapshot", &[]).await, denied(LUN));
        }
        assert_eq!(
            fake.count("login"),
            2,
            "a working `list` must not erase the `list_snapshot` denial"
        );
        assert_eq!(fake.count("logout"), 1);
    }

    #[tokio::test]
    async fn a_denied_api_leaves_other_apis_alone() {
        use crate::dsm::api::{STORAGE, UPGRADE};
        let fake = numbered_sids(|api| match api {
            UTILIZATION => Ok(json!({ "ok": true })),
            _ => Err(105),
        });
        let s = session(&fake);
        assert_eq!(s.call(STORAGE, "load_info", &[]).await, denied(STORAGE));
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Ok(json!({ "ok": true }))
        );
        assert_eq!(fake.count("login"), 2, "no login for a working API");
        assert_eq!(s.call(UPGRADE, "check", &[]).await, denied(UPGRADE));
        assert_eq!(
            fake.count("login"),
            3,
            "a first 105 on another API still gets its re-login"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_denial_is_confirmed_again_after_an_hour() {
        let (fake, s) = denied_once_after_a_relogin().await;
        let storage = crate::dsm::api::STORAGE;
        tokio::time::advance(Duration::from_secs(59 * 60)).await;
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        assert_eq!(fake.count("login"), 2, "still within the hour");
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        assert_eq!(fake.count("login"), 3, "one more confirmation round");
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        assert_eq!(fake.count("login"), 3, "remembered again");
    }

    #[tokio::test]
    async fn a_success_forgets_the_denial() {
        let granted = Arc::new(AtomicBool::new(false));
        let g = granted.clone();
        let fake = numbered_sids(move |_| {
            if g.load(SeqCst) {
                Ok(json!({ "ok": true }))
            } else {
                Err(105)
            }
        });
        let s = session(&fake);
        let storage = crate::dsm::api::STORAGE;
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        granted.store(true, SeqCst);
        assert!(s.call(storage, "load_info", &[]).await.is_ok());
        granted.store(false, SeqCst);
        assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
        assert_eq!(
            fake.count("login"),
            3,
            "a 105 after a success gets its re-login again"
        );
    }

    #[tokio::test]
    async fn a_denied_api_still_relogs_in_when_the_session_is_lost() {
        for lost in SESSION_LOST {
            // s1 and s2 deny the API; once `expired`, s2 is gone and s3 works.
            let expired = Arc::new(AtomicBool::new(false));
            let e = expired.clone();
            let fake = numbered_sids_by_sid(move |sid| match sid {
                "s3" => Ok(json!({ "ok": true })),
                "s2" if e.load(SeqCst) => Err(lost),
                _ => Err(105),
            });
            let s = session(&fake);
            let storage = crate::dsm::api::STORAGE;
            assert_eq!(s.call(storage, "load_info", &[]).await, denied(storage));
            expired.store(true, SeqCst);
            assert_eq!(
                s.call(storage, "load_info", &[]).await,
                Ok(json!({ "ok": true })),
                "{lost} after a denial"
            );
            assert_eq!(fake.count("login"), 3, "{lost} still gets its re-login");
        }
    }

    #[tokio::test]
    async fn a_relogin_after_a_lost_session_sends_no_logout() {
        let fake = first_session_expires();
        let s = session(&fake);
        assert!(s.call(UTILIZATION, "get", &[]).await.is_ok());
        assert_eq!(fake.count("logout"), 0, "DSM already ended that session");
    }

    #[tokio::test]
    async fn other_error_codes_surface_as_api_errors() {
        let fake = signed_in(Err(117));
        let s = session(&fake);
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Api {
                api: UTILIZATION.into(),
                code: 117
            })
        );
        assert_eq!(fake.count("login"), 1);
    }

    #[tokio::test]
    async fn logout_ends_the_session() {
        let fake = signed_in(Ok(json!({})));
        let s = session(&fake);
        s.call(UTILIZATION, "get", &[]).await.unwrap();
        s.logout().await;
        let last = fake.requests().pop().unwrap();
        assert_eq!(get(&last, "method").as_deref(), Some("logout"));
        assert_eq!(get(&last, "_sid").as_deref(), Some("s1"));
    }

    /// A logout moves the generation on, like a login does: a caller that
    /// saw the logged-out sid must never take it for the current one.
    #[tokio::test]
    async fn logout_moves_the_generation_on() {
        let fake = signed_in(Ok(json!({})));
        let s = session(&fake);
        s.call(UTILIZATION, "get", &[]).await.unwrap();
        let before = s.state.lock().await.generation;
        s.logout().await;
        let st = s.state.lock().await;
        assert_eq!(st.generation, before + 1);
        assert!(st.sid.is_none());
    }

    #[tokio::test]
    async fn a_logged_out_session_never_signs_in_again() {
        let fake = signed_in(Ok(json!({ "ok": true })));
        let s = session(&fake);
        s.call(UTILIZATION, "get", &[]).await.unwrap();
        s.logout().await;
        // A request that was still on its way when the connection was
        // replaced (a poll, the firmware lookup) must not revive it: that
        // would leave a session behind in DSM.
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::NotConfigured)
        );
        assert_eq!(fake.count("login"), 1);
        assert_eq!(fake.count("logout"), 1);
    }

    #[tokio::test]
    async fn a_code_that_cannot_be_one_never_reaches_dsm() {
        let fake = login_refused(403);
        let s = session(&fake);
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp))
        );
        let sent = fake.requests().len();
        for code in ["", "12345", "12a456", "123456789"] {
            assert_eq!(
                s.submit_otp(code).await,
                Err(DsmError::Auth(AuthError::BadOtp)),
                "{code:?}"
            );
        }
        assert_eq!(
            fake.requests().len(),
            sent,
            "no failed sign-in on DSM's counter"
        );
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Auth(AuthError::NeedOtp)),
            "still waiting for a real code"
        );
    }

    #[tokio::test]
    async fn a_code_sent_while_signed_in_is_ignored() {
        let fake = FakeDsm::new(|r| match get(r, "method").as_deref() {
            Some("login") if get(r, "otp_code").is_some() => Err(404),
            Some("login") => Ok(json!({ "sid": "s1" })),
            _ => Ok(json!({ "ok": true })),
        });
        let s = session(&fake);
        assert!(s.call(UTILIZATION, "get", &[]).await.is_ok());
        assert_eq!(s.submit_otp("999999").await, Ok(()));
        assert_eq!(fake.count("login"), 1, "no second login");
        assert!(
            s.call(UTILIZATION, "get", &[]).await.is_ok(),
            "still connected"
        );
        assert_eq!(fake.count("logout"), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_refused_relogin_is_not_repeated_by_other_callers() {
        let logins = Arc::new(AtomicU32::new(0));
        let l = logins.clone();
        let fake = FakeDsm::new(move |r| match get(r, "method").as_deref() {
            // The first login works; then the password is changed on the NAS.
            Some("login") if l.fetch_add(1, SeqCst) == 0 => Ok(json!({ "sid": "s1" })),
            Some("login") => Err(400),
            _ => Err(119),
        });
        let s = Arc::new(session(&fake));
        for r in four_concurrent_calls(&s).await {
            assert_eq!(r, Err(DsmError::Auth(AuthError::BadCredentials)));
        }
        assert_eq!(
            fake.count("login"),
            2,
            "the first login and one refused re-login, never a third"
        );
    }

    /// The fake NAS, except that some requests never get an answer.
    struct Hangs(Arc<FakeDsm>, &'static str);

    #[async_trait::async_trait]
    impl Transport for Hangs {
        async fn call(
            &self,
            path: &str,
            form: &[(&str, &str)],
        ) -> Result<Result<Value, i64>, DsmError> {
            if form.contains(&("method", self.1)) {
                return std::future::pending().await;
            }
            self.0.call(path, form).await
        }
    }

    #[tokio::test(start_paused = true)]
    async fn logout_gives_up_after_a_second_even_while_a_login_hangs() {
        let fake = FakeDsm::new(|_| Ok(json!({})));
        let (s, _) = session_over(Arc::new(Hangs(fake, "login")), creds(None));
        let s = Arc::new(s);
        let busy = s.clone();
        tokio::spawn(async move { busy.call(UTILIZATION, "get", &[]).await });
        tokio::task::yield_now().await;
        let t0 = tokio::time::Instant::now();
        s.logout().await;
        assert_eq!(t0.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test(start_paused = true)]
    async fn a_hanging_logout_of_a_superseded_session_costs_at_most_a_second() {
        let fake = numbered(|_| Err(105));
        let (s, _) = session_over(Arc::new(Hangs(fake, "logout")), creds(None));
        let t0 = tokio::time::Instant::now();
        assert!(matches!(
            s.call(crate::dsm::api::STORAGE, "load_info", &[]).await,
            Err(DsmError::Permission { .. })
        ));
        assert_eq!(t0.elapsed(), Duration::from_secs(1));
    }

    #[tokio::test]
    async fn an_unknown_api_is_an_api_error() {
        let fake = signed_in(Ok(json!({})));
        let s = session(&fake);
        assert_eq!(
            s.call("SYNO.Nope", "get", &[]).await,
            Err(DsmError::Api {
                api: "SYNO.Nope".into(),
                code: NO_SUCH_API
            })
        );
    }

    #[tokio::test]
    async fn a_relogin_that_meets_another_error_surfaces_it() {
        // The same sid again after the re-login: still 119, no third try.
        let fake = signed_in(Err(119));
        let s = session(&fake);
        assert_eq!(
            s.call(UTILIZATION, "get", &[]).await,
            Err(DsmError::Api {
                api: UTILIZATION.into(),
                code: 119
            })
        );
        assert_eq!(fake.count("login"), 2);
    }

    #[tokio::test]
    async fn a_login_answer_without_a_sid_is_a_parse_error() {
        for answer in [json!({}), json!({ "sid": "" })] {
            let fake = FakeDsm::new(move |r| match get(r, "method").as_deref() {
                Some("login") => Ok(answer.clone()),
                _ => Ok(json!({})),
            });
            let (s, dids) = session_with(&fake, creds(None));
            assert!(matches!(
                s.call(UTILIZATION, "get", &[]).await,
                Err(DsmError::Parse { .. })
            ));
            assert!(dids.lock().unwrap().is_empty());
        }
    }

    #[tokio::test]
    async fn a_login_code_that_is_not_a_credentials_error_blocks_nothing() {
        let fake = login_refused(405);
        let (s, dids) = session_with(&fake, creds(Some("dev-1")));
        let expected = Err(DsmError::Api {
            api: AUTH.into(),
            code: 405,
        });
        assert_eq!(s.call(UTILIZATION, "get", &[]).await, expected);
        assert_eq!(s.call(UTILIZATION, "get", &[]).await, expected);
        assert_eq!(fake.count("login"), 2, "not remembered as blocked");
        assert!(dids.lock().unwrap().is_empty(), "device token kept");
    }

    #[tokio::test]
    async fn a_device_token_sent_with_the_login_carries_the_device_name() {
        let fake = FakeDsm::new(|r| match get(r, "method").as_deref() {
            Some("login") => Ok(json!({ "sid": "s1", "did": "ignored" })),
            _ => Ok(json!({})),
        });
        let (s, dids) = session_with(&fake, creds(Some("dev-1")));
        s.call(UTILIZATION, "get", &[]).await.unwrap();
        let login = &fake.requests()[1];
        assert_eq!(get(login, "device_id").as_deref(), Some("dev-1"));
        assert_eq!(get(login, "device_name").as_deref(), Some("OpenDeck-desk"));
        assert_eq!(get(login, "otp_code"), None);
        assert_eq!(get(login, "enable_device_token"), None);
        assert!(
            dids.lock().unwrap().is_empty(),
            "no code sent, no new token"
        );
    }

    #[test]
    fn otp_codes_are_six_to_eight_digits() {
        assert!(is_otp_code("123456") && is_otp_code("12345678"));
        assert!(!is_otp_code("") && !is_otp_code("12345") && !is_otp_code("12 456"));
    }

    #[test]
    fn debug_output_hides_secrets() {
        let text = format!("{:?}", creds(Some("dev-1")));
        assert!(!text.contains("p&ss") && !text.contains("dev-1"), "{text}");
    }
}
