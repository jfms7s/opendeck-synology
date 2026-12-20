//! The five DSM endpoints the plugin polls: which API and method each one
//! calls, how often by default, and how its answer is parsed.

use crate::dsm::api::{LUN, STORAGE, SYSTEM, UPGRADE, UTILIZATION};
use crate::dsm::error::DsmError;
use crate::dsm::model::{self, Payload, SnapshotAge};
use crate::dsm::session::{SESSION_LOST, Session};
use serde_json::Value;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The LUN kinds `list` is asked for (as `scripts/capture-fixtures.sh` does).
const TYPES_JSON: &str = r#"["BLOCK","FILE","THIN","ADV","SINK","CINDER","CINDER_BLUN","CINDER_BLUN_THICK","BLUN","BLUN_THICK","BLUN_SINK","BLUN_THICK_SINK"]"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endpoint {
    Utilization,
    SystemInfo,
    Storage,
    Update,
    Lun,
}

impl Endpoint {
    pub const ALL: [Endpoint; 5] = [
        Self::Utilization,
        Self::SystemInfo,
        Self::Storage,
        Self::Update,
        Self::Lun,
    ];

    /// Position in `ALL`, for per-endpoint arrays.
    pub fn index(self) -> usize {
        self as usize
    }

    pub fn api(self) -> &'static str {
        match self {
            Self::Utilization => UTILIZATION,
            Self::SystemInfo => SYSTEM,
            Self::Storage => STORAGE,
            Self::Update => UPGRADE,
            Self::Lun => LUN,
        }
    }

    pub fn method(self) -> &'static str {
        match self {
            Self::Utilization => "get",
            Self::SystemInfo => "info",
            Self::Storage => "load_info",
            Self::Update => "check",
            Self::Lun => "list",
        }
    }

    /// The API version this plugin is written against (see `api::wanted`).
    pub fn version(self) -> u64 {
        1
    }

    pub fn default_interval(self) -> Duration {
        Duration::from_secs(match self {
            Self::Utilization => 5,
            Self::SystemInfo => 30,
            Self::Storage => 60,
            Self::Update => 6 * 3600,
            Self::Lun => 300,
        })
    }

    pub fn parse(self, data: &Value) -> Result<Payload, String> {
        match self {
            Self::Utilization => model::parse_utilization(data).map(Payload::Utilization),
            Self::SystemInfo => model::parse_system_info(data).map(Payload::SystemInfo),
            Self::Storage => model::parse_storage(data).map(Payload::Storage),
            Self::Update => model::parse_update(data).map(Payload::Update),
            Self::Lun => model::parse_luns(data).map(Payload::Luns),
        }
    }

    /// Calls this endpoint on `session` and parses the answer.
    pub async fn fetch(self, session: &Session) -> Result<Payload, DsmError> {
        let params: &[(&str, &str)] = match self {
            Self::Lun => &[("types", TYPES_JSON)],
            _ => &[],
        };
        let data = session.call(self.api(), self.method(), params).await?;
        let payload = self.parse(&data).map_err(|detail| DsmError::Parse {
            api: self.api().into(),
            detail,
        })?;
        match payload {
            Payload::Luns(mut luns) => {
                fill_snapshots(session, &mut luns.luns).await?;
                luns.checked_at = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |d| d.as_secs());
                Ok(Payload::Luns(luns))
            }
            other => Ok(other),
        }
    }
}

/// Asks `list_snapshot` for each LUN with a uuid, one after the other.
/// What is about one LUN (a DSM error code of its own, an unreadable
/// answer) leaves that LUN's snapshot `Unknown`. What is about the account
/// or the connection fails the fetch, so the key says so and the loop
/// stops at once: a transport failure, an error that needs the user, a
/// denial (the key shows `Denied`; the session remembers it per method, so
/// later polls don't sign in again) and a session-lost code that survived
/// the session's own re-login (asking the next LUN would only sign in
/// again, up to once per LUN).
async fn fill_snapshots(session: &Session, luns: &mut [model::Lun]) -> Result<(), DsmError> {
    for lun in luns {
        let Some(uuid) = &lun.uuid else { continue };
        // DSM wants the uuid as a JSON string, quotes included.
        let quoted = Value::String(uuid.clone()).to_string();
        match session
            .call(LUN, "list_snapshot", &[("src_lun_uuid", &quoted)])
            .await
        {
            Ok(data) => {
                lun.snapshot = model::newest_snapshot(&data).unwrap_or(SnapshotAge::Unknown);
            }
            Err(e) if fails_the_poll(&e) => return Err(e),
            Err(_) => lun.snapshot = SnapshotAge::Unknown,
        }
    }
    Ok(())
}

fn fails_the_poll(e: &DsmError) -> bool {
    e.needs_user()
        || match e {
            DsmError::Transport(_) | DsmError::Permission { .. } => true,
            DsmError::Api { code, .. } => SESSION_LOST.contains(code),
            _ => false,
        }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn index_matches_the_position_in_all() {
        for (i, e) in Endpoint::ALL.into_iter().enumerate() {
            assert_eq!(e.index(), i);
        }
    }

    #[test]
    fn every_endpoint_is_written_against_version_1() {
        for e in Endpoint::ALL {
            assert_eq!(e.version(), 1, "{e:?}");
        }
    }

    #[test]
    fn default_intervals_match_the_spec() {
        assert_eq!(Endpoint::Utilization.default_interval().as_secs(), 5);
        assert_eq!(Endpoint::SystemInfo.default_interval().as_secs(), 30);
        assert_eq!(Endpoint::Storage.default_interval().as_secs(), 60);
        assert_eq!(Endpoint::Update.default_interval().as_secs(), 6 * 3600);
        assert_eq!(Endpoint::Lun.default_interval().as_secs(), 300);
    }

    #[test]
    fn each_endpoint_names_its_api_and_method() {
        assert_eq!(
            (Endpoint::Storage.api(), Endpoint::Storage.method()),
            ("SYNO.Storage.CGI.Storage", "load_info")
        );
        assert_eq!(
            (Endpoint::Update.api(), Endpoint::Update.method()),
            ("SYNO.Core.Upgrade.Server", "check")
        );
        assert_eq!(
            (Endpoint::Lun.api(), Endpoint::Lun.method()),
            ("SYNO.Core.ISCSI.LUN", "list")
        );
    }

    use crate::dsm::fake::{Drops, FakeDsm, Req, fixture};
    use crate::dsm::session::Credentials;
    use serde_json::json;
    use std::sync::Arc;

    fn session_on(t: Arc<dyn crate::dsm::transport::Transport>) -> Session {
        let creds = Credentials {
            account: "jf".into(),
            password: "pw".into(),
            did: None,
            device_name: "OpenDeck-test".into(),
        };
        Session::new(t, creds, Arc::new(|_| {}))
    }

    /// A NAS serving the LUN fixtures; `snapshots` answers `list_snapshot`
    /// by the (quoted) uuid asked.
    fn nas(
        list: Value,
        snapshots: impl Fn(&str) -> Result<Value, i64> + Send + Sync + 'static,
    ) -> Arc<FakeDsm> {
        FakeDsm::new(move |r: &Req| match r.get("method").map(String::as_str) {
            Some("login") => Ok(json!({ "sid": "s1" })),
            Some("list") => Ok(list.clone()),
            Some("list_snapshot") => snapshots(&r["src_lun_uuid"]),
            _ => Ok(json!({})),
        })
    }

    fn luns_of(p: Payload) -> model::Luns {
        let Payload::Luns(l) = p else {
            panic!("not LUNs")
        };
        l
    }

    fn snap_requests(fake: &FakeDsm) -> Vec<Req> {
        fake.requests()
            .into_iter()
            .filter(|r| r.get("method").map(String::as_str) == Some("list_snapshot"))
            .collect()
    }

    #[tokio::test]
    async fn a_failing_snapshot_call_leaves_only_that_lun_unknown() {
        let fake = nas(fixture("dsm7/lun_list.json"), |uuid| {
            if uuid.contains("0002") {
                Err(3700)
            } else {
                Ok(fixture("dsm7/lun_snapshots.json"))
            }
        });
        let before = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let l = luns_of(
            Endpoint::Lun
                .fetch(&session_on(fake.clone()))
                .await
                .unwrap(),
        );
        assert!(l.checked_at >= before);
        let ages: Vec<_> = l.luns.iter().map(|x| x.snapshot).collect();
        assert_eq!(ages[0], SnapshotAge::At(1_760_000_300));
        assert_eq!(ages[1], SnapshotAge::Unknown);
        assert_eq!(ages[2], SnapshotAge::At(1_760_000_300));
        let list = fake
            .requests()
            .into_iter()
            .find(|r| r.get("method").map(String::as_str) == Some("list"))
            .unwrap();
        assert_eq!(list["types"], TYPES_JSON);
        let snaps = snap_requests(&fake);
        assert_eq!(snaps.len(), 3);
        assert_eq!(
            snaps[0]["src_lun_uuid"],
            "\"00000000-0000-0000-0000-000000000001\""
        );
    }

    #[tokio::test]
    async fn a_lun_without_a_uuid_is_not_asked_for_snapshots() {
        let fake = nas(
            json!({ "luns": [{ "name": "a" }, { "name": "b", "uuid": "u-2" }] }),
            |_| Ok(json!({ "snapshots": [] })),
        );
        let l = luns_of(
            Endpoint::Lun
                .fetch(&session_on(fake.clone()))
                .await
                .unwrap(),
        );
        assert_eq!(l.luns[0].snapshot, SnapshotAge::Unknown);
        assert_eq!(l.luns[1].snapshot, SnapshotAge::None);
        let snaps = snap_requests(&fake);
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0]["src_lun_uuid"], "\"u-2\"");
    }

    #[tokio::test]
    async fn an_unparsable_snapshot_answer_is_unknown() {
        let fake = nas(fixture("dsm7/lun_list.json"), |_| Ok(json!({ "x": 1 })));
        let l = luns_of(Endpoint::Lun.fetch(&session_on(fake)).await.unwrap());
        assert!(l.luns.iter().all(|x| x.snapshot == SnapshotAge::Unknown));
    }

    #[tokio::test]
    async fn only_the_first_32_luns_are_asked() {
        let many: Vec<_> = (0..40)
            .map(|i| json!({ "name": format!("l{i}"), "uuid": format!("u{i}") }))
            .collect();
        let fake = nas(json!({ "luns": many }), |_| Ok(json!({ "snapshots": [] })));
        let l = luns_of(
            Endpoint::Lun
                .fetch(&session_on(fake.clone()))
                .await
                .unwrap(),
        );
        assert_eq!((l.luns.len(), l.more), (32, 8));
        assert_eq!(snap_requests(&fake).len(), 32);
    }

    #[tokio::test]
    async fn a_denied_snapshot_call_fails_the_fetch_and_stops_asking() {
        let fake = nas(fixture("dsm7/lun_list.json"), |_| Err(105));
        let s = session_on(fake.clone());
        assert!(matches!(
            Endpoint::Lun.fetch(&s).await,
            Err(DsmError::Permission { .. })
        ));
        // The first LUN's 105 gets the session's one re-login, then no
        // other LUN is asked.
        assert_eq!(snap_requests(&fake).len(), 2);
        // The next poll believes the denial: `list` works, `list_snapshot`
        // is not retried behind a new login.
        let logins = fake.count("login");
        assert!(Endpoint::Lun.fetch(&s).await.is_err());
        assert_eq!(fake.count("login"), logins);
    }

    #[tokio::test]
    async fn a_lasting_session_lost_code_fails_the_fetch_after_one_lun() {
        for code in SESSION_LOST {
            let fake = nas(fixture("dsm7/lun_list.json"), move |_| Err(code));
            let s = session_on(fake.clone());
            assert!(
                matches!(Endpoint::Lun.fetch(&s).await, Err(DsmError::Api { code: c, .. }) if c == code),
                "{code}"
            );
            assert_eq!(snap_requests(&fake).len(), 2, "{code}: one LUN, two tries");
        }
    }

    #[tokio::test]
    async fn a_transport_failure_during_snapshots_fails_the_fetch() {
        let fake = nas(fixture("dsm7/lun_list.json"), |_| {
            Ok(json!({ "snapshots": [] }))
        });
        let s = session_on(Arc::new(Drops(fake, "src_lun_uuid")));
        assert!(matches!(
            Endpoint::Lun.fetch(&s).await,
            Err(DsmError::Transport(_))
        ));
    }
}
