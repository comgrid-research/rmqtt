#![deny(unsafe_code)]

use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context};
use async_trait::async_trait;
use dashmap::DashMap;
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod};
use openssl::ssl::{SslConnector, SslMethod};
use postgres_openssl::MakeTlsConnector;
use sha2::{Digest, Sha256};
use tokio::task::JoinHandle;
use tokio_postgres::config::SslMode;

use rmqtt::{
    context::ServerContext,
    hook::{Handler, HookResult, Parameter, Register, ReturnType, Type},
    macros::Plugin,
    plugin::Plugin,
    register,
    types::{AuthResult, Disconnect, Id, Message, Reason},
    Result,
};

const RECHECK_INTERVAL: Duration = Duration::from_secs(30);
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const SHOTS_QUERY: &str = r#"
    SELECT 1 FROM "AuthSessions" s
    JOIN "Users" u ON u."UserId" = s."UserId"
    WHERE s."AccessTokenHash" = $1 AND s."AccessExpiresAt" > CURRENT_TIMESTAMP
      AND u."Status" = 'Activated' AND u."IsActive" = 1
    LIMIT 1
"#;
const GO_QUERY: &str = r#"
    SELECT 1 FROM tokens t JOIN users u ON u.user_id = t.user_id
    WHERE t.token_hash = $1 AND t.app IN ('photos', 'auth', 'locker')
      AND t.is_deleted = false AND NOT u.is_account_deleted AND u.is_suspended = false
      AND (t.last_used_at IS NULL OR t.last_used_at >=
           now_utc_micro_seconds() - (365::BIGINT * 24 * 60 * 60 * 1000 * 1000))
    LIMIT 1
"#;
const GO_CONNECT_QUERY: &str = r#"
    UPDATE tokens t SET last_used_at = now_utc_micro_seconds()
    FROM users u
    WHERE t.user_id = u.user_id AND t.token_hash = $1
      AND t.app IN ('photos', 'auth', 'locker')
      AND t.is_deleted = false AND NOT u.is_account_deleted AND u.is_suspended = false
      AND (t.last_used_at IS NULL OR t.last_used_at >=
           now_utc_micro_seconds() - (365::BIGINT * 24 * 60 * 60 * 1000 * 1000))
    RETURNING 1
"#;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Issuer {
    Shots,
    Go,
}

fn token_hash(token: &[u8]) -> Option<(Issuer, [u8; 32])> {
    let token = std::str::from_utf8(token).ok()?;
    let urlsafe = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'-';
    let issuer = if token.len() == 46
        && token.starts_with("st_")
        && token.as_bytes()[3..].iter().copied().all(urlsafe)
    {
        Issuer::Shots
    } else if (token.len() == 44
        && token.ends_with('=')
        && token.as_bytes()[..43].iter().copied().all(urlsafe))
        || (token.len() == 56 && token.as_bytes().iter().copied().all(urlsafe))
    {
        Issuer::Go
    } else {
        return None;
    };
    Some((issuer, Sha256::digest(token.as_bytes()).into()))
}

#[derive(Clone)]
struct Databases {
    shots: Pool,
    go: Pool,
}

impl Databases {
    async fn valid(&self, issuer: Issuer, hash: &[u8; 32], connect: bool) -> Result<bool> {
        let (pool, query) = match (issuer, connect) {
            (Issuer::Shots, _) => (&self.shots, SHOTS_QUERY),
            (Issuer::Go, true) => (&self.go, GO_CONNECT_QUERY),
            (Issuer::Go, false) => (&self.go, GO_QUERY),
        };
        tokio::time::timeout(QUERY_TIMEOUT, async {
            let client = pool.get().await?;
            Ok(client.query_opt(query, &[&&hash[..]]).await?.is_some())
        })
        .await
        .context("database authentication timed out")?
    }
}

fn make_pool(values: &HashMap<String, String>, go: bool, ca: &Path) -> Result<Pool> {
    let value = |suffix: &str| {
        let key = format!("POSTGRESQL_{suffix}");
        let go_key = format!("ENTE_DB_{suffix}");
        if go {
            values.get(&go_key).filter(|v| !v.is_empty()).or_else(|| values.get(&key))
        } else {
            values.get(&key)
        }
    };
    let mut pg = tokio_postgres::Config::new();
    pg.host(value("HOST").filter(|v| !v.is_empty()).ok_or_else(|| anyhow!("missing database host"))?);
    pg.port(value("PORT").map(|v| v.parse()).transpose()?.unwrap_or(5432));
    pg.user(value("USER").filter(|v| !v.is_empty()).ok_or_else(|| anyhow!("missing database user"))?);
    pg.password(
        value("PASSWORD").filter(|v| !v.is_empty()).ok_or_else(|| anyhow!("missing database password"))?,
    );
    let db = if go {
        values.get("ENTE_DB_NAME").filter(|v| !v.is_empty()).map(String::as_str).unwrap_or("museum")
    } else {
        values
            .get("SHOTSIN_POSTGRESQL_DATABASE")
            .filter(|v| !v.is_empty())
            .map(String::as_str)
            .unwrap_or("shots")
    };
    pg.dbname(db).ssl_mode(SslMode::Require).connect_timeout(QUERY_TIMEOUT);
    let mut tls = SslConnector::builder(SslMethod::tls())?;
    tls.set_ca_file(ca).context("could not load PostgreSQL CA bundle")?;
    let manager = Manager::from_config(
        pg,
        MakeTlsConnector::new(tls.build()),
        ManagerConfig { recycling_method: RecyclingMethod::Verified },
    );
    Ok(Pool::builder(manager).max_size(8).build()?)
}

fn read_environment(path: &Path) -> Result<HashMap<String, String>> {
    let output = Command::new("node")
        .arg("-e")
        .arg(
            r#"const fs = require("node:fs");
            const {parseEnv} = require("node:util");
            const env = parseEnv(fs.readFileSync(process.argv[1], "utf8"));
            const names = ["POSTGRESQL_HOST", "POSTGRESQL_PORT", "POSTGRESQL_USER",
                "POSTGRESQL_PASSWORD", "SHOTSIN_POSTGRESQL_DATABASE", "ENTE_DB_HOST",
                "ENTE_DB_PORT", "ENTE_DB_USER", "ENTE_DB_PASSWORD", "ENTE_DB_NAME"];
            process.stdout.write(JSON.stringify(Object.fromEntries(
                names.filter(name => env[name] !== undefined).map(name => [name, env[name]]))));"#,
        )
        .arg(path)
        .output()
        .map_err(|_| anyhow!("could not run Node.js to read the database environment"))?;
    if !output.status.success() {
        return Err(anyhow!("could not parse the database environment file"));
    }
    serde_json::from_slice(&output.stdout)
        .map_err(|_| anyhow!("invalid database environment returned by Node.js"))
}

register!(OpaqueAuthPlugin::new);

#[derive(Plugin)]
struct OpaqueAuthPlugin {
    scx: ServerContext,
    register: Box<dyn Register>,
    databases: Databases,
    tasks: Arc<DashMap<Id, JoinHandle<()>>>,
}

impl OpaqueAuthPlugin {
    async fn new<S: Into<String>>(scx: ServerContext, _name: S) -> Result<Self> {
        let path = std::env::var("RMQTT_AUTH_ENV_FILE").context("RMQTT_AUTH_ENV_FILE is required")?;
        let ca = std::env::var("RMQTT_POSTGRES_CA").context("RMQTT_POSTGRES_CA is required")?;
        let mut values = read_environment(Path::new(&path))?;
        for (key, value) in std::env::vars() {
            if key.starts_with("POSTGRESQL_")
                || key.starts_with("ENTE_DB_")
                || key == "SHOTSIN_POSTGRESQL_DATABASE"
            {
                values.insert(key, value);
            }
        }
        let databases = Databases {
            shots: make_pool(&values, false, Path::new(&ca))?,
            go: make_pool(&values, true, Path::new(&ca))?,
        };
        let register = scx.extends.hook_mgr().register();
        Ok(Self { scx, register, databases, tasks: Arc::new(DashMap::new()) })
    }
}

#[async_trait]
impl Plugin for OpaqueAuthPlugin {
    async fn init(&mut self) -> Result<()> {
        for ty in [Type::ClientAuthenticate, Type::ClientConnected, Type::ClientDisconnected] {
            self.register
                .add_priority(
                    ty,
                    50,
                    Box::new(AuthHandler {
                        scx: self.scx.clone(),
                        databases: self.databases.clone(),
                        tasks: self.tasks.clone(),
                    }),
                )
                .await;
        }
        Ok(())
    }

    async fn get_config(&self) -> Result<serde_json::Value> {
        Ok(serde_json::json!({"recheck_seconds": RECHECK_INTERVAL.as_secs()}))
    }

    async fn load_config(&mut self) -> Result<()> {
        Err(anyhow!("restart the broker to reload opaque authentication configuration"))
    }

    async fn start(&mut self) -> Result<()> {
        self.register.start().await;
        Ok(())
    }

    async fn stop(&mut self) -> Result<bool> {
        Ok(false)
    }
}

struct AuthHandler {
    scx: ServerContext,
    databases: Databases,
    tasks: Arc<DashMap<Id, JoinHandle<()>>>,
}

#[async_trait]
impl Handler for AuthHandler {
    async fn hook(&self, param: &Parameter, acc: Option<HookResult>) -> ReturnType {
        match param {
            Parameter::ClientAuthenticate(info) => {
                if matches!(
                    acc,
                    Some(HookResult::AuthResult(
                        AuthResult::BadUsernameOrPassword | AuthResult::NotAuthorized
                    ))
                ) {
                    return (false, acc);
                }
                let token = info.password().and_then(|p| token_hash(p));
                let allowed = if let Some((issuer, hash)) = token {
                    match self.databases.valid(issuer, &hash, true).await {
                        Ok(valid) => valid,
                        Err(_) => {
                            log::error!("opaque authentication database query failed");
                            false
                        }
                    }
                } else {
                    false
                };
                return (
                    false,
                    Some(HookResult::AuthResult(if allowed {
                        AuthResult::Allow(false, None)
                    } else {
                        AuthResult::NotAuthorized
                    })),
                );
            }
            Parameter::ClientConnected(session) => {
                let token = session.password().and_then(|p| token_hash(p));
                let entry = self.scx.extends.shared().await.entry(session.id.clone());
                if let (Some((issuer, hash)), Some(tx)) = (token, entry.tx()) {
                    let databases = self.databases.clone();
                    let task = tokio::spawn(async move {
                        loop {
                            tokio::time::sleep(RECHECK_INTERVAL).await;
                            if tx.is_closed() {
                                break;
                            }
                            let valid = match databases.valid(issuer, &hash, false).await {
                                Ok(valid) => valid,
                                Err(_) => {
                                    log::error!("opaque authentication revalidation failed");
                                    false
                                }
                            };
                            if !valid {
                                if tx
                                    .unbounded_send(Message::Closed(Reason::ConnectDisconnect(Some(
                                        Disconnect::Other("Session authentication expired or revoked".into()),
                                    ))))
                                    .is_err()
                                {
                                    log::warn!("could not disconnect an invalid session");
                                }
                                break;
                            }
                        }
                    });
                    if let Some(previous) = self.tasks.insert(session.id.clone(), task) {
                        previous.abort();
                    }
                } else {
                    log::error!("could not start opaque authentication revalidation");
                    if let Some(tx) = entry.tx() {
                        if tx
                            .unbounded_send(Message::Closed(Reason::ConnectDisconnect(Some(
                                Disconnect::Other("Session authentication unavailable".into()),
                            ))))
                            .is_err()
                        {
                            log::warn!("could not disconnect a session without revalidation");
                        }
                    }
                }
            }
            Parameter::ClientDisconnected(session, _) => {
                if let Some((_, task)) = self.tasks.remove(&session.id) {
                    task.abort();
                }
            }
            _ => {}
        }
        (true, acc)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn token_formats_and_hashes() {
        let shots = format!("st_{}", "a".repeat(43));
        let refresh = format!("sr_{}", "a".repeat(43));
        let go_signup = format!("{}=", "a".repeat(43));
        let go_login = "a".repeat(56);
        assert_eq!(token_hash(shots.as_bytes()).unwrap().0, Issuer::Shots);
        assert_eq!(token_hash(go_signup.as_bytes()).unwrap().0, Issuer::Go);
        assert_eq!(token_hash(go_login.as_bytes()).unwrap().0, Issuer::Go);
        assert_eq!(
            token_hash(shots.as_bytes()).unwrap().1,
            <[u8; 32]>::from(Sha256::digest(shots.as_bytes()))
        );
        assert!(token_hash(refresh.as_bytes()).is_none());
        assert!(token_hash(b"header.payload.signature").is_none());
        assert!(token_hash(b"").is_none());
    }

    #[tokio::test]
    #[ignore = "requires dedicated local PostgreSQL test databases"]
    async fn database_validation_and_revocation() {
        let env_path = std::env::var("RMQTT_AUTH_TEST_ENV").unwrap();
        let ca = std::env::var("RMQTT_AUTH_TEST_CA").unwrap();
        let values = read_environment(Path::new(&env_path)).unwrap();
        assert_eq!(values.get("POSTGRESQL_HOST").map(String::as_str), Some("127.0.0.1"));
        assert_eq!(values.get("POSTGRESQL_PORT").map(String::as_str), Some("55439"));
        assert_eq!(
            values.get("SHOTSIN_POSTGRESQL_DATABASE").map(String::as_str),
            Some("rmqtt_auth_test_shots")
        );
        assert_eq!(values.get("ENTE_DB_NAME").map(String::as_str), Some("rmqtt_auth_test_go"));
        let databases = Databases {
            shots: make_pool(&values, false, Path::new(&ca)).unwrap(),
            go: make_pool(&values, true, Path::new(&ca)).unwrap(),
        };
        let shots = databases.shots.get().await.unwrap();
        shots
            .batch_execute(
                r#"
            DROP TABLE IF EXISTS "AuthSessions", "Users";
            CREATE TABLE "Users" ("UserId" integer PRIMARY KEY, "Status" text, "IsActive" integer);
            CREATE TABLE "AuthSessions" ("UserId" integer, "AccessTokenHash" bytea,
                "RefreshTokenHash" bytea, "AccessExpiresAt" timestamptz);
            INSERT INTO "Users" VALUES (1, 'Activated', 1);
        "#,
            )
            .await
            .unwrap();
        let go = databases.go.get().await.unwrap();
        go.batch_execute(
            r#"
            DROP TABLE IF EXISTS tokens, users;
            DROP FUNCTION IF EXISTS now_utc_micro_seconds();
            CREATE FUNCTION now_utc_micro_seconds() RETURNS bigint LANGUAGE SQL AS
                'SELECT (extract(epoch from clock_timestamp()) * 1000000)::bigint';
            CREATE TABLE users (user_id bigint PRIMARY KEY, is_account_deleted boolean, is_suspended boolean);
            CREATE TABLE tokens (user_id bigint, token_hash bytea UNIQUE, app text,
                is_deleted boolean, last_used_at bigint);
            INSERT INTO users VALUES (1, false, false);
        "#,
        )
        .await
        .unwrap();

        let (issuer, hash) = token_hash(format!("st_{}", "a".repeat(43)).as_bytes()).unwrap();
        shots
            .execute(
                r#"INSERT INTO "AuthSessions" VALUES (1, $1, $2, now() + interval '1 hour')"#,
                &[&&hash[..], &&[1_u8; 32][..]],
            )
            .await
            .unwrap();
        assert!(databases.valid(issuer, &hash, true).await.unwrap());
        shots
            .execute(r#"UPDATE "AuthSessions" SET "AccessExpiresAt" = now() - interval '1 second'"#, &[])
            .await
            .unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        shots
            .execute(r#"UPDATE "AuthSessions" SET "AccessExpiresAt" = now() + interval '1 hour'"#, &[])
            .await
            .unwrap();
        shots.execute(r#"UPDATE "Users" SET "IsActive" = 0"#, &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        shots.execute(r#"UPDATE "Users" SET "IsActive" = 1, "Status" = 'Pending'"#, &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        shots.execute(r#"UPDATE "Users" SET "Status" = 'Activated'"#, &[]).await.unwrap();
        shots
            .execute(r#"UPDATE "AuthSessions" SET "AccessTokenHash" = $1"#, &[&&[2_u8; 32][..]])
            .await
            .unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());

        let (issuer, hash) = token_hash(format!("{}=", "b".repeat(43)).as_bytes()).unwrap();
        go.execute("INSERT INTO tokens VALUES (1, $1, 'photos', false, NULL)", &[&&hash[..]]).await.unwrap();
        for app in ["photos", "auth", "locker"] {
            go.execute("UPDATE tokens SET app = $1", &[&app]).await.unwrap();
            assert!(databases.valid(issuer, &hash, true).await.unwrap());
            assert!(go
                .query_one("SELECT last_used_at IS NOT NULL FROM tokens", &[])
                .await
                .unwrap()
                .get::<_, bool>(0));
        }
        go.execute("UPDATE tokens SET app = 'unknown'", &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        go.execute("UPDATE tokens SET app = 'photos', last_used_at = now_utc_micro_seconds() - 366::bigint * 24 * 60 * 60 * 1000000", &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, true).await.unwrap());
        go.execute("UPDATE tokens SET last_used_at = NULL, is_deleted = true", &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        go.batch_execute("UPDATE tokens SET is_deleted = false; UPDATE users SET is_suspended = true")
            .await
            .unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        go.execute("UPDATE users SET is_suspended = false, is_account_deleted = true", &[]).await.unwrap();
        assert!(!databases.valid(issuer, &hash, false).await.unwrap());
        drop(go);
        databases.go.close();
        assert!(databases.valid(issuer, &hash, false).await.is_err());
    }
}
