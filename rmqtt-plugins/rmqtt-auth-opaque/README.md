# Opaque PostgreSQL authentication

This plugin authenticates the MQTT password against the Shotsin and Go session
databases. It accepts Shotsin `st_` access tokens and Go session tokens for
`photos`, `auth`, or `locker`. Refresh tokens and JWTs are not accepted.
Usernames are optional and are not authenticated identities.

The plugin reads the database settings from `RMQTT_AUTH_ENV_FILE` and uses
`RMQTT_POSTGRES_CA` as the trusted PostgreSQL CA bundle. Database connections
require TLS with certificate and hostname verification. The environment file
uses the application variables `POSTGRESQL_*`, `SHOTSIN_POSTGRESQL_DATABASE`,
and `ENTE_DB_*`; Go settings fall back to `POSTGRESQL_*` as in the Go server.
Node.js is required at startup to parse the file using the Go launcher's
`node:util.parseEnv` semantics.
Keep the environment file private. The plugin does not return credentials
through its dashboard configuration.

Successful Go connections update `last_used_at`. Connected clients are
revalidated every 30 seconds; a revoked or expired token, disabled account,
or database failure closes the connection after the next check (plus the
five-second database timeout). Revalidation does not renew token activity.

The plugin authenticates connections, not topic ownership. Do not base topic
permissions on the supplied username or client ID. Configure ACLs separately;
the existing deployment permits broad publish/subscribe access. Tokens sent
over plain TCP or WebSocket are not encrypted; use TLS, WSS, or QUIC on
untrusted networks.

The plugin must be enabled in `plugins.default_startups` as
`rmqtt-auth-opaque`; disable `rmqtt-auth-jwt` when opaque tokens are required.
It is immutable, and changes to the database settings require a broker restart.
