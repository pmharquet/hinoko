//! Postgres queries.

use chrono::{DateTime, Utc};
use hinoko_protocol::{AgentHello, MetricPoint, MetricRange, MetricSample, ServerSummary};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

#[derive(FromRow)]
struct ServerRow {
    id: Uuid,
    name: String,
    hostname: String,
    os: String,
    ip: Option<String>,
    cpu_cores: i32,
    memory_total: i64,
    disk_total: i64,
    agent_version: String,
    last_seen: DateTime<Utc>,
    // Latest sample, if any.
    ts: Option<DateTime<Utc>>,
    cpu: Option<f32>,
    mem_used: Option<i64>,
    disk_used: Option<i64>,
    net_rx: Option<i64>,
    net_tx: Option<i64>,
    uptime_secs: Option<i64>,
}

impl ServerRow {
    fn into_summary(self, online: bool) -> ServerSummary {
        let latest = self.ts.map(|ts| MetricSample {
            ts,
            cpu: self.cpu.unwrap_or_default(),
            mem_used: to_u64(self.mem_used),
            disk_used: to_u64(self.disk_used),
            net_rx: to_u64(self.net_rx),
            net_tx: to_u64(self.net_tx),
            uptime_secs: to_u64(self.uptime_secs),
        });
        ServerSummary {
            id: self.id,
            name: self.name,
            hostname: self.hostname,
            os: self.os,
            ip: self.ip,
            cpu_cores: u32::try_from(self.cpu_cores).unwrap_or_default(),
            memory_total: to_u64(Some(self.memory_total)),
            disk_total: to_u64(Some(self.disk_total)),
            agent_version: self.agent_version,
            online,
            last_seen: self.last_seen,
            latest,
            tunnel_up: None,
        }
    }
}

fn to_u64(v: Option<i64>) -> u64 {
    v.and_then(|v| u64::try_from(v).ok()).unwrap_or_default()
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

macro_rules! server_select {
    () => {
        r"
    SELECT s.id, s.name, s.hostname, s.os, s.ip, s.cpu_cores, s.memory_total, s.disk_total,
           s.agent_version, s.last_seen,
           m.ts, m.cpu, m.mem_used, m.disk_used, m.net_rx, m.net_tx, m.uptime_secs
    FROM servers s
    LEFT JOIN LATERAL (
        SELECT * FROM metrics WHERE server_id = s.id ORDER BY ts DESC LIMIT 1
    ) m ON true
"
    };
}

pub async fn list_servers(
    db: &PgPool,
    is_online: impl Fn(Uuid) -> bool,
) -> sqlx::Result<Vec<ServerSummary>> {
    let rows: Vec<ServerRow> = sqlx::query_as(concat!(server_select!(), " ORDER BY s.name"))
        .fetch_all(db)
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| {
            let online = is_online(r.id);
            r.into_summary(online)
        })
        .collect())
}

pub async fn get_server(
    db: &PgPool,
    id: Uuid,
    online: bool,
) -> sqlx::Result<Option<ServerSummary>> {
    let row: Option<ServerRow> = sqlx::query_as(concat!(server_select!(), " WHERE s.id = $1"))
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.into_summary(online)))
}

/// Creates the server on first contact (under `name`, the one its token is issued for), refreshes its facts afterwards.
pub async fn upsert_server(db: &PgPool, name: &str, hello: &AgentHello) -> sqlx::Result<Uuid> {
    sqlx::query_scalar(
        r"
        INSERT INTO servers (id, name, hostname, os, ip, cpu_cores, memory_total, disk_total, agent_version, last_seen)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, now())
        ON CONFLICT (name) DO UPDATE SET
            hostname = EXCLUDED.hostname, os = EXCLUDED.os, ip = EXCLUDED.ip,
            cpu_cores = EXCLUDED.cpu_cores, memory_total = EXCLUDED.memory_total,
            disk_total = EXCLUDED.disk_total, agent_version = EXCLUDED.agent_version,
            last_seen = now()
        RETURNING id
        ",
    )
    .bind(Uuid::new_v4())
    .bind(name)
    .bind(&hello.hostname)
    .bind(&hello.os)
    .bind(&hello.ip)
    .bind(i32::try_from(hello.cpu_cores).unwrap_or(i32::MAX))
    .bind(to_i64(hello.memory_total))
    .bind(to_i64(hello.disk_total))
    .bind(&hello.agent_version)
    .fetch_one(db)
    .await
}

pub async fn insert_sample(db: &PgPool, server_id: Uuid, s: &MetricSample) -> sqlx::Result<()> {
    let mut tx = db.begin().await?;
    sqlx::query(
        r"
        INSERT INTO metrics (server_id, ts, cpu, mem_used, disk_used, net_rx, net_tx, uptime_secs)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT DO NOTHING
        ",
    )
    .bind(server_id)
    .bind(s.ts)
    .bind(s.cpu)
    .bind(to_i64(s.mem_used))
    .bind(to_i64(s.disk_used))
    .bind(to_i64(s.net_rx))
    .bind(to_i64(s.net_tx))
    .bind(to_i64(s.uptime_secs))
    .execute(&mut *tx)
    .await?;
    sqlx::query("UPDATE servers SET last_seen = now() WHERE id = $1")
        .bind(server_id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

/// Averages metrics of the last `range` into `buckets` equal slots.
pub async fn metric_points(
    db: &PgPool,
    server_id: Uuid,
    range: MetricRange,
    buckets: u32,
) -> sqlx::Result<Vec<MetricPoint>> {
    let span = range.seconds();
    let step = (span as f64 / f64::from(buckets.max(1))).max(1.0);
    let since = Utc::now() - chrono::Duration::seconds(span);
    let rows: Vec<(DateTime<Utc>, f64, f64, f64, f64)> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), ts, $3) AS bucket,
               avg(cpu)::float8, avg(mem_used)::float8, avg(disk_used)::float8,
               avg(net_rx + net_tx)::float8
        FROM metrics
        WHERE server_id = $1 AND ts >= $3
        GROUP BY bucket
        ORDER BY bucket
        ",
    )
    .bind(server_id)
    .bind(step)
    .bind(since)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|(ts, cpu, mem_used, disk_used, net)| MetricPoint {
            ts,
            cpu,
            mem_used,
            disk_used,
            net,
        })
        .collect())
}

pub async fn prune_metrics(db: &PgPool, before: DateTime<Utc>) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM metrics WHERE ts < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(res.rows_affected())
}
