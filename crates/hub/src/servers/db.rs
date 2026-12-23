//! Postgres queries.

use hinoko_protocol::{
    AgentHello, MetricPoint, MetricRange, MetricSample, ServerSummary, Timestamp,
};
use sqlx::{FromRow, PgPool};
use uuid::Uuid;

use crate::state::AppState;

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
    last_seen: Timestamp,
    // Latest sample, if any.
    ts: Option<Timestamp>,
    cpu: Option<f32>,
    mem_used: Option<i64>,
    disk_used: Option<i64>,
    net_rx: Option<i64>,
    net_tx: Option<i64>,
    uptime_secs: Option<i64>,
    load1: Option<f32>,
    load5: Option<f32>,
    load15: Option<f32>,
    steal: Option<f32>,
    iowait: Option<f32>,
    swap_used: Option<i64>,
    swap_total: Option<i64>,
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
            load1: self.load1,
            load5: self.load5,
            load15: self.load15,
            steal: self.steal,
            iowait: self.iowait,
            swap_used: self.swap_used.map(|v| to_u64(Some(v))),
            swap_total: self.swap_total.map(|v| to_u64(Some(v))),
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
            terminal: true,
            workspaces: false,
        }
    }
}

fn to_u64(v: Option<i64>) -> u64 {
    v.and_then(|v| u64::try_from(v).ok()).unwrap_or_default()
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// The servers with their latest sample, `$1` being the hub's time: a sample
/// dated ahead of it was stored so by a former version, and is left out.
macro_rules! server_select {
    () => {
        r"
    SELECT s.id, s.name, s.hostname, s.os, s.ip, s.cpu_cores, s.memory_total, s.disk_total,
           s.agent_version, s.last_seen,
           m.ts, m.cpu, m.mem_used, m.disk_used, m.net_rx, m.net_tx, m.uptime_secs,
           m.load1, m.load5, m.load15, m.steal, m.iowait, m.swap_used, m.swap_total
    FROM servers s
    LEFT JOIN LATERAL (
        SELECT * FROM metrics WHERE server_id = s.id AND ts <= $1 ORDER BY ts DESC LIMIT 1
    ) m ON true
"
    };
}

pub async fn list_servers(
    db: &PgPool,
    is_online: impl Fn(Uuid) -> bool,
) -> sqlx::Result<Vec<ServerSummary>> {
    let rows: Vec<ServerRow> = sqlx::query_as(concat!(server_select!(), " ORDER BY s.name"))
        .bind(Timestamp::now())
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
    let row: Option<ServerRow> = sqlx::query_as(concat!(server_select!(), " WHERE s.id = $2"))
        .bind(Timestamp::now())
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

/// How stale `servers.last_seen` may get while samples keep coming: the status
/// comes from the live connection, `last_seen` only dates a server that is gone.
const LAST_SEEN_GRANULARITY_SECS: i32 = 30;

/// Stores a sample and refreshes the server's `last_seen` (at most every
/// `LAST_SEEN_GRANULARITY_SECS`), in a single statement (the pool still pings an
/// idle connection before handing it out).
pub async fn insert_sample(db: &PgPool, server_id: Uuid, s: &MetricSample) -> sqlx::Result<()> {
    sqlx::query(
        r"
        WITH sample AS (
            INSERT INTO metrics (server_id, ts, cpu, mem_used, disk_used, net_rx, net_tx, uptime_secs,
                                 load1, load5, load15, steal, iowait, swap_used, swap_total)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $10, $11, $12, $13, $14, $15, $16)
            ON CONFLICT DO NOTHING
        )
        UPDATE servers SET last_seen = now()
        WHERE id = $1 AND last_seen < now() - make_interval(secs => $9)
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
    .bind(LAST_SEEN_GRANULARITY_SECS)
    .bind(s.load1)
    .bind(s.load5)
    .bind(s.load15)
    .bind(s.steal)
    .bind(s.iowait)
    .bind(s.swap_used.map(to_i64))
    .bind(s.swap_total.map(to_i64))
    .execute(db)
    .await?;
    Ok(())
}

/// Dates the server's last contact now, when its agent disconnects: samples
/// refresh `last_seen` only every `LAST_SEEN_GRANULARITY_SECS`, and the time
/// offline counts from it.
pub async fn touch_last_seen(db: &PgPool, server_id: Uuid) -> sqlx::Result<()> {
    sqlx::query("UPDATE servers SET last_seen = now() WHERE id = $1")
        .bind(server_id)
        .execute(db)
        .await?;
    Ok(())
}

/// Averages metrics of the last `range` into `buckets` equal slots, `now`
/// being the date of a sample that comes in now (`AppState::sample_date`).
pub async fn metric_points(
    db: &PgPool,
    server_id: Uuid,
    range: MetricRange,
    buckets: u32,
    now: Timestamp,
) -> sqlx::Result<Vec<MetricPoint>> {
    let span = range.seconds();
    let step = (span as f64 / f64::from(buckets.max(1))).max(1.0);
    let since = now - time::Duration::seconds(span);
    #[derive(FromRow)]
    struct Row {
        bucket: Timestamp,
        cpu: f64,
        mem_used: f64,
        disk_used: f64,
        net: f64,
        load: Option<f64>,
        steal: Option<f64>,
        iowait: Option<f64>,
        swap: Option<f64>,
    }
    let rows: Vec<Row> = sqlx::query_as(
        r"
        SELECT date_bin(make_interval(secs => $2), ts, $3) AS bucket,
               avg(cpu)::float8 AS cpu, avg(mem_used)::float8 AS mem_used,
               avg(disk_used)::float8 AS disk_used, avg(net_rx + net_tx)::float8 AS net,
               avg(load1)::float8 AS load, avg(steal)::float8 AS steal,
               avg(iowait)::float8 AS iowait,
               avg(swap_used::float8 * 100 / NULLIF(swap_total, 0)) AS swap
        FROM metrics
        WHERE server_id = $1 AND ts >= $3 AND ts <= $4
        GROUP BY bucket
        ORDER BY bucket
        ",
    )
    .bind(server_id)
    .bind(step)
    .bind(since)
    .bind(now)
    .fetch_all(db)
    .await?;
    Ok(rows
        .into_iter()
        .map(|r| MetricPoint {
            ts: r.bucket,
            cpu: r.cpu,
            mem_used: r.mem_used,
            disk_used: r.disk_used,
            net: r.net,
            load: r.load,
            steal: r.steal,
            iowait: r.iowait,
            swap: r.swap,
        })
        .collect())
}

pub async fn prune_metrics(db: &PgPool, before: Timestamp) -> sqlx::Result<u64> {
    let res = sqlx::query("DELETE FROM metrics WHERE ts < $1")
        .bind(before)
        .execute(db)
        .await?;
    Ok(res.rows_affected())
}

/// Deletes the samples and usage reports dated ahead of both the hub's clock
/// and their server's, stored by a former version before that clock was set
/// back: `prune_metrics` would keep them until their date is old.
///
/// The hub's clock alone tells nothing: a machine that starts before its clock
/// is set would delete the last samples of every server. Nor does the gap last
/// known of a server that left: the hub's clock may have stepped back since. So
/// nothing goes but for the connected servers that told a sample.
pub async fn prune_ahead(state: &AppState, now: Timestamp) -> sqlx::Result<u64> {
    let (known, behind) = state.clocks_behind();
    let connected: Vec<bool> = known.iter().map(|id| state.is_online(*id)).collect();
    let deleted: i64 = sqlx::query_scalar(
        r"
        WITH clock AS (
            SELECT id, $3::timestamptz + make_interval(secs => GREATEST(-behind, 0)) AS until
            FROM UNNEST($1::uuid[], $2::float8[], $4::bool[]) AS c (id, behind, connected)
            WHERE connected
        ), samples AS (
            DELETE FROM metrics m USING clock c
            WHERE m.server_id = c.id AND m.ts > c.until RETURNING 1
        ), reports AS (
            DELETE FROM usage_reports r USING clock c
            WHERE r.server_id = c.id AND r.ts > c.until RETURNING 1
        ), containers AS (
            DELETE FROM container_usage u USING clock c
            WHERE u.server_id = c.id AND u.ts > c.until RETURNING 1
        )
        SELECT (SELECT count(*) FROM samples) + (SELECT count(*) FROM reports)
             + (SELECT count(*) FROM containers)
        ",
    )
    .bind(known)
    .bind(behind)
    // Leaves alone what comes in meanwhile.
    .bind(now + time::Duration::MINUTE)
    .bind(connected)
    .fetch_one(&state.db)
    .await?;
    Ok(deleted.cast_unsigned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(ts: Timestamp) -> MetricSample {
        MetricSample {
            ts,
            cpu: 12.5,
            mem_used: 100,
            disk_used: 200,
            net_rx: 3,
            net_tx: 4,
            uptime_secs: 5,
            load1: Some(0.5),
            load5: Some(0.25),
            load15: Some(0.125),
            steal: Some(2.0),
            iowait: Some(1.0),
            swap_used: Some(25),
            swap_total: Some(100),
        }
    }

    async fn last_seen(db: &PgPool, id: Uuid) -> Timestamp {
        sqlx::query_scalar("SELECT last_seen FROM servers WHERE id = $1")
            .bind(id)
            .fetch_one(db)
            .await
            .unwrap()
    }

    async fn count(db: &PgPool, id: Uuid) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM metrics WHERE server_id = $1")
            .bind(id)
            .fetch_one(db)
            .await
            .unwrap()
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn stores_a_sample_and_refreshes_a_stale_last_seen(db: PgPool) {
        let id = crate::projects::tests::server(&db).await;
        sqlx::query("UPDATE servers SET last_seen = now() - interval '1 hour' WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let before = last_seen(&db, id).await;
        let ts = Timestamp::now();
        insert_sample(&db, id, &sample(ts)).await.unwrap();
        assert_eq!(count(&db, id).await, 1);
        assert!(last_seen(&db, id).await > before + time::Duration::minutes(59));
        // The same timestamp again is ignored.
        insert_sample(&db, id, &sample(ts)).await.unwrap();
        assert_eq!(count(&db, id).await, 1);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn keeps_the_pressure_figures_and_charts_them(db: PgPool) {
        let id = crate::projects::tests::server(&db).await;
        let now = Timestamp::now() - time::Duration::seconds(5);
        insert_sample(&db, id, &sample(now - time::Duration::seconds(10)))
            .await
            .unwrap();
        // An older agent's sample, without them.
        let old = MetricSample {
            ts: now,
            cpu: 12.5,
            mem_used: 100,
            disk_used: 200,
            net_rx: 3,
            net_tx: 4,
            uptime_secs: 5,
            ..MetricSample::default()
        };
        insert_sample(&db, id, &old).await.unwrap();

        let server = get_server(&db, id, true).await.unwrap().unwrap();
        let latest = server.latest.unwrap();
        assert_eq!(latest.load1, None, "the latest sample is the older agent's");

        let points = metric_points(&db, id, MetricRange::Hour, 1, Timestamp::now())
            .await
            .unwrap();
        assert_eq!(points.len(), 1);
        let point = &points[0];
        // Averages leave out the samples without them.
        assert_eq!(point.load, Some(0.5));
        assert_eq!(point.steal, Some(2.0));
        assert_eq!(point.iowait, Some(1.0));
        assert_eq!(point.swap, Some(25.0));

        insert_sample(&db, id, &sample(now + time::Duration::seconds(5)))
            .await
            .unwrap();
        let latest = get_server(&db, id, true)
            .await
            .unwrap()
            .unwrap()
            .latest
            .unwrap();
        assert_eq!((latest.load1, latest.load15), (Some(0.5), Some(0.125)));
        assert_eq!((latest.swap_used, latest.swap_total), (Some(25), Some(100)));
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_server_without_swap_has_no_swap_share(db: PgPool) {
        let id = crate::projects::tests::server(&db).await;
        let no_swap = MetricSample {
            swap_used: Some(0),
            swap_total: Some(0),
            ..sample(Timestamp::now())
        };
        insert_sample(&db, id, &no_swap).await.unwrap();
        let points = metric_points(&db, id, MetricRange::Hour, 1, Timestamp::now())
            .await
            .unwrap();
        assert_eq!(points[0].swap, None);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn leaves_a_recent_last_seen_alone(db: PgPool) {
        let id = crate::projects::tests::server(&db).await;
        sqlx::query("UPDATE servers SET last_seen = now() - interval '5 seconds' WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let before = last_seen(&db, id).await;
        insert_sample(&db, id, &sample(Timestamp::now()))
            .await
            .unwrap();
        assert_eq!(count(&db, id).await, 1);
        assert_eq!(last_seen(&db, id).await, before);
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn prunes_what_is_ahead_of_the_hub_and_of_its_server(db: PgPool) {
        let state = AppState::new(db.clone(), false);
        let now = Timestamp::now();
        let hours = time::Duration::hours;
        let dates = [hours(-2), hours(0), hours(2), hours(24 * 365)];
        let mut left = Vec::new();
        // Behind the hub's clock, on time, ahead by 3 hours, not known yet, and
        // on time when it was last connected.
        for (behind, online) in [
            (Some(3), true),
            (Some(0), true),
            (Some(-3), true),
            (None, true),
            (Some(0), false),
        ] {
            let id = crate::projects::tests::server(&db).await;
            state.set_online(id, online);
            if let Some(behind) = behind {
                state.set_clock(id, now - hours(behind), now);
            }
            for ahead in dates {
                insert_sample(&db, id, &sample(now + ahead)).await.unwrap();
                for table in [
                    "INSERT INTO usage_reports (server_id, ts) VALUES ($1, $2)",
                    "INSERT INTO container_usage (server_id, ts, container, cpu, memory, \
                                                  block_read, block_write) \
                     VALUES ($1, $2, 'web', 0, 0, 0, 0)",
                ] {
                    let insert = sqlx::query(table).bind(id).bind(now + ahead);
                    insert.execute(&db).await.unwrap();
                }
            }
            let deleted = prune_ahead(&state, now).await.unwrap();
            let reports: i64 = sqlx::query_scalar("SELECT count(*) FROM usage_reports")
                .fetch_one(&db)
                .await
                .unwrap();
            left.push((behind, online, count(&db, id).await, reports, deleted));
            sqlx::query("DELETE FROM servers")
                .execute(&db)
                .await
                .unwrap();
        }
        assert_eq!(
            left,
            [
                (Some(3), true, 2, 2, 6),
                (Some(0), true, 2, 2, 6),
                (Some(-3), true, 3, 3, 3),
                (None, true, 4, 4, 0),
                (Some(0), false, 4, 4, 0)
            ],
            "(hours behind, connected, samples left, reports left, rows deleted)"
        );
    }

    #[sqlx::test]
    #[ignore = "needs Postgres (DATABASE_URL)"]
    async fn a_disconnection_dates_the_last_contact(db: PgPool) {
        let id = crate::projects::tests::server(&db).await;
        sqlx::query("UPDATE servers SET last_seen = now() - interval '25 seconds' WHERE id = $1")
            .bind(id)
            .execute(&db)
            .await
            .unwrap();
        let before = last_seen(&db, id).await;
        touch_last_seen(&db, id).await.unwrap();
        assert!(last_seen(&db, id).await > before + time::Duration::seconds(20));
    }
}
