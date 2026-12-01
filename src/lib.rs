#![forbid(unsafe_code)]

pub mod auth;
pub mod catalog;
pub mod db;
pub mod generator;
pub mod model;
pub mod routes;
pub mod validation;

use worker::{event, Context, Date, Env, Request, Response, Result, ScheduleContext, ScheduledEvent};

#[event(fetch)]
pub async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    routes::handle_request(req, env, ctx).await
}

#[event(scheduled)]
pub async fn scheduled(_event: ScheduledEvent, env: Env, ctx: ScheduleContext) {
    let now = (Date::now().as_millis() / 1000) as i64;
    if let Ok(db) = env.d1("DB") {
        ctx.wait_until(async move {
            if let Err(err) = db::purge_expired_temp_batch(&db, now).await {
                worker::console_error!("cron purge_expired_temp_batch failed: {err}");
            }
        });
    }
}
