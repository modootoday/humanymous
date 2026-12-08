use crate::host::*;
use crate::origin;
use napi::{Env, Result, bindgen_prelude::*};
use serde::Deserialize;
use std::io::{Read, Write};

#[derive(Deserialize)]
struct Pilot {
    production_loader: String,
    config: serde_json::Value,
    framework: String,
    package_json: String,
    effect_file: Option<std::path::PathBuf>,
    #[serde(default)]
    fetch_handoff_probe: Option<FetchHandoffProbe>,
    #[serde(default)]
    handoff_probe_file: Option<std::path::PathBuf>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum FetchHandoffProbe {
    Timely,
    Late,
}

pub(crate) fn initialize(env: Env) -> Result<()> {
    if std::env::var_os("HUMANYMOUS_NODE_HOST_PILOT").is_none() {
        return Ok(());
    }
    let start = env.create_function_from_closure::<(), (), _>("pilotHarnessStart", |ctx| {
        start_pilot(ctx.env)
    })?;
    let g = global(&env)?;
    let _: Unknown = call(&g, "setTimeout", FnArgs::from((start, 0u32)))?;
    Ok(())
}

fn start_pilot(env: &Env) -> Result<()> {
    let mut input = String::new();
    std::io::stdin()
        .take(16384)
        .read_to_string(&mut input)
        .map_err(|_| error("private pilot input"))?;
    let options: Pilot = serde_json::from_str(&input).map_err(|_| error("pilot configuration"))?;
    let timeout_ms = options.config["timeoutMs"].as_u64().unwrap_or(0);
    if options.fetch_handoff_probe.is_some() && (options.framework != "hono" || timeout_ms != 1000)
    {
        return Err(error(
            "handoff probe requires Hono and the exact 1000ms fixture budget",
        ));
    }
    let module = builtin(env, "module")?;
    let require: Function<String, Object> = call(&module, "createRequire", options.package_json)?;
    let native: Object = require.call(options.production_loader)?;
    let config_json =
        serde_json::to_string(&options.config).map_err(|_| error("pilot configuration"))?;
    let server = if options.framework == "express" {
        let express = require.call("express".to_owned())?;
        let factory: Function<(), Object> = {
            let mut h = object(env)?;
            h.set_named_property("f", express)?;
            prop(&h, "f")?
        };
        let app = factory.call(())?;
        origin::express(env, &app, &express, options.effect_file.clone())?;
        call::<_, Object>(
            &native,
            "createExpressServer",
            FnArgs::from((config_json, app)),
        )?
    } else if options.framework == "hono" {
        let hmodule = require.call("hono".to_owned())?;
        let constructor: Function<(), Unknown> = prop(&hmodule, "Hono")?;
        let app = constructor.new_instance(())?.coerce_to_object()?;
        origin::hono(env, &app, options.effect_file.clone())?;
        if let Some(probe) = options.fetch_handoff_probe {
            install_fetch_probe(
                env,
                &app,
                probe,
                options.handoff_probe_file.clone(),
                options.effect_file.as_deref(),
            )?;
        }
        let streams = builtin(env, "stream")?;
        let handler: Unknown = call(&native, "hono", FnArgs::from((config_json, app, streams)))?;
        let g = global(env)?;
        if let Some(bun) = prop::<Option<Object>>(&g, "Bun")? {
            let mut opts = object(env)?;
            opts.set_named_property("fetch", handler)?;
            opts.set_named_property("port", 0u32)?;
            opts.set_named_property("hostname", "127.0.0.1")?;
            let server: Object = call(&bun, "serve", opts)?;
            println!(
                "{}",
                serde_json::json!({"kind":"rust-node-api-host","port":prop::<u32>(&server,"port")?,"pid":std::process::id(),"host":"Bun.serve"})
            );
            return Ok(());
        }
        let node = require.call("@hono/node-server".to_owned())?;
        let mut opts = object(env)?;
        opts.set_named_property("fetch", handler)?;
        opts.set_named_property("port", 0u32)?;
        opts.set_named_property("hostname", "127.0.0.1")?;
        let diagnostic =
            env.create_function_from_closure::<(), Object, _>("pilotHonoError", move |ctx| {
                let value: Unknown = ctx.get(0)?;
                eprintln!(
                    "native Hono pilot error: {}",
                    value.coerce_to_string()?.into_utf8()?.as_str()?
                );
                response(ctx.env, 500)
            })?;
        opts.set_named_property("errorHandler", diagnostic)?;
        let listener: Object = call(&node, "getRequestListener", FnArgs::from((handler, opts)))?;
        let http = builtin(env, "http")?;
        call::<_, Object>(&http, "createServer", listener)?
    } else {
        return Err(error("unknown framework pilot"));
    };
    let server_ref = reference(env, &server)?;
    let listening = env.create_function_from_closure::<(), (), _>("pilotListening", move |ctx| {
        let server = server_ref.get_value(ctx.env)?;
        let address: Object = call(&server, "address", ())?;
        println!(
            "{}",
            serde_json::json!({"kind":"rust-node-api-host","port":prop::<u32>(&address,"port")?,"pid":std::process::id()})
        );
        Ok(())
    })?;
    let _: Unknown = call(
        &server,
        "once",
        FnArgs::from(("listening".to_owned(), listening)),
    )?;
    if ["express", "hono"].contains(&options.framework.as_str()) {
        let _: Unknown = call(
            &server,
            "listen",
            FnArgs::from((0u32, "127.0.0.1".to_owned())),
        )?;
    }
    Ok(())
}

fn install_fetch_probe(
    env: &Env,
    app: &Object<'_>,
    probe: FetchHandoffProbe,
    receipt: Option<std::path::PathBuf>,
    effects: Option<&std::path::Path>,
) -> Result<()> {
    let receipt = receipt.ok_or_else(|| error("owned handoff probe receipt required"))?;
    if !receipt.is_absolute()
        || effects.is_none_or(|path| path.parent() != receipt.parent() || path == receipt)
    {
        return Err(error(
            "handoff and effect receipts require distinct paths in the same owned fixture directory",
        ));
    }
    let original = reference(env, &callable(app, "fetch")?)?;
    let entered = std::cell::Cell::new(false);
    let getter =
        env.create_function_from_closure::<(), Object, _>("pilotFinalFetchLookup", move |ctx| {
            if entered.replace(true) {
                return Err(error("handoff probe is single-request only"));
            }
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&receipt)
                .map_err(|_| error("owned handoff receipt unavailable"))?;
            writeln!(file, "fetch-lookup-entered")
                .map_err(|_| error("handoff receipt write failed"))?;
            if matches!(probe, FetchHandoffProbe::Late) {
                std::thread::sleep(std::time::Duration::from_millis(1100));
            }
            writeln!(file, "fetch-lookup-returned")
                .map_err(|_| error("handoff receipt write failed"))?;
            let mut holder = object(ctx.env)?;
            holder.set_named_property("callback", original.get_value(ctx.env)?)?;
            holder.get_named_property("callback")
        })?;
    let mut descriptor = object(env)?;
    descriptor.set_named_property("get", getter)?;
    descriptor.set_named_property("configurable", true)?;
    let object_ctor = callable(&global(env)?, "Object")?;
    let _: Unknown = call(
        &object_ctor,
        "defineProperty",
        FnArgs::from((*app, "fetch".to_owned(), descriptor)),
    )?;
    Ok(())
}
