//! Hosted-only actual Rack/Sinatra/Rails dependency-down native callback probe.
use super::{call, wrap};
use magnus::{Error, RClass, RHash, RModule, RObject, Ruby, Value, method, prelude::*};
use std::sync::atomic::{AtomicUsize, Ordering};
static EFFECTS: AtomicUsize = AtomicUsize::new(0);
fn as_object(ruby: &Ruby, value: Value) -> Result<RObject, Error> {
    RObject::from_value(value).ok_or_else(|| super::failure(ruby, "expected Ruby object"))
}
fn spy(ruby: &Ruby, receiver: Value, env: RHash) -> Result<Value, Error> {
    EFFECTS.fetch_add(1, Ordering::AcqRel);
    let inner: Value = as_object(ruby, receiver)?.ivar_get("@inner")?;
    if inner.is_nil() {
        return Err(super::failure(ruby, "unexpected protected origin call"));
    }
    inner.funcall("call", (env,))
}
fn liveness(ruby: &Ruby, receiver: Value) -> Result<Value, Error> {
    let state: String = as_object(ruby, receiver)?.ivar_get("@state")?;
    match state.as_str() {
        "connected" => Ok(ruby.qfalse().as_value()),
        "disconnected" => Ok(ruby.qtrue().as_value()),
        "nil" => Ok(ruby.qnil().as_value()),
        "truthy" => Ok(ruby.str_new("false").as_value()),
        _ => Err(super::failure(ruby, "owned liveness fixture error")),
    }
}
pub fn run_if_requested(ruby: &Ruby) -> Result<(), Error> {
    if std::env::var("HUMANYMOUS_HOSTED_NATIVE_PILOT").as_deref() != Ok("1") {
        return Ok(());
    }
    if std::env::var("HUMANYMOUS_RUBY_SERVER_PILOT").as_deref() == Ok("1") {
        return run_server_pilot(ruby);
    }
    ruby.require("rack/lint")?;
    ruby.require("sinatra/base")?;
    ruby.require("rails/application")?;
    ruby.require("stringio")?;
    let module: RModule = ruby.class_object().const_get("Humanymous")?;
    let spy_class = module.define_class("HostedOriginSpy", ruby.class_object())?;
    spy_class.define_method("call", method!(spy, 1))?;
    let liveness_class = module.define_class("HostedLiveness", ruby.class_object())?;
    liveness_class.define_method("call", method!(liveness, 0))?;
    let endpoint = if cfg!(windows) {
        r"\\.\pipe\humanymous-ruby-hosted-no-service"
    } else {
        "/tmp/humanymous-ruby-hosted-no-service.sock"
    };
    let config=serde_json::json!({"installation":"i","tenant":"t","origin":"o","revision":"r","endpoint":endpoint,
        "credential":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","server":{"kind":"unix","uid":0},"routes":["/api"],
        "timeoutMs":250,"maxBody":8,"syncInputDeadlineEnforced":true}).to_string();
    for state in ["missing", "disconnected", "nil", "truthy", "error"] {
        let origin: Value = spy_class.new_instance(())?;
        let guarded = wrap(ruby, origin, config.clone())?;
        let env = ruby.hash_new();
        if state != "missing" {
            let check: Value = liveness_class.new_instance(())?;
            as_object(ruby, check)?.ivar_set("@state", state)?;
            env.aset("humanymous.client_disconnected", check)?;
        }
        let outcome = call(ruby, guarded, env);
        let rejected = if state == "disconnected" {
            outcome
                .and_then(|response| response.funcall::<_, _, u16>("[]", (0,)))
                .is_ok_and(|status| status == 503)
        } else {
            outcome.is_err()
        };
        if !rejected || EFFECTS.load(Ordering::Acquire) != 0 {
            return Err(super::failure(
                ruby,
                "unknown/disconnected liveness reached protected origin",
            ));
        }
    }
    println!("humanymous-ruby-hosted group=liveness-negative cases=5 origin_effects=0");
    for framework in ["rack", "sinatra", "rails"] {
        let app: Value = match framework {
            "rack" => {
                let rack: RModule = ruby.class_object().const_get("Rack")?;
                let lint: RClass = rack.const_get("Lint")?;
                let base: Value = spy_class.new_instance(())?;
                lint.new_instance((base,))?
            }
            "sinatra" => {
                let sinatra: RModule = ruby.class_object().const_get("Sinatra")?;
                let base: RClass = sinatra.const_get("Base")?;
                base.new_instance(())?
            }
            _ => {
                let rails: RModule = ruby.class_object().const_get("Rails")?;
                let base: RClass = rails.const_get("Application")?;
                base.new_instance(())?
            }
        };
        let observed: Value = spy_class.new_instance(())?;
        as_object(ruby, observed)?.ivar_set("@inner", app)?;
        let guarded = wrap(ruby, observed, config.clone())?;
        let env = ruby.hash_new();
        let check: Value = liveness_class.new_instance(())?;
        as_object(ruby, check)?.ivar_set("@state", "connected")?;
        env.aset("humanymous.client_disconnected", check)?;
        if super::liveness::disconnected(ruby, env)? {
            return Err(super::failure(
                ruby,
                "connected fixture must report exact false",
            ));
        }
        env.aset("REQUEST_METHOD", "POST")?;
        env.aset("REQUEST_URI", "/api?binary=1")?;
        env.aset("HTTP_HOST", "example.test")?;
        env.aset("SERVER_PROTOCOL", "HTTP/1.1")?;
        env.aset("CONTENT_LENGTH", "2")?;
        env.aset("rack.hijack?", false)?;
        let io: RClass = ruby.class_object().const_get("StringIO")?;
        let input: Value = io.new_instance((ruby.str_from_slice(&[0, 255]),))?;
        env.aset("rack.input", input)?;
        let response = call(ruby, guarded, env)?;
        let status: u16 = response.funcall("[]", (0,))?;
        if status != 503 || EFFECTS.load(Ordering::Acquire) != 0 {
            return Err(super::failure(
                ruby,
                "dependency-down invoked protected framework",
            ));
        }
        println!(
            "humanymous-ruby-hosted framework={framework} status=503 origin_effects=0 profile=dependency-unavailable"
        );
    }
    Ok(())
}

fn server_origin_call(ruby: &Ruby, receiver: Value, env: RHash) -> Result<Value, Error> {
    use std::io::Write;
    let effect_path: String = as_object(ruby, receiver)?.ivar_get("@effect_file")?;
    let input: Value = env.fetch("rack.input")?;
    let read_val: Value = input.funcall("read", ())?;
    let body_bytes: Vec<u8> = if read_val.is_nil() {
        Vec::new()
    } else {
        let rstr = magnus::RString::from_value(read_val)
            .ok_or_else(|| super::failure(ruby, "rack.input read returned non-string"))?;
        rstr.to_bytes().to_vec()
    };
    let spoofed_allow = env.get("HTTP_X_HUMANYMOUS_ALLOW").is_some();
    let spoofed_xff = env.get("HTTP_X_FORWARDED_FOR").is_some();
    let custom_kept = env
        .get("HTTP_X_APP_CUSTOM")
        .and_then(|v| String::try_convert(v).ok());
    let body_hex: String = body_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&effect_path)
        .map_err(|_| super::failure(ruby, "effect receipt open failed"))?;
    writeln!(
        file,
        "{}",
        serde_json::json!({
            "bodyLength": body_bytes.len(),
            "bodyHex": body_hex,
            "spoofedPresent": spoofed_allow || spoofed_xff,
            "customHeader": custom_kept
        })
    )
    .map_err(|_| super::failure(ruby, "effect receipt write failed"))?;

    let headers = ruby.hash_new();
    headers.aset("content-type", "application/octet-stream")?;
    headers.aset("content-length", body_bytes.len().to_string())?;
    let cookies = ruby.ary_new();
    cookies.push("one=1; Path=/; SameSite=lax")?;
    cookies.push("two=2; Path=/; SameSite=lax")?;
    headers.aset("set-cookie", cookies)?;
    let body_ary = ruby.ary_new();
    body_ary.push(ruby.str_from_slice(&body_bytes))?;
    let response = ruby.ary_new();
    response.push(201)?;
    response.push(headers)?;
    response.push(body_ary)?;
    Ok(response.as_value())
}

fn server_wrapper_call(ruby: &Ruby, receiver: Value, env: RHash) -> Result<Value, Error> {
    let obj = as_object(ruby, receiver)?;
    let liveness_val: Value = obj.ivar_get("@liveness")?;
    env.aset("humanymous.client_disconnected", liveness_val)?;
    let guarded: Value = obj.ivar_get("@guarded")?;
    guarded.funcall("call", (env,))
}

fn run_server_pilot(ruby: &Ruby) -> Result<(), Error> {
    use std::io::{Read, Write};
    let mut bytes = Vec::new();
    std::io::stdin()
        .take(65537)
        .read_to_end(&mut bytes)
        .map_err(|_| super::failure(ruby, "ruby server pilot stdin unavailable"))?;
    if bytes.len() > 65536 {
        return Err(super::failure(ruby, "ruby server pilot request too large"));
    }
    let req: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| super::failure(ruby, "invalid ruby server pilot request"))?;
    let framework = req["framework"]
        .as_str()
        .ok_or_else(|| super::failure(ruby, "framework required"))?;
    let configuration = req["configuration"]
        .as_str()
        .ok_or_else(|| super::failure(ruby, "configuration string required"))?
        .to_owned();
    let effect_file = req["effect_file"]
        .as_str()
        .ok_or_else(|| super::failure(ruby, "effect_file required"))?
        .to_owned();

    ruby.require("rack")?;
    ruby.require("rack/lint")?;
    ruby.require("sinatra/base")?;
    ruby.require("rackup")?;
    ruby.require("webrick")?;
    ruby.require("stringio")?;

    let module: RModule = ruby.class_object().const_get("Humanymous")?;
    let origin_class = module.define_class("HostedServerOrigin", ruby.class_object())?;
    origin_class.define_method("call", method!(server_origin_call, 1))?;
    let origin: Value = origin_class.new_instance(())?;
    as_object(ruby, origin)?.ivar_set("@effect_file", effect_file)?;

    let liveness_class = module.define_class("HostedLiveness", ruby.class_object())?;
    liveness_class.define_method("call", method!(liveness, 0))?;
    let live_obj: Value = liveness_class.new_instance(())?;
    as_object(ruby, live_obj)?.ivar_set("@state", "connected")?;

    let app: Value = match framework {
        "rack" => {
            let rack: RModule = ruby.class_object().const_get("Rack")?;
            let lint: RClass = rack.const_get("Lint")?;
            lint.new_instance((origin,))?
        }
        "sinatra" => {
            let sinatra: RModule = ruby.class_object().const_get("Sinatra")?;
            let base: RClass = sinatra.const_get("Base")?;
            base.funcall::<_, _, Value>("set", (ruby.to_symbol("protection"), ruby.qfalse()))?;
            base.new_instance((origin,))?
        }
        _ => return Err(super::failure(ruby, "unsupported ruby pilot framework")),
    };

    let guarded = wrap(ruby, app, configuration)?;
    let wrapper_class = module.define_class("HostedServerWrapper", ruby.class_object())?;
    wrapper_class.define_method("call", method!(server_wrapper_call, 1))?;
    let wrapped: Value = wrapper_class.new_instance(())?;
    let wrapped_obj = as_object(ruby, wrapped)?;
    wrapped_obj.ivar_set("@guarded", guarded)?;
    wrapped_obj.ivar_set("@liveness", live_obj)?;

    let webrick: RModule = ruby.class_object().const_get("WEBrick")?;
    let log_class: RClass = webrick.const_get("Log")?;
    let null_log: Value = log_class.new_instance(("/dev/null",))?;
    let opts = ruby.hash_new();
    opts.aset(ruby.to_symbol("BindAddress"), "127.0.0.1")?;
    opts.aset(ruby.to_symbol("Port"), 0)?;
    opts.aset(ruby.to_symbol("Logger"), null_log)?;
    opts.aset(ruby.to_symbol("AccessLog"), ruby.ary_new())?;
    let server_class: RClass = webrick.const_get("HTTPServer")?;
    let server: Value = server_class.new_instance((opts,))?;
    let config_hash: RHash = server.funcall("config", ())?;
    let port: u16 = config_hash.fetch(ruby.to_symbol("Port"))?;
    let rackup: RModule = ruby.class_object().const_get("Rackup")?;
    let handler_mod: RModule = rackup.const_get("Handler")?;
    let webrick_handler: RClass = handler_mod.const_get("WEBrick")?;
    server.funcall::<_, _, Value>("mount", ("/", webrick_handler, wrapped))?;
    println!(
        "{}",
        serde_json::json!({"kind": "rust-ruby-pilot", "port": port, "framework": framework})
    );
    let _ = std::io::stdout().flush();
    server.funcall::<_, _, Value>("start", ())?;
    Ok(())
}
