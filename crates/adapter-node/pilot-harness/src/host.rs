//! Minimal N-API host helpers for the test-only pilot harness.
use napi::{Env, Result, bindgen_prelude::*};

pub(crate) fn error(reason: &str) -> napi::Error {
    napi::Error::from_reason(reason.to_owned())
}

pub(crate) fn call<'a, A: JsValuesTupleIntoVec, R: FromNapiValue>(
    object: &Object<'a>,
    name: &str,
    args: A,
) -> Result<R> {
    let method: Function<'_, A, R> = object.get_named_property(name)?;
    method.apply(object, args)
}

pub(crate) fn object(env: &Env) -> Result<Object<'_>> {
    Object::new(env)
}

pub(crate) fn prop<T: FromNapiValue + ValidateNapiValue>(
    object: &Object<'_>,
    name: &str,
) -> Result<T> {
    object.get_named_property(name)
}

pub(crate) fn global(env: &Env) -> Result<Object<'_>> {
    env.get_global()?.get_named_property("globalThis")
}

pub(crate) fn text(object: &Object<'_>, name: &str) -> Result<String> {
    prop(object, name)
}

pub(crate) fn callable<'a>(object: &Object<'a>, name: &str) -> Result<Object<'a>> {
    let value: Unknown = prop(object, name)?;
    if value.get_type()? != napi::ValueType::Function {
        return Err(error("host callable required"));
    }
    value.coerce_to_object()
}

pub(crate) fn builtin<'a>(env: &'a Env, name: &str) -> Result<Object<'a>> {
    let g = global(env)?;
    let process: Object = prop(&g, "process")?;
    call(&process, "getBuiltinModule", name.to_owned())
}

pub(crate) fn response(env: &Env, status: u32) -> Result<Object<'static>> {
    let g = global(env)?;
    let constructor: Function<FnArgs<(String, Object)>, Unknown> = prop(&g, "Response")?;
    let mut init = object(env)?;
    init.set_named_property("status", status)?;
    let mut headers = object(env)?;
    headers.set_named_property("cache-control", "no-store")?;
    headers.set_named_property("content-type", "application/json")?;
    init.set_named_property("headers", headers)?;
    let body = match status {
        403 => "{\"verdict\":\"DENY\"}",
        409 => "{\"verdict\":\"CHALLENGE\"}",
        _ => "{\"error\":\"authority_unavailable\"}",
    }
    .to_owned();
    constructor
        .new_instance((body, init).into())?
        .coerce_to_object()
}

pub(crate) struct Lease {
    inner: Option<ObjectRef>,
    env: Env,
}

impl Lease {
    pub fn get_value<'a>(&self, env: &'a Env) -> Result<Object<'a>> {
        self.inner
            .as_ref()
            .ok_or_else(|| error("released host lease"))?
            .get_value(env)
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.take() {
            let _ = inner.unref(&self.env);
        }
    }
}

pub(crate) fn reference(env: &Env, object: &Object<'_>) -> Result<Lease> {
    Ok(Lease {
        inner: Some(object.create_ref()?),
        env: *env,
    })
}
