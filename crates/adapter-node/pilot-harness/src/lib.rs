//! Test-only Node/Bun Express and Hono host harness loading the unmodified
//! production `@modootoday/humanymous` addon (`hostPilotEnabled == false`).
#[cfg(not(test))]
mod host;
#[cfg(not(test))]
mod inner;
#[cfg(not(test))]
mod origin;

use napi::{Env, Result, bindgen_prelude::*};
use napi_derive::napi;

/// Initialize the test-only Express/Hono pilot harness when invoked by Node/Bun.
#[napi(module_exports)]
pub fn initialize(_exports: Object<'_>, env: Env) -> Result<()> {
    #[cfg(not(test))]
    {
        inner::initialize(env)
    }
    #[cfg(test)]
    {
        let _ = env;
        Ok(())
    }
}

/// Exported probe symbol so `@napi-rs/cli` generates a CommonJS loader usable by both Node and Bun.
#[napi]
pub fn pilot_harness_ready() -> bool {
    true
}
