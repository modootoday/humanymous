//! Native integration planning (`humanymous init`); generated metadata does not qualify any SDK/runtime.

pub mod arguments;
pub mod manifest;
pub mod storage;

#[cfg(all(test, windows))]
mod test_support;
#[cfg(test)]
mod tests;
