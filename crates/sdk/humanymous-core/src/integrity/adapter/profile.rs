//! Provisioned producer profiles; wire contents never select their own policy.

use super::ExpectedAdapter;

/// Supported protocol0.1 producer observation contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdapterProfile {
    /// Legacy Node raw HTTP headers or Fetch-normalized observations.
    Node,
    /// nginx parsed HTTP headers; no connection, TLS or original H2 claim.
    Nginx,
    /// ASGI normalized server observations; never original TLS/H2/header capture.
    PythonAsgi,
    /// WSGI normalized server observations; never original TLS/H2/header capture.
    PythonWsgi,
    /// Rack normalized server observations; never original TLS/H2/header capture.
    RubyRack,
    /// Apache normalized request observations; no original network capture.
    Apache,
    /// ASP.NET Core normalized observations; no original network capture.
    DotnetAspNetCore,
    /// PHP PSR-7/PSR-15 normalized observations; no original network capture.
    PhpPsr,
}

impl AdapterProfile {
    /// Exact producer identity/version required by this profile.
    pub const fn expected(self) -> ExpectedAdapter<'static> {
        ExpectedAdapter {
            id: match self {
                Self::Node => "humanymous.node",
                Self::Nginx => "humanymous.nginx",
                Self::PythonAsgi | Self::PythonWsgi => "humanymous.python",
                Self::RubyRack => "humanymous.ruby",
                Self::Apache => "humanymous.apache",
                Self::DotnetAspNetCore => "humanymous.dotnet",
                Self::PhpPsr => "humanymous.php",
            },
            version: "0.1.0-experimental.1",
        }
    }

    pub(super) fn header_order(self, mode: &str) -> Result<bool, &'static str> {
        match (self, mode) {
            (Self::Node, "node-raw") | (Self::Nginx, "nginx-raw") => Ok(true),
            (Self::Node, "fetch-normalized") | (Self::Nginx, "nginx-normalized") => Ok(false),
            (Self::PythonAsgi, "asgi-normalized")
            | (Self::PythonWsgi, "wsgi-normalized")
            | (Self::RubyRack, "rack-normalized")
            | (Self::Apache, "apache-normalized")
            | (Self::DotnetAspNetCore, "aspnetcore-normalized")
            | (Self::PhpPsr, "php-psr-normalized") => Ok(false),
            _ => Err("invalid header provenance"),
        }
    }
}
