import config
import controlplane
import dns/name
import envoy
import gleam/option.{None}

fn primary_env() -> Nil {
  envoy.set("CP_ROLE", "primary")
  envoy.set("CP_BASE_DOMAIN", "sync.test")
  // The database sits in its own subdirectory so the csqlite sandbox's
  // directory grant never covers the sibling signing key.
  envoy.set("CP_DB_PATH", "/var/lib/cp/db/cp.db")
  envoy.set("CP_KEY_FILE", "/var/lib/cp/csk.key")
  envoy.set("CP_SESSION_SECRET", "0123456789abcdef0123456789abcdef")
  envoy.unset("CP_HTTP_PORT")
  envoy.unset("CP_DNS_PORT")
  envoy.unset("CP_HTTP_LISTEN")
  envoy.unset("CP_DNS_LISTEN")
  envoy.unset("CP_DNS_UDP_LISTEN")
  envoy.unset("CP_NS_HOSTS")
  // Required now: every node publishes an attach endpoint at the apex, and
  // the record names this.
  envoy.set("CP_PUBLIC_URL", "https://sync.test")
  envoy.unset("CP_SMTP_HOST")
  envoy.unset("CP_GOOGLE_CLIENT_ID")
  envoy.unset("CP_GOOGLE_CLIENT_SECRET")
  envoy.unset("CP_GITHUB_CLIENT_ID")
  envoy.unset("CP_GITHUB_CLIENT_SECRET")
  envoy.unset("CP_COMMA_PROVISIONING_ENABLED")
  envoy.unset("CP_COMMA_PROVISIONING_SECRET")
  envoy.unset("CP_COMMA_OIDC_PROVIDER_ID")
  envoy.unset("CP_COMMA_TARGET_ORG_ID")
  envoy.unset("CP_COMMA_ENVIRONMENTS")
  envoy.unset("CP_COMMA_PRODUCTION_PROVISIONING_SECRET")
  envoy.unset("CP_COMMA_PRODUCTION_OIDC_PROVIDER_ID")
}

fn comma_enabled() -> Nil {
  envoy.set("CP_COMMA_PROVISIONING_ENABLED", "true")
  envoy.set("CP_COMMA_PROVISIONING_SECRET", "0123456789abcdef0123456789abcdef")
  envoy.set("CP_COMMA_OIDC_PROVIDER_ID", "oidcp-comma")
}

pub fn listen_defaults_to_all_interfaces_test() {
  primary_env()
  let assert Ok(cfg) = config.load()
  assert cfg.http_listen == config.Listen("0.0.0.0", 8080)
  assert cfg.dns_listen == config.Listen("0.0.0.0", 53)
  assert cfg.smtp == None
}

pub fn listen_addresses_from_env_test() {
  primary_env()
  envoy.set("CP_HTTP_LISTEN", "127.0.0.1:8053")
  envoy.set("CP_DNS_LISTEN", "[::1]:5359")
  let assert Ok(cfg) = config.load()
  assert cfg.http_listen == config.Listen("127.0.0.1", 8053)
  assert cfg.dns_listen == config.Listen("::1", 5359)
}

pub fn localhost_listen_is_accepted_test() {
  primary_env()
  envoy.set("CP_HTTP_LISTEN", "localhost:8080")
  envoy.set("CP_DNS_LISTEN", "localhost:53")
  let assert Ok(cfg) = config.load()
  assert cfg.http_listen == config.Listen("localhost", 8080)
  assert cfg.dns_listen == config.Listen("localhost", 53)
}

pub fn listen_must_include_a_port_test() {
  primary_env()
  envoy.set("CP_DNS_LISTEN", "127.0.0.1")
  let assert Error(message) = config.load()
  assert message
    == "CP_DNS_LISTEN must be address:port (IPv4, [IPv6], or localhost)"
}

pub fn listen_rejects_unbracketed_ipv6_test() {
  primary_env()
  envoy.set("CP_DNS_LISTEN", "::1:53")
  let assert Error(message) = config.load()
  assert message
    == "CP_DNS_LISTEN must be address:port (IPv4, [IPv6], or localhost)"
}

pub fn listen_rejects_bad_port_test() {
  primary_env()
  envoy.set("CP_HTTP_LISTEN", "127.0.0.1:70000")
  let assert Error(message) = config.load()
  assert message
    == "CP_HTTP_LISTEN must be address:port (IPv4, [IPv6], or localhost)"
}

pub fn listen_rejects_non_address_host_test() {
  primary_env()
  envoy.set("CP_DNS_LISTEN", "not-an-ip:53")
  let assert Error(message) = config.load()
  assert message
    == "CP_DNS_LISTEN must be address:port (IPv4, [IPv6], or localhost)"
}

pub fn separate_port_env_is_removed_test() {
  primary_env()
  envoy.set("CP_HTTP_PORT", "8080")
  let assert Error(message) = config.load()
  assert message
    == "CP_HTTP_PORT is removed; set CP_HTTP_LISTEN to address:port"
}

pub fn db_path_must_be_absolute_test() {
  primary_env()
  envoy.set("CP_DB_PATH", "cp.db")
  let assert Error(message) = config.load()
  assert message == "CP_DB_PATH must be an absolute path, got: cp.db"
}

pub fn db_must_not_share_a_directory_with_the_key_test() {
  primary_env()
  envoy.set("CP_DB_PATH", "/var/lib/cp/cp.db")
  envoy.set("CP_KEY_FILE", "/var/lib/cp/csk.key")
  let assert Error(message) = config.load()
  assert message
    == "CP_DB_PATH and CP_KEY_FILE must not share a directory: the csqlite "
    <> "sandbox grants the database's directory, so the signing key must "
    <> "sit elsewhere. Put the database in its own subdirectory, e.g. "
    <> "/var/lib/cp/db/."
}

/// The ceremony commands take the apex from configuration, never from argv.
///
/// `rekor-publish` puts an entry naming an apex into a public log. Reading that
/// apex from the command line made a typo a claim about a name this deployment
/// does not own, and the configuration already says which name that is. The
/// signing zone follows the mode: the apex itself in serve mode, the
/// provider-hosted zone above it in external mode.
pub fn a_ceremony_names_the_configured_apex_test() {
  primary_env()
  let assert Ok(cfg) = config.load()
  let assert Ok(apex) = name.parse("sync.test")
  assert controlplane.ceremony_zones(cfg) == Ok(#(apex, apex))

  envoy.unset("CP_KEY_FILE")
  envoy.set("CP_DNS_MODE", "external")
  envoy.set("CP_DNS_PROVIDER", "log-only")
  envoy.set("CP_SIGNING_ZONE", "test")
  let assert Ok(external) = config.load()
  let assert Ok(signing_zone) = name.parse("test")
  assert controlplane.ceremony_zones(external) == Ok(#(apex, signing_zone))
  envoy.unset("CP_DNS_MODE")
  envoy.unset("CP_DNS_PROVIDER")
  envoy.unset("CP_SIGNING_ZONE")
}

pub fn comma_provisioning_is_off_by_default_test() {
  primary_env()
  let assert Ok(cfg) = config.load()
  assert cfg.comma_provisioning == []
}

pub fn comma_provisioning_loads_when_enabled_test() {
  primary_env()
  comma_enabled()
  let assert Ok(cfg) = config.load()
  assert cfg.comma_provisioning
    == [
      config.CommaProvisioning(
        "",
        "0123456789abcdef0123456789abcdef",
        "oidcp-comma",
      ),
    ]
}

fn production_enabled() -> Nil {
  envoy.set("CP_COMMA_ENVIRONMENTS", "production")
  envoy.set(
    "CP_COMMA_PRODUCTION_PROVISIONING_SECRET",
    "fedcba9876543210fedcba9876543210",
  )
  envoy.set("CP_COMMA_PRODUCTION_OIDC_PROVIDER_ID", "oidcp-production")
}

pub fn comma_named_environment_loads_beside_the_default_test() {
  primary_env()
  comma_enabled()
  production_enabled()
  let assert Ok(cfg) = config.load()
  assert cfg.comma_provisioning
    == [
      config.CommaProvisioning(
        "",
        "0123456789abcdef0123456789abcdef",
        "oidcp-comma",
      ),
      config.CommaProvisioning(
        "production",
        "fedcba9876543210fedcba9876543210",
        "oidcp-production",
      ),
    ]
}

pub fn comma_environments_cannot_share_a_secret_test() {
  primary_env()
  comma_enabled()
  production_enabled()
  envoy.set(
    "CP_COMMA_PRODUCTION_PROVISIONING_SECRET",
    "0123456789abcdef0123456789abcdef",
  )
  let assert Error(message) = config.load()
  assert message == "every Comma environment needs its own provisioning secret"
}

pub fn comma_environments_cannot_share_a_provider_test() {
  primary_env()
  comma_enabled()
  production_enabled()
  envoy.set("CP_COMMA_PRODUCTION_OIDC_PROVIDER_ID", "oidcp-comma")
  let assert Error(message) = config.load()
  assert message == "every Comma environment needs its own OIDC provider"
}

pub fn comma_named_environment_requires_its_secret_test() {
  primary_env()
  comma_enabled()
  production_enabled()
  envoy.unset("CP_COMMA_PRODUCTION_PROVISIONING_SECRET")
  let assert Error(message) = config.load()
  assert message == "CP_COMMA_PRODUCTION_PROVISIONING_SECRET is required"
}

pub fn comma_environments_need_the_integration_enabled_test() {
  primary_env()
  production_enabled()
  let assert Error(message) = config.load()
  assert message
    == "CP_COMMA_ENVIRONMENTS needs CP_COMMA_PROVISIONING_ENABLED=true"
}

pub fn comma_provisioning_requires_a_secret_test() {
  primary_env()
  comma_enabled()
  envoy.unset("CP_COMMA_PROVISIONING_SECRET")
  let assert Error(message) = config.load()
  assert message == "CP_COMMA_PROVISIONING_SECRET is required"
}

pub fn comma_provisioning_rejects_a_short_secret_test() {
  primary_env()
  comma_enabled()
  envoy.set("CP_COMMA_PROVISIONING_SECRET", "too-short")
  let assert Error(message) = config.load()
  assert message
    == "CP_COMMA_PROVISIONING_SECRET must be at least 32 characters"
}

pub fn comma_provisioning_requires_a_provider_test() {
  primary_env()
  comma_enabled()
  envoy.unset("CP_COMMA_OIDC_PROVIDER_ID")
  let assert Error(message) = config.load()
  assert message == "CP_COMMA_OIDC_PROVIDER_ID is required"
}

pub fn comma_provisioning_rejects_a_bad_enabled_flag_test() {
  primary_env()
  comma_enabled()
  envoy.set("CP_COMMA_PROVISIONING_ENABLED", "maybe")
  let assert Error(message) = config.load()
  assert message
    == "CP_COMMA_PROVISIONING_ENABLED must be true or false, got maybe"
}

pub fn udp_override_preserves_tcp_binding_test() {
  primary_env()
  envoy.set("CP_DNS_LISTEN", "0.0.0.0:53")
  envoy.set("CP_DNS_UDP_LISTEN", "172.19.0.2:53")
  let assert Ok(cfg) = config.load()
  assert cfg.dns_listen == config.Listen("0.0.0.0", 53)
  assert cfg.dns_udp_listen == config.Listen("172.19.0.2", 53)
  envoy.unset("CP_DNS_UDP_LISTEN")
  let assert Ok(cfg) = config.load()
  assert cfg.dns_udp_listen == cfg.dns_listen
}

pub fn external_mode_rejects_udp_override_test() {
  primary_env()
  envoy.unset("CP_KEY_FILE")
  envoy.set("CP_DNS_MODE", "external")
  envoy.set("CP_DNS_PROVIDER", "log-only")
  envoy.set("CP_DNS_UDP_LISTEN", "127.0.0.1:53")
  let loaded = config.load()
  envoy.unset("CP_DNS_MODE")
  envoy.unset("CP_DNS_PROVIDER")
  envoy.unset("CP_DNS_UDP_LISTEN")
  assert loaded
    == Error("CP_DNS_UDP_LISTEN must NOT be set with CP_DNS_MODE=external")
}

pub fn udp_override_accepts_fly_global_services_while_tcp_rejects_it_test() {
  primary_env()
  envoy.set("CP_DNS_LISTEN", "0.0.0.0:53")
  envoy.set("CP_DNS_UDP_LISTEN", "fly-global-services:53")
  let assert Ok(cfg) = config.load()
  assert cfg.dns_listen == config.Listen("0.0.0.0", 53)
  assert cfg.dns_udp_listen == config.Listen("fly-global-services", 53)

  envoy.set("CP_DNS_UDP_LISTEN", "not-an-ip:53")
  let assert Error(_) = config.load()

  envoy.unset("CP_DNS_UDP_LISTEN")
  envoy.set("CP_DNS_LISTEN", "fly-global-services:53")
  let assert Error(message) = config.load()
  assert message
    == "CP_DNS_LISTEN must be address:port (IPv4, [IPv6], or localhost)"
}
