//// Sortable random identifiers: seconds-since-epoch prefix (hex, fixed
//// width) + 80 random bits. Time-ordered like UUIDv7, without the
//// ceremony.

import crypto_kit
import gleam/int
import gleam/string
import utc_time

pub fn new() -> String {
  let time =
    utc_time.now_seconds()
    |> int.to_base16
    |> string.lowercase
    |> string.pad_start(10, "0")
  let assert Ok(random) = crypto_kit.random_hex(10)
  time <> random
}

/// A URL-safe random secret (tokens, states, verifiers).
pub fn secret() -> String {
  let assert Ok(secret) = crypto_kit.random_url_token(32)
  secret
}

/// The storage form of a bearer secret: its SHA-256. Sessions, magic
/// links and invites all store this, never the token itself.
pub fn hash_token(token: String) -> BitArray {
  crypto_kit.sha256(<<token:utf8>>)
}
