//// OAuth and DNS-over-HTTPS also accept legacy padded input. The
//// standard library preserves the original decoder’s permissive behavior.

import crypto_kit
import gleam/bit_array
import gleam/result

pub fn decode(text: String) -> Result(BitArray, Nil) {
  crypto_kit.base64url_decode(text)
  |> result.lazy_or(fn() { bit_array.base64_url_decode(text) })
}
