//// Shared serving path for all three DNS transports: decode, pure pre-DB
//// refusal checks (zero pool checkouts for out-of-zone/NOTIMP/REFUSED),
//// check a pooled connection out, answer from SQLite, and shape transport
//// errors. UDP additionally truncates to the query's EDNS limit.

import dns/name.{type Name}
import dns/query
import dns/wire
import gleam/bit_array
import gleam/option.{type Option, None, Some}
import store/pool.{type Pool}

pub type Serving {
  Serving(pool: Pool, apex: Name)
}

/// How the packet arrived. Datagram answers must fit the query's EDNS
/// limit (truncate, client retries over TCP); stream answers (TCP, DoH)
/// have no size limit.
pub type Transport {
  Udp
  Stream
}

/// One message's worth of work, transport-agnostic. `Error(Nil)` means
/// drop the datagram (unparseable beyond salvage).
pub fn handle_packet(
  serving: Serving,
  packet: BitArray,
  transport: Transport,
) -> Result(BitArray, Nil) {
  handle_packet_timeout(serving, packet, transport, 10_000)
}

/// Variant with an explicit pool checkout timeout (used by UDP workers so a
/// saturated read pool sheds promptly with SERVFAIL).
pub fn handle_packet_timeout(
  serving: Serving,
  packet: BitArray,
  transport: Transport,
  pool_timeout_ms: Int,
) -> Result(BitArray, Nil) {
  case wire.decode_query(packet) {
    Ok(q) ->
      // Refuse non-standard opcodes, non-IN/ANY, and out-of-zone names
      // without touching the database pool.
      case query.preflight(serving.apex, q) {
        Some(response) -> Ok(shape(transport, q, response))
        None -> {
          let answered =
            pool.with_connection_timeout(
              serving.pool,
              pool_timeout_ms,
              fn(conn) { query.answer(conn, serving.apex, q) },
            )
          case answered {
            Ok(response) -> Ok(shape(transport, q, response))
            // Pool exhausted or database unavailable: SERVFAIL beats silence,
            // preserving the decoded Question and EDNS0 OPT record.
            Error(_) -> Ok(shape(transport, q, query.servfail(q)))
          }
        }
      }
    Error(wire.Unsupported(id)) -> Ok(query.error_stub(id, query.rcode_notimp))
    Error(wire.Malformed) -> Error(Nil)
  }
}

/// Pure pre-DB check for an incoming DNS packet.
///
/// - `Ok(Some(reply))`: answerable without touching the database pool
///   (out-of-zone REFUSED, ANY/non-IN REFUSED, unsupported opcode NOTIMP).
/// - `Ok(None)`: valid in-zone query that needs a database lookup.
/// - `Error(Nil)`: malformed packet to drop silently.
pub fn preflight_packet(
  serving: Serving,
  packet: BitArray,
  transport: Transport,
) -> Result(Option(BitArray), Nil) {
  case wire.decode_query(packet) {
    Ok(q) ->
      case query.preflight(serving.apex, q) {
        Some(response) -> Ok(Some(shape(transport, q, response)))
        None -> Ok(None)
      }
    Error(wire.Unsupported(id)) ->
      Ok(Some(query.error_stub(id, query.rcode_notimp)))
    Error(wire.Malformed) -> Error(Nil)
  }
}

/// Fast-shed reply used when the UDP listener's inflight concurrency cap is
/// full: avoids spawning a worker or touching the database while preserving
/// the decoded Question and EDNS0 OPT record.
pub fn overload_reply(packet: BitArray) -> Result(BitArray, Nil) {
  case wire.decode_query(packet) {
    Ok(q) -> Ok(query.fit_udp(q, query.servfail(q)))
    Error(wire.Unsupported(id)) -> Ok(query.error_stub(id, query.rcode_notimp))
    Error(wire.Malformed) -> Error(Nil)
  }
}

/// Maximum DNS wire message length that fits inside TCP's 16-bit length prefix.
const max_tcp_dns_bytes = 65_535

fn shape(transport: Transport, q: wire.Query, response: BitArray) -> BitArray {
  case transport {
    Udp -> query.fit_udp(q, response)
    Stream ->
      case bit_array.byte_size(response) > max_tcp_dns_bytes {
        True -> query.servfail(q)
        False -> response
      }
  }
}
