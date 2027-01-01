//// Streamed downloads and uploads, below wisp because wisp has no streaming
//// body.
////
//// A download ties an HTTP response to a tunnel stream. The registry grants
//// the attached daemon a small credit window; each chunk relayed to the
//// browser and flushed returns one credit, so a slow browser stalls the read
//// at its source and this process never holds more than the window. The
//// response carries a `Content-Length` — the size the daemon resolved, or
//// the range of it asked for — rather than chunked transfer coding, so a
//// client sees how much is coming and knows a short body for what it is
//// (`api/sized_body`).
////
//// Every response is `Content-Disposition: attachment`, `application/octet-
//// stream`, `X-Content-Type-Options: nosniff`. Stored files are hostile
//// content, and one HTML file rendered on the origin that holds the session
//// cookie is a stored-XSS machine — so nothing here is ever served inline.
//// The SPA's preview fetches these bytes and renders them as text or as an
//// image only, never as HTML, which keeps that boundary intact.

import api/agent.{type Session}
import api/browse_api.{type Browse}
import api/cloud_writer
import api/middleware
import api/sized_body
import auth/api_key
import auth/principal.{type Principal, Cookie, Principal}
import auth/session
import envoy
import exception
import gleam/bit_array
import gleam/bytes_tree
import gleam/crypto
import gleam/erlang/process.{type Subject}
import gleam/http.{Get, Head, Options, Put}
import gleam/http/request.{type Request as HttpRequest}
import gleam/http/response.{type Response as HttpResponse}
import gleam/int
import gleam/json
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import gleam/uri
import mist
import store/pool.{type Pool}

@external(erlang, "cp_sys_ffi", "now_unix")
fn now_unix() -> Int

/// What one download needs to know about itself: the concurrency slot it has
/// to give back and who to give it back for, plus the path the filename in
/// `Content-Disposition` comes from.
type Download {
  Download(registry: Subject(agent.Msg), holder: String, path: String)
}

/// `GET /api/orgs/:slug/networks/:net/browse/file?space=&path=&from=&origin=`
pub fn handle(
  req: HttpRequest(mist.Connection),
  browse: Browse,
  db: Pool,
  writes: Option(Pool),
  secret: String,
  slug: String,
  network: String,
) -> HttpResponse(mist.ResponseData) {
  let params =
    uri.parse_query(req.query |> option.unwrap("")) |> result.unwrap([])
  let space = param(params, "space")
  let path = param(params, "path")
  let from = param(params, "from")
  let origin = param(params, "origin")

  use who <- require_principal(req, db, writes, secret)
  // The concurrency slot is claimed against the credential, not the person
  // behind it: a key gets its own budget rather than spending the budget of
  // whoever minted it.
  let holder = principal.actor(who)
  use #(_org_id, network_id, enabled, _hosted) <- require_network(
    db,
    who,
    slug,
    network,
  )
  use Nil <- require(enabled, 409, "file browsing is not enabled")
  use Nil <- require(
    space != "" && path != "",
    400,
    "space= and path= are required",
  )

  let registry = browse_api.registry(browse)
  let download = Download(registry, holder, path)
  let sessions =
    browse_api.read_sessions(browse, network_id, principal.managed_only(who))
  case browse_api.pick(space, sessions, origin) {
    Error(message) -> deny(503, message)
    Ok(first) ->
      // A read is a same-origin GET with cookies and needs no CSRF token, so a
      // hostile page can start one from an `img` tag. The cap is what stops it
      // starting a hundred.
      case agent.claim_stream(registry, holder) {
        False ->
          deny(
            429,
            "too many downloads open at once (limit "
              <> int.to_string(agent.streams_per_user())
              <> ")",
          )
        True ->
          // Two tunnel steps. The resolve pins the version to its content root
          // and names the origins currently holding it; the read is then
          // addressed *by root*, so a publish landing in between cannot swap
          // the bytes mid-download.
          case agent.ask(first, agent.Resolve(space, path, from)) {
            Error(refusal) -> {
              agent.release_stream(registry, holder)
              deny(status_of(refusal.code), refusal.message)
            }
            Ok(agent.Resolved(_origin, root, size, _seq, holders)) -> {
              // A named node serves the bytes it resolved — its blob fetcher
              // pulls missing ranges from peers, bao-verified. Unnamed, holders
              // first and then anyone: one extra internal hop, the same bytes.
              let session = case origin {
                "" ->
                  case
                    agent.route(
                      list.filter(sessions, agent.holds(_, space)),
                      holders,
                    )
                  {
                    Some(session) -> session
                    None -> first
                  }
                _ -> first
              }
              case wanted_range(req, size) {
                Error(Nil) -> {
                  agent.release_stream(registry, holder)
                  deny_range(size)
                }
                Ok(#(start, length, partial)) ->
                  stream(
                    req,
                    session,
                    download,
                    root,
                    size,
                    start,
                    length,
                    partial,
                  )
              }
            }
            Ok(_) -> {
              agent.release_stream(registry, holder)
              deny(502, "the daemon answered the wrong question")
            }
          }
      }
  }
}

/// The plain-text refusal a download ends on.
fn deny(status: Int, message: String) -> HttpResponse(mist.ResponseData) {
  refused(status, message)
}

// -- writes ------------------------------------------------------------------

/// How many bytes one write may carry, unless `CP_WRITE_MAX_BYTES` says
/// otherwise: 1 GiB (docs/CLOUD-WRITES.md §11). Enforced from
/// `Content-Length` before the tunnel is touched.
const default_write_max_bytes = 1_073_741_824

/// The piece size the body is read in: the tunnel's content-frame ceiling.
const chunk_bytes = 65_536

fn write_max_bytes() -> Int {
  case envoy.get("CP_WRITE_MAX_BYTES") {
    Ok(text) ->
      case int.parse(text) {
        Ok(n) if n > 0 -> n
        _ -> default_write_max_bytes
      }
    Error(Nil) -> default_write_max_bytes
  }
}

/// `PUT`/`DELETE /api/orgs/:slug/networks/:net/browse/file?space=&path=&from=`
/// (docs/CLOUD-WRITES.md §4.2, §4.3).
///
/// A write is relayed to the hosted replica's write tunnel and published
/// there as `cloud-1`'s own version of the path; nothing is written here —
/// no audit row, no status row — which is why a replica serves this as well
/// as the primary (§4.4, §4.6). The gate is hosting: a hosted network takes
/// writes, and no other does.
pub fn write(
  req: HttpRequest(mist.Connection),
  browse: Browse,
  db: Pool,
  writes: Option(Pool),
  secret: String,
  slug: String,
  network: String,
) -> HttpResponse(mist.ResponseData) {
  let params =
    uri.parse_query(req.query |> option.unwrap("")) |> result.unwrap([])
  let space = param(params, "space")
  let path = param(params, "path")
  let from = param(params, "from")
  let origin = param(params, "origin")

  use who <- require_principal(req, db, writes, secret)
  let holder = principal.actor(who)
  use #(_org_id, network_id, _enabled, hosted) <- require_network(
    db,
    who,
    slug,
    network,
  )
  use Nil <- require(
    hosted,
    409,
    "hosting-disabled: cloud hosting is not enabled for this network, so "
      <> "nothing of the control plane's can publish into it",
  )
  use Nil <- require(
    origin == "",
    400,
    "invalid: origin= does not apply to a write; there is one writer",
  )
  use Nil <- require(
    space != "" && path != "",
    400,
    "invalid: space= and path= are required",
  )
  let writers = browse_api.writers(browse)
  case cloud_writer.pick(cloud_writer.sessions_for(writers, network_id)) {
    Error(Nil) ->
      deny(
        503,
        "no-cloud-attached: the hosted replica is not attached to this node; "
          <> "hosting may still be provisioning",
      )
    Ok(session) ->
      case req.method {
        Put -> put(req, writers, session, holder, space, path, from)
        _ -> {
          // A delete holds a slot too: it is one request in flight at the
          // node per call, and the cap is on what one credential may have
          // open, not on what kind.
          use Nil <- with_slot(writers, holder)
          delete(req, session, space, path, from)
        }
      }
  }
}

/// Runs `next` under one of the credential's write slots, or refuses.
fn with_slot(
  writers: Subject(cloud_writer.Msg),
  holder: String,
  next: fn(Nil) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  case cloud_writer.claim_slot(writers, holder) {
    False ->
      deny(
        429,
        "too-many-writes: too many writes open at once (limit "
          <> int.to_string(cloud_writer.writes_per_user())
          <> ")",
      )
    True -> {
      let response = next(Nil)
      cloud_writer.release_slot(writers, holder)
      response
    }
  }
}

/// The header conditions a write carries, as the tunnel spells them.
fn conditions(req: HttpRequest(mist.Connection)) -> #(String, Bool) {
  let if_match = case request.get_header(req, "if-match") {
    Ok(value) -> string.trim(value) |> unquote
    Error(Nil) -> ""
  }
  let if_none_match = case request.get_header(req, "if-none-match") {
    Ok(value) -> string.trim(value) == "*"
    Error(Nil) -> False
  }
  #(if_match, if_none_match)
}

fn unquote(value: String) -> String {
  case string.starts_with(value, "\"") && string.ends_with(value, "\"") {
    True -> string.drop_start(value, 1) |> string.drop_end(1)
    False -> value
  }
}

/// The body becomes `cloud-1`'s version of the path.
fn put(
  req: HttpRequest(mist.Connection),
  writers: Subject(cloud_writer.Msg),
  session: cloud_writer.Session,
  holder: String,
  space: String,
  path: String,
  from: String,
) -> HttpResponse(mist.ResponseData) {
  // The size travels in the tunnel's `put` frame before any byte does, so
  // the node can refuse a write it has no room for before staging a byte
  // of it, and verify at commit that the body was whole.
  let size =
    request.get_header(req, "content-length")
    |> result.try(int.parse)
  use size <- require_ok(
    size,
    411,
    "length-required: a write carries a Content-Length",
  )
  use Nil <- require(size >= 0, 400, "invalid: a negative Content-Length")
  let cap = write_max_bytes()
  use Nil <- require(
    size <= cap,
    413,
    "too-large: this deployment takes writes of up to "
      <> int.to_string(cap)
      <> " bytes",
  )
  let #(if_match, if_none_match) = conditions(req)
  use Nil <- require(
    !{ if_match != "" && if_none_match },
    400,
    "invalid: If-Match and If-None-Match cannot both be set",
  )
  // A write on a session cookie needs no more than the CSRF check already
  // taken; the cap is what stops a page starting a hundred of them.
  use Nil <- with_slot(writers, holder)
  relay_write(req, session, space, path, size, from, if_match, if_none_match)
}

/// Opens the write, streams the body under credit, commits.
fn relay_write(
  req: HttpRequest(mist.Connection),
  session: cloud_writer.Session,
  space: String,
  path: String,
  size: Int,
  from: String,
  if_match: String,
  if_none_match: Bool,
) -> HttpResponse(mist.ResponseData) {
  let #(reply, opened) =
    cloud_writer.open(session, space, path, size, from, if_match, if_none_match)
  case opened {
    Error(cloud_writer.Failed(code, message)) ->
      deny(status_of_write(code), code <> ": " <> message)
    Error(_) ->
      deny(502, "internal: the hosted node answered the wrong question")
    Ok(#(id, credit)) ->
      case mist.stream(req) {
        Error(_) -> {
          process.send(session.inbox, cloud_writer.Cancel(id))
          deny(400, "invalid: the request body could not be read")
        }
        Ok(reader) ->
          case relay_body(reader, session, id, reply, credit, 0, 0) {
            Error(#(code, message)) -> {
              process.send(session.inbox, cloud_writer.Cancel(id))
              deny(status_of_write(code), code <> ": " <> message)
            }
            Ok(sent) if sent != size -> {
              // A short body is an abort, never a truncated file published
              // as complete: the node checks too, but nothing is gained by
              // asking it to.
              process.send(session.inbox, cloud_writer.Cancel(id))
              deny(
                400,
                "invalid: the body carried "
                  <> int.to_string(sent)
                  <> " bytes of the "
                  <> int.to_string(size)
                  <> " Content-Length announced",
              )
            }
            Ok(_) -> {
              process.send(session.inbox, cloud_writer.Commit(id))
              case cloud_writer.await_commit(reply) {
                cloud_writer.Committed(root, size, seq, mtime_ns, origin) ->
                  json_response(200, [
                    #("device", json.string(session.label)),
                    #("origin", json.string(origin)),
                    #("space", json.string(space)),
                    #("path", json.string(path)),
                    #("root", json.string(root)),
                    #("size", json.int(size)),
                    #("seq", json.int(seq)),
                    #("mtime_ns", json.int(mtime_ns)),
                  ])
                  |> response.set_header("etag", "\"" <> root <> "\"")
                  |> response.set_header("x-synch-root", root)
                  |> response.set_header("x-synch-device", session.label)
                cloud_writer.Failed(code, message) ->
                  deny(status_of_write(code), code <> ": " <> message)
                _ ->
                  deny(
                    502,
                    "internal: the hosted node answered the wrong question",
                  )
              }
            }
          }
      }
  }
}

/// Reads the body in pieces and sends each down the tunnel, waiting for
/// credit when the window is spent — so a node slower than the browser
/// stalls the read here, and this process never holds more than the window.
fn relay_body(
  reader: fn(Int) -> Result(mist.Chunk, mist.ReadError),
  session: cloud_writer.Session,
  id: Int,
  reply: Subject(cloud_writer.Event),
  credit: Int,
  seq: Int,
  sent: Int,
) -> Result(Int, #(String, String)) {
  case reader(chunk_bytes) {
    Error(_) -> Error(#("invalid", "the request body could not be read"))
    Ok(mist.Done) -> Ok(sent)
    Ok(mist.Chunk(data, next)) ->
      case send_pieces(data, session, id, reply, credit, seq) {
        Error(message) -> Error(message)
        Ok(#(credit, seq)) ->
          relay_body(
            next,
            session,
            id,
            reply,
            credit,
            seq,
            sent + bit_array.byte_size(data),
          )
      }
  }
}

/// Sends one read's bytes as as many frames as the chunk ceiling needs.
fn send_pieces(
  data: BitArray,
  session: cloud_writer.Session,
  id: Int,
  reply: Subject(cloud_writer.Event),
  credit: Int,
  seq: Int,
) -> Result(#(Int, Int), #(String, String)) {
  case bit_array.byte_size(data) {
    0 -> Ok(#(credit, seq))
    n -> {
      let take = int.min(n, chunk_bytes)
      let assert Ok(piece) = bit_array.slice(data, 0, take)
      let assert Ok(rest) = bit_array.slice(data, take, n - take)
      use credit <- result.try(case credit {
        0 ->
          case cloud_writer.await_credit(reply) {
            Ok(n) -> Ok(n)
            Error(cloud_writer.Failed(code, message)) -> Error(#(code, message))
            Error(_) ->
              Error(#("internal", "the hosted node answered the wrong question"))
          }
        n -> Ok(n)
      })
      process.send(session.inbox, cloud_writer.Chunk(id, seq, piece))
      send_pieces(rest, session, id, reply, credit - 1, seq + 1)
    }
  }
}

/// Withdraws `cloud-1`'s version of the path, where there is one.
fn delete(
  req: HttpRequest(mist.Connection),
  session: cloud_writer.Session,
  space: String,
  path: String,
  from: String,
) -> HttpResponse(mist.ResponseData) {
  let #(if_match, _) = conditions(req)
  case cloud_writer.remove(session, space, path, from, if_match) {
    cloud_writer.Deleted(still_published, withdrawn) ->
      json_response(200, [
        #("device", json.string(session.label)),
        #("origin", json.string(session.origin)),
        #("space", json.string(space)),
        #("path", json.string(path)),
        #("withdrawn", json.bool(withdrawn)),
        #("still_published", json.bool(still_published)),
      ])
    cloud_writer.Failed(code, message) ->
      deny(status_of_write(code), code <> ": " <> message)
    _ -> deny(502, "internal: the hosted node answered the wrong question")
  }
}

/// A write's coded refusal, as an HTTP status a client can branch on.
fn status_of_write(code: String) -> Int {
  case code {
    "not-found" | "not_found" -> 404
    "invalid" -> 400
    "precondition" -> 412
    "too-large" -> 413
    "over-budget" -> 507
    "unavailable" -> 503
    _ -> 502
  }
}

fn json_response(
  status: Int,
  fields: List(#(String, json.Json)),
) -> HttpResponse(mist.ResponseData) {
  response.new(status)
  |> response.set_header("content-type", "application/json")
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_body(
    mist.Bytes(bytes_tree.from_string(json.to_string(json.object(fields)))),
  )
}

fn require_ok(
  value: Result(a, b),
  status: Int,
  message: String,
  next: fn(a) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  case value {
    Ok(value) -> next(value)
    Error(_) -> refused(status, message)
  }
}

/// A 416 carries `Content-Range: bytes */<size>` (RFC 7233 §4.2), so a client
/// learns the object's real length rather than only that its range was wrong.
fn deny_range(size: Int) -> HttpResponse(mist.ResponseData) {
  refused(
    416,
    "that Range is not satisfiable for a "
      <> int.to_string(size)
      <> "-byte object",
  )
  |> response.set_header("content-range", "bytes */" <> int.to_string(size))
}

/// Writes the head, `Content-Length: length` included, and relays the stream
/// into a body of exactly that many bytes.
fn stream(
  req: HttpRequest(mist.Connection),
  session: Session,
  download: Download,
  root: String,
  size: Int,
  start: Int,
  length: Int,
  partial: Bool,
) -> HttpResponse(mist.ResponseData) {
  let status = case partial {
    True -> 206
    False -> 200
  }
  let headers = [
    #("content-type", "application/octet-stream"),
    #(
      "content-disposition",
      "attachment; filename=\"" <> filename(download.path) <> "\"",
    ),
    #("x-content-type-options", "nosniff"),
    #("accept-ranges", "bytes"),
    // Forwarded from the daemon's resolve, not recomputed: the daemon is the
    // data authority (it bao-verifies every byte it serves), so the control
    // plane relays its BLAKE3 root rather than re-hashing a stream it only
    // passes through. A client that wants to check runs `b3sum` itself.
    #("x-synch-root", root),
    #("x-synch-device", session.label),
    ..case partial {
      True -> [
        #(
          "content-range",
          "bytes "
            <> int.to_string(start)
            <> "-"
            <> int.to_string(start + length - 1)
            <> "/"
            <> int.to_string(size),
        ),
      ]
      False -> []
    }
  ]
  let response =
    sized_body.respond(
      request: req,
      status: status,
      headers: headers,
      length: length,
      body: fn(sink) {
        let inbox = process.new_subject()
        process.send(
          session.inbox,
          agent.Fetch(root, size, start, length, inbox),
        )
        relay(agent.relay(session), inbox, sink, length)
      },
    )
  // Outside the body, which `respond` runs under a rescue: the slot goes back
  // however the relay ended, a crash included. Left inside, a crash would hold
  // it until the lease reclaims it an hour on.
  record(download)
  response
}

/// Feeds the session's events to the relay until the stream ends, one way or
/// the other.
///
/// The wait for each event is the watchdog. `Idle` stands in for the event a
/// silent wait did not bring; the relay tolerates one such wait after the
/// tunnel last moved and ends the stream on the next, since a tunnel silent
/// that long is a dead one dressed as slow, and a download that hangs forever
/// is worse for whoever is waiting than one that fails. A tunnel that never
/// spoke at all is ended on the first.
fn relay(
  state: agent.Relay,
  inbox: Subject(agent.Event),
  sink: sized_body.Sink,
  length: Int,
) -> sized_body.Outcome {
  let event = case process.receive(inbox, agent.relay_timeout()) {
    Ok(event) -> event
    Error(Nil) -> agent.Idle
  }
  // The head has promised a count, and a client reading to it would take
  // any surplus for the file's tail. The daemon is the data authority, so a
  // stream that would overrun what it resolved is a daemon at fault, and it
  // is cut before the byte that would, never passed on.
  let overrun = case event {
    agent.Body(_, data) ->
      agent.relay_sent(state) + bit_array.byte_size(data) > length
    _ -> False
  }
  case overrun {
    True -> {
      agent.relay_cancel(state)
      sized_body.Aborted(
        "the daemon sent more than the "
        <> int.to_string(length)
        <> " bytes it resolved",
      )
    }
    False ->
      // Rescued here, where the stream's id is known: a relay that falls over
      // cancels its stream at the daemon, which would otherwise hold the read
      // open until the credit window drained and keep the entry for the life
      // of the tunnel. `respond` then closes the socket on the abort.
      case exception.rescue(fn() { agent.relay_step(state, event, sink) }) {
        Error(crash) -> {
          agent.relay_cancel(state)
          sized_body.Aborted("the relay crashed: " <> string.inspect(crash))
        }
        Ok(agent.Relaying(next)) -> relay(next, inbox, sink, length)
        Ok(agent.Finished(next)) ->
          case agent.relay_sent(next) == length {
            True -> sized_body.Complete
            // Ended cleanly at the daemon, but short of what it resolved: an
            // abort here, so the client's count comes out wrong at once
            // rather than after its own timeout.
            False ->
              sized_body.Aborted(
                "the daemon sent "
                <> int.to_string(agent.relay_sent(next))
                <> " of the "
                <> int.to_string(length)
                <> " bytes it resolved",
              )
          }
        Ok(agent.Failed(_next, why)) -> sized_body.Aborted(why)
      }
  }
}

/// Gives the download's concurrency slot back, however the stream ended.
fn record(download: Download) -> Nil {
  agent.release_stream(download.registry, download.holder)
}

// -- request plumbing --------------------------------------------------------

/// Resolves whichever credential the request carries, without wisp, which
/// cannot reach here.
///
/// The same two credentials the wisp routes take and the same order:
/// an `Authorization` header wins outright and never falls back, for the
/// reason `middleware.check_principal` spells out. That function cannot be
/// reused verbatim — it speaks wisp's Request and produces wisp's Response,
/// and this route is below both — so what is shared is everything that
/// decides the answer: the header parser and the two credential modules.
fn require_principal(
  req: HttpRequest(mist.Connection),
  db: Pool,
  writes: Option(Pool),
  secret: String,
  next: fn(Principal) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  case middleware.presented(req.headers) {
    middleware.Bearer(token) ->
      case
        pool.with_connection(db, fn(conn) {
          api_key.authenticate_read(conn, token, now_unix())
        })
      {
        Ok(Ok(#(who, touch))) -> {
          middleware.touch_advisory(writes, touch)
          next(who)
        }
        Ok(Error(Nil)) -> refused(401, middleware.bad_key_message)
        Error(_) -> refused(500, "database unavailable")
      }
    // Terminal, exactly as above the wisp line: a header naming a credential
    // this service cannot read is refused, not downgraded to the cookie.
    middleware.Foreign -> refused(401, middleware.foreign_credential_message)
    middleware.Absent -> require_session(req, db, writes, secret, next)
  }
}

/// The cookie half, which is what a browser download arrives with.
///
/// The same signed value wisp writes and the same secret it signs with, so a
/// cookie minted by the ordinary sign-in works unchanged; the database is then
/// what says whether the session is live, exactly as `middleware.check_principal_read`
/// does. A read needs no CSRF token; a write on a cookie needs the same
/// double submit `middleware.check_principal_read` demands above the wisp line —
/// the rule is shared, the function cannot be, since it speaks wisp's
/// request and this route sits below it.
fn require_session(
  req: HttpRequest(mist.Connection),
  db: Pool,
  writes: Option(Pool),
  secret: String,
  next: fn(Principal) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  let token =
    request.get_cookies(req)
    |> list.key_find(session.cookie_name)
    |> result.try(fn(value) {
      crypto.verify_signed_message(value, <<secret:utf8>>)
    })
    |> result.try(bit_array.to_string)
  case token {
    Error(Nil) -> refused(401, "sign in first")
    Ok(token) ->
      case
        pool.with_connection(db, fn(conn) {
          session.get_read(conn, token, now_unix())
        })
      {
        Ok(Ok(#(live, touch))) ->
          case req.method {
            Get | Head | Options -> {
              middleware.touch_advisory(writes, touch)
              next(Principal(live.user_id, Cookie(live.csrf)))
            }
            _ ->
              case request.get_header(req, "x-csrf") {
                Ok(header) if header == live.csrf -> {
                  middleware.touch_advisory(writes, touch)
                  next(Principal(live.user_id, Cookie(live.csrf)))
                }
                _ -> refused(403, "csrf: missing or wrong x-csrf header")
              }
          }
        Ok(Error(Nil)) -> refused(401, "session expired")
        Error(_) -> refused(500, "database unavailable")
      }
  }
}

fn require_network(
  db: Pool,
  who: Principal,
  slug: String,
  network: String,
  next: fn(#(String, String, Bool, Bool)) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  case browse_api.for_download(db, who, slug, network) {
    Ok(facts) -> next(facts)
    Error(Nil) -> refused(404, "no such network")
  }
}

fn require(
  condition: Bool,
  status: Int,
  message: String,
  next: fn(Nil) -> HttpResponse(mist.ResponseData),
) -> HttpResponse(mist.ResponseData) {
  case condition {
    True -> next(Nil)
    False -> refused(status, message)
  }
}

/// The byte window a request asked for.
///
/// One range only. A multi-range request needs a multipart body, which this
/// relay does not build, so it is refused rather than answered with the first
/// range and a 206 that lies about what it contains.
fn wanted_range(
  req: HttpRequest(mist.Connection),
  size: Int,
) -> Result(#(Int, Int, Bool), Nil) {
  case request.get_header(req, "range") {
    Error(Nil) -> Ok(#(0, size, False))
    Ok(header) ->
      case string.split(string.trim(header), "=") {
        ["bytes", spec] ->
          case string.contains(spec, ",") {
            True -> Error(Nil)
            False ->
              case string.split(spec, "-") {
                // bytes=-N: the last N bytes.
                ["", last] ->
                  case int.parse(last) {
                    Ok(n) if n > 0 && n <= size -> Ok(#(size - n, n, True))
                    _ -> Error(Nil)
                  }
                [first, ""] ->
                  case int.parse(first) {
                    Ok(start) if start < size -> Ok(#(start, size - start, True))
                    _ -> Error(Nil)
                  }
                [first, last] ->
                  case int.parse(first), int.parse(last) {
                    Ok(start), Ok(end) if start <= end && start < size ->
                      Ok(#(start, int.min(end, size - 1) - start + 1, True))
                    _, _ -> Error(Nil)
                  }
                _ -> Error(Nil)
              }
          }
        _ -> Error(Nil)
      }
  }
}

/// The name a browser saves the file under: the path's last segment, with
/// anything that could break out of the quoted header removed.
fn filename(path: String) -> String {
  let base = case string.split(path, "/") |> list.last {
    Ok(name) -> name
    Error(Nil) -> path
  }
  base
  |> string.to_utf_codepoints
  |> list.filter(fn(point) {
    let code = string.utf_codepoint_to_int(point)
    code >= 0x20 && code < 0x7F && code != 0x22 && code != 0x5C
  })
  |> string.from_utf_codepoints
  |> fn(name) {
    case name {
      "" -> "download"
      other -> other
    }
  }
}

fn param(params: List(#(String, String)), key: String) -> String {
  list.key_find(params, key) |> result.unwrap("")
}

fn status_of(code: String) -> Int {
  case code {
    "not-found" -> 404
    "invalid" -> 400
    "divergent" -> 409
    "unavailable" -> 503
    _ -> 502
  }
}

/// A refusal, as plain text: this route's success is a byte stream, so its
/// failures are not dressed as the JSON API's.
fn refused(status: Int, message: String) -> HttpResponse(mist.ResponseData) {
  response.new(status)
  |> response.set_header("content-type", "text/plain; charset=utf-8")
  |> response.set_header("x-content-type-options", "nosniff")
  |> response.set_body(mist.Bytes(bytes_tree.from_string(message <> "\n")))
}
