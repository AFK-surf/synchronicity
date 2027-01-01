//// DNS over UDP as a supervised actor over an active-once socket with bounded
//// per-packet concurrency. The socket actor never blocks on SQLite: each
//// datagram dispatches to an unlinked monitored worker (capped at
//// `default_max_inflight`) with a bounded pool timeout so one slow read can
//// never stall UDP `:53`, and overload sheds immediately with SERVFAIL.
//// The socket dying is an abnormal actor exit — the supervisor restarts the
//// child and rebinds.

import dns/serve.{type Serving}
import gleam/dynamic.{type Dynamic}
import gleam/erlang/atom
import gleam/erlang/process
import gleam/int
import gleam/option.{None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result

/// gen_udp socket (opaque).
pub type Socket

/// Peer address (opaque {ip, port} pair, passed straight back to send).
pub type Peer

/// Maximum concurrent UDP query workers per listener before fast-shedding.
pub const default_max_inflight = 32

/// Pool checkout timeout per UDP datagram worker.
pub const default_pool_timeout_ms = 1500

/// One classified event handled by the UDP socket actor.
pub type Event {
  Packet(peer: Peer, data: BitArray)
  SocketClosed
  SocketError
  WorkerDone(process.Down)
}

@external(erlang, "cp_udp_ffi", "udp_open_active")
fn udp_open_active(listen: String, port: Int) -> Result(Socket, Nil)

@external(erlang, "cp_udp_ffi", "udp_active_once")
fn udp_active_once(socket: Socket) -> Result(Nil, Nil)

@external(erlang, "cp_udp_ffi", "udp_send")
fn udp_send(socket: Socket, peer: Peer, packet: BitArray) -> Result(Nil, Nil)

@external(erlang, "cp_udp_ffi", "udp_event")
fn udp_event(message: Dynamic) -> Event

type State {
  State(
    socket: Socket,
    serving: Serving,
    inflight: Int,
    max_inflight: Int,
    pool_timeout_ms: Int,
  )
}

/// The UDP server as a supervised child.
pub fn supervised(
  name: process.Name(Event),
  listen: String,
  port: Int,
  serving: Serving,
) -> supervision.ChildSpecification(Nil) {
  supervised_with_limits(
    name,
    listen,
    port,
    serving,
    default_max_inflight,
    default_pool_timeout_ms,
  )
}

@internal
pub fn supervised_with_limits(
  name: process.Name(Event),
  listen: String,
  port: Int,
  serving: Serving,
  max_inflight: Int,
  pool_timeout_ms: Int,
) -> supervision.ChildSpecification(Nil) {
  supervision.worker(fn() {
    let builder =
      actor.new_with_initialiser(10_000, fn(_subject) {
        case udp_open_active(listen, port) {
          Error(Nil) ->
            Error("could not bind UDP " <> listen <> ":" <> int.to_string(port))
          Ok(socket) -> {
            let selector =
              process.new_selector()
              |> process.select_record(atom.create("udp"), 4, udp_event)
              |> process.select_record(atom.create("udp_closed"), 1, udp_event)
              |> process.select_record(atom.create("udp_error"), 2, udp_event)
              |> process.select_monitors(WorkerDone)
            actor.initialised(State(
              socket,
              serving,
              0,
              max_inflight,
              pool_timeout_ms,
            ))
            |> actor.selecting(selector)
            |> Ok
          }
        }
      })
      |> actor.named(name)
      |> actor.on_message(handle)
    use started <- result.try(actor.start(builder))
    Ok(actor.Started(started.pid, Nil))
  })
}

fn handle(state: State, event: Event) -> actor.Next(State, Event) {
  case event {
    Packet(peer, data) -> {
      let next_inflight = case
        serve.preflight_packet(state.serving, data, serve.Udp)
      {
        // Out-of-zone REFUSED, ANY/non-IN REFUSED, and NOTIMP answer straight
        // from memory without consuming a DB worker slot or being shed when
        // the read pool is saturated.
        Ok(Some(response)) -> {
          let _ = udp_send(state.socket, peer, response)
          state.inflight
        }
        Error(Nil) -> state.inflight
        Ok(None) ->
          case state.inflight < state.max_inflight {
            True -> {
              let socket = state.socket
              let serving = state.serving
              let timeout_ms = state.pool_timeout_ms
              let worker =
                process.spawn_unlinked(fn() {
                  case
                    serve.handle_packet_timeout(
                      serving,
                      data,
                      serve.Udp,
                      timeout_ms,
                    )
                  {
                    Ok(response) -> {
                      let _ = udp_send(socket, peer, response)
                      Nil
                    }
                    Error(Nil) -> Nil
                  }
                })
              let _ = process.monitor(worker)
              state.inflight + 1
            }
            False -> {
              case serve.overload_reply(data) {
                Ok(response) -> {
                  let _ = udp_send(state.socket, peer, response)
                  Nil
                }
                Error(Nil) -> Nil
              }
              state.inflight
            }
          }
      }
      case udp_active_once(state.socket) {
        Ok(Nil) -> actor.continue(State(..state, inflight: next_inflight))
        Error(Nil) -> actor.stop_abnormal("udp socket lost")
      }
    }
    WorkerDone(process.ProcessDown(monitor: mon, ..)) -> {
      process.demonitor_process(mon)
      let next = case state.inflight > 0 {
        True -> state.inflight - 1
        False -> 0
      }
      actor.continue(State(..state, inflight: next))
    }
    WorkerDone(_) -> actor.continue(state)
    // Never die silently: the supervisor restarts us with a fresh bind.
    SocketClosed -> actor.stop_abnormal("udp socket closed")
    SocketError -> actor.stop_abnormal("udp socket error")
  }
}
