//// A pool of csqlite workers. Connections are handed to borrowers by
//// port ownership transfer, so call sites keep the direct `store/sqlite`
//// interface with no per-statement message copying. Every checkout
//// RESETs the worker — closing and reopening the SQLite handle — so a
//// borrower can never observe a previous borrower's state, and an
//// atomically renamed replacement database file (the replica refresh
//// contract) is picked up on the very next use.
////
//// Failure posture: a worker that cannot be reset is killed and
//// replaced; a borrower that dies holding a connection is detected by
//// monitor and its worker killed (SQLite discards any open transaction
//// on worker exit). The dispatcher traps exits so an idle worker dying
//// cannot take the pool down.
//// Abandoned checkouts are dropped. Each checkout can open at most one
//// replacement worker before returning an error to the caller.

import exception
import gleam/erlang/process.{type Pid, type Subject}
import gleam/int
import gleam/list
import gleam/option.{type Option, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import store/migrate
import store/sqlite.{type Connection}

@external(erlang, "cp_sys_ffi", "unique_id")
fn unique_id() -> Int

@external(erlang, "cp_sys_ffi", "send_named")
fn send_named(pid: Pid, name: process.Name(Msg), msg: Msg) -> Nil

/// A stable handle: the dispatcher is addressed by registered name, so
/// the handle keeps working across supervisor restarts of the pool.
pub opaque type Pool {
  Pool(name: process.Name(Msg), subject: Subject(Msg), pragmas: String)
}

pub opaque type Msg {
  Checkout(
    borrower: Pid,
    receiver: Pid,
    reply: Subject(Result(Connection, sqlite.Error)),
    req_id: Int,
  )
  TryCheckout(
    caller: Pid,
    reply: Subject(Result(Connection, sqlite.Error)),
    req_id: Int,
  )
  CancelCheckout(req_id: Int)
  /// Both carry the connection rather than the borrower: one process may
  /// hold more than one lease at a time (a request that resolves a session
  /// on one connection and does its work on another), so returning a
  /// connection must retire that connection's lease and no other.
  Checkin(conn: Connection)
  CheckinSync(conn: Connection, ack: Subject(Nil))
  Discard(conn: Connection)
  BorrowerDown(process.Down)
  PortExit(process.ExitMessage)
}

type Lease {
  Lease(
    pid: Pid,
    monitor: process.Monitor,
    conn: Connection,
    req_id: Option(Int),
  )
}

type Waiter {
  Waiter(
    borrower: Pid,
    receiver: Pid,
    reply: Subject(Result(Connection, sqlite.Error)),
    req_id: Int,
  )
}

type State {
  State(
    path: String,
    mode: sqlite.Mode,
    size: Int,
    idle: List(Connection),
    leases: List(Lease),
    waiters: List(Waiter),
  )
}

/// The pool as a supervised child: the dispatcher registers under `name`
/// and `handle(name, pragmas)` addresses it before, during, and after any
/// restart. `pragmas` are re-applied after every checkout reset
/// (per-connection pragmas do not survive a handle reopen).
pub fn supervised(
  name: process.Name(Msg),
  path: String,
  mode: sqlite.Mode,
  pragmas: String,
  size: Int,
) -> supervision.ChildSpecification(Pool) {
  supervision.worker(fn() {
    use started <- result.try(actor.start(builder(name, path, mode, size)))
    Ok(actor.Started(started.pid, handle(name, pragmas)))
  })
}

/// The stable client handle for a (possibly not yet started) named pool.
pub fn handle(name: process.Name(Msg), pragmas: String) -> Pool {
  Pool(name, process.named_subject(name), pragmas)
}

/// Starts an unsupervised pool (tests, one-shot tools).
pub fn start(
  path: String,
  mode: sqlite.Mode,
  pragmas: String,
  size: Int,
) -> Result(Pool, actor.StartError) {
  let name = process.new_name("cp_pool")
  use _started <- result.try(actor.start(builder(name, path, mode, size)))
  Ok(handle(name, pragmas))
}

fn builder(
  name: process.Name(Msg),
  path: String,
  mode: sqlite.Mode,
  size: Int,
) -> actor.Builder(State, Msg, Subject(Msg)) {
  actor.new_with_initialiser(10_000, fn(subject) {
    // Trapped exits: an idle worker dying must not be a pool-killing
    // signal — but a shutdown request must still be honored (see the
    // PortExit handling).
    process.trap_exits(True)
    let idle = open_workers(path, mode, size, [])
    let selector =
      process.new_selector()
      |> process.select(subject)
      |> process.select_monitors(BorrowerDown)
      |> process.select_trapped_exits(PortExit)
    actor.initialised(State(path, mode, size, idle, [], []))
    |> actor.selecting(selector)
    |> actor.returning(subject)
    |> Ok
  })
  |> actor.named(name)
  |> actor.on_message(handle_msg)
}

fn open_workers(
  path: String,
  mode: sqlite.Mode,
  remaining: Int,
  acc: List(Connection),
) -> List(Connection) {
  case remaining {
    0 -> acc
    _ ->
      case sqlite.open(path, mode) {
        Ok(conn) -> open_workers(path, mode, remaining - 1, [conn, ..acc])
        Error(_) -> acc
      }
  }
}

/// Checks a connection out, resets it to pristine, runs `work`, and
/// returns it — on every exit path, panics included.
pub fn with_connection(
  pool: Pool,
  work: fn(Connection) -> a,
) -> Result(a, sqlite.Error) {
  with_connection_timeout(pool, 10_000, work)
}

@internal
pub fn with_connection_timeout(
  pool: Pool,
  timeout_ms: Int,
  work: fn(Connection) -> a,
) -> Result(a, sqlite.Error) {
  use #(conn, owner) <- result.try(acquire_with_timeout(pool, 3, timeout_ms))
  use <- exception.defer(fn() { release_to(owner, pool.name, conn) })
  Ok(work(conn))
}

type WorkerOutcome(a) {
  WorkerDone(Result(a, sqlite.Error))
  WorkerDown(process.Down)
}

type TryReply {
  CheckoutResult(Result(Connection, sqlite.Error))
  PoolDown(process.Down)
  CallerDown(process.Down)
}

/// Like `with_connection`, but returns immediately if all workers are busy
/// instead of queueing, sets `PRAGMA busy_timeout = 0` before running `work`,
/// and runs in an isolated short-lived worker bound to the current dispatcher
/// generation so timeouts or pool restarts never panic, pollute the caller's
/// mailbox, or leak leases/port links.
pub fn try_with_connection(
  pool: Pool,
  work: fn(Connection) -> a,
) -> Result(a, sqlite.Error) {
  case process.subject_owner(pool.subject) {
    Error(Nil) -> Error(sqlite.ConnectionClosed)
    Ok(owner) -> {
      let req_id = unique_id()
      let done = process.new_subject()
      let worker =
        process.spawn_unlinked(fn() {
          let outcome = try_run_in_worker(pool, owner, req_id, work)
          process.send(done, outcome)
        })
      let worker_mon = process.monitor(worker)
      use <- exception.defer(fn() { process.demonitor_process(worker_mon) })
      let selector =
        process.new_selector()
        |> process.select_map(done, WorkerDone)
        |> process.select_specific_monitor(worker_mon, WorkerDown)
      case process.selector_receive(selector, within: 250) {
        Ok(WorkerDone(result)) -> result
        Ok(WorkerDown(_)) ->
          case process.receive(done, 0) {
            Ok(result) -> result
            Error(Nil) -> {
              send_named(owner, pool.name, CancelCheckout(req_id))
              Error(sqlite.ConnectionClosed)
            }
          }
        Error(Nil) -> {
          process.kill(worker)
          let down_selector =
            process.new_selector()
            |> process.select_specific_monitor(worker_mon, fn(_) { Nil })
          let _ = process.selector_receive(down_selector, within: 5000)
          let _ = process.receive(done, 0)
          send_named(owner, pool.name, CancelCheckout(req_id))
          Error(sqlite.RpcTimeout)
        }
      }
    }
  }
}

fn try_run_in_worker(
  pool: Pool,
  owner: Pid,
  req_id: Int,
  work: fn(Connection) -> a,
) -> Result(a, sqlite.Error) {
  let self = process.self()
  let reply = process.new_subject()
  let owner_mon = process.monitor(owner)
  use <- exception.defer(fn() { process.demonitor_process(owner_mon) })
  send_named(owner, pool.name, TryCheckout(self, reply, req_id))
  let selector =
    process.new_selector()
    |> process.select_map(reply, CheckoutResult)
    |> process.select_specific_monitor(owner_mon, PoolDown)
  use conn <- result.try(case process.selector_receive(selector, within: 250) {
    Ok(CheckoutResult(res)) -> res
    Ok(PoolDown(_)) | Ok(CallerDown(_)) -> Error(sqlite.ConnectionClosed)
    Error(Nil) -> Error(sqlite.RpcTimeout)
  })
  sqlite.take(conn)
  let fresh = prepare_connection(conn, pool.pragmas, True)
  case fresh {
    Ok(Nil) -> {
      use <- exception.defer(fn() { release_sync_to(owner, pool.name, conn) })
      Ok(work(conn))
    }
    Error(sqlite.ConnectionClosed) | Error(sqlite.RpcTimeout) -> {
      sqlite.kill(conn)
      send_named(owner, pool.name, Discard(conn))
      Error(sqlite.ConnectionClosed)
    }
    Error(e) -> {
      release_sync_to(owner, pool.name, conn)
      Error(e)
    }
  }
}

fn prepare_connection(
  conn: Connection,
  pragmas: String,
  zero_busy_timeout: Bool,
) -> Result(Nil, sqlite.Error) {
  use Nil <- result.try(sqlite.reset(conn))
  use Nil <- result.try(sqlite.script(conn, pragmas))
  use Nil <- result.try(case zero_busy_timeout {
    False -> Ok(Nil)
    True ->
      sqlite.exec(conn, "PRAGMA busy_timeout = 0", [])
      |> result.replace(Nil)
  })
  use version <- result.try(migrate.current_version(conn))
  let build = migrate.build_version()
  case version > build {
    True ->
      Error(sqlite.Sqlite(
        0,
        "database schema v"
          <> int.to_string(version)
          <> " is newer than this build's v"
          <> int.to_string(build)
          <> " — refusing",
      ))
    False -> Ok(Nil)
  }
}

fn acquire_with_timeout(
  pool: Pool,
  attempts: Int,
  timeout_ms: Int,
) -> Result(#(Connection, Pid), sqlite.Error) {
  case attempts {
    0 -> Error(sqlite.ConnectionClosed)
    _ -> {
      let caller = process.self()
      use owner <- result.try(
        process.subject_owner(pool.subject)
        |> result.replace_error(sqlite.ConnectionClosed),
      )
      let req_id = unique_id()
      let done = process.new_subject()
      let proxy =
        process.spawn_unlinked(fn() {
          let reply = process.new_subject()
          let owner_mon = process.monitor(owner)
          let caller_mon = process.monitor(caller)
          use <- exception.defer(fn() {
            process.demonitor_process(owner_mon)
            process.demonitor_process(caller_mon)
          })
          send_named(
            owner,
            pool.name,
            Checkout(caller, process.self(), reply, req_id),
          )
          let selector =
            process.new_selector()
            |> process.select_map(reply, CheckoutResult)
            |> process.select_specific_monitor(owner_mon, PoolDown)
            |> process.select_specific_monitor(caller_mon, CallerDown)
          let outcome = case process.selector_receive_forever(selector) {
            CheckoutResult(Ok(conn)) -> {
              sqlite.take(conn)
              case sqlite.give(conn, caller) {
                Ok(Nil) -> Ok(conn)
                Error(Nil) -> {
                  sqlite.kill(conn)
                  send_named(owner, pool.name, Discard(conn))
                  Error(sqlite.ConnectionClosed)
                }
              }
            }
            CheckoutResult(Error(e)) -> Error(e)
            PoolDown(_) | CallerDown(_) -> Error(sqlite.ConnectionClosed)
          }
          process.send(done, outcome)
        })
      let proxy_mon = process.monitor(proxy)
      use <- exception.defer(fn() { process.demonitor_process(proxy_mon) })
      let selector =
        process.new_selector()
        |> process.select_map(done, WorkerDone)
        |> process.select_specific_monitor(proxy_mon, WorkerDown)
      use conn <- result.try(
        case process.selector_receive(selector, within: timeout_ms) {
          Ok(WorkerDone(res)) -> res
          Ok(WorkerDown(_)) ->
            case process.receive(done, 0) {
              Ok(res) -> res
              Error(Nil) -> {
                send_named(owner, pool.name, CancelCheckout(req_id))
                Error(sqlite.ConnectionClosed)
              }
            }
          Error(Nil) -> {
            process.kill(proxy)
            let down_selector =
              process.new_selector()
              |> process.select_specific_monitor(proxy_mon, fn(_) { Nil })
            let _ = process.selector_receive(down_selector, within: 5000)
            case process.receive(done, 0) {
              Ok(Ok(conn)) -> {
                sqlite.take(conn)
                sqlite.kill(conn)
              }
              _ -> Nil
            }
            send_named(owner, pool.name, CancelCheckout(req_id))
            Error(sqlite.RpcTimeout)
          }
        },
      )
      sqlite.take(conn)
      // The checkout contract: pristine state, current file — and never a
      // file from a newer build (replicas may have one swapped in by
      // external tooling before their binary is upgraded; refuse, never
      // probe).
      case prepare_connection(conn, pool.pragmas, False) {
        Ok(Nil) -> Ok(#(conn, owner))
        Error(sqlite.ConnectionClosed) | Error(sqlite.RpcTimeout) -> {
          // Dead worker in the pool: kill, report, try again.
          sqlite.kill(conn)
          send_named(owner, pool.name, Discard(conn))
          acquire_with_timeout(pool, attempts - 1, timeout_ms)
        }
        Error(e) -> {
          // The worker is alive but the database refused (e.g. replica
          // file mid-replacement): hand it back and surface the error.
          release_to(owner, pool.name, conn)
          Error(e)
        }
      }
    }
  }
}

fn release_to(owner: Pid, name: process.Name(Msg), conn: Connection) -> Nil {
  // A borrower that panicked mid-transaction returns a connection still
  // holding the write lock; left idle, it would wedge every other writer
  // until this worker's next checkout reset. Drop any open transaction
  // now — a no-op error on a clean connection, deliberate on a dirty one.
  let _ = sqlite.exec(conn, "ROLLBACK", [])
  case sqlite.give(conn, owner) {
    Ok(Nil) -> send_named(owner, name, Checkin(conn))
    Error(Nil) -> {
      // Dispatcher gone (mid-restart) or worker dead: this connection is
      // an orphan of the old generation — discard it without touching any
      // newly restarted pool under the same name.
      sqlite.kill(conn)
      send_named(owner, name, Discard(conn))
    }
  }
}

fn release_sync_to(
  owner: Pid,
  name: process.Name(Msg),
  conn: Connection,
) -> Nil {
  let _ = sqlite.exec(conn, "ROLLBACK", [])
  case sqlite.give(conn, owner) {
    Ok(Nil) -> {
      let ack = process.new_subject()
      let monitor = process.monitor(owner)
      use <- exception.defer(fn() { process.demonitor_process(monitor) })
      send_named(owner, name, CheckinSync(conn, ack))
      let selector =
        process.new_selector()
        |> process.select_map(ack, fn(_) { Nil })
        |> process.select_specific_monitor(monitor, fn(_) { Nil })
      let _ = process.selector_receive(selector, within: 1000)
      Nil
    }
    Error(Nil) -> {
      sqlite.kill(conn)
      send_named(owner, name, Discard(conn))
    }
  }
}

fn handle_msg(state: State, msg: Msg) -> actor.Next(State, Msg) {
  case msg {
    Checkout(borrower, receiver, reply, req_id) ->
      actor.continue(lend(state, borrower, receiver, reply, Blocking(req_id)))
    TryCheckout(caller, reply, req_id) ->
      actor.continue(lend(state, caller, caller, reply, NonBlocking(req_id)))
    CancelCheckout(req_id) -> {
      let waiters = list.filter(state.waiters, fn(w) { w.req_id != req_id })
      let #(gone, kept) =
        list.partition(state.leases, fn(l) { l.req_id == Some(req_id) })
      list.each(gone, fn(l) {
        process.demonitor_process(l.monitor)
        sqlite.kill(l.conn)
      })
      let state = State(..state, leases: kept, waiters: waiters)
      case gone {
        [] -> actor.continue(state)
        _ -> actor.continue(refill_waiters(state))
      }
    }
    Checkin(conn) -> {
      sqlite.take(conn)
      let state = drop_lease(state, conn)
      actor.continue(place(state, conn))
    }
    CheckinSync(conn, ack) -> {
      sqlite.take(conn)
      let state = drop_lease(state, conn)
      let state = place(state, conn)
      process.send(ack, Nil)
      actor.continue(state)
    }
    Discard(conn) -> {
      let before = list.length(state.leases)
      let state = drop_lease(state, conn)
      case list.length(state.leases) < before {
        True -> actor.continue(refill_waiters(state))
        False -> actor.continue(state)
      }
    }
    BorrowerDown(process.ProcessDown(monitor: monitor, pid: pid, ..)) -> {
      // The borrower died holding a connection: its worker is unreachable
      // (ports deliver to the dead owner) and may hold the write lock —
      // kill it; SQLite rolls the open transaction back on worker exit.
      process.demonitor_process(monitor)
      let #(gone, kept) = list.partition(state.leases, fn(l) { l.pid == pid })
      list.each(gone, fn(l) { sqlite.kill(l.conn) })
      let state =
        State(
          ..state,
          leases: kept,
          waiters: list.filter(state.waiters, fn(w) { w.borrower != pid }),
        )
      case gone {
        [] -> actor.continue(state)
        _ -> actor.continue(refill_waiters(state))
      }
    }
    BorrowerDown(_) -> actor.continue(state)
    PortExit(exit_message) ->
      case exit_message.reason {
        // A port detaching cleanly (transfer-window race): noise. Dead
        // connections are culled at lend time.
        process.Normal -> actor.continue(state)
        // Anything else is either a supervisor shutdown request or an
        // abnormal linked death — terminate; the supervisor decides what
        // happens next. Live workers die with us via their janitors.
        _ -> actor.stop()
      }
  }
}

type CheckoutMode {
  Blocking(req_id: Int)
  NonBlocking(req_id: Int)
}

fn lease_req_id(mode: CheckoutMode) -> Option(Int) {
  case mode {
    Blocking(req_id) | NonBlocking(req_id) -> Some(req_id)
  }
}

/// Hands an idle (or freshly opened) connection to `receiver` on behalf of
/// `borrower`, culling dead ports along the way; queues the waiter when at
/// capacity.
fn lend(
  state: State,
  borrower: Pid,
  receiver: Pid,
  reply: Subject(Result(Connection, sqlite.Error)),
  mode: CheckoutMode,
) -> State {
  lend_with_replacement(state, borrower, receiver, reply, True, mode)
}

fn lend_with_replacement(
  state: State,
  borrower: Pid,
  receiver: Pid,
  reply: Subject(Result(Connection, sqlite.Error)),
  can_open: Bool,
  mode: CheckoutMode,
) -> State {
  // port_connect fails for a dead receiver as well as a dead port. Recheck
  // on every retry: either borrower or receiver can die during transfer.
  case process.is_alive(borrower) && process.is_alive(receiver) {
    False -> state
    True ->
      lend_to_alive_caller(state, borrower, receiver, reply, can_open, mode)
  }
}

fn lend_to_alive_caller(
  state: State,
  borrower: Pid,
  receiver: Pid,
  reply: Subject(Result(Connection, sqlite.Error)),
  can_open: Bool,
  mode: CheckoutMode,
) -> State {
  case state.idle {
    [conn, ..rest] ->
      case sqlite.give(conn, receiver) {
        Ok(Nil) -> {
          process.send(reply, Ok(conn))
          State(..state, idle: rest, leases: [
            Lease(borrower, process.monitor(borrower), conn, lease_req_id(mode)),
            ..state.leases
          ])
        }
        Error(Nil) -> {
          sqlite.kill(conn)
          lend_with_replacement(
            State(..state, idle: rest),
            borrower,
            receiver,
            reply,
            can_open,
            mode,
          )
        }
      }
    [] -> {
      let live = list.length(state.leases)
      case live < state.size, can_open {
        True, True ->
          case sqlite.open(state.path, state.mode) {
            Ok(conn) ->
              lend_with_replacement(
                State(..state, idle: [conn]),
                borrower,
                receiver,
                reply,
                False,
                mode,
              )
            Error(error) -> {
              process.send(reply, Error(error))
              state
            }
          }
        True, False -> {
          process.send(reply, Error(sqlite.ConnectionClosed))
          state
        }
        False, _ ->
          case mode {
            Blocking(req_id) ->
              State(..state, waiters: [
                Waiter(borrower, receiver, reply, req_id),
                ..state.waiters
              ])
            NonBlocking(_) -> {
              process.send(reply, Error(sqlite.Sqlite(5, "pool busy")))
              state
            }
          }
      }
    }
  }
}

/// Wakes queued waiters when active lease capacity opens up without a
/// returning idle connection (after CancelCheckout, Discard, or BorrowerDown).
fn refill_waiters(state: State) -> State {
  case list.length(state.leases) < state.size, list.reverse(state.waiters) {
    True, [Waiter(borrower, receiver, reply, req_id), ..rest] -> {
      let next = State(..state, waiters: list.reverse(rest))
      let next = lend(next, borrower, receiver, reply, Blocking(req_id))
      refill_waiters(next)
    }
    _, _ -> state
  }
}

/// Returns a connection to the pool: straight to the longest waiter if
/// one is queued, else to the idle list.
fn place(state: State, conn: Connection) -> State {
  case list.reverse(state.waiters) {
    [Waiter(borrower, receiver, reply, req_id), ..rest] -> {
      let state = State(..state, waiters: list.reverse(rest))
      case process.is_alive(borrower) && process.is_alive(receiver) {
        False -> place(state, conn)
        True ->
          case sqlite.give(conn, receiver) {
            Ok(Nil) -> {
              process.send(reply, Ok(conn))
              State(..state, leases: [
                Lease(borrower, process.monitor(borrower), conn, Some(req_id)),
                ..state.leases
              ])
            }
            // Receiver died while queued: try the next one.
            Error(Nil) -> place(state, conn)
          }
      }
    }
    [] -> State(..state, idle: [conn, ..state.idle])
  }
}

/// Retires the lease on one connection. Keyed on the connection, never on
/// the borrower: a process holding two leases returns them one at a time,
/// and dropping both on the first checkin would lose the pool's record of a
/// connection still out on loan — undercounting `size` and, worse, leaving
/// `BorrowerDown` with nothing to kill if that borrower then died holding
/// the write lock. Monitors are per-lease, so demonitoring this one leaves
/// any other lease of the same pid still watched.
fn drop_lease(state: State, conn: Connection) -> State {
  let #(gone, kept) = list.partition(state.leases, fn(l) { l.conn == conn })
  list.each(gone, fn(l) { process.demonitor_process(l.monitor) })
  State(..state, leases: kept)
}
