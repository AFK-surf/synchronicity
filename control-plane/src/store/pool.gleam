//// A pool of csqlite workers. Each worker owns its OS port in a dedicated
//// lightweight process, so borrowers speak to the connection directly with
//// no port ownership transfer and no proxy processes. Checkout verifies
//// file identity and connection state in one C RPC (`OP_CHECKOUT`) so
//// unchanged handles stay warm across checkouts while atomically replaced
//// files and temp-table mutations still trigger a clean reopen.
////
//// Failure posture: a worker that cannot be checked out is killed and
//// replaced; a borrower that dies holding a connection is detected by
//// monitor and its worker killed (SQLite discards any open transaction
//// on worker exit). Abandoned checkouts are dropped. Each checkout can
//// open at most one replacement worker before returning an error.

import exception
import gleam/erlang/process.{type Pid, type Subject}
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/otp/actor
import gleam/otp/supervision
import gleam/result
import store/migrate
import store/sqlite.{type Connection}

@external(erlang, "cp_sys_ffi", "unique_id")
fn unique_id() -> Int

@external(erlang, "cp_sys_ffi", "send_named")
fn send_named(pid: Pid, name: process.Name(Msg), msg: Msg) -> Nil

/// An OTP reply_demonitor alias used to reply directly to a checkout caller.
type ReplyTag

@external(erlang, "cp_port_ffi", "pool_call")
fn pool_call(
  owner: Pid,
  name: process.Name(Msg),
  make_msg: fn(Pid, ReplyTag, Int) -> Msg,
  req_id: Int,
  timeout_ms: Int,
) -> Result(Connection, sqlite.Error)

@external(erlang, "cp_port_ffi", "pool_reply")
fn pool_reply(reply: ReplyTag, result: Result(Connection, sqlite.Error)) -> Nil

@external(erlang, "cp_port_ffi", "on_crash")
fn on_crash(cleanup: fn() -> Nil, work: fn() -> a) -> a

/// A stable handle: the dispatcher is addressed by registered name, so
/// the handle keeps working across supervisor restarts of the pool.
pub opaque type Pool {
  Pool(name: process.Name(Msg), subject: Subject(Msg), pragmas: String)
}

pub opaque type Msg {
  Checkout(borrower: Pid, reply: ReplyTag, req_id: Int)
  TryCheckout(caller: Pid, reply: ReplyTag, req_id: Int)
  CancelCheckout(req_id: Int)
  /// Keyed by connection rather than borrower: one process may hold more
  /// than one lease at a time, so returning a connection must retire that
  /// connection's lease and no other.
  Checkin(conn: Connection)
  Discard(conn: Connection)
  BorrowerDown(process.Down)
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
  Waiter(borrower: Pid, reply: ReplyTag, req_id: Int)
}

type Queue(a) {
  Queue(front: List(a), back: List(a))
}

fn queue_empty() -> Queue(a) {
  Queue([], [])
}

fn queue_push(q: Queue(a), item: a) -> Queue(a) {
  Queue(q.front, [item, ..q.back])
}

fn queue_pop(q: Queue(a)) -> Result(#(a, Queue(a)), Nil) {
  case q.front {
    [head, ..tail] -> Ok(#(head, Queue(tail, q.back)))
    [] ->
      case list.reverse(q.back) {
        [head, ..tail] -> Ok(#(head, Queue(tail, [])))
        [] -> Error(Nil)
      }
  }
}

fn queue_filter(q: Queue(a), keep: fn(a) -> Bool) -> Queue(a) {
  Queue(list.filter(q.front, keep), list.filter(q.back, keep))
}

type State {
  State(
    path: String,
    mode: sqlite.Mode,
    size: Int,
    owner_monitor: Option(process.Monitor),
    idle: List(Connection),
    leases: List(Lease),
    waiters: Queue(Waiter),
  )
}

/// The pool as a supervised child: the dispatcher registers under `name`
/// and `handle(name, pragmas)` addresses it before, during, and after any
/// restart.
pub fn supervised(
  name: process.Name(Msg),
  path: String,
  mode: sqlite.Mode,
  pragmas: String,
  size: Int,
) -> supervision.ChildSpecification(Pool) {
  supervision.worker(fn() {
    use started <- result.try(
      actor.start(builder(name, path, mode, size, None)),
    )
    Ok(actor.Started(started.pid, handle(name, pragmas)))
  })
}

/// The stable client handle for a (possibly not yet started) named pool.
pub fn handle(name: process.Name(Msg), pragmas: String) -> Pool {
  Pool(name, process.named_subject(name), pragmas)
}

/// Starts an unsupervised pool (tests, one-shot tools). Monitors its creating
/// process so when that process exits (even normally), the pool kills all
/// csqlite workers and stops instead of leaking OS processes and pipe fds.
pub fn start(
  path: String,
  mode: sqlite.Mode,
  pragmas: String,
  size: Int,
) -> Result(Pool, actor.StartError) {
  let name = process.new_name("cp_pool")
  let owner = process.self()
  use _started <- result.try(
    actor.start(builder(name, path, mode, size, Some(owner))),
  )
  Ok(handle(name, pragmas))
}

fn builder(
  name: process.Name(Msg),
  path: String,
  mode: sqlite.Mode,
  size: Int,
  owner: Option(Pid),
) -> actor.Builder(State, Msg, Subject(Msg)) {
  actor.new_with_initialiser(10_000, fn(subject) {
    let owner_monitor = option.map(owner, process.monitor)
    let idle = open_workers(path, mode, size, [])
    let selector =
      process.new_selector()
      |> process.select(subject)
      |> process.select_monitors(BorrowerDown)
    actor.initialised(State(
      path,
      mode,
      size,
      owner_monitor,
      idle,
      [],
      queue_empty(),
    ))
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

/// Checks a connection out, verifies it is clean and current, runs `work`,
/// and returns it — on every exit path, panics included.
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
  run_with_release(owner, pool.name, conn, work)
}

fn run_with_release(
  owner: Pid,
  name: process.Name(Msg),
  conn: Connection,
  work: fn(Connection) -> a,
) -> Result(a, sqlite.Error) {
  case sqlite.is_read_only(conn) {
    True -> {
      use <- exception.defer(fn() {
        case sqlite.in_tx(conn) {
          True -> release_to(owner, name, conn)
          False -> send_named(owner, name, Checkin(conn))
        }
      })
      Ok(on_crash(fn() { sqlite.force_release(conn) }, fn() { work(conn) }))
    }
    False -> {
      use <- exception.defer(fn() { release_to(owner, name, conn) })
      Ok(work(conn))
    }
  }
}

type WorkerOutcome(a) {
  WorkerDone(Result(a, sqlite.Error))
  WorkerDown(process.Down)
}

/// Like `with_connection`, but returns immediately if all workers are busy
/// instead of queueing, sets `busy_timeout = 0` before running `work`, and
/// runs in an isolated short-lived worker bounded to 250ms total so
/// timeouts or pool restarts never panic, pollute the caller's mailbox, or
/// leak leases.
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
  use conn <- result.try(
    case pool_call(owner, pool.name, TryCheckout, req_id, 250) {
      Ok(conn) -> Ok(conn)
      Error(sqlite.RpcTimeout) -> {
        send_named(owner, pool.name, CancelCheckout(req_id))
        Error(sqlite.RpcTimeout)
      }
      Error(e) -> Error(e)
    },
  )
  case sqlite.checkout(conn, pool.pragmas, True, migrate.build_version()) {
    Ok(Nil) -> run_with_release(owner, pool.name, conn, work)
    Error(sqlite.ConnectionClosed) | Error(sqlite.RpcTimeout) -> {
      sqlite.kill(conn)
      send_named(owner, pool.name, Discard(conn))
      Error(sqlite.ConnectionClosed)
    }
    Error(e) -> {
      release_to(owner, pool.name, conn)
      Error(e)
    }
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
      use owner <- result.try(
        process.subject_owner(pool.subject)
        |> result.replace_error(sqlite.ConnectionClosed),
      )
      let req_id = unique_id()
      use conn <- result.try(
        case pool_call(owner, pool.name, Checkout, req_id, timeout_ms) {
          Ok(conn) -> Ok(conn)
          Error(sqlite.RpcTimeout) -> {
            send_named(owner, pool.name, CancelCheckout(req_id))
            Error(sqlite.RpcTimeout)
          }
          Error(e) -> Error(e)
        },
      )
      case sqlite.checkout(conn, pool.pragmas, False, migrate.build_version()) {
        Ok(Nil) -> Ok(#(conn, owner))
        Error(sqlite.ConnectionClosed) | Error(sqlite.RpcTimeout) -> {
          sqlite.kill(conn)
          send_named(owner, pool.name, Discard(conn))
          acquire_with_timeout(pool, attempts - 1, timeout_ms)
        }
        Error(e) -> {
          release_to(owner, pool.name, conn)
          Error(e)
        }
      }
    }
  }
}

fn release_to(owner: Pid, name: process.Name(Msg), conn: Connection) -> Nil {
  sqlite.release(conn)
  send_named(owner, name, Checkin(conn))
}

fn handle_msg(state: State, msg: Msg) -> actor.Next(State, Msg) {
  case msg {
    Checkout(borrower, reply, req_id) ->
      actor.continue(lend(state, borrower, reply, Blocking(req_id)))
    TryCheckout(caller, reply, req_id) ->
      actor.continue(lend(state, caller, reply, NonBlocking(req_id)))
    CancelCheckout(req_id) -> {
      let waiters = queue_filter(state.waiters, fn(w) { w.req_id != req_id })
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
      let state = drop_lease(state, conn)
      case sqlite.is_alive(conn) {
        True -> actor.continue(place(state, conn))
        False -> actor.continue(refill_waiters(state))
      }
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
      case state.owner_monitor {
        Some(owner_mon) if owner_mon == monitor -> {
          process.demonitor_process(owner_mon)
          list.each(state.idle, sqlite.kill)
          list.each(state.leases, fn(l) {
            process.demonitor_process(l.monitor)
            sqlite.kill(l.conn)
          })
          actor.stop()
        }
        _ -> {
          process.demonitor_process(monitor)
          let #(gone, kept) =
            list.partition(state.leases, fn(l) { l.pid == pid })
          list.each(gone, fn(l) { sqlite.kill(l.conn) })
          let state =
            State(
              ..state,
              leases: kept,
              waiters: queue_filter(state.waiters, fn(w) { w.borrower != pid }),
            )
          case gone {
            [] -> actor.continue(state)
            _ -> actor.continue(refill_waiters(state))
          }
        }
      }
    }
    BorrowerDown(_) -> actor.continue(state)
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

fn lend(
  state: State,
  borrower: Pid,
  reply: ReplyTag,
  mode: CheckoutMode,
) -> State {
  lend_with_replacement(state, borrower, reply, True, mode)
}

fn lend_with_replacement(
  state: State,
  borrower: Pid,
  reply: ReplyTag,
  can_open: Bool,
  mode: CheckoutMode,
) -> State {
  case process.is_alive(borrower) {
    False -> state
    True -> lend_to_alive_caller(state, borrower, reply, can_open, mode)
  }
}

fn lend_to_alive_caller(
  state: State,
  borrower: Pid,
  reply: ReplyTag,
  can_open: Bool,
  mode: CheckoutMode,
) -> State {
  case state.idle {
    [conn, ..rest] ->
      case sqlite.is_alive(conn) {
        True -> {
          pool_reply(reply, Ok(conn))
          State(..state, idle: rest, leases: [
            Lease(borrower, process.monitor(borrower), conn, lease_req_id(mode)),
            ..state.leases
          ])
        }
        False -> {
          sqlite.kill(conn)
          lend_with_replacement(
            State(..state, idle: rest),
            borrower,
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
                reply,
                False,
                mode,
              )
            Error(error) -> {
              pool_reply(reply, Error(error))
              state
            }
          }
        True, False -> {
          pool_reply(reply, Error(sqlite.ConnectionClosed))
          state
        }
        False, _ ->
          case mode {
            Blocking(req_id) ->
              State(
                ..state,
                waiters: queue_push(
                  state.waiters,
                  Waiter(borrower, reply, req_id),
                ),
              )
            NonBlocking(_) -> {
              pool_reply(reply, Error(sqlite.Sqlite(5, "pool busy")))
              state
            }
          }
      }
    }
  }
}

fn refill_waiters(state: State) -> State {
  case list.length(state.leases) < state.size, queue_pop(state.waiters) {
    True, Ok(#(Waiter(borrower, reply, req_id), rest)) -> {
      let next = State(..state, waiters: rest)
      let next = lend(next, borrower, reply, Blocking(req_id))
      refill_waiters(next)
    }
    _, _ -> state
  }
}

fn place(state: State, conn: Connection) -> State {
  case queue_pop(state.waiters) {
    Ok(#(Waiter(borrower, reply, req_id), rest)) -> {
      let state = State(..state, waiters: rest)
      case process.is_alive(borrower) {
        False -> place(state, conn)
        True -> {
          pool_reply(reply, Ok(conn))
          State(..state, leases: [
            Lease(borrower, process.monitor(borrower), conn, Some(req_id)),
            ..state.leases
          ])
        }
      }
    }
    Error(Nil) -> State(..state, idle: [conn, ..state.idle])
  }
}

fn drop_lease(state: State, conn: Connection) -> State {
  let #(gone, kept) = list.partition(state.leases, fn(l) { l.conn == conn })
  list.each(gone, fn(l) { process.demonitor_process(l.monitor) })
  State(..state, leases: kept)
}
