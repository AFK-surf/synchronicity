import exception
import fixtures.{ready_db, tmp_db}
import gleam/erlang/process
import store/db
import store/pool
import store/sqlite.{Int as VInt}

pub fn abandoned_checkout_does_not_block_other_borrowers_test() {
  let path = tmp_db()
  ready_db(path)
  let child =
    pool.supervised(
      process.new_name("abandoned_checkout"),
      path,
      sqlite.ReadWrite,
      db.primary_pragmas,
      1,
    )
  let assert Ok(started) = child.start()
  process.unlink(started.pid)
  use <- exception.defer(fn() { process.kill(started.pid) })

  // A real checkout reaches the dispatcher's mailbox, but its requester
  // dies before the dispatcher can transfer the connection.
  abandon_checkout(started.pid, fn() {
    pool.with_connection(started.data, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
  })

  let replies = process.new_subject()
  let borrower =
    process.spawn_unlinked(fn() {
      process.send(
        replies,
        pool.with_connection(started.data, fn(conn) {
          sqlite.query(conn, "SELECT 1", [])
        }),
      )
    })
  use <- exception.defer(fn() { process.kill(borrower) })
  assert process.receive(replies, 2000) == Ok(Ok(Ok([[VInt(1)]])))
}

pub fn unavailable_database_returns_error_and_pool_recovers_test() {
  let path = tmp_db()
  let child =
    pool.supervised(
      process.new_name("unavailable_database"),
      path,
      sqlite.ReadWrite,
      db.primary_pragmas,
      1,
    )
  let assert Ok(started) = child.start()
  process.unlink(started.pid)
  use <- exception.defer(fn() { process.kill(started.pid) })
  let replies = process.new_subject()
  let borrower =
    process.spawn_unlinked(fn() {
      process.send(
        replies,
        pool.with_connection(started.data, fn(conn) {
          sqlite.query(conn, "SELECT 1", [])
        }),
      )
    })
  use <- exception.defer(fn() { process.kill(borrower) })
  // Opening without CREATE must report the missing database, not leave
  // the request queued until its checkout times out.
  let assert Ok(Error(sqlite.Sqlite(_, _))) = process.receive(replies, 2000)
  ready_db(path)
  assert pool.with_connection(started.data, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Ok(Ok([[VInt(1)]]))
}

pub fn checkout_reset_isolates_borrowers_test() {
  let path = tmp_db()
  ready_db(path)
  let assert Ok(p) = db.start_primary_pool(path, 1)
  // First borrower leaves connection-local state behind on purpose.
  let assert Ok(_) =
    pool.with_connection(p, fn(conn) {
      let assert Ok(_) = sqlite.script(conn, "CREATE TEMP TABLE leak (a);")
      Nil
    })
  // Second borrower gets the same (size-1) worker — reset must have
  // erased every trace.
  let assert Ok(rows) =
    pool.with_connection(p, fn(conn) {
      sqlite.query(
        conn,
        "SELECT count(*) FROM sqlite_temp_schema WHERE name = 'leak'",
        [],
      )
    })
  assert rows == Ok([[VInt(0)]])
}

pub fn swapped_file_visible_on_next_checkout_test() {
  // The whole replica refresh contract: replace the file via atomic
  // rename, and the next checkout serves the replacement.
  let path_a = tmp_db()
  ready_db(path_a)
  let assert Ok(conn) = db.open_primary(path_a)
  let assert Ok(_) =
    sqlite.script(
      conn,
      "CREATE TABLE marker (v); INSERT INTO marker VALUES (1);",
    )
  sqlite.close(conn)
  let assert Ok(p) = db.start_read_pool(path_a, 1)
  let assert Ok(before) =
    pool.with_connection(p, fn(conn) {
      sqlite.query(conn, "SELECT v FROM marker", [])
    })
  assert before == Ok([[VInt(1)]])
  // Build the replacement under a different name, then rename over.
  let path_b = tmp_db()
  ready_db(path_b)
  let assert Ok(conn_b) = db.open_primary(path_b)
  let assert Ok(_) =
    sqlite.script(
      conn_b,
      "CREATE TABLE marker (v); INSERT INTO marker VALUES (2);",
    )
  sqlite.close(conn_b)
  rename(path_b, path_a)
  let assert Ok(after) =
    pool.with_connection(p, fn(conn) {
      sqlite.query(conn, "SELECT v FROM marker", [])
    })
  assert after == Ok([[VInt(2)]])
}

pub fn dead_borrower_releases_write_lock_test() {
  let path = tmp_db()
  ready_db(path)
  let assert Ok(p) = db.start_primary_pool(path, 1)
  // A borrower takes the write lock and is brutally killed — no defer
  // runs. The pool's monitor must reclaim (kill) the worker so the lock
  // is released.
  let victim =
    process.spawn_unlinked(fn() {
      let assert Ok(_) =
        pool.with_connection(p, fn(conn) {
          let assert Ok(_) = sqlite.exec(conn, "BEGIN IMMEDIATE", [])
          process.sleep(60_000)
        })
      Nil
    })
  process.sleep(150)
  process.kill(victim)
  process.sleep(150)
  let assert Ok(outcome) =
    pool.with_connection(p, fn(conn) {
      let assert Ok(_) = sqlite.exec(conn, "BEGIN IMMEDIATE", [])
      sqlite.exec(conn, "ROLLBACK", [])
    })
  let assert Ok(_) = outcome
}

pub fn dead_nested_borrower_releases_write_lock_test() {
  let path = tmp_db()
  ready_db(path)
  // Size 2, so one process can hold two leases at once.
  let assert Ok(p) = db.start_primary_pool(path, 2)
  // The borrower takes the write lock on one connection, borrows a second
  // and gives it back, then dies still holding the first. Retiring leases by
  // borrower instead of by connection would drop the record of the
  // write-locked connection when the inner one came back — leaving the
  // monitor nothing to reclaim, and the write lock held until the pool died.
  let victim =
    process.spawn_unlinked(fn() {
      let assert Ok(_) =
        pool.with_connection(p, fn(outer) {
          let assert Ok(_) = sqlite.exec(outer, "BEGIN IMMEDIATE", [])
          let assert Ok(_) =
            pool.with_connection(p, fn(inner) {
              sqlite.query(inner, "SELECT 1", [])
            })
          process.sleep(60_000)
        })
      Nil
    })
  process.sleep(250)
  process.kill(victim)
  process.sleep(250)
  let assert Ok(outcome) =
    pool.with_connection(p, fn(conn) {
      let assert Ok(_) = sqlite.exec(conn, "BEGIN IMMEDIATE", [])
      sqlite.exec(conn, "ROLLBACK", [])
    })
  let assert Ok(_) = outcome
}

@external(erlang, "test_ffi", "rename")
fn rename(from: String, to: String) -> Nil

@external(erlang, "test_ffi", "abandon_pool_checkout")
fn abandon_checkout(dispatcher: process.Pid, request: fn() -> a) -> Nil

@external(erlang, "test_ffi", "suspend_proc")
fn suspend_proc(pid: process.Pid) -> Nil

@external(erlang, "test_ffi", "resume_proc")
fn resume_proc(pid: process.Pid) -> Nil

@external(erlang, "cp_sys_ffi", "mailbox_len")
fn mailbox_len() -> Int

@external(erlang, "cp_sys_ffi", "monotonic_ms")
fn monotonic_ms() -> Int

pub fn try_with_connection_timeout_on_live_caller_does_not_leak_lease_test() {
  let path = tmp_db()
  ready_db(path)
  let child =
    pool.supervised(
      process.new_name("try_timeout_no_leak"),
      path,
      sqlite.ReadWrite,
      db.primary_pragmas,
      1,
    )
  let assert Ok(started) = child.start()
  process.unlink(started.pid)
  use <- exception.defer(fn() { process.kill(started.pid) })

  // Warm the single worker so it sits in state.idle.
  assert pool.with_connection(started.data, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Ok(Ok([[VInt(1)]]))

  // Freeze the dispatcher while a live caller times out on try_with_connection,
  // then keep the caller alive so any leaked lease or late reply would wedge
  // the size-1 pool or pollute the caller's mailbox.
  suspend_proc(started.pid)
  let timed_out = process.new_subject()
  let probe = process.new_subject()
  let keep_alive =
    process.spawn_unlinked(fn() {
      let check = process.new_subject()
      let result =
        pool.try_with_connection(started.data, fn(conn) {
          sqlite.query(conn, "SELECT 1", [])
        })
      process.send(timed_out, #(result, mailbox_len(), check))
      // Wait for post-resume mailbox check so we also verify no late reply
      // arrived after the dispatcher resumed.
      let assert Ok(Nil) = process.receive(check, 2000)
      process.send(probe, mailbox_len())
      process.sleep(60_000)
    })
  use <- exception.defer(fn() { process.kill(keep_alive) })

  let assert Ok(#(Error(sqlite.RpcTimeout), 0, check)) =
    process.receive(timed_out, 2000)
  assert process.is_alive(keep_alive)

  resume_proc(started.pid)

  // The dispatcher must process TryCheckout + CancelTry cleanly and keep the
  // sole worker available for the next borrower.
  assert pool.with_connection(started.data, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Ok(Ok([[VInt(1)]]))

  // The live caller's mailbox must remain completely clean after resume.
  process.send(check, Nil)
  assert process.receive(probe, 2000) == Ok(0)
  assert process.is_alive(keep_alive)
}

pub fn pool_unregister_and_same_name_restart_does_not_panic_or_cross_generations_test() {
  let path = tmp_db()
  ready_db(path)
  let name = process.new_name("same_name_restart")
  let child1 =
    pool.supervised(name, path, sqlite.ReadWrite, db.primary_pragmas, 1)
  let assert Ok(started1) = child1.start()
  process.unlink(started1.pid)
  let handle = started1.data

  // Hold a connection from generation 1 while generation 1 dies and generation
  // 2 restarts under the exact same registered name.
  let held = process.new_subject()
  let borrower_done = process.new_subject()
  let borrower =
    process.spawn_unlinked(fn() {
      let release_now = process.new_subject()
      let outcome =
        pool.with_connection(handle, fn(conn) {
          let assert Ok(_) = sqlite.query(conn, "SELECT 1", [])
          process.send(held, release_now)
          let assert Ok(Nil) = process.receive(release_now, 2000)
          Nil
        })
      process.send(borrower_done, outcome)
    })
  use <- exception.defer(fn() { process.kill(borrower) })
  let assert Ok(release_now) = process.receive(held, 2000)

  // Kill generation 1 and verify try_with_connection against the unregistered
  // name degrades cleanly without panicking.
  let mon1 = process.monitor(started1.pid)
  process.kill(started1.pid)
  let down1 =
    process.new_selector()
    |> process.select_specific_monitor(mon1, fn(_) { Nil })
  let assert Ok(Nil) = process.selector_receive(down1, within: 2000)
  assert pool.try_with_connection(handle, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Error(sqlite.ConnectionClosed)

  // Start generation 2 under the exact same registered name, then let the
  // generation-1 borrower release its stale connection.
  let child2 =
    pool.supervised(name, path, sqlite.ReadWrite, db.primary_pragmas, 1)
  let assert Ok(started2) = child2.start()
  process.unlink(started2.pid)
  use <- exception.defer(fn() { process.kill(started2.pid) })

  process.send(release_now, Nil)
  assert process.receive(borrower_done, 2000) == Ok(Ok(Nil))

  // Generation 2 must serve both blocking and non-blocking checkouts cleanly.
  assert pool.with_connection(handle, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Ok(Ok([[VInt(1)]]))
  assert pool.try_with_connection(handle, fn(conn) {
      sqlite.query(conn, "SELECT 1", [])
    })
    == Ok(Ok([[VInt(1)]]))
}

pub fn with_connection_timeout_on_live_caller_cancels_waiter_and_leaves_clean_mailbox_test() {
  let path = tmp_db()
  ready_db(path)
  let assert Ok(p) = pool.start(path, sqlite.ReadWrite, db.primary_pragmas, 1)

  // Borrower A holds the sole worker so borrower B queues and times out.
  let held = process.new_subject()
  let holder_done = process.new_subject()
  let holder =
    process.spawn_unlinked(fn() {
      let release_a = process.new_subject()
      let outcome =
        pool.with_connection(p, fn(conn) {
          let assert Ok(_) = sqlite.query(conn, "SELECT 1", [])
          process.send(held, release_a)
          let assert Ok(Nil) = process.receive(release_a, 2000)
          Nil
        })
      process.send(holder_done, outcome)
    })
  use <- exception.defer(fn() { process.kill(holder) })
  let assert Ok(release_a) = process.receive(held, 2000)

  // Live caller B times out after 80ms and stays alive.
  let b_timed_out = process.new_subject()
  let b_probe = process.new_subject()
  let caller_b =
    process.spawn_unlinked(fn() {
      let check = process.new_subject()
      let res =
        pool.with_connection_timeout(p, 80, fn(conn) {
          sqlite.query(conn, "SELECT 1", [])
        })
      process.send(b_timed_out, #(res, mailbox_len(), check))
      let assert Ok(Nil) = process.receive(check, 2000)
      process.send(b_probe, mailbox_len())
      process.sleep(60_000)
    })
  use <- exception.defer(fn() { process.kill(caller_b) })

  let assert Ok(#(Error(sqlite.RpcTimeout), 0, check_b)) =
    process.receive(b_timed_out, 2000)
  assert process.is_alive(caller_b)

  // Release A: the connection must return to the pool (not be lent to B) and
  // immediately serve caller C, while B's mailbox stays empty.
  process.send(release_a, Nil)
  assert process.receive(holder_done, 2000) == Ok(Ok(Nil))

  assert pool.with_connection(p, fn(conn) { sqlite.query(conn, "SELECT 1", []) })
    == Ok(Ok([[VInt(1)]]))

  process.send(check_b, Nil)
  assert process.receive(b_probe, 2000) == Ok(0)
  assert process.is_alive(caller_b)
}

pub fn cancelled_try_checkout_wakes_queued_blocking_waiter_immediately_test() {
  let path = tmp_db()
  ready_db(path)
  let assert Ok(p) = pool.start(path, sqlite.ReadWrite, db.primary_pragmas, 1)

  // try_with_connection acquires the sole worker and intentionally blocks
  // past its 250ms timeout so CancelCheckout kills its worker.
  let entered = process.new_subject()
  let try_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let res =
        pool.try_with_connection(p, fn(_conn) {
          process.send(entered, Nil)
          let never = process.new_subject()
          let _ = process.receive(never, 5000)
          Nil
        })
      process.send(try_done, res)
    })
  let assert Ok(Nil) = process.receive(entered, 2000)

  // While try_with_connection holds the slot, enqueue a blocking waiter.
  process.sleep(50)
  let t0 = monotonic_ms()
  let waiter_done = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      let res =
        pool.with_connection(p, fn(conn) { sqlite.query(conn, "SELECT 1", []) })
      process.send(waiter_done, #(res, monotonic_ms() - t0))
    })

  assert process.receive(try_done, 2000) == Ok(Error(sqlite.RpcTimeout))
  let assert Ok(#(Ok(Ok([[VInt(1)]])), elapsed_ms)) =
    process.receive(waiter_done, 2000)
  assert elapsed_ms < 1000
}
