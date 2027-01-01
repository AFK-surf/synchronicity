import dns/name as dns_name
import dns/query
import dns/serve
import dns/server_udp
import dns/wire
import exception
import fixtures.{ready_db, tmp_db}
import gleam/bit_array
import gleam/erlang/process
import gleam/otp/static_supervisor as sup
import store/db
import store/migrate
import store/pool
import store/sqlite
import zone/publish

@external(erlang, "test_ffi", "udp_roundtrip")
fn udp_roundtrip(port: Int, packet: BitArray) -> Result(BitArray, Nil)

pub fn pool_restarts_under_supervision_test() {
  let path = tmp_db()
  ready_db(path)
  let pool_name = process.new_name("t_sup_pool")
  let assert Ok(started_sup) =
    sup.new(sup.OneForOne)
    |> sup.restart_tolerance(intensity: 10, period: 5)
    |> sup.add(pool.supervised(
      pool_name,
      path,
      sqlite.ReadWrite,
      db.primary_pragmas,
      2,
    ))
    |> sup.start
  process.unlink(started_sup.pid)
  use <- exception.defer(fn() { process.kill(started_sup.pid) })
  let p = pool.handle(pool_name, db.primary_pragmas)
  let assert Ok(Ok(_)) =
    pool.with_connection(p, fn(conn) { sqlite.query(conn, "SELECT 1", []) })
  // Kill the dispatcher; the supervisor restarts it under the same name,
  // and the same handle keeps working.
  let assert Ok(pid) = process.named(pool_name)
  process.kill(pid)
  process.sleep(300)
  let assert Ok(Ok(_)) =
    pool.with_connection(p, fn(conn) { sqlite.query(conn, "SELECT 1", []) })
}

pub fn udp_server_rebinds_after_crash_test() {
  // A published (empty) zone so answers are real.
  let path = tmp_db()
  let assert Ok(conn) = db.open_primary(path)
  let assert Ok(_) = migrate.migrate(conn)
  let csk = fixtures.zone_boot(conn)
  let assert Ok(_) = publish.publish(conn, csk, 1000, "test")
  sqlite.close(conn)
  let assert Ok(read_pool) = db.start_read_pool(path, 1)
  let assert Ok(apex) = dns_name.parse("sync.test.")
  let serving = serve.Serving(read_pool, apex)
  let udp_name = process.new_name("t_sup_udp")
  let port = 55_953
  let assert Ok(started_sup) =
    sup.new(sup.OneForOne)
    |> sup.restart_tolerance(intensity: 10, period: 5)
    |> sup.add(server_udp.supervised(udp_name, "127.0.0.1", port, serving))
    |> sup.start
  process.unlink(started_sup.pid)
  use <- exception.defer(fn() { process.kill(started_sup.pid) })
  let question = <<
    7:int-size(16),
    0:int-size(16),
    1:int-size(16),
    0:int-size(48),
    dns_name.encode(apex):bits,
    6:int-size(16),
    1:int-size(16),
  >>
  let assert Ok(first) = udp_roundtrip(port, question)
  assert bit_array.byte_size(first) > 12
  // Kill the server; the supervisor rebinds the socket and answers again.
  let assert Ok(pid) = process.named(udp_name)
  process.kill(pid)
  process.sleep(300)
  let assert Ok(second) = udp_roundtrip(port, question)
  assert bit_array.byte_size(second) > 12
}

fn dns_query_packet(id: Int, qname: dns_name.Name, qtype: Int) -> BitArray {
  <<
    id:int-size(16),
    0:int-size(16),
    1:int-size(16),
    0:int-size(48),
    dns_name.encode(qname):bits,
    qtype:int-size(16),
    1:int-size(16),
  >>
}

fn response_rcode(pkt: BitArray) -> Int {
  let assert Ok(msg) = wire.decode_message(pkt)
  msg.flags % 16
}

pub fn out_of_zone_refused_uses_zero_db_checkouts_test() {
  let assert Ok(apex) = dns_name.parse("sync.test.")
  let assert Ok(outside) = dns_name.parse("other.example.")
  // Pool is never started: any DB checkout attempt would return SERVFAIL.
  let dead_pool =
    pool.handle(process.new_name("t_dead_dns_pool"), db.read_pragmas)
  let serving = serve.Serving(dead_pool, apex)

  let out_pkt = dns_query_packet(11, outside, wire.type_txt)
  let assert Ok(out_resp) = serve.handle_packet(serving, out_pkt, serve.Udp)
  assert response_rcode(out_resp) == query.rcode_refused

  // ANY query (qtype 255) is also refused without touching DB.
  let any_pkt = dns_query_packet(12, apex, 255)
  let assert Ok(any_resp) = serve.handle_packet(serving, any_pkt, serve.Udp)
  assert response_rcode(any_resp) == query.rcode_refused
}

pub fn udp_serves_concurrently_and_sheds_when_pool_saturated_test() {
  let path = tmp_db()
  let assert Ok(conn) = db.open_primary(path)
  let assert Ok(_) = migrate.migrate(conn)
  let csk = fixtures.zone_boot(conn)
  let assert Ok(_) = publish.publish(conn, csk, 1000, "test")
  sqlite.close(conn)

  let assert Ok(read_pool) = db.start_read_pool(path, 2)
  let assert Ok(apex) = dns_name.parse("sync.test.")
  let assert Ok(outside) = dns_name.parse("elsewhere.example.")
  let serving = serve.Serving(read_pool, apex)
  let udp_name = process.new_name("t_udp_conc")
  let port = 55_954
  let child =
    server_udp.supervised_with_limits(
      udp_name,
      "127.0.0.1",
      port,
      serving,
      2,
      200,
    )
  let assert Ok(started) = child.start()
  process.unlink(started.pid)
  use <- exception.defer(fn() { process.kill(started.pid) })

  let in_zone_q = dns_query_packet(21, apex, wire.type_soa)
  let out_zone_q = dns_query_packet(22, outside, wire.type_txt)

  // Hold 1 of 2 read pool slots: in-zone UDP must still succeed via slot 2.
  let held1 = process.new_subject()
  let h1 =
    process.spawn_unlinked(fn() {
      let release1 = process.new_subject()
      let _ =
        pool.with_connection(read_pool, fn(_c) {
          process.send(held1, release1)
          let _ = process.receive(release1, 5000)
          Nil
        })
      Nil
    })
  use <- exception.defer(fn() { process.kill(h1) })
  let assert Ok(release1) = process.receive(held1, 2000)

  let assert Ok(r_partial) = udp_roundtrip(port, in_zone_q)
  assert response_rcode(r_partial) == query.rcode_noerror

  // Hold the 2nd read pool slot as well (pool 100% saturated).
  let held2 = process.new_subject()
  let h2 =
    process.spawn_unlinked(fn() {
      let release2 = process.new_subject()
      let _ =
        pool.with_connection(read_pool, fn(_c) {
          process.send(held2, release2)
          let _ = process.receive(release2, 5000)
          Nil
        })
      Nil
    })
  use <- exception.defer(fn() { process.kill(h2) })
  let assert Ok(release2) = process.receive(held2, 2000)

  // Out-of-zone query still returns REFUSED without waiting on the full pool.
  let assert Ok(r_out) = udp_roundtrip(port, out_zone_q)
  assert response_rcode(r_out) == query.rcode_refused

  // Fire 3 concurrent in-zone queries while pool is full (max_inflight = 2):
  // the 3rd sheds immediately and the first 2 return SERVFAIL after 200ms.
  let replies = process.new_subject()
  process.spawn_unlinked(fn() {
    process.send(replies, udp_roundtrip(port, dns_query_packet(31, apex, 6)))
  })
  process.spawn_unlinked(fn() {
    process.send(replies, udp_roundtrip(port, dns_query_packet(32, apex, 6)))
  })
  process.spawn_unlinked(fn() {
    process.send(replies, udp_roundtrip(port, dns_query_packet(33, apex, 6)))
  })
  let assert Ok(Ok(s1)) = process.receive(replies, 2000)
  let assert Ok(Ok(s2)) = process.receive(replies, 2000)
  let assert Ok(Ok(s3)) = process.receive(replies, 2000)
  assert response_rcode(s1) == query.rcode_servfail
  assert response_rcode(s2) == query.rcode_servfail
  assert response_rcode(s3) == query.rcode_servfail

  // Release both holders: UDP recovers cleanly and serves NOERROR again.
  process.send(release1, Nil)
  process.send(release2, Nil)
  process.sleep(50)
  let assert Ok(r_rec) = udp_roundtrip(port, in_zone_q)
  assert response_rcode(r_rec) == query.rcode_noerror
}

pub fn udp_saturated_inflight_answers_preflight_refused_and_overload_preserves_question_test() {
  let path = tmp_db()
  let assert Ok(conn) = db.open_primary(path)
  let assert Ok(_) = migrate.migrate(conn)
  let csk = fixtures.zone_boot(conn)
  let assert Ok(_) = publish.publish(conn, csk, 1000, "test")
  sqlite.close(conn)

  let assert Ok(read_pool) = db.start_read_pool(path, 1)
  let assert Ok(apex) = dns_name.parse("sync.test.")
  let assert Ok(outside) = dns_name.parse("elsewhere.example.")
  let serving = serve.Serving(read_pool, apex)
  let udp_name = process.new_name("t_udp_preflight_sat")
  let port = 55_955
  // max_inflight = 1, long pool timeout so the first in-zone query holds the
  // sole inflight worker slot while we test both out-of-zone preflight and
  // over-limit in-zone SERVFAIL.
  let child =
    server_udp.supervised_with_limits(
      udp_name,
      "127.0.0.1",
      port,
      serving,
      1,
      500,
    )
  let assert Ok(started) = child.start()
  process.unlink(started.pid)
  use <- exception.defer(fn() { process.kill(started.pid) })

  // Hold the sole read pool slot so the first in-zone UDP worker blocks.
  let held = process.new_subject()
  let holder =
    process.spawn_unlinked(fn() {
      let release = process.new_subject()
      let _ =
        pool.with_connection(read_pool, fn(_c) {
          process.send(held, release)
          let _ = process.receive(release, 5000)
          Nil
        })
      Nil
    })
  use <- exception.defer(fn() { process.kill(holder) })
  let assert Ok(release) = process.receive(held, 2000)

  // Occupy the sole inflight worker slot (`inflight == max_inflight == 1`).
  let blocker_reply = process.new_subject()
  let _ =
    process.spawn_unlinked(fn() {
      process.send(
        blocker_reply,
        udp_roundtrip(port, dns_query_packet(41, apex, wire.type_soa)),
      )
    })
  process.sleep(40)

  // 1. Even with `inflight == max_inflight`, an out-of-zone query must still
  //    answer REFUSED (not SERVFAIL) directly via preflight.
  let assert Ok(r_out) =
    udp_roundtrip(port, dns_query_packet(42, outside, wire.type_txt))
  assert response_rcode(r_out) == query.rcode_refused

  // 2. An over-limit in-zone query with EDNS0 OPT must fast-shed with SERVFAIL
  //    while preserving the Question section and EDNS0 OPT record.
  let edns_in_zone = <<
    43:int-size(16),
    0:int-size(16),
    1:int-size(16),
    0:int-size(16),
    0:int-size(16),
    1:int-size(16),
    dns_name.encode(apex):bits,
    wire.type_soa:int-size(16),
    wire.class_in:int-size(16),
    // Root OPT RR (type 41, UDP size 1232, DO=1)
    0:int-size(8),
    41:int-size(16),
    1232:int-size(16),
    0:int-size(8),
    0:int-size(8),
    0x8000:int-size(16),
    0:int-size(16),
  >>
  let assert Ok(r_shed) = udp_roundtrip(port, edns_in_zone)
  let assert Ok(msg) = wire.decode_message(r_shed)
  assert msg.id == 43
  assert msg.flags % 16 == query.rcode_servfail
  assert msg.questions == [#(apex, wire.type_soa, wire.class_in)]
  assert msg.additional != []

  // 3. Direct pool checkout timeout (`handle_packet_timeout`) also returns
  //    SERVFAIL preserving Question and EDNS0 OPT rather than an empty stub.
  let assert Ok(r_timeout) =
    serve.handle_packet_timeout(serving, edns_in_zone, serve.Udp, 30)
  let assert Ok(timeout_msg) = wire.decode_message(r_timeout)
  assert timeout_msg.id == 43
  assert timeout_msg.flags % 16 == query.rcode_servfail
  assert timeout_msg.questions == [#(apex, wire.type_soa, wire.class_in)]
  assert timeout_msg.additional != []

  process.send(release, Nil)
  let assert Ok(Ok(_)) = process.receive(blocker_reply, 2000)
}
