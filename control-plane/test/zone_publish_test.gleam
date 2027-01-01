import dns/name
import dns/query
import dns/rdata
import dns/serve
import dns/wire
import dnssec/keys
import dnssec/sign
import fixtures
import gleam/bit_array
import gleam/crypto
import gleam/int
import gleam/list
import gleam/result
import gleam/string
import rekor/store as rekor_store
import store/db
import store/migrate
import store/sqlite
import thirtytwo
import zone/build
import zone/model
import zone/publish

/// Enough owners to cross several insertion batches, with multiple members
/// and a rotating device at every owner.
fn fleet() -> #(sqlite.Connection, keys.Csk) {
  let conn = fixtures.fresh_conn()
  let csk = fixtures.zone_boot(conn)
  let assert Ok(_) =
    sqlite.script(
      conn,
      "INSERT INTO users VALUES ('u1', 'a@example.test', NULL, 0);
       INSERT INTO orgs VALUES ('o1', 'acme', 'Acme', 0);
       INSERT INTO devices VALUES ('d1', 'o1', 'nas', NULL, NULL, 'u1', 0);
       INSERT INTO devices VALUES ('d2', 'o1', 'laptop', NULL, NULL, 'u1', 0);
       WITH RECURSIVE n(i) AS
         (SELECT 1 UNION ALL SELECT i+1 FROM n WHERE i < 128)
       INSERT INTO networks (id, org_id, name, created_at)
         SELECT 'n-' || i, 'o1', 'network-' || i, 0 FROM n;
       INSERT INTO network_devices SELECT id, 'd1', 0 FROM networks;
       INSERT INTO network_devices SELECT id, 'd2', 0 FROM networks;",
    )
  fixtures.add_key(conn, "k1", "d1", "active", 1)
  fixtures.add_key(conn, "k2", "d2", "active", 2)
  fixtures.add_key(conn, "k3", "d2", "retiring", 3)
  #(conn, csk)
}

pub fn fleet_publication_preserves_members_nsec_and_signatures_test() {
  let #(conn, csk) = fleet()
  let assert Ok(1) = publish.publish(conn, csk, 1000, "test")
  let assert Ok(input) = model.read(conn)
  assert list.length(input.txt_names) == 128
  let assert Ok(expected_members) =
    sqlite.query(
      conn,
      "SELECT d.label, k.nk_z32 FROM devices d
       JOIN device_keys k ON k.device_id = d.id ORDER BY d.label, k.added_at",
      [],
    )
  list.each(input.txt_names, fn(txt) {
    assert list.map(txt.members, fn(m) {
        [sqlite.Text(m.label), sqlite.Text(m.nk_z32)]
      })
      == expected_members
  })
  let owners = list.map(input.txt_names, fn(txt) { txt.owner })
  assert owners == list.sort(owners, name.compare)

  let assert Ok(rrsets) = build.build(input)
  let chain =
    rrsets
    |> list.filter(fn(r) { r.rtype == wire.type_nsec })
    |> build.sort_rrsets
  let chain_owners = list.map(chain, fn(r) { r.owner })
  let assert [first, ..rest] = chain_owners
  list.each(list.zip(chain, list.append(rest, [first])), fn(pair) {
    let #(rr, next) = pair
    let assert [rd] = rr.rdatas
    let assert Ok(#(decoded_next, offset)) = wire.decode_name(rd, 0, 0)
    assert decoded_next == next
    let assert Ok(bitmap) =
      bit_array.slice(rd, offset, bit_array.byte_size(rd) - offset)
    // Independent wire expectations: NS/SOA/DNSKEY at the apex, A at
    // the nameserver, TXT elsewhere; every owner also has RRSIG/NSEC.
    let expected = case rr.owner {
      ["sync", "test"] -> <<0, 7, 0x22, 0, 0, 0, 0, 3, 0x80>>
      ["ns1", "sync", "test"] -> <<0, 6, 0x40, 0, 0, 0, 0, 3>>
      _ -> <<0, 6, 0, 0, 0x80, 0, 0, 3>>
    }
    assert bitmap == expected
  })

  let assert Ok([[sqlite.Int(count)]]) =
    sqlite.query(conn, "SELECT count(*) FROM presigned_rrsets", [])
  assert count == list.length(rrsets)
  list.each(rrsets, fn(rr) {
    let assert Ok([[sqlite.Blob(data), sqlite.Blob(sig)]]) =
      sqlite.query(
        conn,
        "SELECT rrset_wire, rrsig_wire FROM presigned_rrsets
         WHERE name = ? AND rtype = ? AND soa_serial = 1
           AND signed_at = 1000 AND sig_expires_at = ?",
        [
          sqlite.Text(name.to_string(rr.owner)),
          sqlite.Int(rr.rtype),
          sqlite.Int(1000 + input.meta.sig_validity),
        ],
      )
    assert data
      == rr.rdatas
      |> list.sort(bit_array.compare)
      |> list.map(fn(rd) { rdata.rr(rr.owner, rr.rtype, rr.ttl, rd) })
      |> bit_array.concat
    let assert Ok(signature) =
      bit_array.slice(sig, bit_array.byte_size(sig) - 64, 64)
    assert sign.verify_rrset(
      csk,
      input.meta.key_tag,
      input.meta.apex,
      rr.owner,
      rr.rtype,
      rr.ttl,
      rr.rdatas,
      1000 - input.meta.sig_inception_skew,
      1000 + input.meta.sig_validity,
      signature,
    )
  })
  sqlite.close(conn)
}

pub fn failed_later_batch_rolls_back_zone_and_product_mutation_test() {
  let #(conn, csk) = fleet()
  let assert Ok(1) = publish.publish(conn, csk, 1000, "test")
  let snapshot = "SELECT * FROM presigned_rrsets ORDER BY name, rtype"
  let assert Ok(before) = sqlite.query(conn, snapshot, [])
  // network-99 sorts last among the 128 changed network TXT RRsets, so it
  // lands in the third batch (64 + 64 + 1). Fail only after earlier batches
  // have written their rows for serial 2, exercising full rollback.
  let assert Ok(_) =
    sqlite.script(
      conn,
      "CREATE TRIGGER reject_late_rrset BEFORE INSERT ON presigned_rrsets
       WHEN NEW.name = '_synchronicity.network-99.acme.sync.test.'
         AND (SELECT count(*) FROM presigned_rrsets WHERE soa_serial = 2) > 64
       BEGIN SELECT RAISE(ABORT, 'late batch rejected'); END;",
    )
  let attempt =
    sqlite.transaction(conn, publish.Db, fn() {
      use _ <- result.try(
        sqlite.exec(
          conn,
          "UPDATE devices SET label = 'renamed' WHERE id = 'd1'",
          [],
        )
        |> result.map_error(publish.Db),
      )
      publish.publish_in_tx(conn, csk, 2000, "test", publish.Widening)
    })
  let assert Error(publish.Db(sqlite.Sqlite(_, "late batch rejected"))) =
    attempt
  assert sqlite.query(conn, snapshot, []) == Ok(before)
  assert sqlite.query(conn, "SELECT soa_serial FROM zone_meta", [])
    == Ok([[sqlite.Int(1)]])
  assert sqlite.query(conn, "SELECT label FROM devices WHERE id = 'd1'", [])
    == Ok([[sqlite.Text("nas")]])
  sqlite.close(conn)
}

fn verify_all_presigned(conn: sqlite.Connection, csk: keys.Csk) -> Nil {
  let assert Ok(input) = model.read(conn)
  let assert Ok(rrsets) = build.build(input)
  let assert Ok([[sqlite.Int(count)]]) =
    sqlite.query(conn, "SELECT count(*) FROM presigned_rrsets", [])
  assert count == list.length(rrsets)
  list.each(rrsets, fn(rr) {
    let assert Ok([
      [
        sqlite.Blob(data),
        sqlite.Blob(sig),
        sqlite.Int(signed_at),
        sqlite.Int(sig_expires_at),
      ],
    ]) =
      sqlite.query(
        conn,
        "SELECT rrset_wire, rrsig_wire, signed_at, sig_expires_at
         FROM presigned_rrsets
         WHERE name = ? AND rtype = ?",
        [sqlite.Text(name.to_string(rr.owner)), sqlite.Int(rr.rtype)],
      )
    assert data
      == rr.rdatas
      |> list.sort(bit_array.compare)
      |> list.map(fn(rd) { rdata.rr(rr.owner, rr.rtype, rr.ttl, rd) })
      |> bit_array.concat
    let assert Ok(signature) =
      bit_array.slice(sig, bit_array.byte_size(sig) - 64, 64)
    assert sign.verify_rrset(
      csk,
      input.meta.key_tag,
      input.meta.apex,
      rr.owner,
      rr.rtype,
      rr.ttl,
      rr.rdatas,
      signed_at - input.meta.sig_inception_skew,
      sig_expires_at,
      signature,
    )
  })
}

fn assert_nsec_chain_closed(conn: sqlite.Connection) -> Nil {
  let assert Ok(rows) =
    sqlite.query(
      conn,
      "SELECT name, rrset_wire FROM presigned_rrsets
       WHERE rtype = ? ORDER BY sort_key",
      [sqlite.Int(wire.type_nsec)],
    )
  let owners =
    list.map(rows, fn(row) {
      let assert [sqlite.Text(owner), ..] = row
      let assert Ok(parsed) = name.parse(owner)
      parsed
    })
  let assert [first, ..rest] = owners
  list.each(list.zip(rows, list.append(rest, [first])), fn(pair) {
    let #(row, expected_next) = pair
    let assert [sqlite.Text(owner_str), sqlite.Blob(rrset_wire)] = row
    let assert Ok(owner) = name.parse(owner_str)
    let rdata_offset = bit_array.byte_size(name.encode(owner)) + 10
    let assert Ok(#(decoded_next, _)) =
      wire.decode_name(rrset_wire, rdata_offset, 0)
    assert decoded_next == expected_next
  })
}

pub fn incremental_publish_in_tx_reuses_unchanged_signatures_and_cleans_removed_owners_test() {
  let #(conn, csk) = fleet()
  let assert Ok(1) = publish.publish(conn, csk, 1000, "test")
  let assert Ok(initial_meta) = model.read_meta(conn)

  let assert Ok(before_rows) =
    sqlite.query(
      conn,
      "SELECT name, rtype, rrsig_wire, signed_at
       FROM presigned_rrsets ORDER BY name, rtype",
      [],
    )
  // 128 networks produce 262 presigned RRsets, spanning multiple 128-row
  // keyset pages in load_existing_rrsets.
  assert list.length(before_rows) > 128

  // 1) Add device d3 to network-42 and publish incrementally at t = 2000.
  let assert Ok(_) =
    sqlite.script(
      conn,
      "INSERT INTO devices VALUES ('d3', 'o1', 'tablet', NULL, NULL, 'u1', 0);
       INSERT INTO network_devices VALUES ('n-42', 'd3', 0);",
    )
  fixtures.add_key(conn, "k4", "d3", "active", 4)
  let assert Ok(2) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, 2000, "test", publish.Widening)
    })

  // Unchanged network TXT and NSEC rows keep exact rrsig_wire and signed_at = 1000.
  list.each(before_rows, fn(row) {
    let assert [
      sqlite.Text(owner),
      sqlite.Int(rtype),
      sqlite.Blob(prev_sig),
      sqlite.Int(prev_signed_at),
    ] = row
    assert prev_signed_at == 1000
    let is_changed =
      { owner == "sync.test." && rtype == wire.type_soa }
      || {
        owner == "_synchronicity.network-42.acme.sync.test."
        && rtype == wire.type_txt
      }
    let assert Ok([[sqlite.Blob(now_sig), sqlite.Int(now_signed_at)]]) =
      sqlite.query(
        conn,
        "SELECT rrsig_wire, signed_at FROM presigned_rrsets
         WHERE name = ? AND rtype = ?",
        [sqlite.Text(owner), sqlite.Int(rtype)],
      )
    case is_changed {
      True -> {
        assert now_signed_at == 2000
      }
      False -> {
        assert now_signed_at == 1000
        assert now_sig == prev_sig
      }
    }
  })
  verify_all_presigned(conn, csk)
  assert_nsec_chain_closed(conn)

  // 2) Add a new network-129 with sole device d3, then remove it.
  let assert Ok(_) =
    sqlite.script(
      conn,
      "INSERT INTO networks (id, org_id, name, created_at)
         VALUES ('n-129', 'o1', 'network-129', 0);
       INSERT INTO network_devices VALUES ('n-129', 'd3', 0);",
    )
  let assert Ok(3) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, 3000, "test", publish.Widening)
    })
  let assert Ok([[sqlite.Int(2)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE name = '_synchronicity.network-129.acme.sync.test.'",
      [],
    )
  verify_all_presigned(conn, csk)
  assert_nsec_chain_closed(conn)

  let assert Ok(_) =
    sqlite.exec(
      conn,
      "DELETE FROM network_devices WHERE network_id = 'n-129'",
      [],
    )
  let assert Ok(4) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, 4000, "test", publish.Narrowing)
    })
  let assert Ok([[sqlite.Int(0)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE name = '_synchronicity.network-129.acme.sync.test.'",
      [],
    )
  verify_all_presigned(conn, csk)
  assert_nsec_chain_closed(conn)

  // 3) Advance now into the refresh window for t = 1000 rows:
  //    existing.sig_expires_at (= 1000 + sig_validity) <= refresh_now + sig_refresh_before.
  let refresh_now =
    1000 + initial_meta.sig_validity - initial_meta.sig_refresh_before
  let assert Ok(5) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, refresh_now, "test", publish.Widening)
    })
  let assert Ok([[sqlite.Int(0)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets WHERE signed_at <= 1000",
      [],
    )
  verify_all_presigned(conn, csk)

  // publish_resign incrementally refreshes only rows inside the refresh window
  // (plus the apex SOA). When all rows are fresh, only the apex SOA moves.
  let resign_now = refresh_now + 100
  let assert Ok(6) = publish.publish_resign(conn, csk, resign_now, "test")
  let assert Ok([[sqlite.Int(1)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE signed_at = ? AND sig_expires_at = ?",
      [
        sqlite.Int(resign_now),
        sqlite.Int(resign_now + initial_meta.sig_validity),
      ],
    )
  // Backdate 3 specific rows into the refresh window: publish_resign must
  // re-sign only those 3 rows plus the apex SOA.
  let resign_now2 = resign_now + 200
  let aging_cutoff = resign_now2 + initial_meta.sig_refresh_before - 10
  let assert Ok(_) =
    sqlite.exec(
      conn,
      "UPDATE presigned_rrsets SET sig_expires_at = ?
       WHERE name IN (
         '_synchronicity.network-1.acme.sync.test.',
         '_synchronicity.network-2.acme.sync.test.',
         '_synchronicity.network-3.acme.sync.test.'
       ) AND rtype = ?",
      [sqlite.Int(aging_cutoff), sqlite.Int(wire.type_txt)],
    )
  let assert Ok(7) = publish.publish_resign(conn, csk, resign_now2, "test")
  let assert Ok([[sqlite.Int(4)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE signed_at = ? AND sig_expires_at = ?",
      [
        sqlite.Int(resign_now2),
        sqlite.Int(resign_now2 + initial_meta.sig_validity),
      ],
    )
  verify_all_presigned(conn, csk)
  sqlite.close(conn)
}

pub fn incremental_publish_clock_step_back_and_same_second_test() {
  let #(conn, csk) = fleet()
  // Initial publish with clock 2 hours ahead (T + 7200).
  let now = 10_000
  let assert Ok(1) = publish.publish(conn, csk, now + 7200, "test")

  // Clock steps back to `now`: every future-signed row must be re-signed.
  let assert Ok(2) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, now, "test", publish.Widening)
    })
  let assert Ok([[sqlite.Int(0)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets WHERE signed_at != ?",
      [sqlite.Int(now)],
    )
  verify_all_presigned(conn, csk)

  // A second incremental publish at the exact same second `now` reuses
  // unchanged rows (prev.signed_at == now) while still bumping SOA serial.
  let assert Ok(before_txt) =
    sqlite.query(
      conn,
      "SELECT rrsig_wire FROM presigned_rrsets
       WHERE name = '_synchronicity.network-1.acme.sync.test.' AND rtype = ?",
      [sqlite.Int(wire.type_txt)],
    )
  let assert Ok(3) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, now, "test", publish.Widening)
    })
  assert sqlite.query(
      conn,
      "SELECT rrsig_wire FROM presigned_rrsets
       WHERE name = '_synchronicity.network-1.acme.sync.test.' AND rtype = ?",
      [sqlite.Int(wire.type_txt)],
    )
    == Ok(before_txt)
  verify_all_presigned(conn, csk)
  sqlite.close(conn)
}

pub fn incremental_publish_multibatch_delete_rolls_back_atomically_test() {
  let #(conn, csk) = fleet()
  let assert Ok(1) = publish.publish(conn, csk, 1000, "test")
  let snapshot = "SELECT * FROM presigned_rrsets ORDER BY name, rtype"
  let assert Ok(before) = sqlite.query(conn, snapshot, [])
  let before_count = list.length(before)
  assert before_count > 128

  // Removing 70 networks deletes 140 RRsets (TXT + NSEC) across 3 batches
  // (64 + 64 + 12). Abort inside the second delete batch and verify full
  // atomic rollback of presigned_rrsets, soa_serial, and network_devices.
  let assert Ok(_) =
    sqlite.script(
      conn,
      "CREATE TRIGGER reject_second_delete_batch BEFORE DELETE ON presigned_rrsets
       WHEN (SELECT count(*) FROM presigned_rrsets) <= "
        <> int.to_string(before_count - 64)
        <> "
       BEGIN SELECT RAISE(ABORT, 'second delete batch rejected'); END;",
    )
  let attempt =
    sqlite.transaction(conn, publish.Db, fn() {
      use _ <- result.try(
        sqlite.exec(
          conn,
          "DELETE FROM network_devices
           WHERE CAST(substr(network_id, 3) AS INTEGER) <= 70",
          [],
        )
        |> result.map_error(publish.Db),
      )
      publish.publish_in_tx(conn, csk, 2000, "test", publish.Narrowing)
    })
  let assert Error(publish.Db(sqlite.Sqlite(_, "second delete batch rejected"))) =
    attempt
  assert sqlite.query(conn, snapshot, []) == Ok(before)
  assert sqlite.query(conn, "SELECT soa_serial FROM zone_meta", [])
    == Ok([[sqlite.Int(1)]])
  let assert Ok([[sqlite.Int(256)]]) =
    sqlite.query(conn, "SELECT count(*) FROM network_devices", [])
  sqlite.close(conn)
}

fn assert_matches_oracle(
  inc: sqlite.Connection,
  oracle: sqlite.Connection,
  csk: keys.Csk,
) -> Nil {
  let sql =
    "SELECT name, rtype, ttl, rrset_wire, sort_key
     FROM presigned_rrsets ORDER BY name, rtype"
  let assert Ok(inc_rows) = sqlite.query(inc, sql, [])
  let assert Ok(oracle_rows) = sqlite.query(oracle, sql, [])
  assert inc_rows == oracle_rows
  assert_nsec_chain_closed(inc)
  verify_all_presigned(inc, csk)
}

fn apply_both(
  inc: sqlite.Connection,
  oracle: sqlite.Connection,
  sql: String,
  params: List(sqlite.Value),
) -> Nil {
  let assert Ok(_) = sqlite.exec(inc, sql, params)
  let assert Ok(_) = sqlite.exec(oracle, sql, params)
  Nil
}

fn add_key_both(
  inc: sqlite.Connection,
  oracle: sqlite.Connection,
  key_id: String,
  device_id: String,
  state: String,
  at: Int,
) -> Nil {
  let key = fixtures.nk()
  let assert Ok(bytes) = thirtytwo.z_base_32_decode(key)
  let params = [
    sqlite.Text(key_id),
    sqlite.Text(device_id),
    sqlite.Text(key),
    sqlite.Blob(bytes),
    sqlite.Text(state),
    sqlite.Int(at),
  ]
  apply_both(
    inc,
    oracle,
    "INSERT INTO device_keys VALUES (?, ?, ?, ?, ?, ?, NULL)",
    params,
  )
}

fn int_range(from: Int, to: Int) -> List(Int) {
  int_range_acc(from, to, [])
}

fn int_range_acc(from: Int, to: Int, acc: List(Int)) -> List(Int) {
  case to < from {
    True -> acc
    False -> int_range_acc(from, to - 1, [to, ..acc])
  }
}

fn step_publish(
  inc: sqlite.Connection,
  oracle: sqlite.Connection,
  csk: keys.Csk,
  now: Int,
  change: publish.Change,
  targets: List(#(String, String)),
) -> Nil {
  let assert Ok(inc_serial) =
    sqlite.transaction(inc, publish.Db, fn() {
      publish.publish_scoped_in_tx(
        inc,
        csk,
        now,
        "oracle-test",
        change,
        publish.Networks(targets),
      )
    })
  let assert Ok(oracle_serial) =
    publish.publish(oracle, csk, now, "oracle-test")
  assert inc_serial == oracle_serial
  assert_matches_oracle(inc, oracle, csk)
}

/// Differential oracle test across 110 deterministic mixed steps:
/// multi-org/multi-network creation, first device joins, multi-device nets,
/// relay/addr updates, key rotations & revocations, deleting last device,
/// deleting consecutive adjacent networks, deleting the lexicographically
/// largest network, partial expiry resign, and clock step-back.
pub fn point_incremental_publish_matches_full_oracle_over_110_steps_test() {
  let inc = fixtures.fresh_conn()
  let oracle = fixtures.fresh_conn()
  // Share the exact same CSK and NS host between both databases.
  let csk = fixtures.zone_boot(inc)
  let assert Ok(_) = publish.ensure_meta(oracle, "sync.test", csk)
  let assert Ok(_) = publish.set_ns_hosts(oracle, [#("ns1", "127.0.0.1", "")])

  apply_both(
    inc,
    oracle,
    "INSERT INTO users VALUES ('u1', 'u@example.test', NULL, 0)",
    [],
  )
  apply_both(
    inc,
    oracle,
    "INSERT INTO orgs VALUES ('o-alpha', 'alpha', 'Alpha', 0)",
    [],
  )
  apply_both(
    inc,
    oracle,
    "INSERT INTO orgs VALUES ('o-zeta', 'zeta', 'Zeta', 0)",
    [],
  )

  let assert Ok(1) = publish.publish_boot(inc, csk, 10_000, "boot")
  let assert Ok(1) = publish.publish(oracle, csk, 10_000, "boot")
  assert_matches_oracle(inc, oracle, csk)

  // Deterministic 110-step mixed operation sequence (steps 1..110).
  let _ =
    list.fold(int_range(1, 110), 10_000, fn(now, step) {
      let t = now + 10
      let net_idx = { step * 7 } % 15
      let net_name = "net-" <> int.to_string(net_idx)
      let net_id = "n-" <> int.to_string(net_idx)
      let slug = case net_idx >= 12 {
        True -> "zeta"
        False -> "alpha"
      }
      let org_id = case net_idx >= 12 {
        True -> "o-zeta"
        False -> "o-alpha"
      }
      let dev_id = "d-" <> int.to_string(step)
      let key_id = "k-" <> int.to_string(step)

      case step {
        // Steps 1..20: create networks (some empty, some populated), first joins, multi-device nets
        s if s <= 20 -> {
          apply_both(
            inc,
            oracle,
            "INSERT OR IGNORE INTO networks (id, org_id, name, created_at) VALUES (?, ?, ?, 0)",
            [sqlite.Text(net_id), sqlite.Text(org_id), sqlite.Text(net_name)],
          )
          apply_both(
            inc,
            oracle,
            "INSERT INTO devices VALUES (?, ?, ?, NULL, NULL, 'u1', 0)",
            [
              sqlite.Text(dev_id),
              sqlite.Text(org_id),
              sqlite.Text("dev-" <> int.to_string(s)),
            ],
          )
          add_key_both(inc, oracle, key_id, dev_id, "active", s)
          apply_both(
            inc,
            oracle,
            "INSERT INTO network_devices VALUES (?, ?, 0)",
            [sqlite.Text(net_id), sqlite.Text(dev_id)],
          )
          step_publish(inc, oracle, csk, t, publish.Widening, [
            #(slug, net_name),
          ])
          t
        }
        // Steps 21..40: update relay/addr hints, rotate keys, and add second devices
        s if s <= 40 -> {
          let target_dev = "d-" <> int.to_string(s - 20)
          case s % 3 {
            0 -> {
              // Update relay & addr hint on existing device
              apply_both(
                inc,
                oracle,
                "UPDATE devices SET relay = ?, addr = ? WHERE id = ?",
                [
                  sqlite.Text(
                    "https://relay-" <> int.to_string(s) <> ".example/",
                  ),
                  sqlite.Text("198.51.100." <> int.to_string(s) <> ":9000"),
                  sqlite.Text(target_dev),
                ],
              )
              let assert Ok(rows) =
                sqlite.query(
                  inc,
                  "SELECT o.slug, n.name FROM network_devices nd
                   JOIN networks n ON n.id = nd.network_id
                   JOIN orgs o ON o.id = n.org_id WHERE nd.device_id = ?",
                  [sqlite.Text(target_dev)],
                )
              let targets =
                list.map(rows, fn(r) {
                  let assert [sqlite.Text(sl), sqlite.Text(nm)] = r
                  #(sl, nm)
                })
              step_publish(inc, oracle, csk, t, publish.Widening, targets)
            }
            1 -> {
              // Rotate key on target_dev (retire old active -> add new active)
              apply_both(
                inc,
                oracle,
                "UPDATE device_keys SET state = 'retiring' WHERE device_id = ? AND state = 'active'",
                [sqlite.Text(target_dev)],
              )
              add_key_both(
                inc,
                oracle,
                "rot-" <> int.to_string(s),
                target_dev,
                "active",
                100 + s,
              )
              let assert Ok(rows) =
                sqlite.query(
                  inc,
                  "SELECT o.slug, n.name FROM network_devices nd
                   JOIN networks n ON n.id = nd.network_id
                   JOIN orgs o ON o.id = n.org_id WHERE nd.device_id = ?",
                  [sqlite.Text(target_dev)],
                )
              let targets =
                list.map(rows, fn(r) {
                  let assert [sqlite.Text(sl), sqlite.Text(nm)] = r
                  #(sl, nm)
                })
              step_publish(inc, oracle, csk, t, publish.Widening, targets)
            }
            _ -> {
              // Revoke retiring keys on target_dev if any, else no-op publish
              apply_both(
                inc,
                oracle,
                "UPDATE device_keys SET state = 'revoked', retired_at = ? WHERE device_id = ? AND state = 'retiring'",
                [sqlite.Int(t), sqlite.Text(target_dev)],
              )
              let assert Ok(rows) =
                sqlite.query(
                  inc,
                  "SELECT o.slug, n.name FROM network_devices nd
                   JOIN networks n ON n.id = nd.network_id
                   JOIN orgs o ON o.id = n.org_id WHERE nd.device_id = ?",
                  [sqlite.Text(target_dev)],
                )
              let targets =
                list.map(rows, fn(r) {
                  let assert [sqlite.Text(sl), sqlite.Text(nm)] = r
                  #(sl, nm)
                })
              step_publish(inc, oracle, csk, t, publish.Narrowing, targets)
            }
          }
          t
        }
        // Step 41: delete lexicographically largest network (zeta/net-14 or net-13)
        41 -> {
          apply_both(
            inc,
            oracle,
            "DELETE FROM network_devices WHERE network_id IN ('n-14', 'n-13')",
            [],
          )
          step_publish(inc, oracle, csk, t, publish.Narrowing, [
            #("zeta", "net-14"),
            #("zeta", "net-13"),
          ])
          t
        }
        // Step 42: delete consecutive adjacent networks in alpha in one batch
        42 -> {
          apply_both(
            inc,
            oracle,
            "DELETE FROM network_devices WHERE network_id IN ('n-3', 'n-4', 'n-5')",
            [],
          )
          step_publish(inc, oracle, csk, t, publish.Narrowing, [
            #("alpha", "net-3"),
            #("alpha", "net-4"),
            #("alpha", "net-5"),
          ])
          t
        }
        // Step 43: partial expiry resign (backdate 2 rows in inc, run publish_resign)
        43 -> {
          let assert Ok(meta) = model.read_meta(inc)
          let aging = t + meta.sig_refresh_before - 5
          let assert Ok(_) =
            sqlite.exec(
              inc,
              "UPDATE presigned_rrsets SET sig_expires_at = ?
               WHERE rtype = ? AND name IN (
                 SELECT name FROM presigned_rrsets WHERE rtype = ? LIMIT 2
               )",
              [
                sqlite.Int(aging),
                sqlite.Int(wire.type_txt),
                sqlite.Int(wire.type_txt),
              ],
            )
          let assert Ok(s1) = publish.publish_resign(inc, csk, t, "resign")
          let assert Ok(s2) = publish.publish(oracle, csk, t, "resign")
          assert s1 == s2
          assert_matches_oracle(inc, oracle, csk)
          t
        }
        // Step 44: clock step-back (now moves backwards by 3600s) -> must fall back cleanly
        44 -> {
          let back = now - 3600
          step_publish(inc, oracle, csk, back, publish.Widening, [
            #("alpha", "net-1"),
          ])
          back
        }
        // Steps 45..110: mixed pseudo-random adds, deletes (including removing last device), re-adds
        s -> {
          let slot = { s * 11 + 3 } % 15
          let s_net_id = "n-" <> int.to_string(slot)
          let s_net_name = "net-" <> int.to_string(slot)
          let s_slug = case slot >= 12 {
            True -> "zeta"
            False -> "alpha"
          }
          let s_org_id = case slot >= 12 {
            True -> "o-zeta"
            False -> "o-alpha"
          }
          case s % 4 {
            0 -> {
              // Remove all devices from slot (owner leaves NSEC ring)
              apply_both(
                inc,
                oracle,
                "DELETE FROM network_devices WHERE network_id = ?",
                [sqlite.Text(s_net_id)],
              )
              step_publish(inc, oracle, csk, t, publish.Narrowing, [
                #(s_slug, s_net_name),
              ])
            }
            1 -> {
              // Re-populate slot with a fresh device
              apply_both(
                inc,
                oracle,
                "INSERT OR IGNORE INTO networks (id, org_id, name, created_at) VALUES (?, ?, ?, 0)",
                [
                  sqlite.Text(s_net_id),
                  sqlite.Text(s_org_id),
                  sqlite.Text(s_net_name),
                ],
              )
              apply_both(
                inc,
                oracle,
                "INSERT INTO devices VALUES (?, ?, ?, NULL, NULL, 'u1', 0)",
                [
                  sqlite.Text(dev_id),
                  sqlite.Text(s_org_id),
                  sqlite.Text("node-" <> int.to_string(s)),
                ],
              )
              add_key_both(inc, oracle, key_id, dev_id, "active", 200 + s)
              apply_both(
                inc,
                oracle,
                "INSERT INTO network_devices VALUES (?, ?, 0)",
                [sqlite.Text(s_net_id), sqlite.Text(dev_id)],
              )
              step_publish(inc, oracle, csk, t, publish.Widening, [
                #(s_slug, s_net_name),
              ])
            }
            2 -> {
              // Delete a single device from slot (may or may not be the last)
              apply_both(
                inc,
                oracle,
                "DELETE FROM network_devices
                 WHERE rowid = (SELECT rowid FROM network_devices WHERE network_id = ? LIMIT 1)",
                [sqlite.Text(s_net_id)],
              )
              step_publish(inc, oracle, csk, t, publish.Narrowing, [
                #(s_slug, s_net_name),
              ])
            }
            _ -> {
              // Empty target list (e.g. create_network without devices)
              step_publish(inc, oracle, csk, t, publish.Widening, [])
            }
          }
          t
        }
      }
    })

  sqlite.close(inc)
  sqlite.close(oracle)
}

pub fn record_too_large_refuses_widening_allows_legacy_boot_resign_narrow_and_guards_tcp_test() {
  let path = fixtures.tmp_db()
  let assert Ok(conn) = db.open_primary(path)
  let assert Ok(_) = migrate.migrate(conn)
  let csk = fixtures.zone_boot(conn)
  let assert Ok(1) = publish.publish_boot(conn, csk, 1000, "boot")
  let assert Ok(_) =
    sqlite.script(
      conn,
      "INSERT INTO users VALUES ('u1', 'u@example.test', NULL, 0);
       INSERT INTO orgs VALUES ('o1', 'acme', 'Acme', 0);
       INSERT INTO networks (id, org_id, name, created_at) VALUES ('n1', 'o1', 'huge', 0);",
    )
  // 225 devices each carrying a 200-byte relay hint + ~100-byte record fields
  // exceed both the 65,000-byte widening ceiling and the 65,535-byte TCP DNS
  // 16-bit frame limit.
  let long_relay = "https://relay.example/" <> string_repeat("a", 200)
  list.each(int_range(1, 225), fn(i) {
    let did = "d-" <> int.to_string(i)
    let assert Ok(_) =
      sqlite.exec(
        conn,
        "INSERT INTO devices VALUES (?, 'o1', ?, ?, NULL, 'u1', 0)",
        [
          sqlite.Text(did),
          sqlite.Text("dev-" <> int.to_string(i)),
          sqlite.Text(long_relay),
        ],
      )
    fixtures.add_key(conn, "k-" <> int.to_string(i), did, "active", i)
    let assert Ok(_) =
      sqlite.exec(conn, "INSERT INTO network_devices VALUES ('n1', ?, 0)", [
        sqlite.Text(did),
      ])
    Nil
  })

  // 1. Widening (scoped or full) refuses with RecordTooLarge and rolls back.
  let scoped =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_scoped_in_tx(
        conn,
        csk,
        2000,
        "test",
        publish.Widening,
        publish.Networks([#("acme", "huge")]),
      )
    })
  let assert Error(publish.Build(build.RecordTooLarge(_, bytes))) = scoped
  assert bytes > build.max_signed_rrset_wire_bytes

  let full_widen =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_in_tx(conn, csk, 2000, "test", publish.Widening)
    })
  let assert Error(publish.Build(build.RecordTooLarge(_, bytes2))) = full_widen
  assert bytes2 == bytes
  assert sqlite.query(conn, "SELECT soa_serial FROM zone_meta", [])
    == Ok([[sqlite.Int(1)]])

  // 2. Legacy oversized DBs must still boot, full-publish, and resign cleanly
  //    inside the actual refresh window so upgrading to v18 never bricks a
  //    deployment.
  let assert Ok(2) = publish.publish_boot(conn, csk, 2000, "boot")
  let assert Ok(3) = publish.publish(conn, csk, 2100, "rekor")
  let assert Ok(meta) = model.read_meta(conn)
  let resign_now = 2100 + meta.sig_validity - meta.sig_refresh_before + 10
  let assert Ok(4) = publish.publish_resign(conn, csk, resign_now, "resign")
  let assert Ok([[sqlite.Int(signed_at), sqlite.Int(expires_at)]]) =
    sqlite.query(
      conn,
      "SELECT signed_at, sig_expires_at FROM presigned_rrsets
       WHERE name = '_synchronicity.huge.acme.sync.test.' AND rtype = ?",
      [sqlite.Int(wire.type_txt)],
    )
  assert signed_at == resign_now
  assert expires_at == resign_now + meta.sig_validity

  // 3. Over TCP (Stream), a stored >65,535-byte RRset must never overflow the
  //    16-bit length prefix; `serve.handle_packet` falls back to SERVFAIL
  //    preserving the decoded Question.
  let assert Ok(read_pool) = db.start_read_pool(path, 1)
  let assert Ok(apex) = name.parse("sync.test.")
  let assert Ok(huge_owner) = name.parse("_synchronicity.huge.acme.sync.test.")
  let tcp_query = <<
    42:int-size(16),
    0:int-size(16),
    1:int-size(16),
    0:int-size(48),
    name.encode(huge_owner):bits,
    wire.type_txt:int-size(16),
    wire.class_in:int-size(16),
  >>
  let assert Ok(tcp_resp) =
    serve.handle_packet(serve.Serving(read_pool, apex), tcp_query, serve.Stream)
  assert bit_array.byte_size(tcp_resp) <= 65_535
  let assert Ok(decoded_resp) = wire.decode_message(tcp_resp)
  assert decoded_resp.id == 42
  assert decoded_resp.flags % 16 == query.rcode_servfail
  assert decoded_resp.questions == [#(huge_owner, wire.type_txt, wire.class_in)]

  // 4. Narrowing (deleting devices) succeeds even while the network is still
  //    above 65,000 bytes, allowing operators to shrink back below the cap.
  let assert Ok(5) =
    sqlite.transaction(conn, publish.Db, fn() {
      let assert Ok(_) =
        sqlite.exec(
          conn,
          "DELETE FROM network_devices
           WHERE CAST(substr(device_id, 3) AS INTEGER) > 220",
          [],
        )
      publish.publish_scoped_in_tx(
        conn,
        csk,
        resign_now + 100,
        "test",
        publish.Narrowing,
        publish.Networks([#("acme", "huge")]),
      )
    })
  // Shrink further below 65,000 bytes: Widening works again.
  let assert Ok(6) =
    sqlite.transaction(conn, publish.Db, fn() {
      let assert Ok(_) =
        sqlite.exec(
          conn,
          "DELETE FROM network_devices
           WHERE CAST(substr(device_id, 3) AS INTEGER) > 10",
          [],
        )
      publish.publish_scoped_in_tx(
        conn,
        csk,
        resign_now + 200,
        "test",
        publish.Narrowing,
        publish.Networks([#("acme", "huge")]),
      )
    })
  let assert Ok(7) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_scoped_in_tx(
        conn,
        csk,
        resign_now + 300,
        "test",
        publish.Widening,
        publish.Networks([#("acme", "huge")]),
      )
    })
  verify_all_presigned(conn, csk)
  sqlite.close(conn)
}

/// Multiple legacy multi-MiB RRsets expiring together exceed csqlite's 64 MiB
/// response cap under LIMIT 128; `resign_expiring_batches` must catch
/// SQLITE_TOOBIG (18) and downshift to LIMIT 1 to re-sign every row cleanly.
pub fn resign_expiring_batches_downshifts_on_sqlite_toobig_test() {
  let conn = fixtures.fresh_conn()
  let csk = fixtures.zone_boot(conn)
  let assert Ok(1) = publish.publish_boot(conn, csk, 1000, "boot")
  let assert Ok(meta) = model.read_meta(conn)

  // Build one valid ~8.3 MiB TXT RRset wire blob (130 x ~64 KiB TXT RRs).
  let big_txt = string_repeat("x", 63_000)
  let big_rdata = rdata.txt(big_txt)
  let expiring_at = 2000 + meta.sig_refresh_before - 10
  // Insert 9 distinct ~8.3 MiB expiring rows (~75 MiB total > 64 MiB MAX_RESP).
  list.each(int_range(1, 9), fn(i) {
    let assert Ok(owner) =
      name.parse(
        "_synchronicity.big-" <> int.to_string(i) <> ".acme.sync.test.",
      )
    let one_rr = rdata.rr(owner, wire.type_txt, build.ttl_data, big_rdata)
    let rrset_wire = list.repeat(one_rr, 130) |> bit_array.concat
    let assert Ok(_) =
      sqlite.exec(
        conn,
        "INSERT INTO presigned_rrsets
           (name, rtype, ttl, rrset_wire, rrsig_wire, sig_expires_at,
            soa_serial, signed_at, sort_key)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
        [
          sqlite.Text(name.to_string(owner)),
          sqlite.Int(wire.type_txt),
          sqlite.Int(build.ttl_data),
          sqlite.Blob(rrset_wire),
          sqlite.Blob(<<>>),
          sqlite.Int(expiring_at),
          sqlite.Int(1),
          sqlite.Int(1000),
          sqlite.Blob(name.sort_key(owner)),
        ],
      )
    Nil
  })

  // Sanity check: reading all 9 rows in one query indeed hits SQLITE_TOOBIG (18).
  let assert Error(sqlite.Sqlite(18, _)) =
    sqlite.query(
      conn,
      "SELECT name, rtype, ttl, rrset_wire FROM presigned_rrsets
       WHERE sig_expires_at <= ? ORDER BY sig_expires_at ASC LIMIT 128",
      [sqlite.Int(2000 + meta.sig_refresh_before)],
    )

  // publish_resign downshifts to LIMIT 1 and re-signs all 9 rows + apex SOA.
  let assert Ok(2) = publish.publish_resign(conn, csk, 2000, "resign")
  let assert Ok([[sqlite.Int(10)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE signed_at = 2000 AND sig_expires_at = ?",
      [sqlite.Int(2000 + meta.sig_validity)],
    )
  sqlite.close(conn)
}

/// Simulates a crash after `rekor-publish` commits `rekor_records` but before
/// calling `publish.publish`: the next incremental `publish_scoped_in_tx`
/// detects the Rekor drift, self-heals via full rebuild in the same tx, and
/// also normalizes mixed-case `(slug, network)` targets.
pub fn rekor_publish_cross_tx_crash_self_heals_and_normalizes_case_test() {
  let conn = fixtures.fresh_conn()
  let oracle = fixtures.fresh_conn()
  let csk = fixtures.zone_boot(conn)
  let assert Ok(_) = publish.ensure_meta(oracle, "sync.test", csk)
  let assert Ok(_) = publish.set_ns_hosts(oracle, [#("ns1", "127.0.0.1", "")])

  apply_both(
    conn,
    oracle,
    "INSERT INTO users VALUES ('u1', 'u@example.test', NULL, 0)",
    [],
  )
  apply_both(
    conn,
    oracle,
    "INSERT INTO orgs VALUES ('o1', 'acme', 'Acme', 0)",
    [],
  )
  apply_both(
    conn,
    oracle,
    "INSERT INTO networks (id, org_id, name, created_at) VALUES ('n1', 'o1', 'net1', 0)",
    [],
  )
  let assert Ok(1) = publish.publish_boot(conn, csk, 1000, "boot")
  let assert Ok(1) = publish.publish_boot(oracle, csk, 1000, "boot")

  // Insert a servable Rekor proof directly without calling publish.publish.
  let dnskey_rd = keys.dnskey_rdata(csk)
  let key_sha = crypto.hash(crypto.Sha256, dnskey_rd)
  let key_tag = keys.key_tag(dnskey_rd)
  let record =
    rekor_store.Record(
      keyset_sha256: key_sha,
      apex: "sync.test",
      action: "create",
      statement: <<"{\"type\":\"statement\"}":utf8>>,
      canonicalized_body: <<"{\"body\":\"ok\"}":utf8>>,
      log_id: <<1:size(256)>>,
      log_index: 7,
      checkpoint: <<"cp\n1\nhash\n\n— log sig\n":utf8>>,
      inclusion_path: <<2:size(256)>>,
      chainless: False,
      integrated_at: 1100,
      verified_at: 1100,
      keys: [#(key_sha, key_tag)],
    )
  let assert Ok(Nil) = rekor_store.put(conn, record)
  let assert Ok(Nil) = rekor_store.put(oracle, record)

  // Add a device and call scoped incremental publish with uppercase target.
  apply_both(
    conn,
    oracle,
    "INSERT INTO devices VALUES ('d1', 'o1', 'node-1', NULL, NULL, 'u1', 0)",
    [],
  )
  add_key_both(conn, oracle, "k1", "d1", "active", 1200)
  apply_both(
    conn,
    oracle,
    "INSERT INTO network_devices VALUES ('n1', 'd1', 0)",
    [],
  )

  let assert Ok(2) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_scoped_in_tx(
        conn,
        csk,
        1200,
        "test",
        publish.Widening,
        publish.Networks([#("ACME", "NET1")]),
      )
    })
  let assert Ok(2) = publish.publish(oracle, csk, 1200, "test")

  // `_synchronicity-rekor.sync.test.` must have been self-healed into presigned_rrsets.
  let assert Ok([[sqlite.Int(1)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE name = '_synchronicity-rekor.sync.test.' AND rtype = ?",
      [sqlite.Int(wire.type_txt)],
    )
  assert_matches_oracle(conn, oracle, csk)

  // Audit log records `"mode":"full"` for the self-healed publish.
  let assert Ok([[sqlite.Text(detail_full)]]) =
    sqlite.query(
      conn,
      "SELECT detail FROM audit_log WHERE action = 'zone.publish'
       ORDER BY id DESC LIMIT 1",
      [],
    )
  assert string.contains(detail_full, "\"mode\":\"full\"")

  // Next mutation with uppercase target stays on the incremental fast path.
  apply_both(
    conn,
    oracle,
    "INSERT INTO devices VALUES ('d2', 'o1', 'node-2', NULL, NULL, 'u1', 0)",
    [],
  )
  add_key_both(conn, oracle, "k2", "d2", "active", 1300)
  apply_both(
    conn,
    oracle,
    "INSERT INTO network_devices VALUES ('n1', 'd2', 0)",
    [],
  )
  let assert Ok(3) =
    sqlite.transaction(conn, publish.Db, fn() {
      publish.publish_scoped_in_tx(
        conn,
        csk,
        1300,
        "test",
        publish.Widening,
        publish.Networks([#("ACME", "NET1")]),
      )
    })
  let assert Ok(3) = publish.publish(oracle, csk, 1300, "test")
  assert_matches_oracle(conn, oracle, csk)

  let assert Ok([[sqlite.Text(detail_inc)]]) =
    sqlite.query(
      conn,
      "SELECT detail FROM audit_log WHERE action = 'zone.publish'
       ORDER BY id DESC LIMIT 1",
      [],
    )
  assert string.contains(detail_inc, "\"mode\":\"incremental\"")
  sqlite.close(conn)
  sqlite.close(oracle)
}

fn string_repeat(s: String, n: Int) -> String {
  case n <= 0 {
    True -> ""
    False -> s <> string_repeat(s, n - 1)
  }
}
