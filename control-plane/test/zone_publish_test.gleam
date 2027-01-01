import dns/name
import dns/rdata
import dns/wire
import dnssec/keys
import dnssec/sign
import fixtures
import gleam/bit_array
import gleam/int
import gleam/list
import gleam/result
import store/sqlite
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

  // And publish_resign unconditionally refreshes every row.
  let resign_now = refresh_now + 100
  let assert Ok(6) = publish.publish_resign(conn, csk, resign_now, "test")
  let assert Ok([[sqlite.Int(0)]]) =
    sqlite.query(
      conn,
      "SELECT count(*) FROM presigned_rrsets
       WHERE signed_at != ? OR sig_expires_at != ?",
      [
        sqlite.Int(resign_now),
        sqlite.Int(resign_now + initial_meta.sig_validity),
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
