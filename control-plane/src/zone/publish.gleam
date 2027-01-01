//// The one write path for zone contents: bump the serial, validate and
//// build the full zone, and update `presigned_rrsets` inside the caller's
//// transaction. Steady-state mutations (`publish_in_tx`) incrementally reuse
//// unchanged, fresh, matching-key signatures and apply batched upserts and
//// targeted deletes; boot, periodic resign, `adopt_serve`, and key rollover
//// perform a full re-sign and table replacement.

import dns/name.{type Name}
import dns/rdata
import dns/wire
import dnssec/keys.{type Csk}
import dnssec/sign
import gleam/bit_array
import gleam/crypto
import gleam/dict.{type Dict}
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/result
import gleam/string
import rekor/gate
import store/sqlite.{type Connection, Blob, Int as VInt, Text}
import zone/build.{type Rrset}
import zone/model
import zone/render_external

pub type PublishError {
  Db(sqlite.Error)
  Model(model.ModelError)
  Build(build.BuildError)
  /// The key file's public half does not match zone_meta — wrong key file.
  KeyMismatch
  /// The active zone key has no verified transparency-log record and this
  /// emission would widen what the zone claims (docs/REKOR-ZONE-KEY.md §5.3).
  /// Refusing to publish is the same stance as the §3.2 build-time checks:
  /// never emit a zone clients are going to reject.
  NoRekorRecord(key_tag: Int)
  /// `zone-key stage` was handed the key already in service.
  IncomingIsActive
  /// `zone-key promote` was run with no rollover in flight.
  NoIncomingKey
}

/// What an emission does to what the zone claims — the whole of the publish
/// gate's question.
///
/// Chosen by the call site, because only the call site knows: a handler that
/// inserts a device or a key, or promotes a zone key, is `Widening`; one that
/// deletes rows or moves a key to `revoked` is `Narrowing`. Anything unsure of
/// itself is `Widening`.
pub type Change {
  /// The zone will claim something it has not claimed before. Gated: an
  /// unlogged key must not put new content on the wire.
  Widening
  /// The zone will claim strictly less than it did — a revoked key, a deleted
  /// device, an unassigned network member.
  ///
  /// Never gated, for the reason `publish_resign` is not: refusing a removal
  /// cannot withhold an unlogged key from anybody, because that key is already
  /// serving. It leaves the key live in the database *and* leaves the hourly
  /// re-sign renewing the RRSIGs over it, so the one thing a gap must never do
  /// — keep a revoked key resolvable — is exactly what refusing would do.
  Narrowing
}

/// What portion of the zone a mutation may have changed.
///
/// Product handlers pass `Networks(targets)` with the exact `(org_slug,
/// network_name)` pairs touched by their transaction so publishing stays
/// O(|targets| log R) instead of scanning all networks. Callers that change
/// zone-wide inputs (boot, NS hosts, key rollover) use `FullZone`.
pub type Scope {
  FullZone
  Networks(List(#(String, String)))
}

/// A signed RRset ready to store and serve.
pub type Signed {
  Signed(
    owner: Name,
    rtype: Int,
    ttl: Int,
    rrset_wire: BitArray,
    rrsig_wire: BitArray,
  )
}

/// Signs every RRset. Pure; shared with tests, which point the actual
/// validators at its output.
pub fn sign_rrsets(
  rrsets: List(Rrset),
  csk: Csk,
  key_tag: Int,
  apex: Name,
  inception: Int,
  expiration: Int,
) -> List(Signed) {
  list.map(rrsets, fn(rrset) {
    let sorted = list.sort(rrset.rdatas, bit_array.compare)
    let rrset_wire =
      sorted
      |> list.map(fn(rd) { rdata.rr(rrset.owner, rrset.rtype, rrset.ttl, rd) })
      |> bit_array.concat
    let rrsig_wire =
      sign.sign_rrset(
        csk,
        key_tag,
        apex,
        rrset.owner,
        rrset.rtype,
        rrset.ttl,
        sorted,
        inception,
        expiration,
      )
    Signed(rrset.owner, rrset.rtype, rrset.ttl, rrset_wire, rrsig_wire)
  })
}

/// Publishes the zone: serial+1, rebuild, re-sign, replace. Runs in its
/// own transaction; call `publish_in_tx` instead when a product mutation
/// already holds one. Returns the new serial.
/// Does not enforce the widening RRset wire-size budget so `rekor-publish`
/// and operational full republishes never fail on legacy oversized networks.
pub fn publish(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() {
    emit(conn, csk, now, actor, True, False, False)
  })
}

/// Full ungated zone emission used at primary boot (NS hosts, endpoints, or
/// empty `presigned_rrsets` require a complete rebuild).
pub fn publish_boot(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() {
    emit(conn, csk, now, actor, False, False, False)
  })
}

/// Re-signs records entering the refresh window, in O(d log R) via
/// `presigned_by_expiry`. Falls back to a full rebuild if the zone is not yet
/// populated, the signing key changed, or the wall clock stepped backwards.
///
/// Ungated, and the reason is that a re-sign says nothing new. It emits the
/// same records clients have already been accepting, with fresh RRSIG windows;
/// refusing it does not withhold an unlogged key from anybody, because that
/// key is already serving. What refusing it does is let the zone's signatures
/// expire — `sig_validity` defaults to 14 days — at which point every
/// client fails closed on *DNSSEC*, not on transparency, and the whole zone
/// goes bogus. A transparency gap should not become a DNS outage.
///
/// `Widening` emissions are the gated ones. So the gate keeps doing its job —
/// no new content is emitted under an unlogged key — while the hourly job
/// keeps the zone resolvable long enough for an operator to run
/// `rekor-publish`.
pub fn publish_resign(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() { emit_resign_in_tx(conn, csk, now, actor) })
}

/// The publish body, for callers that already opened the transaction.
/// `change` decides whether the gate applies — see `Change`.
pub fn publish_in_tx(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
  change: Change,
) -> Result(Int, PublishError) {
  publish_scoped_in_tx(conn, csk, now, actor, change, FullZone)
}

/// Scoped in-transaction publish: when `scope` is `Networks(targets)`, only
/// those membership owners, their NSEC neighbors, and the apex SOA are
/// touched in O(|targets| log R).
pub fn publish_scoped_in_tx(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
  change: Change,
  scope: Scope,
) -> Result(Int, PublishError) {
  let gated = case change {
    Widening -> True
    Narrowing -> False
  }
  case scope {
    FullZone -> emit(conn, csk, now, actor, gated, True, gated)
    Networks(targets) -> emit_networks(conn, csk, now, actor, gated, targets)
  }
}

type ExistingRrset {
  ExistingRrset(
    ttl: Int,
    rrset_wire: BitArray,
    rrsig_wire: BitArray,
    sig_expires_at: Int,
    signed_at: Int,
  )
}

/// The publish body proper. `gated` says whether the transparency gate
/// applies to this emission; `incremental` reuses unchanged, fresh,
/// matching-key signatures in `presigned_rrsets` instead of re-signing and
/// rewriting the entire zone table; `enforce_size_budget` applies the 65,000-byte
/// TCP response ceiling (enabled only on widening mutations).
fn emit(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
  gated: Bool,
  incremental: Bool,
  enforce_size_budget: Bool,
) -> Result(Int, PublishError) {
  use _ <- result.try(exec(
    conn,
    "UPDATE zone_meta SET soa_serial = soa_serial + 1 WHERE id = 1",
  ))
  use input <- result.try(model.read(conn) |> result.map_error(Model))
  let meta = input.meta
  use Nil <- result.try(case meta.dnskey_public == csk.public {
    True -> Ok(Nil)
    False -> Error(KeyMismatch)
  })
  use Nil <- result.try(case gated {
    False -> Ok(Nil)
    True ->
      gate.check(
        conn,
        meta.key_tag,
        crypto.hash(crypto.Sha256, keys.dnskey_rdata(csk)),
      )
      |> result.map_error(fn(e) {
        case e {
          gate.NoRecord(key_tag) -> NoRekorRecord(key_tag)
          gate.Db(error) -> Db(error)
        }
      })
  })
  use rrsets <- result.try(
    build.build_with_budget(input, enforce_size_budget)
    |> result.map_error(Build),
  )
  let sorted_rrsets = build.sort_rrsets(rrsets)
  let inception = now - meta.sig_inception_skew
  let expiration = now + meta.sig_validity

  use Nil <- result.try(case incremental {
    False ->
      emit_full(conn, sorted_rrsets, csk, meta, inception, expiration, now)
    True ->
      case load_existing_rrsets(conn) {
        // Fallback within the same transaction if a single huge row still
        // exceeds csqlite's 64 MiB frame cap: full re-sign without bumping
        // soa_serial a second time.
        Error(Db(sqlite.Sqlite(18, _))) ->
          emit_full(conn, sorted_rrsets, csk, meta, inception, expiration, now)
        Error(e) -> Error(e)
        Ok(existing) -> {
          let refresh_horizon = now + meta.sig_refresh_before
          let #(to_write_rev, stale) =
            list.fold(sorted_rrsets, #([], existing), fn(acc, rrset) {
              let #(to_write_rev, remaining) = acc
              let key = #(name.to_string(rrset.owner), rrset.rtype)
              let remaining = dict.delete(remaining, key)
              let sorted = list.sort(rrset.rdatas, bit_array.compare)
              let rrset_wire =
                sorted
                |> list.map(fn(rd) {
                  rdata.rr(rrset.owner, rrset.rtype, rrset.ttl, rd)
                })
                |> bit_array.concat
              let reusable = case dict.get(existing, key) {
                Ok(prev) ->
                  prev.ttl == rrset.ttl
                  && prev.rrset_wire == rrset_wire
                  && prev.signed_at <= now
                  && prev.sig_expires_at > refresh_horizon
                  && rrsig_key_tag_matches(
                    prev.rrsig_wire,
                    rrset.owner,
                    meta.key_tag,
                  )
                Error(Nil) -> False
              }
              case reusable {
                True -> #(to_write_rev, remaining)
                False -> {
                  let rrsig_wire =
                    sign.sign_rrset(
                      csk,
                      meta.key_tag,
                      meta.apex,
                      rrset.owner,
                      rrset.rtype,
                      rrset.ttl,
                      sorted,
                      inception,
                      expiration,
                    )
                  let signed =
                    Signed(
                      rrset.owner,
                      rrset.rtype,
                      rrset.ttl,
                      rrset_wire,
                      rrsig_wire,
                    )
                  #([signed, ..to_write_rev], remaining)
                }
              }
            })
          let to_write = list.reverse(to_write_rev)
          use Nil <- result.try(write_signed_batches(
            conn,
            "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
            to_write,
            expiration,
            meta.soa_serial,
            now,
          ))
          delete_stale_rrsets(conn, dict.keys(stale))
        }
      }
  })

  use Nil <- result.try(write_audit(
    conn,
    now,
    actor,
    meta.soa_serial,
    list.length(sorted_rrsets),
    "full",
  ))
  Ok(meta.soa_serial)
}

fn emit_full(
  conn: Connection,
  sorted_rrsets: List(Rrset),
  csk: Csk,
  meta: model.ZoneMeta,
  inception: Int,
  expiration: Int,
  now: Int,
) -> Result(Nil, PublishError) {
  let signed =
    sign_rrsets(
      sorted_rrsets,
      csk,
      meta.key_tag,
      meta.apex,
      inception,
      expiration,
    )
  use _ <- result.try(exec(conn, "DELETE FROM presigned_rrsets"))
  write_signed_batches(
    conn,
    "INSERT INTO presigned_rrsets VALUES ",
    signed,
    expiration,
    meta.soa_serial,
    now,
  )
}

/// Full rebuild fallback inside an already-bumped transaction (never bumps
/// `soa_serial` a second time).
fn emit_full_after_bump(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  use input <- result.try(model.read(conn) |> result.map_error(Model))
  let meta = input.meta
  use rrsets <- result.try(build.build(input) |> result.map_error(Build))
  let sorted_rrsets = build.sort_rrsets(rrsets)
  let inception = now - meta.sig_inception_skew
  let expiration = now + meta.sig_validity
  use Nil <- result.try(emit_full(
    conn,
    sorted_rrsets,
    csk,
    meta,
    inception,
    expiration,
    now,
  ))
  use Nil <- result.try(write_audit(
    conn,
    now,
    actor,
    meta.soa_serial,
    list.length(sorted_rrsets),
    "full",
  ))
  Ok(meta.soa_serial)
}

fn check_key_and_gate(
  conn: Connection,
  csk: Csk,
  meta: model.ZoneMeta,
  gated: Bool,
) -> Result(Nil, PublishError) {
  use Nil <- result.try(case meta.dnskey_public == csk.public {
    True -> Ok(Nil)
    False -> Error(KeyMismatch)
  })
  case gated {
    False -> Ok(Nil)
    True ->
      gate.check(
        conn,
        meta.key_tag,
        crypto.hash(crypto.Sha256, keys.dnskey_rdata(csk)),
      )
      |> result.map_error(fn(e) {
        case e {
          gate.NoRecord(key_tag) -> NoRekorRecord(key_tag)
          gate.Db(error) -> Db(error)
        }
      })
  }
}

/// Checks in O(log R) whether the existing presigned table is populated,
/// signed by the current key, has no future-dated rows (clock step-back),
/// and matches the current transparency & Rekor proof records (self-healing
/// a crash between `rekor-publish` writing `rekor_records` and publishing).
fn can_update_incrementally(
  conn: Connection,
  meta: model.ZoneMeta,
  now: Int,
) -> Result(Bool, PublishError) {
  let apex_str = name.to_string(meta.apex)
  use existing_soa <- result.try(load_existing_one(
    conn,
    apex_str,
    wire.type_soa,
  ))
  case existing_soa {
    None -> Ok(False)
    Some(soa) -> {
      let key_ok =
        rrsig_key_tag_matches(soa.rrsig_wire, meta.apex, meta.key_tag)
      let window_ok = meta.sig_validity > meta.sig_refresh_before
      case key_ok && window_ok && soa.signed_at <= now {
        False -> Ok(False)
        True -> {
          use rows <- result.try(
            sqlite.query(
              conn,
              "SELECT max(sig_expires_at) FROM presigned_rrsets",
              [],
            )
            |> result.map_error(Db),
          )
          case rows {
            [[VInt(max_exp)]] if max_exp <= now + meta.sig_validity ->
              transparency_and_rekor_in_sync(conn, meta)
            _ -> Ok(False)
          }
        }
      }
    }
  }
}

/// Verifies `_synchronicity-transparency.<apex>` and all
/// `_synchronicity-rekor*` TXT rows in `presigned_rrsets` match `rekor_records`
/// in O(log R) via PK lookups/range scans. Any mismatch forces a full rebuild
/// in the same transaction so an interrupted `rekor-publish` self-heals.
fn transparency_and_rekor_in_sync(
  conn: Connection,
  meta: model.ZoneMeta,
) -> Result(Bool, PublishError) {
  let transparency = build.transparency_rrset(meta.apex)
  let transparency_owner = name.to_string(transparency.owner)
  use existing_trans <- result.try(load_existing_one(
    conn,
    transparency_owner,
    wire.type_txt,
  ))
  let trans_ok = case existing_trans {
    Some(prev) ->
      prev.ttl == transparency.ttl
      && prev.rrset_wire == rrset_wire_of(transparency)
    None -> False
  }
  case trans_ok {
    False -> Ok(False)
    True -> {
      use proofs <- result.try(
        model.read_rekor_proofs_for_meta(conn, meta) |> result.map_error(Model),
      )
      let expected =
        build.build_rekor_rrsets(proofs, meta.apex)
        |> list.map(fn(r) {
          #(name.to_string(r.owner), r.ttl, rrset_wire_of(r))
        })
        |> list.sort(fn(a, b) { string.compare(a.0, b.0) })
      let apex_str = name.to_string(meta.apex)
      let low = build.rekor_label <> "-"
      let high = build.rekor_label <> "." <> apex_str
      use rows <- result.try(
        sqlite.query(
          conn,
          "SELECT name, ttl, rrset_wire FROM presigned_rrsets
           WHERE name >= ? AND name <= ? AND rtype = ?
           ORDER BY name ASC",
          [Text(low), Text(high), VInt(wire.type_txt)],
        )
        |> result.map_error(Db),
      )
      use actual <- result.try(
        list.try_map(rows, fn(row) {
          case row {
            [Text(owner), VInt(ttl), Blob(rrset_wire)] ->
              Ok(#(owner, ttl, rrset_wire))
            _ -> Error(Db(sqlite.Protocol))
          }
        }),
      )
      Ok(actual == expected)
    }
  }
}

fn rrset_wire_of(rrset: Rrset) -> BitArray {
  rrset.rdatas
  |> list.sort(bit_array.compare)
  |> list.map(fn(rd) { rdata.rr(rrset.owner, rrset.rtype, rrset.ttl, rd) })
  |> bit_array.concat
}

/// O(|targets| log R) point incremental publish for membership mutations.
fn emit_networks(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
  gated: Bool,
  targets: List(#(String, String)),
) -> Result(Int, PublishError) {
  use _ <- result.try(exec(
    conn,
    "UPDATE zone_meta SET soa_serial = soa_serial + 1 WHERE id = 1",
  ))
  use meta <- result.try(model.read_meta(conn) |> result.map_error(Model))
  use Nil <- result.try(check_key_and_gate(conn, csk, meta, gated))

  // Normalize target org slugs / network names to lowercase so DNS owner
  // names and SQLite BINARY comparisons cannot disagree, and validate the
  // widened targets' wire budget even when falling back to a full rebuild.
  let unique_targets =
    targets
    |> list.map(fn(pair) {
      #(string.lowercase(pair.0), string.lowercase(pair.1))
    })
    |> list.unique
  // 1. Validate & build each target network's desired TXT RRset.
  use built_targets <- result.try(
    list.try_map(unique_targets, fn(pair) {
      let #(slug, network) = pair
      use owner <- result.try(
        model.network_owner(meta.apex, slug, network)
        |> result.map_error(Model),
      )
      use members <- result.try(
        model.read_network_members(conn, slug, network)
        |> result.map_error(Model),
      )
      use maybe_rrset <- result.try(
        build.build_network_txt(meta.apex, owner, members, gated)
        |> result.map_error(Build),
      )
      Ok(#(owner, maybe_rrset))
    }),
  )

  use can_inc <- result.try(can_update_incrementally(conn, meta, now))
  case can_inc {
    False -> emit_full_after_bump(conn, csk, now, actor)
    True -> {
      use first_ns <- result.try(
        model.read_first_ns(conn, meta.apex)
        |> result.map_error(Model)
        |> result.try(fn(opt) {
          case opt {
            Some(ns) -> Ok(ns)
            None -> Error(Build(build.NoNameservers))
          }
        }),
      )

      // 2. Before mutating presigned_rrsets, find each target's predecessor
      //    in the current NSEC ring using presigned_by_sort_key (O(log R)).
      use old_preds <- result.try(
        list.try_map(built_targets, fn(entry) {
          let #(owner, _) = entry
          find_prev_owner(conn, name.sort_key(owner))
        }),
      )

      let inception = now - meta.sig_inception_skew
      let expiration = now + meta.sig_validity
      let refresh_horizon = now + meta.sig_refresh_before

      // 3. Apply point TXT upserts / deletes for target owners.
      use #(txt_writes_rev, txt_deletes_rev) <- result.try(
        list.try_fold(built_targets, #([], []), fn(acc, entry) {
          let #(writes, deletes) = acc
          let #(owner, maybe_rrset) = entry
          let owner_str = name.to_string(owner)
          case maybe_rrset {
            None -> Ok(#(writes, [#(owner_str, wire.type_txt), ..deletes]))
            Some(rrset) -> {
              use existing <- result.try(load_existing_one(
                conn,
                owner_str,
                wire.type_txt,
              ))
              case
                sign_if_needed(
                  rrset,
                  existing,
                  csk,
                  meta,
                  inception,
                  expiration,
                  refresh_horizon,
                  now,
                )
              {
                None -> Ok(#(writes, deletes))
                Some(signed) -> Ok(#([signed, ..writes], deletes))
              }
            }
          }
        }),
      )
      let txt_writes = list.reverse(txt_writes_rev)
      use Nil <- result.try(write_signed_batches(
        conn,
        "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
        txt_writes,
        expiration,
        meta.soa_serial,
        now,
      ))
      use Nil <- result.try(delete_stale_rrsets(conn, txt_deletes_rev))

      // 4. Reconcile NSEC records for C = unique(T ∪ P).
      let candidates =
        list.append(
          list.map(built_targets, fn(e) { e.0 }),
          list.filter_map(old_preds, option.to_result(_, Nil)),
        )
        |> list.unique
      use #(nsec_writes_rev, nsec_deletes_rev) <- result.try(
        list.try_fold(candidates, #([], []), fn(acc, owner) {
          let #(writes, deletes) = acc
          let owner_str = name.to_string(owner)
          use rtypes <- result.try(owner_non_nsec_types(conn, owner_str))
          case rtypes {
            [] -> Ok(#(writes, [#(owner_str, wire.type_nsec), ..deletes]))
            _ -> {
              use next_owner <- result.try(find_next_owner(
                conn,
                name.sort_key(owner),
                meta.apex,
              ))
              let types = [wire.type_rrsig, wire.type_nsec, ..rtypes]
              let nsec_rr =
                build.Rrset(owner, wire.type_nsec, build.ttl_data, [
                  rdata.nsec(next_owner, types),
                ])
              use existing <- result.try(load_existing_one(
                conn,
                owner_str,
                wire.type_nsec,
              ))
              case
                sign_if_needed(
                  nsec_rr,
                  existing,
                  csk,
                  meta,
                  inception,
                  expiration,
                  refresh_horizon,
                  now,
                )
              {
                None -> Ok(#(writes, deletes))
                Some(signed) -> Ok(#([signed, ..writes], deletes))
              }
            }
          }
        }),
      )
      let nsec_writes = list.reverse(nsec_writes_rev)
      use Nil <- result.try(write_signed_batches(
        conn,
        "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
        nsec_writes,
        expiration,
        meta.soa_serial,
        now,
      ))
      use Nil <- result.try(delete_stale_rrsets(conn, nsec_deletes_rev))

      // 5. Update and sign the 1 apex SOA record.
      let soa_signed =
        sign_one_rrset(
          build_soa(meta.apex, first_ns, meta.soa_serial),
          csk,
          meta,
          inception,
          expiration,
        )
      use Nil <- result.try(write_signed_batches(
        conn,
        "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
        [soa_signed],
        expiration,
        meta.soa_serial,
        now,
      ))

      // 6. O(1) check whether any unrelated rows aged into the refresh window;
      //    only touch them if so (O(d log R)).
      use refreshed <- result.try(resign_expiring_if_any(
        conn,
        csk,
        meta,
        inception,
        expiration,
        refresh_horizon,
        now,
      ))
      case refreshed {
        Error(Nil) -> emit_full_after_bump(conn, csk, now, actor)
        Ok(refreshed_count) -> {
          let updated =
            list.length(txt_writes)
            + list.length(nsec_writes)
            + 1
            + refreshed_count
          use Nil <- result.try(write_audit(
            conn,
            now,
            actor,
            meta.soa_serial,
            updated,
            "incremental",
          ))
          Ok(meta.soa_serial)
        }
      }
    }
  }
}

/// O(d log R) incremental resign: refreshes only rows inside the refresh
/// window plus the apex SOA, falling back to a full rebuild if empty, key
/// mismatched, or clock stepped backwards.
fn emit_resign_in_tx(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  use _ <- result.try(exec(
    conn,
    "UPDATE zone_meta SET soa_serial = soa_serial + 1 WHERE id = 1",
  ))
  use meta <- result.try(model.read_meta(conn) |> result.map_error(Model))
  use Nil <- result.try(check_key_and_gate(conn, csk, meta, False))
  use can_inc <- result.try(can_update_incrementally(conn, meta, now))
  case can_inc {
    False -> emit_full_after_bump(conn, csk, now, actor)
    True -> {
      use first_ns <- result.try(
        model.read_first_ns(conn, meta.apex)
        |> result.map_error(Model)
        |> result.try(fn(opt) {
          case opt {
            Some(ns) -> Ok(ns)
            None -> Error(Build(build.NoNameservers))
          }
        }),
      )
      let inception = now - meta.sig_inception_skew
      let expiration = now + meta.sig_validity
      let refresh_horizon = now + meta.sig_refresh_before

      // Update apex SOA first so its sig_expires_at moves past refresh_horizon.
      let soa_signed =
        sign_one_rrset(
          build_soa(meta.apex, first_ns, meta.soa_serial),
          csk,
          meta,
          inception,
          expiration,
        )
      use Nil <- result.try(write_signed_batches(
        conn,
        "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
        [soa_signed],
        expiration,
        meta.soa_serial,
        now,
      ))
      use refreshed <- result.try(resign_expiring_if_any(
        conn,
        csk,
        meta,
        inception,
        expiration,
        refresh_horizon,
        now,
      ))
      case refreshed {
        Error(Nil) -> emit_full_after_bump(conn, csk, now, actor)
        Ok(refreshed_count) -> {
          use Nil <- result.try(write_audit(
            conn,
            now,
            actor,
            meta.soa_serial,
            refreshed_count + 1,
            "incremental",
          ))
          Ok(meta.soa_serial)
        }
      }
    }
  }
}

fn build_soa(apex: Name, first_ns: Name, serial: Int) -> Rrset {
  build.Rrset(apex, wire.type_soa, build.ttl_data, [
    rdata.soa(
      first_ns,
      ["hostmaster", ..apex],
      serial,
      86_400,
      7200,
      1_209_600,
      build.ttl_data,
    ),
  ])
}

fn sign_one_rrset(
  rrset: Rrset,
  csk: Csk,
  meta: model.ZoneMeta,
  inception: Int,
  expiration: Int,
) -> Signed {
  let sorted = list.sort(rrset.rdatas, bit_array.compare)
  let rrset_wire =
    sorted
    |> list.map(fn(rd) { rdata.rr(rrset.owner, rrset.rtype, rrset.ttl, rd) })
    |> bit_array.concat
  let rrsig_wire =
    sign.sign_rrset(
      csk,
      meta.key_tag,
      meta.apex,
      rrset.owner,
      rrset.rtype,
      rrset.ttl,
      sorted,
      inception,
      expiration,
    )
  Signed(rrset.owner, rrset.rtype, rrset.ttl, rrset_wire, rrsig_wire)
}

fn sign_if_needed(
  rrset: Rrset,
  existing: Option(ExistingRrset),
  csk: Csk,
  meta: model.ZoneMeta,
  inception: Int,
  expiration: Int,
  refresh_horizon: Int,
  now: Int,
) -> Option(Signed) {
  let sorted = list.sort(rrset.rdatas, bit_array.compare)
  let rrset_wire =
    sorted
    |> list.map(fn(rd) { rdata.rr(rrset.owner, rrset.rtype, rrset.ttl, rd) })
    |> bit_array.concat
  let reusable = case existing {
    Some(prev) ->
      prev.ttl == rrset.ttl
      && prev.rrset_wire == rrset_wire
      && prev.signed_at <= now
      && prev.sig_expires_at > refresh_horizon
      && rrsig_key_tag_matches(prev.rrsig_wire, rrset.owner, meta.key_tag)
    None -> False
  }
  case reusable {
    True -> None
    False -> {
      let rrsig_wire =
        sign.sign_rrset(
          csk,
          meta.key_tag,
          meta.apex,
          rrset.owner,
          rrset.rtype,
          rrset.ttl,
          sorted,
          inception,
          expiration,
        )
      Some(Signed(rrset.owner, rrset.rtype, rrset.ttl, rrset_wire, rrsig_wire))
    }
  }
}

fn load_existing_one(
  conn: Connection,
  owner_str: String,
  rtype: Int,
) -> Result(Option(ExistingRrset), PublishError) {
  use rows <- result.try(
    sqlite.query(
      conn,
      "SELECT ttl, rrset_wire, rrsig_wire, sig_expires_at, signed_at
       FROM presigned_rrsets WHERE name = ? AND rtype = ?",
      [Text(owner_str), VInt(rtype)],
    )
    |> result.map_error(Db),
  )
  case rows {
    [] -> Ok(None)
    [
      [
        VInt(ttl),
        Blob(rrset_wire),
        Blob(rrsig_wire),
        VInt(sig_expires_at),
        VInt(signed_at),
      ],
    ] ->
      Ok(
        Some(ExistingRrset(
          ttl,
          rrset_wire,
          rrsig_wire,
          sig_expires_at,
          signed_at,
        )),
      )
    _ -> Error(Db(sqlite.Protocol))
  }
}

fn find_prev_owner(
  conn: Connection,
  sort_key: BitArray,
) -> Result(Option(Name), PublishError) {
  use rows <- result.try(
    sqlite.query(
      conn,
      "SELECT name FROM presigned_rrsets
       WHERE sort_key < ? AND rtype != ?
       ORDER BY sort_key DESC LIMIT 1",
      [Blob(sort_key), VInt(wire.type_nsec)],
    )
    |> result.map_error(Db),
  )
  case rows {
    [[Text(owner_str)]] ->
      case name.parse(owner_str) {
        Ok(owner) -> Ok(Some(owner))
        Error(Nil) -> Error(Model(model.BadStoredName(owner_str)))
      }
    [] -> {
      // Wrap around to the ring tail (should only happen if sort_key <= apex).
      use tail_rows <- result.try(
        sqlite.query(
          conn,
          "SELECT name FROM presigned_rrsets
           WHERE rtype != ?
           ORDER BY sort_key DESC LIMIT 1",
          [VInt(wire.type_nsec)],
        )
        |> result.map_error(Db),
      )
      case tail_rows {
        [[Text(owner_str)]] ->
          case name.parse(owner_str) {
            Ok(owner) -> Ok(Some(owner))
            Error(Nil) -> Error(Model(model.BadStoredName(owner_str)))
          }
        [] -> Ok(None)
        _ -> Error(Db(sqlite.Protocol))
      }
    }
    _ -> Error(Db(sqlite.Protocol))
  }
}

fn find_next_owner(
  conn: Connection,
  sort_key: BitArray,
  apex: Name,
) -> Result(Name, PublishError) {
  use rows <- result.try(
    sqlite.query(
      conn,
      "SELECT name FROM presigned_rrsets
       WHERE sort_key > ? AND rtype != ?
       ORDER BY sort_key ASC LIMIT 1",
      [Blob(sort_key), VInt(wire.type_nsec)],
    )
    |> result.map_error(Db),
  )
  case rows {
    [[Text(owner_str)]] ->
      case name.parse(owner_str) {
        Ok(owner) -> Ok(owner)
        Error(Nil) -> Error(Model(model.BadStoredName(owner_str)))
      }
    [] -> Ok(apex)
    _ -> Error(Db(sqlite.Protocol))
  }
}

fn owner_non_nsec_types(
  conn: Connection,
  owner_str: String,
) -> Result(List(Int), PublishError) {
  use rows <- result.try(
    sqlite.query(
      conn,
      "SELECT rtype FROM presigned_rrsets
       WHERE name = ? AND rtype != ?
       ORDER BY rtype ASC",
      [Text(owner_str), VInt(wire.type_nsec)],
    )
    |> result.map_error(Db),
  )
  list.try_map(rows, fn(row) {
    case row {
      [VInt(rtype)] -> Ok(rtype)
      _ -> Error(Db(sqlite.Protocol))
    }
  })
}

/// Checks in O(1) via `presigned_by_expiry` whether any row is inside the
/// refresh window; if so, re-signs expiring rows in bounded 128-row batches
/// (automatically downshifting to 1-row batches on SQLITE_TOOBIG when multiple
/// legacy oversized RRsets expire together).
/// Returns `Ok(Error(Nil))` if a stored wire blob cannot be decoded (caller
/// falls back to `emit_full_after_bump`).
fn resign_expiring_if_any(
  conn: Connection,
  csk: Csk,
  meta: model.ZoneMeta,
  inception: Int,
  expiration: Int,
  refresh_horizon: Int,
  now: Int,
) -> Result(Result(Int, Nil), PublishError) {
  use rows <- result.try(
    sqlite.query(conn, "SELECT min(sig_expires_at) FROM presigned_rrsets", [])
    |> result.map_error(Db),
  )
  case rows {
    [[VInt(min_exp)]] if min_exp <= refresh_horizon ->
      resign_expiring_batches(
        conn,
        csk,
        meta,
        inception,
        expiration,
        refresh_horizon,
        now,
        existing_page_size,
        0,
      )
    _ -> Ok(Ok(0))
  }
}

fn resign_expiring_batches(
  conn: Connection,
  csk: Csk,
  meta: model.ZoneMeta,
  inception: Int,
  expiration: Int,
  refresh_horizon: Int,
  now: Int,
  batch_limit: Int,
  total: Int,
) -> Result(Result(Int, Nil), PublishError) {
  let fetched =
    sqlite.query(
      conn,
      "SELECT name, rtype, ttl, rrset_wire
       FROM presigned_rrsets
       WHERE sig_expires_at <= ?
       ORDER BY sig_expires_at ASC
       LIMIT ?",
      [VInt(refresh_horizon), VInt(batch_limit)],
    )
  case fetched {
    // Multiple legacy multi-MiB RRsets expiring together can exceed csqlite's
    // 64 MiB response frame under LIMIT 128; downshift to LIMIT 1 (each row is
    // bounded by SQLITE_LIMIT_LENGTH = 16 MiB) with zero steady-state overhead.
    Error(sqlite.Sqlite(code, _)) if batch_limit > 1 && code % 256 == 18 ->
      resign_expiring_batches(
        conn,
        csk,
        meta,
        inception,
        expiration,
        refresh_horizon,
        now,
        1,
        total,
      )
    Error(e) -> Error(Db(e))
    Ok([]) -> Ok(Ok(total))
    Ok(rows) -> {
      let parsed =
        list.try_map(rows, fn(row) {
          case row {
            [Text(owner_str), VInt(rtype), VInt(ttl), Blob(rrset_wire)] -> {
              use owner <- result.try(name.parse(owner_str))
              use rdatas <- result.try(wire.extract_rdatas(rrset_wire))
              let rrsig_wire =
                sign.sign_rrset(
                  csk,
                  meta.key_tag,
                  meta.apex,
                  owner,
                  rtype,
                  ttl,
                  rdatas,
                  inception,
                  expiration,
                )
              Ok(Signed(owner, rtype, ttl, rrset_wire, rrsig_wire))
            }
            _ -> Error(Nil)
          }
        })
      case parsed {
        Error(Nil) -> Ok(Error(Nil))
        Ok(signed) -> {
          use Nil <- result.try(write_signed_batches(
            conn,
            "INSERT OR REPLACE INTO presigned_rrsets VALUES ",
            signed,
            expiration,
            meta.soa_serial,
            now,
          ))
          resign_expiring_batches(
            conn,
            csk,
            meta,
            inception,
            expiration,
            refresh_horizon,
            now,
            batch_limit,
            total + list.length(signed),
          )
        }
      }
    }
  }
}

fn write_audit(
  conn: Connection,
  now: Int,
  actor: String,
  soa_serial: Int,
  rrset_count: Int,
  mode: String,
) -> Result(Nil, PublishError) {
  sqlite.exec(
    conn,
    "INSERT INTO audit_log (at, actor, org_id, action, detail)
     VALUES (?, ?, NULL, 'zone.publish', ?)",
    [
      VInt(now),
      Text(actor),
      Text(
        "{\"serial\":"
        <> int.to_string(soa_serial)
        <> ",\"rrsets\":"
        <> int.to_string(rrset_count)
        <> ",\"mode\":\""
        <> mode
        <> "\"}",
      ),
    ],
  )
  |> result.map_error(Db)
  |> result.replace(Nil)
}

const existing_page_size = 128

fn load_existing_rrsets(
  conn: Connection,
) -> Result(Dict(#(String, Int), ExistingRrset), PublishError) {
  load_existing_after(conn, dict.new(), Error(Nil))
}

fn load_existing_after(
  conn: Connection,
  acc: Dict(#(String, Int), ExistingRrset),
  cursor: Result(#(String, Int), Nil),
) -> Result(Dict(#(String, Int), ExistingRrset), PublishError) {
  use rows <- result.try(
    case cursor {
      Error(Nil) ->
        sqlite.query(
          conn,
          "SELECT name, rtype, ttl, rrset_wire, rrsig_wire, sig_expires_at,
                  signed_at
           FROM presigned_rrsets
           ORDER BY name ASC, rtype ASC
           LIMIT ?",
          [VInt(existing_page_size)],
        )
      Ok(#(last_name, last_rtype)) ->
        sqlite.query(
          conn,
          "SELECT name, rtype, ttl, rrset_wire, rrsig_wire, sig_expires_at,
                  signed_at
           FROM presigned_rrsets
           WHERE (name, rtype) > (?, ?)
           ORDER BY name ASC, rtype ASC
           LIMIT ?",
          [Text(last_name), VInt(last_rtype), VInt(existing_page_size)],
        )
    }
    |> result.map_error(Db),
  )
  let #(next_acc, count, last_key) =
    list.fold(rows, #(acc, 0, Error(Nil)), fn(state, row) {
      let #(d, n, last) = state
      case row {
        [
          Text(owner),
          VInt(rtype),
          VInt(ttl),
          Blob(rrset_wire),
          Blob(rrsig_wire),
          VInt(sig_expires_at),
          VInt(signed_at),
        ] -> #(
          dict.insert(
            d,
            #(owner, rtype),
            ExistingRrset(
              ttl,
              rrset_wire,
              rrsig_wire,
              sig_expires_at,
              signed_at,
            ),
          ),
          n + 1,
          Ok(#(owner, rtype)),
        )
        _ -> #(d, n + 1, last)
      }
    })
  case count >= existing_page_size, last_key {
    True, Ok(next_cursor) ->
      load_existing_after(conn, next_acc, Ok(next_cursor))
    _, _ -> Ok(next_acc)
  }
}

/// Checks the signer key tag inside an uncompressed RRSIG wire RR.
/// Wire layout: owner_wire + 10-byte RR header + 16-byte RRSIG prefix
/// (type_covered:2, alg:1, labels:1, orig_ttl:4, exp:4, inc:4) + key_tag:2.
fn rrsig_key_tag_matches(
  rrsig_wire: BitArray,
  owner: Name,
  key_tag: Int,
) -> Bool {
  let offset = bit_array.byte_size(name.encode(owner)) + 26
  bit_array.slice(rrsig_wire, offset, 2) == Ok(<<key_tag:int-size(16)>>)
}

fn write_signed_batches(
  conn: Connection,
  insert_prefix: String,
  signed: List(Signed),
  expiration: Int,
  soa_serial: Int,
  now: Int,
) -> Result(Nil, PublishError) {
  list.try_fold(insert_batches(signed), Nil, fn(_, batch) {
    let placeholders =
      batch
      |> list.map(fn(_) { "(?, ?, ?, ?, ?, ?, ?, ?, ?)" })
      |> string.join(", ")
    let values =
      list.flat_map(batch, fn(s) {
        [
          Text(name.to_string(s.owner)),
          VInt(s.rtype),
          VInt(s.ttl),
          Blob(s.rrset_wire),
          Blob(s.rrsig_wire),
          VInt(expiration),
          VInt(soa_serial),
          VInt(now),
          Blob(name.sort_key(s.owner)),
        ]
      })
    sqlite.exec(conn, insert_prefix <> placeholders, values)
    |> result.map_error(Db)
    |> result.replace(Nil)
  })
}

fn delete_stale_rrsets(
  conn: Connection,
  keys: List(#(String, Int)),
) -> Result(Nil, PublishError) {
  list.try_fold(list.sized_chunk(keys, 64), Nil, fn(_, batch) {
    let clauses =
      batch
      |> list.map(fn(_) { "(name = ? AND rtype = ?)" })
      |> string.join(" OR ")
    let params = list.flat_map(batch, fn(pair) { [Text(pair.0), VInt(pair.1)] })
    sqlite.exec(conn, "DELETE FROM presigned_rrsets WHERE " <> clauses, params)
    |> result.map_error(Db)
    |> result.replace(Nil)
  })
}

/// One SQLite port round trip per batch instead of per RRset. Stay below
/// even SQLite's legacy 999-parameter limit and the port's 64 MiB frame cap.
/// A large RRset is sent alone, just as it was before batching. The 1 KiB
/// allowance covers both owner encodings, scalar values and SQL per row.
fn insert_batches(signed: List(Signed)) -> List(List(Signed)) {
  let #(batches, batch, _, _) =
    list.fold(signed, #([], [], 0, 0), fn(acc, s) {
      let #(batches, batch, count, bytes) = acc
      let size =
        bit_array.byte_size(s.rrset_wire)
        + bit_array.byte_size(s.rrsig_wire)
        + 1024
      case count > 0 && { count >= 64 || bytes + size > 4 * 1024 * 1024 } {
        True -> #([list.reverse(batch), ..batches], [s], 1, size)
        False -> #(batches, [s, ..batch], count + 1, bytes + size)
      }
    })
  case batch {
    [] -> list.reverse(batches)
    _ -> list.reverse([list.reverse(batch), ..batches])
  }
}

/// The external-mode publish: serial+1 and validation, in its own
/// transaction. Returns the new serial.
pub fn publish_external(
  conn: Connection,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() { publish_external_in_tx(conn, now, actor) })
}

/// The external-mode publish body (docs/EXTERNAL-DNS-PROVIDER.md): bump the
/// serial — still the generation counter the reconciler tracks — and
/// re-validate the product invariants through the renderer, refusing the
/// whole mutation on a violation exactly as the serving builder would.
/// Nothing is signed and nothing is presigned; commit marks "the database
/// changed", and the reconciler's next pass makes the wire follow.
pub fn publish_external_in_tx(
  conn: Connection,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  use _ <- result.try(exec(
    conn,
    "UPDATE zone_meta SET soa_serial = soa_serial + 1 WHERE id = 1",
  ))
  use input <- result.try(model.read(conn) |> result.map_error(Model))
  use records <- result.try(
    render_external.render(input) |> result.map_error(Build),
  )
  use _ <- result.try(
    sqlite.exec(
      conn,
      "INSERT INTO audit_log (at, actor, org_id, action, detail)
       VALUES (?, ?, NULL, 'zone.publish', ?)",
      [
        VInt(now),
        Text(actor),
        Text(
          "{\"serial\":"
          <> int.to_string(input.meta.soa_serial)
          <> ",\"records\":"
          <> int.to_string(list.length(records))
          <> ",\"mode\":\"external\"}",
        ),
      ],
    )
    |> result.map_error(Db),
  )
  Ok(input.meta.soa_serial)
}

/// Bootstraps zone_meta for external mode: there is no zone key — the
/// provider signs — so the key columns hold an empty key and tag 0, and on
/// later boots only the domain is verified. A database that carries a real
/// key was a serve-mode zone; refusing is what stops a mode flip from
/// quietly abandoning a served zone.
pub fn ensure_meta_external(
  conn: Connection,
  base_domain: String,
) -> Result(Nil, String) {
  case model.read_meta(conn) {
    Ok(meta) -> {
      let same_domain = name.to_string(meta.apex) == base_domain <> "."
      case same_domain, meta.dnskey_public == <<>> {
        True, True -> Ok(Nil)
        False, _ ->
          Error(
            "zone_meta base domain "
            <> name.to_string(meta.apex)
            <> " does not match configured "
            <> base_domain,
          )
        _, False ->
          Error(
            "this database belongs to a serve-mode zone (it has a zone key); "
            <> "refusing to run CP_DNS_MODE=external against it",
          )
      }
    }
    Error(model.NoZoneMeta) ->
      sqlite.exec(
        conn,
        "INSERT INTO zone_meta
           (id, base_domain, soa_serial, dnskey_public, key_tag,
            sig_inception_skew, sig_validity, sig_refresh_before)
         VALUES (1, ?, 0, ?, 0, 3600, 1209600, 604800)",
        [Text(base_domain), Blob(<<>>)],
      )
      |> result.replace(Nil)
      |> result.map_error(fn(_) { "could not initialize zone_meta" })
    Error(_) -> Error("could not read zone_meta")
  }
}

/// Bootstraps zone_meta on first start; on later starts verifies the
/// stored zone identity against the configuration. A mismatch is refused —
/// pointing a primary at the wrong database or key must not "fix" itself.
pub fn ensure_meta(
  conn: Connection,
  base_domain: String,
  csk: Csk,
) -> Result(Nil, String) {
  let dnskey_rd = keys.dnskey_rdata(csk)
  let tag = keys.key_tag(dnskey_rd)
  case model.read_meta(conn) {
    Ok(meta) -> {
      let same_domain = name.to_string(meta.apex) == base_domain <> "."
      case same_domain, meta.dnskey_public == csk.public {
        True, True -> Ok(Nil)
        False, _ ->
          Error(
            "zone_meta base domain "
            <> name.to_string(meta.apex)
            <> " does not match configured "
            <> base_domain,
          )
        // A key file that matches the *staged* key is the second half of a
        // rollover: the operator has swapped in the incoming key and this
        // boot is meant to promote it. Say exactly that, because the
        // generic message sends them looking for the wrong key file.
        _, False ->
          case meta.dnskey_incoming == csk.public {
            True ->
              Error(
                "this key file is the staged incoming key (tag "
                <> int.to_string(meta.key_tag_incoming)
                <> "), which is published but not yet promoted; run "
                <> "`controlplane zone-key promote` before serving with it",
              )
            False ->
              Error(
                "zone key file does not match the key this zone was created with",
              )
          }
      }
    }
    Error(model.NoZoneMeta) ->
      sqlite.exec(
        conn,
        "INSERT INTO zone_meta
           (id, base_domain, soa_serial, dnskey_public, key_tag,
            sig_inception_skew, sig_validity, sig_refresh_before)
         VALUES (1, ?, 0, ?, ?, 3600, 1209600, 604800)",
        [Text(base_domain), Blob(csk.public), VInt(tag)],
      )
      |> result.replace(Nil)
      |> result.map_error(fn(_) { "could not initialize zone_meta" })
    Error(_) -> Error("could not read zone_meta")
  }
}

/// Replaces the nameserver set (operator configuration, applied at boot)
/// — atomically, so a crash mid-boot can't leave a half-written NS set.
pub fn set_ns_hosts(
  conn: Connection,
  hosts: List(#(String, String, String)),
) -> Result(Nil, sqlite.Error) {
  sqlite.transaction(conn, fn(e) { e }, fn() { set_ns_hosts_in_tx(conn, hosts) })
}

fn set_ns_hosts_in_tx(
  conn: Connection,
  hosts: List(#(String, String, String)),
) -> Result(Nil, sqlite.Error) {
  use _ <- result.try(sqlite.exec(conn, "DELETE FROM zone_ns", []))
  list.try_fold(hosts, Nil, fn(_, host) {
    let #(hostname, ipv4, ipv6) = host
    sqlite.exec(conn, "INSERT INTO zone_ns VALUES (?, ?, ?)", [
      Text(hostname),
      sqlite.text_or_null(ipv4),
      sqlite.text_or_null(ipv6),
    ])
    |> result.replace(Nil)
  })
}

/// Explicit offline external -> serve conversion. Product data and historical
/// transparency evidence remain intact. Identity, NS set, and signed answers
/// commit together; an invalid zone rolls the entire conversion back.
/// Never called by normal boot. A second conversion is refused.
pub fn adopt_serve(
  conn: Connection,
  base_domain: String,
  csk: Csk,
  hosts: List(#(String, String, String)),
  now: Int,
) -> Result(Int, String) {
  sqlite.transaction(conn, fn(e) { string.inspect(e) }, fn() {
    use meta <- result.try(
      model.read_meta(conn)
      |> result.map_error(fn(e) { string.inspect(e) }),
    )
    use Nil <- result.try(
      case
        name.to_string(meta.apex) == base_domain <> ".",
        meta.dnskey_public == <<>>,
        hosts != []
      {
        True, True, True -> Ok(Nil)
        False, _, _ -> Error("configured apex does not match the existing zone")
        _, False, _ -> Error("adopt-serve requires an external-mode database")
        _, _, False -> Error("adopt-serve requires CP_NS_HOSTS")
      },
    )
    use _ <- result.try(
      sqlite.exec(
        conn,
        "UPDATE zone_meta SET dnskey_public = ?, key_tag = ?,
       dnskey_incoming = X'', key_tag_incoming = 0 WHERE id = 1",
        [Blob(csk.public), VInt(keys.key_tag(keys.dnskey_rdata(csk)))],
      )
      |> result.map_error(fn(e) { string.inspect(e) }),
    )
    use Nil <- result.try(
      set_ns_hosts_in_tx(conn, hosts)
      |> result.map_error(fn(e) { string.inspect(e) }),
    )
    use _ <- result.try(
      sqlite.exec(conn, "DELETE FROM provider_sync_state", [])
      |> result.map_error(fn(e) { string.inspect(e) }),
    )
    use _ <- result.try(
      sqlite.exec(conn, "DELETE FROM observed_zone_keys", [])
      |> result.map_error(fn(e) { string.inspect(e) }),
    )
    // As at boot, signing existing membership allows DNSKEY/DS bootstrap.
    // Normal API writes retain their transparency gate.
    emit(conn, csk, now, "system:dns-mode:adopt-serve", False, False, False)
    |> result.map_error(fn(e) { string.inspect(e) })
  })
}

fn exec(conn: Connection, sql: String) -> Result(Nil, PublishError) {
  exec_with(conn, sql, [])
}

fn exec_with(
  conn: Connection,
  sql: String,
  params: List(sqlite.Value),
) -> Result(Nil, PublishError) {
  sqlite.exec(conn, sql, params)
  |> result.map_error(Db)
  |> result.replace(Nil)
}

/// Stages the key a rollover is bringing in.
///
/// Public half only — the incoming key never signs while it is staged, it
/// only rides in the DNSKEY RRset so the parent can be handed its DS and
/// `rekor-publish` can claim a key set that already contains it. The
/// republish this does is *not* gated: the signing key is unchanged and
/// already on the record, so nothing here is a claim the gate exists to
/// hold back.
pub fn stage_incoming(
  conn: Connection,
  csk: Csk,
  incoming_public: BitArray,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() {
    stage_incoming_in_tx(conn, csk, incoming_public, now, actor)
  })
}

fn stage_incoming_in_tx(
  conn: Connection,
  csk: Csk,
  incoming_public: BitArray,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  use meta <- result.try(model.read_meta(conn) |> result.map_error(Model))
  use Nil <- result.try(case incoming_public == meta.dnskey_public {
    True -> Error(IncomingIsActive)
    False -> Ok(Nil)
  })
  let tag =
    keys.key_tag(rdata.dnskey(keys.flags, keys.algorithm, incoming_public))
  use _ <- result.try(
    exec_with(
      conn,
      "UPDATE zone_meta SET dnskey_incoming = ?, key_tag_incoming = ? WHERE id = 1",
      [Blob(incoming_public), VInt(tag)],
    ),
  )
  emit(conn, csk, now, actor, False, False, False)
}

/// Promotes the staged key: it becomes the signer, and the outgoing key
/// leaves the RRset.
///
/// `csk` must be the incoming key's own file — this is the boot where the
/// operator has swapped it in. Gated, because after this the zone is signed
/// by a key that had better already be on the public record; that is the
/// whole point of having published and logged it while it was staged.
pub fn promote_incoming(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  sqlite.transaction(conn, Db, fn() {
    promote_incoming_in_tx(conn, csk, now, actor)
  })
}

fn promote_incoming_in_tx(
  conn: Connection,
  csk: Csk,
  now: Int,
  actor: String,
) -> Result(Int, PublishError) {
  use meta <- result.try(model.read_meta(conn) |> result.map_error(Model))
  use Nil <- result.try(case meta.dnskey_incoming {
    <<>> -> Error(NoIncomingKey)
    incoming ->
      case incoming == csk.public {
        True -> Ok(Nil)
        False -> Error(KeyMismatch)
      }
  })
  let tag = keys.key_tag(keys.dnskey_rdata(csk))
  use _ <- result.try(
    exec_with(
      conn,
      "UPDATE zone_meta
        SET dnskey_public = ?, key_tag = ?,
            dnskey_incoming = ?, key_tag_incoming = 0
      WHERE id = 1",
      [Blob(csk.public), VInt(tag), Blob(<<>>)],
    ),
  )
  emit(conn, csk, now, actor, True, False, False)
}
