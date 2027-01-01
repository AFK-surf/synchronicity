//// Turns a ZoneInput into the complete RRset list, NSEC chain included.
//// This is also the last line of defense: every invariant the product
//// layer enforces is re-checked here, and a violation refuses the whole
//// publish — an ambiguous or malformed zone is never emitted.

import dns/name.{type Name}
import dns/rdata
import dns/wire
import dnssec/keys
import gleam/bit_array
import gleam/dict
import gleam/int
import gleam/list
import gleam/option.{type Option, None, Some}
import gleam/order
import gleam/result
import gleam/string
import zone/model.{type ZoneInput}

/// Data records: TXT, NSEC, SOA — the values clients clamp around.
pub const ttl_data = 300

/// Infrastructure records: NS, DNSKEY, glue.
pub const ttl_infra = 3600

/// Zone-key proofs: as short as the data they guard, and for the same reason
/// `zone/render_external.ttl_proof` is.
///
/// A client caches nothing of its own (docs/REKOR-ZONE-KEY.md §4.2), so this
/// TTL buys it no round trips — the only thing it governs is how long a
/// recursive resolver keeps handing out the proof set from before a key
/// rollover. A rollover here goes through a published two-key overlap, so
/// that window is covered either way; matching the external mode's number
/// keeps one answer to "how stale can a proof a client sees be" rather than
/// two.
pub const ttl_rekor = 300

/// The label the zone-key proofs live under, one below the apex.
pub const rekor_label = "_synchronicity-rekor"

pub type Rrset {
  Rrset(owner: Name, rtype: Int, ttl: Int, rdatas: List(BitArray))
}

/// Upper bound on an owner's signed RRset wire size (rrset_wire + rrsig_wire).
/// Leaves headroom below the 65,535-byte 16-bit TCP DNS length prefix for the
/// header, question, and EDNS0 OPT record so responses can never truncate or
/// desync TCP framing.
pub const max_signed_rrset_wire_bytes = 65_000

pub type BuildError {
  NoNameservers
  OwnerOutsideZone(String)
  DuplicateLabelInZone(String)
  InvalidLabel(String)
  InvalidNk(String)
  /// One nk under two different labels in one zone — the §3.2 ambiguity.
  /// The schema makes this unrepresentable; refusing here is fail-closed
  /// defense in depth.
  AmbiguousNk(String)
  BadGlueAddress(String)
  /// A `relay=` or `addr=` hint carrying something that would change the
  /// shape of the record it sits in.
  ///
  /// A membership record is whitespace-separated `key=value` pairs, and
  /// these two are the only free-form values in it. A hint spelling
  /// `x apex=other.example` therefore smuggles a second `apex=` field into a
  /// record the operator wrote. The client refuses a record carrying two
  /// (`RecordError::Duplicate`), so the effect is a refusal rather than an
  /// override — but a member who can set their own dialing hint should not be
  /// able to break their network's membership answer at all, nor to push a
  /// record past a provider's TXT size limit, which wedges the reconciler.
  InvalidHint(String)
  /// The signed RRset wire payload would exceed the TCP DNS framing ceiling.
  RecordTooLarge(owner: String, bytes: Int)
}

/// All RRsets for the zone, NSEC chain included, ready to sign.
/// Does not reject legacy oversized networks so boot, resign, and narrowing
/// deletes can always proceed; widening paths pass `enforce_size_budget = True`
/// via `build_with_budget` or `build_network_txt`.
pub fn build(input: ZoneInput) -> Result(List(Rrset), BuildError) {
  build_with_budget(input, False)
}

/// Variant of `build` that optionally enforces `max_signed_rrset_wire_bytes`
/// on every membership TXT RRset (used by widening full-zone emissions).
pub fn build_with_budget(
  input: ZoneInput,
  enforce_size_budget: Bool,
) -> Result(List(Rrset), BuildError) {
  let apex = input.meta.apex
  use Nil <- result.try(validate(input))
  use first_ns <- result.try(case input.ns_hosts {
    [first, ..] -> Ok(first.host)
    [] -> Error(NoNameservers)
  })

  let soa =
    Rrset(apex, wire.type_soa, ttl_data, [
      rdata.soa(
        first_ns,
        ["hostmaster", ..apex],
        input.meta.soa_serial,
        86_400,
        7200,
        1_209_600,
        ttl_data,
      ),
    ])
  let ns =
    Rrset(
      apex,
      wire.type_ns,
      ttl_infra,
      list.map(input.ns_hosts, fn(h) { rdata.ns(h.host) }),
    )
  // Both keys while a rollover is in flight, so the parent can be handed
  // the incoming DS and `rekor-publish` can claim a set that already
  // contains the key about to take over. Only the active key signs; the
  // canonical RDATA sort in `dnssec/sign` puts the RRset in wire order for
  // the RRSIG regardless of which order they are listed in here.
  let dnskey_rdatas = case input.meta.dnskey_incoming {
    <<>> -> [rdata.dnskey(keys.flags, keys.algorithm, input.meta.dnskey_public)]
    incoming -> [
      rdata.dnskey(keys.flags, keys.algorithm, input.meta.dnskey_public),
      rdata.dnskey(keys.flags, keys.algorithm, incoming),
    ]
  }
  let dnskey = Rrset(apex, wire.type_dnskey, ttl_infra, dnskey_rdatas)

  use glue <- result.try(glue_rrsets(input, apex))

  use txt <- result.try(
    list.try_map(input.txt_names, fn(txt_name) {
      let rdatas =
        list.map(txt_name.members, fn(m) {
          rdata.txt(rdata.sync1_text(
            m.label,
            m.nk_z32,
            m.relay,
            m.addr,
            name.to_string(apex),
          ))
        })
      use Nil <- result.try(case enforce_size_budget {
        True -> check_rrset_wire_budget(txt_name.owner, apex, rdatas)
        False -> Ok(Nil)
      })
      Ok(Rrset(txt_name.owner, wire.type_txt, ttl_data, rdatas))
    }),
  )

  // The declaration is unconditional: this service is a synchronicity
  // control plane for this apex, and the record is how the apex says so. A
  // zone that stopped publishing it would have every entry it ever logged
  // stop verifying, so there is no state in which omitting it is right.
  let transparency = transparency_rrset(apex)

  // Conditional, unlike the declaration above: a deployment that does not
  // offer cloud attach has no endpoint to name, and the name simply does not
  // exist — which is what a daemon's fail-closed discovery reads as "there is
  // nowhere to attach", rather than as an endpoint it should keep retrying.
  //
  // One RRset, one rdata per endpoint. A fleet's nodes each hold their own
  // registry of attached daemons, so every node that may be asked a browse
  // question has to be named here — and naming them as separate records
  // avoids duplicate `url=` fields within a record.
  let browse = case input.cp_endpoints {
    [] -> []
    urls -> [
      Rrset(
        [rdata.cp_label, ..apex],
        wire.type_txt,
        ttl_data,
        list.map(urls, fn(url) { rdata.txt(rdata.synccp1_text(url)) }),
      ),
    ]
  }

  let data =
    list.flatten([
      [soa, ns, dnskey, transparency],
      browse,
      glue,
      txt,
      build_rekor_rrsets(input.rekor_proofs, apex),
    ])
  Ok(list.append(data, nsec_chain(data)))
}

/// The unconditional `_synchronicity-transparency.<apex>` declaration RRset.
pub fn transparency_rrset(apex: Name) -> Rrset {
  Rrset([rdata.transparency_label, ..apex], wire.type_txt, ttl_rekor, [
    rdata.txt(rdata.transparency_text),
  ])
}

/// The zone-key transparency records (docs/REKOR-ZONE-KEY.md §3): one TXT
/// record per proof, at the apex, under `_synchronicity-rekor`. They are
/// signed like every other RRset and re-signed on every publish. A zone with
/// no proofs simply has no such owner name.
pub fn build_rekor_rrsets(
  rekor_proofs: List(#(Int, String)),
  apex: Name,
) -> List(Rrset) {
  // One RRset per part, at the part's own owner name. A proof is far bigger
  // than one record, and bigger than what a managed provider will hold at a
  // single name, so the parts spread out; part 1 sits at the base name
  // because it is the only one a client can compute before reading anything.
  rekor_proofs
  |> list.group(fn(pair) { pair.0 })
  |> dict.to_list
  |> list.sort(fn(a, b) { int.compare(a.0, b.0) })
  |> list.map(fn(entry) {
    let #(index, proofs) = entry
    Rrset(
      [rekor_part_label(index), ..apex],
      wire.type_txt,
      ttl_rekor,
      list.map(proofs, fn(pair) { rdata.txt(pair.1) }),
    )
  })
}

/// The label part `index` of a proof lives under.
pub fn rekor_part_label(index: Int) -> String {
  case index <= 1 {
    True -> rekor_label
    False -> rekor_label <> "-" <> int.to_string(index)
  }
}

/// The canonical owner order and the NSEC records it induces — exposed for
/// the publish step to persist the chain.
pub fn owners_in_order(rrsets: List(Rrset)) -> List(Name) {
  rrsets
  |> list.map(fn(r) { r.owner })
  |> list.unique
  |> list.sort(name.compare)
}

fn nsec_chain(data: List(Rrset)) -> List(Rrset) {
  let owners = owners_in_order(data)
  let records_by_owner = list.group(data, fn(r) { r.owner })
  let next_of = case owners {
    [first, ..rest] -> list.zip(owners, list.append(rest, [first]))
    [] -> []
  }
  list.map(next_of, fn(pair) {
    let #(owner, next) = pair
    let assert Ok(records) = dict.get(records_by_owner, owner)
    let types_here = list.map(records, fn(r) { r.rtype })
    let types = [wire.type_rrsig, wire.type_nsec, ..types_here]
    Rrset(owner, wire.type_nsec, ttl_data, [rdata.nsec(next, types)])
  })
}

fn glue_rrsets(
  input: ZoneInput,
  apex: Name,
) -> Result(List(Rrset), BuildError) {
  input.ns_hosts
  |> list.filter(fn(h) { name.in_zone(h.host, apex) })
  |> list.try_map(fn(h) {
    let addresses =
      [h.ipv4, h.ipv6]
      |> list.filter(fn(a) { a != "" })
    use parsed <- result.try(
      list.try_map(addresses, fn(a) {
        rdata.address(a)
        |> result.replace_error(BadGlueAddress(a))
      }),
    )
    let groups = list.group(parsed, fn(p) { p.0 })
    Ok(
      [wire.type_a, wire.type_aaaa]
      |> list.filter_map(fn(rtype) {
        case dict.get(groups, rtype) {
          Ok(pairs) ->
            Ok(Rrset(h.host, rtype, ttl_infra, list.map(pairs, fn(p) { p.1 })))
          Error(Nil) -> Error(Nil)
        }
      }),
    )
  })
  |> result.map(list.flatten)
}

/// Validates and builds one network's membership TXT RRset for point
/// incremental publishing, enforcing the exact same owner-shape and member
/// invariants as full-zone `build`, and enforcing `max_signed_rrset_wire_bytes`
/// when `enforce_size_budget` is `True` (widening mutations).
pub fn build_network_txt(
  apex: Name,
  owner: Name,
  members: List(model.Member),
  enforce_size_budget: Bool,
) -> Result(Option(Rrset), BuildError) {
  case name.in_zone(owner, apex), membership_owner_shape(owner, apex) {
    False, _ -> Error(OwnerOutsideZone(name.to_string(owner)))
    _, False -> Error(InvalidLabel(name.to_string(owner)))
    True, True -> {
      use Nil <- result.try(validate_members(members))
      case members {
        [] -> Ok(None)
        _ -> {
          let rdatas =
            list.map(members, fn(m) {
              rdata.txt(rdata.sync1_text(
                m.label,
                m.nk_z32,
                m.relay,
                m.addr,
                name.to_string(apex),
              ))
            })
          use Nil <- result.try(case enforce_size_budget {
            True -> check_rrset_wire_budget(owner, apex, rdatas)
            False -> Ok(Nil)
          })
          Ok(Some(Rrset(owner, wire.type_txt, ttl_data, rdatas)))
        }
      }
    }
  }
}

/// Checks that `rrset_wire + rrsig_wire` fits inside `max_signed_rrset_wire_bytes`
/// so TCP responses can never overflow the 16-bit DNS length prefix.
pub fn check_rrset_wire_budget(
  owner: Name,
  apex: Name,
  rdatas: List(BitArray),
) -> Result(Nil, BuildError) {
  let owner_len = bit_array.byte_size(name.encode(owner))
  let apex_len = bit_array.byte_size(name.encode(apex))
  // RRSIG RR wire size: owner + 10-byte RR header + 18-byte RRSIG fixed header
  // + signer name + 64-byte raw P-256 signature.
  let rrsig_bytes = owner_len + apex_len + 92
  let rrset_bytes =
    list.fold(rdatas, 0, fn(total, rd) {
      total + owner_len + 10 + bit_array.byte_size(rd)
    })
  let total = rrset_bytes + rrsig_bytes
  case total > max_signed_rrset_wire_bytes {
    True -> Error(RecordTooLarge(name.to_string(owner), total))
    False -> Ok(Nil)
  }
}

/// Re-checks every product invariant the API layer enforces. Exported so
/// the external-mode renderer refuses exactly what the serving builder
/// refuses - one rule set, two consumers.
pub fn validate(input: ZoneInput) -> Result(Nil, BuildError) {
  let apex = input.meta.apex
  use Nil <- result.try(
    list.try_fold(input.txt_names, Nil, fn(_, txt_name) {
      // In the zone, **and** made of labels the API layer would have
      // accepted. The owner is `_synchronicity.<network>.<slug>.<apex>` and
      // `name.parse` splits on any dot inside either component, so a network
      // named `prod.acme` under org `other` renders membership at a name that
      // reads as org `acme`'s. `valid_dns_label` is applied at the two API
      // handlers and nowhere else, and this function's own doc says it
      // re-checks every product invariant the API layer enforces — which is
      // the whole reason it exists, since external mode reaches the renderer
      // by a different route.
      case
        name.in_zone(txt_name.owner, apex),
        membership_owner_shape(txt_name.owner, apex)
      {
        False, _ -> Error(OwnerOutsideZone(name.to_string(txt_name.owner)))
        _, False -> Error(InvalidLabel(name.to_string(txt_name.owner)))
        True, True -> validate_members(txt_name.members)
      }
    }),
  )
  Ok(Nil)
}

/// Whether an owner name is the shape membership actually has:
/// `_synchronicity.<network>.<slug>.<apex>`, three labels below the apex, the
/// last two each a single valid DNS label.
///
/// `model.read_txt_names` assembles that string from two product columns and
/// hands it to `name.parse`, which splits on any dot inside either — so a
/// network named `prod.acme` under org `other` produces
/// `_synchronicity.prod.acme.other.<apex>`, four labels down, reading as org
/// `acme`'s namespace. `valid_dns_label` is applied at the two API handlers
/// and nowhere else. This function's doc promises it re-checks every product
/// invariant the API layer enforces, which is the whole reason external mode
/// calls it, and the owner's own shape was the half it did not.
fn membership_owner_shape(owner: Name, apex: Name) -> Bool {
  case list.take(owner, list.length(owner) - list.length(apex)) {
    [service, network, slug] ->
      service == membership_label
      && name.valid_dns_label(network)
      && name.valid_dns_label(slug)
    _ -> False
  }
}

/// The label membership records live under, one below `<network>.<slug>`.
const membership_label = "_synchronicity"

fn validate_members(members: List(model.Member)) -> Result(Nil, BuildError) {
  // Label grammar, nk shape, and the two free-form hints.
  use Nil <- result.try(
    list.try_fold(members, Nil, fn(_, m) {
      case name.valid_device_label(m.label) {
        False -> Error(InvalidLabel(m.label))
        True ->
          case model.validate_nk(m.nk_z32) {
            Error(Nil) -> Error(InvalidNk(m.nk_z32))
            Ok(_) ->
              case valid_hint(m.relay), valid_hint(m.addr) {
                False, _ -> Error(InvalidHint(m.relay))
                _, False -> Error(InvalidHint(m.addr))
                True, True -> Ok(Nil)
              }
          }
      }
    }),
  )
  // One nk may appear under exactly one label (rotation shares the label).
  let by_nk = dict.to_list(list.group(members, fn(m) { m.nk_z32 }))
  use Nil <- result.try(
    list.try_fold(by_nk, Nil, fn(_, pair) {
      let #(nk, with_nk) = pair
      case list.unique(list.map(with_nk, fn(m) { m.label })) {
        [_] -> Ok(Nil)
        _ -> Error(AmbiguousNk(nk))
      }
    }),
  )
  // A label belongs to one device: >2 records under a label means the
  // rotation-window bound broke upstream; two is the legal window.
  let by_label = dict.to_list(list.group(members, fn(m) { m.label }))
  list.try_fold(by_label, Nil, fn(_, pair) {
    let #(label, with_label) = pair
    case list.length(with_label) <= 2 {
      True -> Ok(Nil)
      False -> Error(DuplicateLabelInZone(label))
    }
  })
}

/// Whether a `relay=`/`addr=` hint can sit in a membership record without
/// changing its shape.
///
/// The record grammar is whitespace-separated `key=value` pairs, so a hint
/// containing whitespace is not one value but two fields — and the client
/// then reads a field the member wrote where the operator's belongs. A second
/// `apex=` is the sharp one: it makes the answer name two control planes,
/// which is a refusal, so one member's dialing hint partitions their whole
/// network. A quote breaks the provider round-trip instead: Cloudflare
/// returns TXT content in presentation form and the reconciler folds it by
/// splitting on `"`, so a quoted value comes back as something other than
/// what was sent and the diff churns forever.
///
/// **An allowlist, because the denylist could not be finished.** The client
/// splits on `str::split_whitespace`, which is *Unicode* whitespace: vertical
/// tab, form feed, NEL, no-break space, line separator and more. Excluding
/// the four ASCII ones let U+000B, U+000C, U+0085, U+00A0 and U+2028 through,
/// each of them a field separator at the client — a list that cannot be
/// completed by adding cases, because the next spelling is always one nobody
/// thought of. Printable ASCII minus space and quote is the set that cannot
/// separate a field or break the round-trip, and it holds every hint this
/// design has: `1.2.3.4:9000`, `[::1]:9000`, `https://relay.example:443/`.
///
/// The length bound is about the provider ceiling: Cloudflare refuses a TXT
/// record past 4096 wire-format bytes, and one oversized member record makes
/// every subsequent reconcile sweep fail at the same record.
///
/// Deliberately a *shape* check and not a URL parse. The client treats these
/// as opaque strings and re-parses them itself; this exists to keep one
/// member from rewriting the record their whole network is answered with.
pub fn valid_hint(hint: String) -> Bool {
  string.length(hint) <= 255
  && string.to_utf_codepoints(hint)
  |> list.all(fn(point) {
    let code = string.utf_codepoint_to_int(point)
    // 0x21..=0x7E is printable ASCII without space; 0x22 is `"`.
    code >= 0x21 && code <= 0x7E && code != 0x22
  })
}

/// Sorts full RRsets canonically — publish stores them in chain order.
pub fn sort_rrsets(rrsets: List(Rrset)) -> List(Rrset) {
  list.sort(rrsets, fn(a, b) {
    case name.compare(a.owner, b.owner) {
      order.Eq -> int.compare(a.rtype, b.rtype)
      other -> other
    }
  })
}
