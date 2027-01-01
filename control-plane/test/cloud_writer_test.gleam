//// The write tunnel's pure edges (docs/CLOUD-WRITES.md §5): the proof it
//// verifies, the URL it is signed over, the registry's slot cap, and which
//// attached session a write goes to. The lookup against the directory is in
//// `api_test`, where the harness that can register a hosted device lives.

import api/agent
import api/cloud_writer
import gleam/bit_array
import gleam/erlang/process
import gleam/list
import util/id

/// A write proof and a browse proof over the same URL and nonce differ, so
/// neither endpoint accepts the other's signature — a statement about the
/// signature, not about two URLs happening to differ.
pub fn the_write_attach_proof_is_domain_separated_test() {
  let nonce = <<7:size(256)>>
  let url = "https://sync.example/dp/v1/attach"
  let covered = cloud_writer.signing_input(url, nonce)
  assert covered == <<"synch-cloud-write-v1":utf8, url:utf8, nonce:bits>>
  assert bit_array.starts_with(covered, <<"synch-cloud-write-v1":utf8>>)
  assert covered != agent.signing_input(url, nonce)
  // And the URL is part of what is signed, as on the browse tunnel.
  assert covered
    != cloud_writer.signing_input("https://other.example/dp/v1/attach", nonce)
}

pub fn the_write_attach_url_is_derived_not_configured_test() {
  assert cloud_writer.attach_url("https://sync.example")
    == "https://sync.example/dp/v1/attach"
  assert cloud_writer.attach_url("https://sync.example//")
    == "https://sync.example/dp/v1/attach"
}

/// One credential may hold a bounded number of writes open, and a released
/// slot is a slot again. Duplicate or out-of-order releases only free their
/// own lease.
pub fn write_slots_are_capped_per_credential_test() {
  let name = process.new_name("cp_writers_slots_" <> id.new())
  let assert Ok(_) = cloud_writer.start(name)
  let registry = process.named_subject(name)
  let cap = cloud_writer.writes_per_user()
  let leases =
    list.repeat(Nil, cap)
    |> list.map(fn(_) {
      let assert Ok(lease) = cloud_writer.claim_slot(registry, "key:a")
      lease
    })
  let assert Error(Nil) = cloud_writer.claim_slot(registry, "key:a")
  // Another credential is not spending this one's budget.
  let assert Ok(other) = cloud_writer.claim_slot(registry, "key:b")
  let assert [first, ..] = leases
  // Releasing the same lease twice drops only that one lease, never a sibling.
  cloud_writer.release_slot(registry, first)
  cloud_writer.release_slot(registry, first)
  let assert Ok(replacement) = cloud_writer.claim_slot(registry, "key:a")
  let assert Error(Nil) = cloud_writer.claim_slot(registry, "key:a")
  cloud_writer.release_slot(registry, replacement)
  cloud_writer.release_slot(registry, other)
}

@external(erlang, "test_ffi", "suspend_proc")
fn suspend_proc(pid: process.Pid) -> Nil

@external(erlang, "test_ffi", "resume_proc")
fn resume_proc(pid: process.Pid) -> Nil

pub fn write_slot_revokes_late_grant_and_reclaims_dead_owner_test() {
  let name = process.new_name("cp_writers_leak_" <> id.new())
  let assert Ok(started) = cloud_writer.start(name)
  let registry = process.named_subject(name)
  let cap = cloud_writer.writes_per_user()

  // 1. Late-grant revocation on timeout.
  suspend_proc(started.pid)
  let assert Error(Nil) = cloud_writer.claim_slot_within(registry, "key:a", 20)
  resume_proc(started.pid)

  let leases =
    list.repeat(Nil, cap)
    |> list.map(fn(_) {
      let assert Ok(lease) = cloud_writer.claim_slot(registry, "key:a")
      lease
    })
  let assert Error(Nil) = cloud_writer.claim_slot(registry, "key:a")
  list.each(leases, fn(lease) { cloud_writer.release_slot(registry, lease) })

  // 2. Dead owner auto-reclamation via process.monitor.
  let ready = process.new_subject()
  let worker =
    process.spawn_unlinked(fn() {
      list.repeat(Nil, cap)
      |> list.each(fn(_) {
        let assert Ok(_) = cloud_writer.claim_slot(registry, "key:a")
        Nil
      })
      process.send(ready, Nil)
      process.sleep(60_000)
    })
  let assert Ok(Nil) = process.receive(ready, 2000)
  let assert Error(Nil) = cloud_writer.claim_slot(registry, "key:a")

  let mon = process.monitor(worker)
  process.kill(worker)
  let down =
    process.new_selector()
    |> process.select_specific_monitor(mon, fn(d) { d })
    |> process.selector_receive(2000)
  let assert Ok(_) = down

  let _ = cloud_writer.sessions_for(registry, "sync")
  let reclaimed =
    list.repeat(Nil, cap)
    |> list.map(fn(_) {
      let assert Ok(lease) = cloud_writer.claim_slot(registry, "key:a")
      lease
    })
  list.each(reclaimed, fn(lease) { cloud_writer.release_slot(registry, lease) })
}

/// A write goes to the session serving slot 1, the only slot v1 hosts.
pub fn a_write_goes_to_slot_one_test() {
  let two = session("two", 2)
  let one = session("one", 1)
  assert cloud_writer.pick([two, one]) == Ok(one)
  assert cloud_writer.pick([two]) == Error(Nil)
  assert cloud_writer.pick([]) == Error(Nil)
}

/// Sessions are filed by network, and hosting off takes them out at once.
pub fn hosting_off_drops_a_networks_write_sessions_test() {
  let name = process.new_name("cp_writers_drop_" <> id.new())
  let assert Ok(_) = cloud_writer.start(name)
  let registry = process.named_subject(name)
  process.send(registry, cloud_writer.Join(session("s1", 1)))
  process.send(
    registry,
    cloud_writer.Join(
      cloud_writer.Session(..session("s2", 1), network_id: "other"),
    ),
  )
  assert cloud_writer.sessions_for(registry, "n1") |> length == 1
  cloud_writer.drop_network(registry, "n1")
  assert cloud_writer.sessions_for(registry, "n1") == []
  assert cloud_writer.sessions_for(registry, "other") |> length == 1
}

fn session(id: String, slot: Int) -> cloud_writer.Session {
  cloud_writer.Session(
    id: id,
    network_id: "n1",
    org_id: "o1",
    label: "cloud-" <> int_to_string(slot),
    origin: "cloud-" <> int_to_string(slot) <> "@prod.acme.sync.test",
    key_id: "k-" <> id,
    dp: "dp-1",
    slot: slot,
    version: cloud_writer.protocol_version,
    attached_at: 0,
    inbox: process.new_subject(),
  )
}

@external(erlang, "erlang", "integer_to_binary")
fn int_to_string(n: Int) -> String

@external(erlang, "erlang", "length")
fn length(list: List(a)) -> Int
