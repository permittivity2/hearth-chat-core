//! 0.1.2, after the fable-1 review of 2026-12-31: each of the review's core findings as a regression test -- the PoC
//! that passed against 0.1.1 turned around, so it FAILS on 0.1.1's behaviour and passes now.
//! F3 a commit the server labels `app` is refused; F9 `stale_own_devices` with no own list is an error; F5
//! `remove_stale` needs a freshly fetched list; F4 a Welcome over a live state waits for the person; F13 oversized
//! items and pages are refused, key packages live six months.

use hearth_chat_core::format::devicelist::DeviceEntry;
use hearth_chat_core::format::envelope::Envelope;
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{
    ChangeItem, ChangeKind, CoreError, Device, DeviceProblem, DirectoryEntry, Event, Replaced, DEFAULT_KEY_PACKAGE_LIFETIME_SECS,
    LIST_FRESH_MS, MAX_ITEM_BYTES, MAX_PAGE_BYTES,
};

const NOW: u64 = 1_767_000_000_000;

fn first(address: &str, id: &str) -> Device {
    let mut d = Device::new(address, id).unwrap();
    d.create_account_identity("cli", "t", NOW).unwrap();
    d
}
fn entry(d: &Device) -> DirectoryEntry {
    DirectoryEntry {
        address: d.identity().address.clone(),
        device_id: d.device_id().into(),
        key_package: d.key_packages(1, false).unwrap().remove(0),
    }
}
fn know(a: &mut Device, b: &Device) {
    let addr = b.identity().address.clone();
    let signed = b.account().unwrap().signed().unwrap();
    a.trust_mut().update(&addr, &signed, NOW).unwrap();
}
fn item(kind: ChangeKind, gid: &[u8], body: &[u8], sender: &str, added: Vec<String>, removed: Vec<String>) -> ChangeItem {
    ChangeItem {
        seq: 1,
        kind,
        group_id: gid.to_vec(),
        body: body.to_vec(),
        sender_device: Some(sender.into()),
        added_devices: added,
        removed_devices: removed,
        request: false,
    }
}
fn text(d: &Device, t: &str) -> Envelope {
    Envelope::text(MessageId::from_random(d.random().unwrap()), 1, t)
}

/// F3: the membership-claim check ran only for items the SERVER labelled `commit`; the same commit bytes labelled
/// `app` were merged with no check at all. Now the label is checked against what the bytes are: a commit under
/// `app` or `proposal`, an application message under `commit`, a proposal under `app` are refused as the server's
/// lie and nothing is merged.
#[test]
fn a_commit_relabelled_as_app_is_refused_not_merged() {
    let mut ann = first("ann@example.com", "ann-device-000000000000");
    let mut bob = first("bob@example.com", "bob-device-000000000000");
    let carol = first("carol@example.com", "carol-device-00000000000");
    know(&mut ann, &bob);
    know(&mut ann, &carol);
    know(&mut bob, &ann);
    know(&mut bob, &carol);
    let o = ann.create(&[entry(&bob)]).unwrap();
    let gid = bob.join(o.welcome.as_ref().unwrap()).unwrap();
    let add = ann.add(&gid, &[entry(&carol)]).unwrap();
    ann.commit_accepted(&gid).unwrap();
    // (a) the honest label with a lying claim: refused (as in 0.1.1)
    let mut bob2 = Device::restore(&bob.save()).unwrap();
    let r = bob2.ingest_one(&item(ChangeKind::Commit, &gid, &add.commit, ann.device_id(), vec![], vec![]));
    assert!(matches!(r, Err(CoreError::ServerLied(_))), "{r:?}");
    // (b) the same bytes labelled `app`: refused as the server's lie, not merged
    let mut bob3 = Device::restore(&bob.save()).unwrap();
    let r = bob3.ingest_one(&item(ChangeKind::App, &gid, &add.commit, ann.device_id(), vec![], vec![]));
    assert!(matches!(r, Err(CoreError::ServerLied(ref w)) if w.contains("commit") && w.contains("`app`")), "{r:?}");
    assert_eq!(bob3.members(&gid).unwrap().len(), 2, "carol was not let in");
    assert_eq!(bob3.epoch(&gid).unwrap(), 1);
    // (c) labelled `proposal`: the same
    let mut bob4 = Device::restore(&bob.save()).unwrap();
    let r = bob4.ingest_one(&item(ChangeKind::Proposal, &gid, &add.commit, ann.device_id(), vec![], vec![]));
    assert!(matches!(r, Err(CoreError::ServerLied(_))), "{r:?}");
    assert_eq!(bob4.epoch(&gid).unwrap(), 1);
    // (d) the honest label with the honest claim: merged
    let r = bob.ingest_one(&item(ChangeKind::Commit, &gid, &add.commit, ann.device_id(), add.added.clone(), vec![]));
    assert!(matches!(r, Ok(Event::Commit { .. })), "{r:?}");
    assert_eq!(bob.members(&gid).unwrap().len(), 3);
    // (e) an application message filed as a commit: refused (the claim check cannot run on it)
    let (m, _) = ann.encrypt(&gid, &text(&ann, "hello")).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::Commit, &gid, &m, ann.device_id(), vec![], vec![]));
    assert!(matches!(r, Err(CoreError::ServerLied(ref w)) if w.contains("application message")), "{r:?}");
    // (f) a proposal filed as an app message: refused and not kept for a commit
    let ps = ann.leave(&gid).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::App, &gid, &ps[0].body, ann.device_id(), vec![], vec![]));
    assert!(matches!(r, Err(CoreError::ServerLied(_))), "{r:?}");
    assert!(!bob.has_pending_proposals(&gid).unwrap());
    // ...and under its own label it is kept
    let mut ann2 = Device::restore(&ann.save()).unwrap();
    let ps = ann2.leave(&gid).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::Proposal, &gid, &ps[0].body, ann2.device_id(), vec![], vec![]));
    assert!(matches!(r, Ok(Event::Proposal { .. })), "{r:?}");
    assert!(bob.has_pending_proposals(&gid).unwrap());
}

/// F9: with no list known for its own account, `stale_own_devices` named EVERY other device of the account (a relay
/// answering 404 for `chat-identity` of self would have made a client revoke all of the person's devices). Now it is
/// an error; and only the device that holds the identity key answers at all.
#[test]
fn stale_own_devices_without_an_own_list_is_an_error() {
    let relay = vec!["ann-device-000000000000".to_string(), "ann-phone-0000000000000".to_string(), "ann-laptop-000000000000".to_string()];
    // a device approved later, never the key holder: refused
    let d = Device::new("ann@example.com", "ann-device-000000000000").unwrap();
    let e = d.stale_own_devices(&relay).unwrap_err();
    assert!(matches!(e, CoreError::Refused(ref w) if w.contains("identity key")), "{e:?}");
    // the key holder with its list: the devices not on it, never itself
    let mut a = first("ann@example.com", "ann-device-000000000000");
    assert_eq!(a.stale_own_devices(&relay).unwrap(), vec!["ann-phone-0000000000000".to_string(), "ann-laptop-000000000000".to_string()]);
    let phone = Device::new("ann@example.com", "ann-phone-0000000000000").unwrap();
    a.approve_device(phone.list_entry("phone", "p"), NOW + 1).unwrap();
    assert_eq!(a.stale_own_devices(&relay).unwrap(), vec!["ann-laptop-000000000000".to_string()]);
}

/// F5: `stale_members`/`remove_stale` judge by THIS device's copy of the list, which a relay can keep old. Now
/// `remove_stale` needs the account's list fetched again within two minutes, in this run, else it names the
/// addresses to fetch; a fetch that brings the newer list clears the "stale" member.
#[test]
fn remove_stale_needs_a_freshly_fetched_list() {
    let mut a1 = first("ann@example.com", "ann-device-000000000000");
    let mut bob = first("bob@example.com", "bob-device-000000000000");
    know(&mut a1, &bob);
    let v1 = a1.account().unwrap().signed().unwrap();
    bob.trust_mut().update("ann@example.com", &v1, NOW).unwrap(); // bob holds ann's list v1, fetched at NOW
    let o = a1.create(&[entry(&bob)]).unwrap();
    let gid = bob.join(o.welcome.as_ref().unwrap()).unwrap();
    // ann approves a second device (list v2) and adds it
    let a2 = Device::new("ann@example.com", "ann-phone-0000000000000").unwrap();
    let v2 = a1
        .approve_device(
            DeviceEntry { id: a2.device_id().into(), key: a2.signature_key(), kind: "phone".into(), label: "p".into() },
            NOW + 1,
        )
        .unwrap();
    let add = a1.add(&gid, &[entry(&a2)]).unwrap();
    a1.commit_accepted(&gid).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::Commit, &gid, &add.commit, a1.device_id(), add.added.clone(), vec![])).unwrap();
    assert!(matches!(r, Event::Commit { ref problems, .. } if matches!(problems[..], [DeviceProblem::NotListed { .. }])), "{r:?}");
    assert_eq!(bob.stale_members(&gid).unwrap().len(), 1, "to bob's old copy, the phone is stale");
    // two minutes later, without a fresh fetch: refused, naming ann
    let later = NOW + LIST_FRESH_MS + 1;
    let e = bob.remove_stale(&gid, later).unwrap_err();
    assert_eq!(e, CoreError::RefetchRequired(vec!["ann@example.com".into()]));
    // a device restored from its saved state knows nothing of earlier fetches: refused too
    let mut bob2 = Device::restore(&bob.save()).unwrap();
    assert!(matches!(bob2.remove_stale(&gid, NOW), Err(CoreError::RefetchRequired(_))));
    // the fetch brings v2: the phone is listed, nothing is stale, nothing to remove
    bob.trust_mut().update("ann@example.com", &v2, later).unwrap();
    assert!(bob.stale_members(&gid).unwrap().is_empty());
    assert!(bob.remove_stale(&gid, later).unwrap().is_none());
    // (a relay that answers v1 again -- "Unchanged" -- still passes the freshness check: that residue is documented;
    // the person sees the list version before pressing the button)
    assert!(matches!(bob2.trust_mut().update("ann@example.com", &v1, later), Ok(hearth_chat_core::ListUpdate::Unchanged)));
    assert!(bob2.remove_stale(&gid, later).unwrap().is_some());
}

/// F4: any member could build a FORK of a conversation under the same group id, raise its epoch, and Welcome another
/// member into it: that member's real state was deleted and the event was an ordinary `Joined`. Now a Welcome over a
/// state that is still ACTIVE is kept aside: the event says `replaced` / `needs_confirmation`, the live state keeps
/// reading the real conversation, and only `confirm_replace` switches (or `decline_replace` drops it).
#[test]
fn a_fork_welcome_over_an_active_conversation_waits_for_confirmation() {
    let mut ann = first("ann@example.com", "ann-device-000000000000");
    let mut bob = first("bob@example.com", "bob-device-000000000000");
    let mut carol = first("carol@example.com", "carol-device-00000000000");
    know(&mut ann, &bob);
    know(&mut ann, &carol);
    know(&mut bob, &ann);
    know(&mut bob, &carol);
    know(&mut carol, &ann);
    know(&mut carol, &bob);
    let o = ann.create(&[entry(&bob), entry(&carol)]).unwrap();
    let gid = bob.join(o.welcome.as_ref().unwrap()).unwrap();
    carol.join(o.welcome.as_ref().unwrap()).unwrap();
    assert_eq!(bob.epoch(&gid).unwrap(), 1);
    assert_eq!(bob.members(&gid).unwrap().len(), 3);
    // carol (malicious) builds her own group under the SAME id with OpenMLS, raises its epoch past bob's, adds bob
    use openmls::prelude::{tls_codec::*, *};
    use openmls_basic_credential::SignatureKeyPair;
    use openmls_rust_crypto::OpenMlsRustCrypto;
    use openmls_traits::OpenMlsProvider;
    let provider = OpenMlsRustCrypto::default();
    let signer = SignatureKeyPair::new(SignatureScheme::ED25519).unwrap();
    signer.store(provider.storage()).unwrap();
    let cred = CredentialWithKey {
        credential: BasicCredential::new(carol.identity().to_bytes()).into(),
        signature_key: signer.to_public_vec().into(),
    };
    let cfg = MlsGroupCreateConfig::builder()
        .ciphersuite(hearth_chat_core::CIPHERSUITE)
        .use_ratchet_tree_extension(true)
        .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
        .build();
    let mut g = MlsGroup::new_with_group_id(&provider, &signer, &cfg, GroupId::from_slice(&gid), cred).unwrap();
    for _ in 0..3 {
        g.self_update(&provider, &signer, LeafNodeParameters::default()).unwrap();
        g.merge_pending_commit(&provider).unwrap();
    }
    let kp =
        KeyPackageIn::tls_deserialize_exact(&entry(&bob).key_package).unwrap().validate(provider.crypto(), ProtocolVersion::Mls10).unwrap();
    let (_c, welcome, _) = g.add_members(&provider, &signer, &[kp]).unwrap();
    g.merge_pending_commit(&provider).unwrap();
    let w = welcome.to_bytes().unwrap();
    let before = bob.save();
    // delivered to bob under the real conversation's id (the relay forwards any Welcome bytes a member posts)
    let fork = item(ChangeKind::Welcome, &gid, &w, carol.device_id(), vec![], vec![]);
    let r = bob.ingest_one(&fork).unwrap();
    match &r {
        Event::Joined {
            epoch,
            members,
            inviter,
            replaced: Some(Replaced { previous_epoch, previous_members, needs_confirmation }),
            problems,
            ..
        } => {
            assert_eq!((*epoch, members.len()), (4, 2), "the event describes the fork");
            assert_eq!(inviter.as_ref().map(|i| i.address.as_str()), Some("carol@example.com"));
            assert_eq!((*previous_epoch, previous_members.len(), *needs_confirmation), (1, 3, true));
            assert!(matches!(problems[..], [DeviceProblem::KeyMismatch { .. }]), "carol's fork key is not her listed one: {problems:?}");
        }
        other => panic!("{other:?}"),
    }
    // nothing replaced: bob's real state stands and keeps reading the real conversation
    assert_eq!(bob.epoch(&gid).unwrap(), 1);
    assert_eq!(bob.members(&gid).unwrap().len(), 3);
    assert!(bob.is_active(&gid).unwrap());
    let (m, _) = ann.encrypt(&gid, &text(&ann, "hello bob")).unwrap();
    assert!(matches!(bob.process(&gid, &m), Ok(Event::Message { .. })), "ann's next real message still reads");
    let p = bob.pending_replacement(&gid).unwrap();
    assert_eq!((p.epoch, p.members.len(), p.previous_epoch), (4, 2, 1));
    assert_eq!(p.inviter.unwrap().address, "carol@example.com");
    // bob declines: the Welcome is dropped, the state is as before (the key package it used is still there)
    bob.decline_replace(&gid).unwrap();
    assert!(bob.pending_replacements().is_empty());
    assert!(bob.decline_replace(&gid).is_err());
    let _ = before;
    // the same Welcome again: kept aside again (the key package was not spent by the preview)
    let r = bob.ingest_one(&fork).unwrap();
    assert!(matches!(r, Event::Joined { replaced: Some(Replaced { needs_confirmation: true, .. }), .. }), "{r:?}");
    // a pending Welcome survives a restart; confirming switches to the fork (the person's choice, said in words)
    let mut bob = Device::restore(&bob.save()).unwrap();
    assert_eq!(bob.pending_replacements(), vec![gid.clone()]);
    let ev = bob.confirm_replace(&gid).unwrap();
    assert!(
        matches!(ev, Event::Joined { epoch: 4, replaced: Some(Replaced { needs_confirmation: false, previous_epoch: 1, .. }), .. }),
        "{ev:?}"
    );
    assert_eq!(bob.members(&gid).unwrap().len(), 2);
    assert!(bob.pending_replacements().is_empty());
    assert!(bob.confirm_replace(&gid).is_err(), "nothing waits any more");
    let (m, _) = ann.encrypt(&gid, &text(&ann, "after")).unwrap();
    assert!(bob.process(&gid, &m).is_err(), "bob chose the fork: ann's real conversation is unreadable to him now");
}

/// F4, the legitimate case stays automatic: a device whose state is INACTIVE (it saw its removal, or left) is welcomed
/// back at once, with `replaced` set and no confirmation.
#[test]
fn a_welcome_back_over_an_inactive_state_replaces_at_once() {
    let mut ann = first("ann@example.com", "ann-device-000000000000");
    let mut bob = first("bob@example.com", "bob-device-000000000000");
    know(&mut ann, &bob);
    know(&mut bob, &ann);
    let o = ann.create(&[entry(&bob)]).unwrap();
    let gid = bob.join(o.welcome.as_ref().unwrap()).unwrap();
    let rm = ann.remove_account(&gid, "bob@example.com").unwrap();
    ann.commit_accepted(&gid).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::Commit, &gid, &rm.commit, ann.device_id(), vec![], rm.removed.clone())).unwrap();
    assert!(matches!(r, Event::Commit { removed_me: true, .. }));
    assert!(!bob.is_active(&gid).unwrap());
    let add = ann.add(&gid, &[entry(&bob)]).unwrap();
    ann.commit_accepted(&gid).unwrap();
    let r = bob.ingest_one(&item(ChangeKind::Welcome, &gid, add.welcome.as_ref().unwrap(), ann.device_id(), vec![], vec![])).unwrap();
    assert!(
        matches!(r, Event::Joined { replaced: Some(Replaced { needs_confirmation: false, previous_epoch: 2, .. }), epoch: 3, .. }),
        "{r:?}"
    );
    assert!(bob.is_active(&gid).unwrap() && bob.pending_replacements().is_empty());
    // a fresh join (no earlier state) carries no `replaced`
    let mut cat = first("cat@example.com", "cat-device-000000000000");
    know(&mut ann, &cat);
    know(&mut cat, &ann);
    let add = ann.add(&gid, &[entry(&cat)]).unwrap();
    ann.commit_accepted(&gid).unwrap();
    let r = cat.ingest_one(&item(ChangeKind::Welcome, &gid, add.welcome.as_ref().unwrap(), ann.device_id(), vec![], vec![])).unwrap();
    assert!(matches!(r, Event::Joined { replaced: None, .. }), "{r:?}");
}

/// F13: a hostile relay cannot make a client decode and process without bound: an item over 1 MiB and a page over
/// 4 MiB are refused with a clear error, before anything is decrypted.
#[test]
fn oversized_items_and_pages_are_refused() {
    let mut ann = first("ann@example.com", "ann-device-000000000000");
    let mut bob = first("bob@example.com", "bob-device-000000000000");
    know(&mut ann, &bob);
    know(&mut bob, &ann);
    let o = ann.create(&[entry(&bob)]).unwrap();
    let gid = bob.join(o.welcome.as_ref().unwrap()).unwrap();
    let big = item(ChangeKind::App, &gid, &vec![0u8; MAX_ITEM_BYTES + 1], ann.device_id(), vec![], vec![]);
    let e = bob.ingest_one(&big).unwrap_err();
    assert!(matches!(e, CoreError::Refused(ref w) if w.contains("over")), "{e:?}");
    let page: Vec<ChangeItem> =
        (0..5).map(|_| item(ChangeKind::App, &gid, &vec![0u8; 900 * 1024], ann.device_id(), vec![], vec![])).collect();
    assert!(page.iter().map(|i| i.body.len()).sum::<usize>() > MAX_PAGE_BYTES);
    let r = bob.ingest(&page);
    assert_eq!(r.len(), 1, "one error for the whole page");
    assert!(matches!(r[0], Err(CoreError::Refused(ref w)) if w.contains("page")), "{r:?}");
    // a real message still goes through
    let (m, _) = ann.encrypt(&gid, &text(&ann, "small")).unwrap();
    assert!(matches!(bob.ingest_one(&item(ChangeKind::App, &gid, &m, ann.device_id(), vec![], vec![])), Ok(Event::Message { .. })));
}

/// F13: key packages live six months by default (OpenMLS's three left a dormant terminal unreachable), and a client
/// may choose its own lifetime.
#[test]
fn key_packages_live_six_months_by_default() {
    let bob = first("bob@example.com", "bob-device-000000000000");
    let ann = first("ann@example.com", "ann-device-000000000000");
    let kp = ann.verify_key_package(&entry(&bob)).unwrap();
    let lt = kp.life_time();
    let span = lt.not_after() - lt.not_before();
    assert!((DEFAULT_KEY_PACKAGE_LIFETIME_SECS..=DEFAULT_KEY_PACKAGE_LIFETIME_SECS + 3700).contains(&span), "{span}");
    assert_eq!(DEFAULT_KEY_PACKAGE_LIFETIME_SECS, 182 * 86400);
    let short = bob.key_packages_with_lifetime(1, true, 30 * 86400).unwrap().remove(0);
    let kp = ann
        .verify_key_package(&DirectoryEntry { address: "bob@example.com".into(), device_id: bob.device_id().into(), key_package: short })
        .unwrap();
    let span = kp.life_time().not_after() - kp.life_time().not_before();
    assert!((30 * 86400..=30 * 86400 + 3700).contains(&span), "{span}");
    assert!(kp.last_resort());
}
