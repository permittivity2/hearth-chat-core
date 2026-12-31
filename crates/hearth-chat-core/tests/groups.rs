//! Clients exchanging group messages through an in-memory stand-in for the realm's relay with the server's rules
//! (one ordered log, one cursor per device, the epoch check on commits, a removed device fetches up to its removal
//! and no further, a device never gets its own posts back, proposals in the log, the identity directory). The Perl
//! relay's own tests (t/94-chat-store.t in the hearth repo) check the same rules on PostgreSQL; the sandbox proof runs
//! the real thing end to end.
//!
//! Stage M1 adds: signed device lists (a ghost device the server makes is refused; a stale or forged list is refused),
//! a second device of one account, leaving, message requests, names, and a 50-person conversation.

use std::collections::BTreeMap;

use hearth_chat_core::format::devicelist::SignedDeviceList;
use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DeviceProblem, DirectoryEntry, Event, Outgoing, Proposal, Replaced};

const NOW: u64 = 1_767_000_000_000;

#[derive(Default)]
struct Relay {
    seq: u64,
    log: Vec<ChangeItem>, // commits, proposals and app messages
    welcomes: Vec<(String, ChangeItem)>,
    members: Vec<(Vec<u8>, String, u64, Option<u64>)>, // group, device, joined_seq, left_seq
    epochs: Vec<(Vec<u8>, u64)>,
    key_packages: Vec<(String, String, Vec<u8>)>,
    identities: BTreeMap<String, Vec<u8>>, // address -> signed device list (CBOR), what chat-identity answers
    /// senders whose Welcomes the server flags as message requests (the receiver's chat-settings)
    strangers_flagged: Vec<String>,
}

impl Relay {
    fn next(&mut self) -> u64 {
        self.seq += 1;
        self.seq
    }
    fn epoch(&self, g: &[u8]) -> u64 {
        self.epochs.iter().find(|(x, _)| x == g).map(|(_, e)| *e).unwrap()
    }
    fn set_epoch(&mut self, g: &[u8], e: u64) {
        self.epochs.iter_mut().find(|(x, _)| x == g).unwrap().1 = e
    }
    fn upload(&mut self, d: &Device, n: usize) {
        for kp in d.key_packages(n, false).unwrap() {
            self.key_packages.push((d.identity().address.clone(), d.device_id().to_string(), kp))
        }
    }
    fn identity_set(&mut self, address: &str, signed: &SignedDeviceList) {
        self.identities.insert(address.to_string(), signed.to_cbor());
    }
    fn identity(&self, address: &str) -> SignedDeviceList {
        SignedDeviceList::from_cbor(&self.identities[address]).unwrap()
    }
    fn claim(&mut self, address: &str) -> Vec<DirectoryEntry> {
        let mut out = vec![];
        let mut seen = vec![];
        let mut i = 0;
        while i < self.key_packages.len() {
            let (a, d, _) = &self.key_packages[i];
            if a == address && !seen.contains(d) {
                seen.push(d.clone());
                let (a, d, kp) = self.key_packages.remove(i);
                out.push(DirectoryEntry { address: a, device_id: d, key_package: kp });
            } else {
                i += 1
            }
        }
        out
    }
    fn address_of_device(&self, d: &str) -> String {
        for (a, l) in &self.identities {
            let s = SignedDeviceList::from_cbor(l).unwrap();
            if hearth_chat_core::format::devicelist::DeviceList::from_cbor(&s.list).unwrap().device(d).is_some() {
                return a.clone();
            }
        }
        String::new()
    }
    fn welcome_all(&mut self, sender: &str, o: &Outgoing) {
        let flagged = self.strangers_flagged.contains(&self.address_of_device(sender));
        for d in &o.added {
            let w = self.next();
            let mut item = ChangeItem::new(w, ChangeKind::Welcome, o.group_id.clone(), o.welcome.clone().unwrap(), Some(sender.into()));
            item.request = flagged;
            self.welcomes.push((d.clone(), item));
        }
    }
    fn create(&mut self, creator: &str, o: &Outgoing) {
        let s = self.next();
        self.epochs.push((o.group_id.clone(), o.epoch));
        self.members.push((o.group_id.clone(), creator.to_string(), s, None));
        for d in &o.added {
            self.members.push((o.group_id.clone(), d.clone(), s, None))
        }
        self.welcome_all(creator, o);
    }
    fn is_member(&self, g: &[u8], d: &str) -> bool {
        self.members.iter().any(|(x, y, _, l)| x == g && y == d && l.is_none())
    }
    /// chat-commit: Err(current epoch) on a stale one (the 409)
    fn commit(&mut self, sender: &str, o: &Outgoing) -> Result<u64, u64> {
        assert!(self.is_member(&o.group_id, sender), "only a member commits");
        let cur = self.epoch(&o.group_id);
        if o.epoch != cur {
            return Err(cur);
        }
        let s = self.next();
        let mut item = ChangeItem::new(s, ChangeKind::Commit, o.group_id.clone(), o.commit.clone(), Some(sender.into()));
        item.added_devices = o.added.clone();
        item.removed_devices = o.removed.clone();
        self.log.push(item);
        for m in self.members.iter_mut() {
            if m.0 == o.group_id && o.removed.contains(&m.1) && m.3.is_none() {
                m.3 = Some(s)
            }
        }
        for d in &o.added {
            self.members.push((o.group_id.clone(), d.clone(), s, None))
        }
        self.welcome_all(sender, o);
        self.set_epoch(&o.group_id, cur + 1);
        Ok(s)
    }
    /// chat-proposal: kept in the log like a message, only at the current epoch (a proposal belongs to its epoch)
    fn propose(&mut self, sender: &str, p: &Proposal) -> Result<u64, u64> {
        assert!(self.is_member(&p.group_id, sender));
        let cur = self.epoch(&p.group_id);
        if p.epoch != cur {
            return Err(cur);
        }
        let s = self.next();
        self.log.push(ChangeItem::new(s, ChangeKind::Proposal, p.group_id.clone(), p.body.clone(), Some(sender.into())));
        Ok(s)
    }
    fn send(&mut self, sender: &str, g: &[u8], body: Vec<u8>) -> Result<u64, &'static str> {
        if !self.is_member(g, sender) {
            return Err("not a member");
        }
        let s = self.next();
        self.log.push(ChangeItem::new(s, ChangeKind::App, g.to_vec(), body, Some(sender.into())));
        Ok(s)
    }
    /// chat-changes for a device after a cursor
    fn changes(&self, device: &str, since: u64) -> Vec<ChangeItem> {
        let mut out: Vec<ChangeItem> = self
            .log
            .iter()
            .filter(|i| {
                i.seq > since
                    && i.sender_device.as_deref() != Some(device)
                    && self
                        .members
                        .iter()
                        .any(|(g, d, j, l)| *g == i.group_id && d == device && i.seq > *j && l.map(|l| i.seq <= l).unwrap_or(true))
            })
            .cloned()
            .collect();
        out.extend(self.welcomes.iter().filter(|(d, w)| d == device && w.seq > since).map(|(_, w)| w.clone()));
        out.sort_by_key(|i| i.seq);
        out
    }
}

struct Client {
    dev: Device,
    cursor: u64,
    read: Vec<String>,
    events: Vec<Event>,
}

impl Client {
    /// A first device: its account's identity key, the signed list published, key packages uploaded.
    fn new(r: &mut Relay, address: &str, device: &str, kps: usize) -> Self {
        let mut dev = Device::new(address, device).unwrap();
        let signed = dev.create_account_identity("cli", "test", NOW).unwrap();
        r.identity_set(address, &signed);
        r.upload(&dev, kps);
        Client { dev, cursor: 0, read: vec![], events: vec![] }
    }
    fn id(&self) -> String {
        self.dev.device_id().to_string()
    }
    /// chat-identity for each address, into the trust store
    fn fetch(&mut self, r: &Relay, addresses: &[String]) {
        for a in addresses {
            self.dev.trust_mut().update(a, &r.identity(a), NOW).unwrap();
        }
    }
    fn sync(&mut self, r: &Relay) -> Vec<Result<Event, CoreError>> {
        let items = r.changes(&self.id(), self.cursor);
        if let Some(last) = items.last() {
            self.cursor = last.seq
        }
        let res = self.dev.ingest(&items);
        let need = Device::lists_needed(&res);
        self.fetch(r, &need);
        for e in res.iter().flatten() {
            if let Event::Message { envelope: Envelope { body: Body::Text { text }, .. }, .. } = e {
                self.read.push(text.clone())
            }
            self.events.push(e.clone());
        }
        res
    }
    fn say(&mut self, r: &mut Relay, g: &[u8], text: &str) -> Result<u64, &'static str> {
        let id = MessageId::from_random(self.dev.random().unwrap());
        let (bytes, _epoch) = self.dev.encrypt(g, &Envelope::text(id, NOW, text)).unwrap();
        r.send(&self.id(), g, bytes)
    }
    fn start(&mut self, r: &mut Relay, addresses: &[&str]) -> Vec<u8> {
        let addrs: Vec<String> = addresses.iter().map(|s| s.to_string()).collect();
        self.fetch(r, &addrs);
        let entries: Vec<DirectoryEntry> = addrs.iter().flat_map(|a| r.claim(a)).collect();
        let o = self.dev.create(&entries).unwrap();
        r.create(&self.id(), &o);
        o.group_id
    }
    fn add(&mut self, r: &mut Relay, g: &[u8], address: &str) -> u64 {
        self.fetch(r, &[address.to_string()]);
        let e = r.claim(address);
        let o = self.dev.add(g, &e).unwrap();
        let s = r.commit(&self.id(), &o).unwrap();
        self.dev.commit_accepted(g).unwrap();
        s
    }
}

const CANARY: &str = "HEARTH-PLAINTEXT-CANARY-core-test";

fn pair() -> (Relay, Client, Client, Vec<u8>) {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 3);
    let mut bob = Client::new(&mut r, "bob@example.com", "bob-device-000000000000", 3);
    let g = ann.start(&mut r, &["bob@example.com"]);
    let res = bob.sync(&r);
    assert!(matches!(res[0], Ok(Event::Joined { .. })), "{res:?}");
    let _ = ann.sync(&r);
    (r, ann, bob, g)
}

#[test]
fn two_clients_exchange_messages_both_ways() {
    let (mut r, mut ann, mut bob, g) = pair();
    ann.say(&mut r, &g, &format!("hello bob {CANARY}")).unwrap();
    bob.say(&mut r, &g, "hello ann").unwrap();
    bob.sync(&r);
    ann.sync(&r);
    assert_eq!(bob.read, vec![format!("hello bob {CANARY}")]);
    assert_eq!(ann.read, vec!["hello ann"]);
    assert_eq!(ann.dev.epoch_authenticator(&g).unwrap(), bob.dev.epoch_authenticator(&g).unwrap(), "both see the same group");
    // the sender is the MLS credential's, not something the server said
    let Some(Event::Message { sender, .. }) = bob.events.iter().find(|e| matches!(e, Event::Message { .. })) else { panic!() };
    assert_eq!(sender.address, "ann@example.com");
    // every member is vouched for by its account's signed list
    assert!(ann.dev.check_group(&g).unwrap().is_empty());
    assert!(bob.dev.check_group(&g).unwrap().is_empty());
    // the safety number is the same on both sides
    assert_eq!(ann.dev.safety_number("bob@example.com").unwrap(), bob.dev.safety_number("ann@example.com").unwrap());
    // nothing the relay holds carries the plaintext
    for i in r.log.iter().chain(r.welcomes.iter().map(|(_, w)| w)) {
        assert!(!i.body.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()), "plaintext on the relay");
    }
}

#[test]
fn add_a_third_then_remove_one() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 2);
    ann.add(&mut r, &g, "cat@example.com");
    bob.sync(&r);
    cat.sync(&r);
    assert!(bob.events.iter().any(|e| matches!(e, Event::Commit { added, problems, .. }
            if added.len() == 1 && added[0].address == "cat@example.com"
            && problems == &vec![DeviceProblem::NoList("cat@example.com".into())])));
    // bob's client fetched cat's list (the sync loop does it for NoList) and every member is vouched for now
    assert!(bob.dev.check_group(&g).unwrap().is_empty());
    assert!(cat.dev.check_group(&g).unwrap().is_empty());
    assert_eq!(cat.dev.members(&g).unwrap().len(), 3);
    cat.say(&mut r, &g, "hi from cat").unwrap();
    ann.sync(&r);
    bob.sync(&r);
    assert_eq!(ann.read, vec!["hi from cat"]);
    assert_eq!(bob.read, vec!["hi from cat"]);

    // ann removes bob; bob learns he was removed (he may fetch up to his removal), then nothing more
    let o = ann.dev.remove_account(&g, "bob@example.com").unwrap();
    assert_eq!(o.removed, vec![bob.id()]);
    let removal_seq = r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    bob.sync(&r);
    assert!(bob.events.iter().any(|e| matches!(e, Event::Commit { removed_me: true, .. })));
    assert!(!bob.dev.is_active(&g).unwrap());
    cat.sync(&r);
    let secret = format!("after the removal {CANARY}");
    let seq = ann.say(&mut r, &g, &secret).unwrap();
    assert!(seq > removal_seq);
    assert!(r.changes(&bob.id(), 0).iter().all(|i| i.seq <= removal_seq), "the relay gives bob nothing past his removal");
    assert_eq!(r.send(&bob.id(), &g, vec![1, 2, 3]), Err("not a member"));
    cat.sync(&r);
    assert_eq!(cat.read.last().unwrap(), &secret);
    // handed the ciphertext directly (a leak, a dishonest server), bob still cannot read it
    let leaked = r.log.iter().find(|i| i.seq == seq).unwrap().body.clone();
    assert!(bob.dev.process(&g, &leaked).is_err());
    assert!(!bob.read.contains(&secret));
}

#[test]
fn stale_commit_is_refused_then_retried() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    let mut dan = Client::new(&mut r, "dan@example.com", "dan-device-000000000000", 1);
    ann.fetch(&r, &["cat@example.com".into()]);
    bob.fetch(&r, &["dan@example.com".into()]);
    // ann and bob both change the group at the same epoch; bob's reaches the server first
    let cat_kp = r.claim("cat@example.com");
    let dan_kp = r.claim("dan@example.com");
    let ann_o = ann.dev.add(&g, &cat_kp).unwrap();
    let bob_o = bob.dev.add(&g, &dan_kp).unwrap();
    r.commit(&bob.id(), &bob_o).unwrap();
    bob.dev.commit_accepted(&g).unwrap();
    let cur = r.commit(&ann.id(), &ann_o).unwrap_err();
    assert_eq!(cur, ann_o.epoch + 1, "409: the conversation moved on");
    // ann drops hers, syncs, makes it again
    ann.dev.commit_refused(&g).unwrap();
    ann.sync(&r);
    assert_eq!(ann.dev.epoch(&g).unwrap(), cur);
    r.upload(&cat.dev, 1);
    let again = ann.dev.add(&g, &r.claim("cat@example.com")).unwrap();
    r.commit(&ann.id(), &again).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    for c in [&mut bob, &mut cat, &mut dan] {
        c.sync(&r);
    }
    // a key refresh by one member: everyone follows it
    let up = dan.dev.update(&g).unwrap();
    r.commit(&dan.id(), &up).unwrap();
    dan.dev.commit_accepted(&g).unwrap();
    for c in [&mut ann, &mut bob, &mut cat] {
        c.sync(&r);
    }
    let auth = ann.dev.epoch_authenticator(&g).unwrap();
    assert_eq!(ann.dev.epoch(&g).unwrap(), cur + 2);
    for c in [&bob, &cat, &dan] {
        assert_eq!(c.dev.epoch_authenticator(&g).unwrap(), auth, "everyone agrees after the retry");
        assert_eq!(c.dev.members(&g).unwrap().len(), 4);
        assert!(c.dev.check_group(&g).unwrap().is_empty());
    }
}

#[test]
fn key_packages_and_their_refusals() {
    let ann = Device::new("ann@example.com", "ann-device-000000000000").unwrap();
    let bob = Device::new("bob@example.com", "bob-device-000000000000").unwrap();
    let kps = bob.key_packages(5, false).unwrap();
    assert_eq!(kps.len(), 5);
    assert!(kps.iter().all(|k| k.len() > 200 && k.len() < 1024), "a key package is a few hundred bytes");
    assert_ne!(kps[0], kps[1], "each one is its own");
    let lr = bob.key_packages(1, true).unwrap();
    let kp = ann
        .verify_key_package(&DirectoryEntry {
            address: "bob@example.com".into(),
            device_id: bob.device_id().into(),
            key_package: lr[0].clone(),
        })
        .unwrap();
    assert!(kp.last_resort());
    let good = DirectoryEntry { address: "bob@example.com".into(), device_id: bob.device_id().into(), key_package: kps[0].clone() };
    assert!(ann.verify_key_package(&good).is_ok());
    // with no device list known for bob, the key package is not enough to start a conversation
    assert_eq!(ann.verify_listed_key_package(&good).unwrap_err(), CoreError::Untrusted(DeviceProblem::NoList("bob@example.com".into())));
    // the directory names another device or another account than the key package's credential
    let other_device = DirectoryEntry { device_id: "zzz-device-000000000000".into(), ..good.clone() };
    assert!(matches!(ann.verify_key_package(&other_device), Err(CoreError::Refused(_))));
    let other_account = DirectoryEntry { address: "eve@example.com".into(), ..good.clone() };
    assert!(matches!(ann.verify_key_package(&other_account), Err(CoreError::Refused(_))));
    // a byte of the signature flipped (the last bytes of a key package are its signature)
    let mut bad = good.clone();
    let n = bad.key_package.len();
    bad.key_package[n - 3] ^= 0x40;
    assert!(matches!(ann.verify_key_package(&bad), Err(CoreError::Refused(_))));
    // garbage
    let junk = DirectoryEntry { key_package: vec![0; 40], ..good.clone() };
    assert!(ann.verify_key_package(&junk).is_err());
    // a conversation is never started with a key package that does not verify
    let mut a2 = Device::new("ann@example.com", "ann-device-000000000000").unwrap();
    assert!(a2.create(&[bad]).is_err());
    assert!(a2.groups().is_empty());
}

#[test]
fn a_ghost_device_made_by_the_server_is_never_added() {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 1);
    let _bob = Client::new(&mut r, "bob@example.com", "bob-device-000000000000", 1);
    // the server makes a device of its own in bob's name (its key package is perfectly valid MLS) and hands it out
    // beside bob's real one: injected into the directory, as by hand into the database
    let ghost = Device::new("bob@example.com", "ghost-device-0000000000").unwrap();
    r.upload(&ghost, 1);
    ann.fetch(&r, &["bob@example.com".into()]);
    let entries = r.claim("bob@example.com");
    assert_eq!(entries.len(), 2, "the server's claim answers both");
    // the ghost is not on bob's signed list: it is left out (like a stale device), the conversation is made with bob's
    // real device only
    let o = ann.dev.create(&entries).unwrap();
    assert_eq!(o.skipped, vec!["ghost-device-0000000000".to_string()]);
    assert_eq!(o.added, vec!["bob-device-000000000000".to_string()]);
    assert!(!ann.dev.members(&o.group_id).unwrap().iter().any(|m| m.device_id == "ghost-device-0000000000"), "the ghost is no member");
    // the ghost alone: bob has no current device in that claim -- refused, naming bob
    r.upload(&ghost, 1);
    let only_ghost = r.claim("bob@example.com");
    let e = ann.dev.create(&only_ghost).unwrap_err();
    assert_eq!(e, CoreError::NoCurrentDevice("bob@example.com".into()));
    assert!(e.to_string().contains("set chat up again"));
    // the same device id with a key the list does not name (a key package swapped by the server)
    let swapped = Device::new("bob@example.com", "bob-device-000000000000").unwrap();
    let kp = swapped.key_packages(1, false).unwrap().remove(0);
    let e = ann
        .dev
        .create(&[DirectoryEntry { address: "bob@example.com".into(), device_id: "bob-device-000000000000".into(), key_package: kp }])
        .unwrap_err();
    assert!(matches!(e, CoreError::Untrusted(DeviceProblem::KeyMismatch { .. })), "{e}");
    // and the server cannot cover it with a forged list: signed by a key it made, it is an identity change, refused
    let mut server = Device::new("bob@example.com", "ghost-device-0000000000").unwrap();
    let forged = server.create_account_identity("cli", "ghost", NOW).unwrap();
    assert_eq!(ann.dev.trust_mut().update("bob@example.com", &forged, NOW), Err(CoreError::IdentityChanged("bob@example.com".into())));
    r.upload(&ghost, 1);
    assert!(ann.dev.create(&r.claim("bob@example.com")).is_err());
}

#[test]
fn a_stale_device_list_cannot_bring_a_removed_device_back() {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 1);
    let mut bob = Client::new(&mut r, "bob@example.com", "bob-device-000000000000", 1);
    // bob has a laptop too, then loses it and takes it off his list
    let laptop = Device::new("bob@example.com", "bob-laptop-000000000000").unwrap();
    let v2 = bob.dev.approve_device(laptop.list_entry("web", "laptop"), NOW + 1).unwrap();
    r.identity_set("bob@example.com", &v2);
    ann.fetch(&r, &["bob@example.com".into()]);
    let v3 = bob.dev.revoke_device("bob-laptop-000000000000", NOW + 2).unwrap();
    r.identity_set("bob@example.com", &v3);
    ann.fetch(&r, &["bob@example.com".into()]);
    // the server answers the old list (version 2, validly signed) with the lost laptop's key package
    r.identity_set("bob@example.com", &v2);
    let e = ann.dev.trust_mut().update("bob@example.com", &r.identity("bob@example.com"), NOW).unwrap_err();
    assert!(matches!(e, CoreError::Refused(ref w) if w.contains("stale")), "{e}");
    r.upload(&laptop, 1);
    let o = ann.dev.create(&r.claim("bob@example.com")).unwrap();
    assert_eq!(o.skipped, vec!["bob-laptop-000000000000".to_string()], "the revoked laptop is left out");
    assert!(!ann.dev.members(&o.group_id).unwrap().iter().any(|m| m.device_id == "bob-laptop-000000000000"));
}

#[test]
fn a_second_device_of_one_account() {
    let (mut r, mut ann, mut bob, g) = pair();
    // bob's second device registers; bob's first device (the one with the identity key) approves it
    let mut bob2 =
        Client { dev: Device::new("bob@example.com", "bob-tablet-000000000000").unwrap(), cursor: 0, read: vec![], events: vec![] };
    let signed = bob.dev.approve_device(bob2.dev.list_entry("web", "tablet"), NOW + 1).unwrap();
    r.identity_set("bob@example.com", &signed);
    r.upload(&bob2.dev, 1);
    bob2.fetch(&r, &["bob@example.com".into()]);
    // bob's first device adds the new one to each of his conversations
    assert_eq!(bob.dev.own_devices_missing(&g).unwrap(), vec![bob2.id()]);
    let e: Vec<DirectoryEntry> = r.claim("bob@example.com").into_iter().filter(|e| e.device_id == bob2.id()).collect();
    let o = bob.dev.add(&g, &e).unwrap();
    r.commit(&bob.id(), &o).unwrap();
    bob.dev.commit_accepted(&g).unwrap();
    // ann had bob's old list: the commit names a device she cannot vouch for yet; a fresh fetch settles it
    let items = r.changes(&ann.id(), ann.cursor);
    ann.cursor = items.last().unwrap().seq;
    let res = ann.dev.ingest(&items);
    let Some(Ok(Event::Commit { problems, .. })) = res.last() else { panic!("{res:?}") };
    assert_eq!(problems, &vec![DeviceProblem::NotListed { address: "bob@example.com".into(), device_id: bob2.id() }]);
    assert_eq!(Device::lists_needed(&res), vec!["bob@example.com".to_string()], "a stale copy of a list is fetched again");
    ann.fetch(&r, &["bob@example.com".into()]);
    assert!(ann.dev.check_group(&g).unwrap().is_empty(), "the new list vouches for bob's tablet");
    // the tablet joins: it is bob's own conversation, never a request
    let res = bob2.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: false, .. })), "{res:?}");
    assert!(bob2.dev.check_group(&g).unwrap().is_empty());
    ann.say(&mut r, &g, "to both of bob's devices").unwrap();
    bob.sync(&r);
    bob2.sync(&r);
    assert_eq!(bob.read, vec!["to both of bob's devices"]);
    assert_eq!(bob2.read, vec!["to both of bob's devices"]);
    assert_eq!(ann.dev.accounts(&g).unwrap(), vec!["ann@example.com", "bob@example.com"]);
    // bob leaves from his tablet: both of his devices go, by one commit of ann's
    let ps = bob2.dev.leave(&g).unwrap();
    assert_eq!(ps.len(), 2, "one proposal per device of the account");
    for p in &ps {
        r.propose(&bob2.id(), p).unwrap();
    }
    ann.sync(&r);
    let o = ann.dev.commit_pending(&g).unwrap().unwrap();
    let mut removed = o.removed.clone();
    removed.sort();
    let mut want = vec![bob.id(), bob2.id()];
    want.sort();
    assert_eq!(removed, want);
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    bob.sync(&r);
    bob2.sync(&r);
    assert!(!bob.dev.is_active(&g).unwrap() && !bob2.dev.is_active(&g).unwrap());
    assert_eq!(ann.dev.accounts(&g).unwrap(), vec!["ann@example.com"]);
}

#[test]
fn leaving_by_proposal() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    ann.add(&mut r, &g, "cat@example.com");
    bob.sync(&r);
    cat.sync(&r);
    // bob leaves: a proposal; ann sees it first and commits it
    let ps = bob.dev.leave(&g).unwrap();
    assert_eq!(ps.len(), 1);
    for p in &ps {
        r.propose(&bob.id(), p).unwrap();
    }
    assert_eq!(bob.dev.commit_pending(&g).unwrap(), None, "a leaving device does not commit its own removal");
    let res = ann.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Proposal { removes, .. }) if removes[0].device_id == bob.id()), "{res:?}");
    assert!(ann.dev.has_pending_proposals(&g).unwrap());
    let o = ann.dev.commit_pending(&g).unwrap().expect("a commit");
    assert_eq!(o.removed, vec![bob.id()], "the claim is read from the commit");
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    let res = cat.sync(&r);
    assert!(res.iter().all(|e| e.is_ok()), "the claim matches what cat sees in the commit: {res:?}");
    bob.sync(&r);
    assert!(bob.events.iter().any(|e| matches!(e, Event::Commit { removed_me: true, .. })));
    assert!(!bob.dev.is_active(&g).unwrap());
    bob.dev.forget(&g).unwrap();
    assert!(!bob.dev.has_group(&g));
    cat.say(&mut r, &g, "bob is gone").unwrap();
    ann.sync(&r);
    assert_eq!(ann.read, vec!["bob is gone"]);
    assert_eq!(ann.dev.accounts(&g).unwrap(), vec!["ann@example.com", "cat@example.com"]);
}

#[test]
fn a_leave_that_lost_the_race_is_proposed_again() {
    let (mut r, mut ann, mut bob, g) = pair();
    let _cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    let ps = bob.dev.leave(&g).unwrap();
    // ann commits something else at that epoch first: bob's proposal is of an epoch gone
    ann.add(&mut r, &g, "cat@example.com");
    assert!(r.propose(&bob.id(), &ps[0]).is_err(), "the relay refuses a proposal of an old epoch");
    bob.sync(&r);
    let ps = bob.dev.leave(&g).unwrap();
    r.propose(&bob.id(), &ps[0]).unwrap();
    ann.sync(&r);
    let o = ann.dev.commit_pending(&g).unwrap().unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    bob.sync(&r);
    assert!(!bob.dev.is_active(&g).unwrap());
}

#[test]
fn message_requests_and_names() {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 4);
    let mut bob = Client::new(&mut r, "bob@example.com", "bob-device-000000000000", 4);
    let mut eve = Client::new(&mut r, "eve@example.com", "eve-device-000000000000", 4);
    // bob starts a chat with ann: they have never talked, so it waits in ann's Requests
    let g1 = bob.start(&mut r, &["ann@example.com"]);
    let res = ann.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: true, inviter: Some(i), .. }) if i.address == "bob@example.com"), "{res:?}");
    assert_eq!(ann.dev.requests(), vec![g1.clone()]);
    ann.dev.accept(&g1).unwrap();
    assert!(ann.dev.requests().is_empty());
    // the next conversation bob starts with ann is not a request: they talk already
    let g2 = bob.start(&mut r, &["ann@example.com"]);
    let res = ann.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: false, .. })), "{res:?}");
    // the server's flag (ann's settings: only people she knows) makes it a request whatever the client knows
    r.strangers_flagged.push("bob@example.com".into());
    let g3 = bob.start(&mut r, &["ann@example.com"]);
    let res = ann.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: true, .. })), "{res:?}");
    // a group with a stranger in it, started by someone ann knows, is not a request for ann; it is for eve
    r.strangers_flagged.clear();
    let _g4 = bob.start(&mut r, &["ann@example.com", "eve@example.com"]);
    let res = ann.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: false, .. })), "{res:?}");
    let res = eve.sync(&r);
    assert!(matches!(&res[0], Ok(Event::Joined { request: true, .. })), "{res:?}");
    // names: a group-meta message, seen by every member
    let env = bob.dev.rename(&g2, "Lunch crew", NOW).unwrap();
    let (ct, _) = bob.dev.encrypt(&g2, &env).unwrap();
    r.send(&bob.id(), &g2, ct).unwrap();
    ann.sync(&r);
    assert_eq!(ann.dev.info(&g2).unwrap().name, "Lunch crew");
    assert_eq!(bob.dev.info(&g2).unwrap().name, "Lunch crew");
    // requests and names survive a restart of the device
    let back = Device::restore(&ann.dev.save()).unwrap();
    assert_eq!(back.info(&g2).unwrap().name, "Lunch crew");
    assert_eq!(back.requests(), vec![g3]);
    assert!(back.check_group(&g2).unwrap().is_empty(), "the trust store came back too");
}

#[test]
fn tampered_messages_and_lying_servers_are_caught() {
    let (mut r, mut ann, mut bob, g) = pair();
    ann.say(&mut r, &g, "intact").unwrap();
    let mut item = r.changes(&bob.id(), bob.cursor).pop().unwrap();
    let n = item.body.len();
    item.body[n - 5] ^= 1;
    assert!(bob.dev.ingest_one(&item).is_err(), "a flipped ciphertext byte does not decrypt");

    // the server claims a commit added nobody, but it adds cat: bob refuses it and stays where he was
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    let seq = ann.add(&mut r, &g, "cat@example.com");
    let mut lie = r.log.iter().find(|i| i.seq == seq).unwrap().clone();
    lie.added_devices = vec![];
    let before = bob.dev.epoch(&g).unwrap();
    assert!(matches!(bob.dev.ingest_one(&lie), Err(CoreError::ServerLied(_))));
    assert_eq!(bob.dev.epoch(&g).unwrap(), before, "a commit the server lied about is not merged");
    // (the message's key is spent once decrypted: the refused commit cannot be taken in later -- the app shows the
    // conversation as broken by the server and offers to start it again; it never quietly accepts the change)
    let _ = cat.sync(&r);
    // a device is never handed its own post
    let own = ChangeItem { sender_device: Some(bob.id()), ..lie };
    assert!(bob.dev.ingest_one(&own).is_err());
}

#[test]
fn state_survives_save_and_restore() {
    let (mut r, mut ann, bob, g) = pair();
    let saved = bob.dev.save();
    drop(bob);
    let mut bob = Client { dev: Device::restore(&saved).unwrap(), cursor: 0, read: vec![], events: vec![] };
    bob.cursor = r.changes(&bob.id(), 0).iter().filter(|i| i.kind == ChangeKind::Welcome).map(|i| i.seq).max().unwrap();
    ann.say(&mut r, &g, "after a restart").unwrap();
    bob.sync(&r);
    assert_eq!(bob.read, vec!["after a restart"]);
    assert_eq!(bob.dev.groups(), vec![g.clone()]);
    assert!(bob.dev.account().is_some(), "the identity key came back");
    bob.say(&mut r, &g, "still here").unwrap();
    ann.sync(&r);
    assert_eq!(ann.read, vec!["still here"]);
    assert!(Device::restore(&saved[..saved.len() / 2]).is_err(), "a cut state is refused");
}

#[test]
fn fifty_people_and_no_more() {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 1);
    let mut others: Vec<Client> =
        (1..50).map(|i| Client::new(&mut r, &format!("p{i:02}@example.com"), &format!("p{i:02}-device-0000000000000"), 1)).collect();
    let addrs: Vec<String> = others.iter().map(|c| c.dev.identity().address.clone()).collect();
    let t = std::time::Instant::now();
    let refs: Vec<&str> = addrs.iter().map(|s| s.as_str()).collect();
    let g = ann.start(&mut r, &refs);
    let made = t.elapsed();
    assert_eq!(ann.dev.accounts(&g).unwrap().len(), 50);
    let welcome_bytes = r.welcomes[0].1.body.len();
    let t = std::time::Instant::now();
    for c in others.iter_mut() {
        let res = c.sync(&r);
        assert!(matches!(&res[0], Ok(Event::Joined { .. })), "{res:?}");
        assert!(c.dev.check_group(&g).unwrap().is_empty());
    }
    let joined = t.elapsed() / 49;
    let t = std::time::Instant::now();
    ann.say(&mut r, &g, "hello all fifty").unwrap();
    for c in others.iter_mut() {
        c.sync(&r);
        assert_eq!(c.read, vec!["hello all fifty"]);
    }
    let read = t.elapsed() / 49;
    // the 51st person is refused
    let mut extra = Client::new(&mut r, "p50@example.com", "p50-device-0000000000000", 1);
    ann.fetch(&r, &["p50@example.com".into()]);
    let e = ann.dev.add(&g, &r.claim("p50@example.com")).unwrap_err();
    assert_eq!(e, CoreError::TooManyMembers(51));
    // one is removed, then there is room
    let t = std::time::Instant::now();
    let o = ann.dev.remove_account(&g, "p49@example.com").unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    let removed = t.elapsed();
    r.upload(&extra.dev, 1);
    ann.add(&mut r, &g, "p50@example.com");
    extra.sync(&r);
    assert_eq!(extra.dev.accounts(&g).unwrap().len(), 50);
    for c in others.iter_mut().take(3) {
        c.sync(&r);
    }
    assert_eq!(others[0].dev.epoch_authenticator(&g).unwrap(), extra.dev.epoch_authenticator(&g).unwrap());
    println!("50 people: made {made:?} (welcome {welcome_bytes} B), a joiner {joined:?}, a reader {read:?}, a removal {removed:?}");
    // creating with 51 at once is refused before anything is made
    let mut zed = Client::new(&mut r, "zed@example.com", "zed-device-0000000000000", 1);
    let mut all: Vec<String> = addrs.clone();
    all.push("p50@example.com".into());
    zed.fetch(&r, &all);
    for c in others.iter() {
        r.upload(&c.dev, 1);
    }
    r.upload(&extra.dev, 1);
    let entries: Vec<DirectoryEntry> = all.iter().flat_map(|a| r.claim(a)).collect();
    assert_eq!(zed.dev.create(&entries).unwrap_err(), CoreError::TooManyMembers(51));
}

#[test]
fn leave_then_readded_then_messages() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    ann.add(&mut r, &g, "cat@example.com");
    bob.sync(&r);
    cat.sync(&r);
    // bob leaves; ann commits it; bob learns he is out (his old state stays, inactive: the web client keeps it)
    for p in bob.dev.leave(&g).unwrap() {
        r.propose(&bob.id(), &p).unwrap();
    }
    ann.sync(&r);
    let o = ann.dev.commit_pending(&g).unwrap().unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    bob.sync(&r);
    cat.sync(&r);
    assert!(!bob.dev.is_active(&g).unwrap());
    ann.say(&mut r, &g, "while bob was away").unwrap();
    // ann adds bob back: the Welcome is for the same conversation id; bob's stale state is replaced
    r.upload(&bob.dev, 1);
    ann.add(&mut r, &g, "bob@example.com");
    let res = bob.sync(&r);
    assert!(res.iter().any(|e| matches!(e, Ok(Event::Joined { group_id, .. }) if *group_id == g)), "{res:?}");
    assert!(bob.dev.is_active(&g).unwrap());
    assert!(!bob.read.contains(&"while bob was away".to_string()), "what was said while he was out stays unreadable");
    cat.sync(&r);
    ann.say(&mut r, &g, "welcome back").unwrap();
    bob.say(&mut r, &g, "glad to be back").unwrap();
    bob.sync(&r);
    ann.sync(&r);
    cat.sync(&r);
    assert!(bob.read.contains(&"welcome back".to_string()));
    assert!(ann.read.contains(&"glad to be back".to_string()));
    assert!(cat.read.contains(&"glad to be back".to_string()));
    assert_eq!(bob.dev.epoch_authenticator(&g).unwrap(), ann.dev.epoch_authenticator(&g).unwrap());
    // and it survives a restart of bob's device
    let back = Device::restore(&bob.dev.save()).unwrap();
    assert!(back.is_active(&g).unwrap());
}

#[test]
fn removed_while_away_readded_while_away_then_the_device_syncs() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    ann.add(&mut r, &g, "cat@example.com");
    bob.sync(&r);
    cat.sync(&r);
    let bob_epoch = bob.dev.epoch(&g).unwrap();
    // bob is away: ann removes him, they talk, ann adds him back
    let o = ann.dev.remove_account(&g, "bob@example.com").unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    ann.say(&mut r, &g, "while bob was away").unwrap();
    r.upload(&bob.dev, 1);
    ann.add(&mut r, &g, "bob@example.com");
    cat.sync(&r);
    // bob comes back: the relay hands him only the new Welcome (he never sees the removal); his state still looks
    // active at the old epoch, the Welcome is later. Since 0.1.2 the core cannot tell this from a fork a member built
    // under the same id: the Welcome waits for bob's word, his live state stands meanwhile
    let welcome = r.welcomes.iter().rev().find(|(d, _)| *d == bob.id()).unwrap().1.clone();
    assert!(bob.dev.is_active(&g).unwrap());
    let ev = bob.dev.ingest_one(&welcome).unwrap();
    let Event::Joined { replaced: Some(rep), epoch, .. } = &ev else { panic!("{ev:?}") };
    assert!(rep.needs_confirmation && rep.previous_epoch == bob_epoch && *epoch > bob_epoch, "{ev:?}");
    assert_eq!(bob.dev.epoch(&g).unwrap(), bob_epoch, "nothing replaced yet");
    assert_eq!(bob.dev.pending_replacements(), vec![g.clone()]);
    // the pending Welcome survives a restart of the device, then bob confirms
    bob.dev = Device::restore(&bob.dev.save()).unwrap();
    let ev = bob.dev.confirm_replace(&g).unwrap();
    assert!(matches!(&ev, Event::Joined { replaced: Some(Replaced { needs_confirmation: false, .. }), .. }), "{ev:?}");
    assert!(bob.dev.pending_replacements().is_empty());
    assert!(bob.dev.epoch(&g).unwrap() > bob_epoch);
    bob.cursor = welcome.seq;
    ann.say(&mut r, &g, "welcome back").unwrap();
    cat.say(&mut r, &g, "hi again").unwrap();
    bob.sync(&r);
    assert!(bob.read.contains(&"welcome back".to_string()) && bob.read.contains(&"hi again".to_string()));
    assert!(!bob.read.contains(&"while bob was away".to_string()));
    bob.say(&mut r, &g, "back").unwrap();
    ann.sync(&r);
    cat.sync(&r);
    assert!(ann.read.contains(&"back".to_string()) && cat.read.contains(&"back".to_string()));
    // the same Welcome again (a replay: not later than his state now) is refused and changes nothing
    let e = bob.dev.epoch(&g).unwrap();
    assert!(bob.dev.ingest_one(&welcome).is_err());
    assert_eq!(bob.dev.epoch(&g).unwrap(), e);
    assert!(bob.dev.is_active(&g).unwrap());
}

#[test]
fn a_garbled_later_welcome_changes_nothing_and_keeps_the_key_package() {
    let (mut r, mut ann, mut bob, g) = pair();
    let _cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 1);
    ann.add(&mut r, &g, "cat@example.com");
    bob.sync(&r);
    // a later Welcome for bob (removed and re-added while away), damaged on the way: the last byte is the tag of the
    // encrypted group info, which OpenMLS opens only after it has deleted the key package
    let o = ann.dev.remove_account(&g, "bob@example.com").unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    r.upload(&bob.dev, 1);
    ann.add(&mut r, &g, "bob@example.com");
    let welcome = r.welcomes.iter().rev().find(|(d, _)| *d == bob.id()).unwrap().1.clone();
    let before = (bob.dev.epoch(&g).unwrap(), bob.dev.epoch_authenticator(&g).unwrap(), bob.dev.save());
    let mut garbled = welcome.clone();
    *garbled.body.last_mut().unwrap() ^= 1;
    assert!(bob.dev.ingest_one(&garbled).is_err());
    assert_eq!(bob.dev.epoch(&g).unwrap(), before.0, "nothing changed");
    assert_eq!(bob.dev.epoch_authenticator(&g).unwrap(), before.1);
    assert_eq!(bob.dev.save(), before.2, "the saved state is byte for byte the same (the key package is still there)");
    // a Welcome the relay made up (another device's Welcome, or random bytes) changes nothing either
    let mut forged = welcome.clone();
    forged.body = vec![0u8; 400];
    assert!(bob.dev.ingest_one(&forged).is_err());
    assert_eq!(bob.dev.save(), before.2);
    // the intact Welcome then joins: the key package was not lost (bob never saw his removal, so his state is still
    // active and the Welcome waits for his word first: 0.1.2)
    assert!(matches!(bob.dev.ingest_one(&welcome), Ok(Event::Joined { replaced: Some(Replaced { needs_confirmation: true, .. }), .. })));
    assert!(matches!(bob.dev.confirm_replace(&g), Ok(Event::Joined { .. })));
    bob.cursor = welcome.seq;
    ann.say(&mut r, &g, "after the damaged one").unwrap();
    bob.sync(&r);
    assert!(bob.read.contains(&"after the damaged one".to_string()));
}

#[test]
fn an_account_set_up_again_with_a_new_identity() {
    let mut r = Relay::default();
    let mut ann = Client::new(&mut r, "ann@example.com", "ann-device-000000000000", 3);
    let mut bob_old = Client::new(&mut r, "bob@example.com", "bob-old-device-00000000", 3);
    // ann and bob talk with bob's old phone
    let g_old = ann.start(&mut r, &["bob@example.com"]);
    bob_old.sync(&r);
    // bob reinstalls: a new device, a NEW identity key and list; the old device stays registered on the relay with
    // its key packages (nobody removed it)
    let mut bob = Client::new(&mut r, "bob@example.com", "bob-new-device-00000000", 3);
    // his new device lists the relay's devices of his account and finds the old one to remove
    let relay_devices = vec![bob_old.id(), bob.id()];
    assert_eq!(bob.dev.stale_own_devices(&relay_devices).unwrap(), vec![bob_old.id()]);
    // a third party who never met bob starts a chat: the old device is skipped, it works
    let mut cat = Client::new(&mut r, "cat@example.com", "cat-device-000000000000", 3);
    cat.fetch(&r, &["bob@example.com".into()]);
    let entries = r.claim("bob@example.com");
    assert_eq!(entries.len(), 2, "the relay still hands out the old device's key package");
    let o = cat.dev.create(&entries).unwrap();
    assert_eq!(o.skipped, vec![bob_old.id()]);
    assert_eq!(o.added, vec![bob.id()]);
    r.create(&cat.id(), &o);
    let g = o.group_id.clone();
    bob.sync(&r);
    cat.say(&mut r, &g, "hello new bob").unwrap();
    bob.sync(&r);
    assert_eq!(bob.read, vec!["hello new bob"]);
    bob.say(&mut r, &g, "hello cat").unwrap();
    cat.sync(&r);
    assert_eq!(cat.read, vec!["hello cat"]);
    assert!(r.changes(&bob_old.id(), 0).iter().all(|i| i.group_id != g), "the old device gets nothing of it");
    // ann knew bob's OLD identity: the new list is an identity change she accepts; then a new chat works too
    assert_eq!(
        ann.dev.trust_mut().update("bob@example.com", &r.identity("bob@example.com"), NOW),
        Err(CoreError::IdentityChanged("bob@example.com".into()))
    );
    ann.dev.trust_mut().accept_identity_change("bob@example.com", &r.identity("bob@example.com"), NOW).unwrap();
    let o2 = ann.dev.create(&r.claim("bob@example.com")).unwrap();
    assert_eq!(o2.skipped, vec![bob_old.id()]);
    r.create(&ann.id(), &o2);
    bob.sync(&r);
    ann.say(&mut r, &o2.group_id, "welcome back bob").unwrap();
    bob.sync(&r);
    assert!(bob.read.contains(&"welcome back bob".to_string()));
    // in the OLD conversation, bob's old device is now stale for ann: hidden from her view, and she removes it
    assert_eq!(ann.dev.stale_members(&g_old).unwrap().iter().map(|m| m.device_id.clone()).collect::<Vec<_>>(), vec![bob_old.id()]);
    assert!(!ann.dev.listed_members(&g_old).unwrap().iter().any(|m| m.device_id == bob_old.id()));
    // (0.1.2: only with bob's list fetched again within two minutes -- ann took his new list in just now at NOW)
    let rm = ann.dev.remove_stale(&g_old, NOW + 1).unwrap().unwrap();
    assert_eq!(rm.removed, vec![bob_old.id()]);
    r.commit(&ann.id(), &rm).unwrap();
    ann.dev.commit_accepted(&g_old).unwrap();
    assert!(ann.dev.remove_stale(&g_old, NOW + 1).unwrap().is_none());
    // a swapped key on bob's LISTED new device is still refused (an attack, not staleness)
    let swapped = Device::new("bob@example.com", &bob.id()).unwrap();
    let kp = swapped.key_packages(1, false).unwrap().remove(0);
    let e = cat.dev.create(&[DirectoryEntry { address: "bob@example.com".into(), device_id: bob.id(), key_package: kp }]).unwrap_err();
    assert!(matches!(e, CoreError::Untrusted(DeviceProblem::KeyMismatch { .. })), "{e}");
    // and a claim with only the old device: bob has no current device -- the error names him
    let only_old: Vec<DirectoryEntry> = {
        r.upload(&bob_old.dev, 1);
        r.claim("bob@example.com").into_iter().filter(|e| e.device_id == bob_old.id()).collect()
    };
    assert_eq!(cat.dev.create(&only_old).unwrap_err(), CoreError::NoCurrentDevice("bob@example.com".into()));
}
