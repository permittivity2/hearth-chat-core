//! Clients exchanging group messages through an in-memory stand-in for the realm's relay with the server's rules
//! (one ordered log, one cursor per device, the epoch check on commits, a removed device fetches up to its removal
//! and no further, a device never gets its own posts back). The Perl relay's own tests (t/94-chat-store.t in the
//! hearth repo) check the same rules on PostgreSQL; the sandbox proof runs the real thing end to end.

use hearth_chat_core::format::envelope::{Body, Envelope};
use hearth_chat_core::format::ids::MessageId;
use hearth_chat_core::{ChangeItem, ChangeKind, CoreError, Device, DirectoryEntry, Event, Outgoing};

#[derive(Default)]
struct Relay {
    seq: u64,
    log: Vec<ChangeItem>, // commits and app messages
    welcomes: Vec<(String, ChangeItem)>,
    members: Vec<(Vec<u8>, String, u64, Option<u64>)>, // group, device, joined_seq, left_seq
    epochs: Vec<(Vec<u8>, u64)>,
    key_packages: Vec<(String, String, Vec<u8>)>,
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
    fn create(&mut self, creator: &str, o: &Outgoing) {
        let s = self.next();
        self.epochs.push((o.group_id.clone(), o.epoch));
        self.members.push((o.group_id.clone(), creator.to_string(), s, None));
        for d in &o.added {
            self.members.push((o.group_id.clone(), d.clone(), s, None))
        }
        for d in &o.added {
            let w = self.next();
            self.welcomes.push((
                d.clone(),
                ChangeItem {
                    seq: w,
                    kind: ChangeKind::Welcome,
                    group_id: o.group_id.clone(),
                    body: o.welcome.clone().unwrap(),
                    sender_device: Some(creator.into()),
                    added_devices: vec![],
                    removed_devices: vec![],
                },
            ));
        }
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
        self.log.push(ChangeItem {
            seq: s,
            kind: ChangeKind::Commit,
            group_id: o.group_id.clone(),
            body: o.commit.clone(),
            sender_device: Some(sender.into()),
            added_devices: o.added.clone(),
            removed_devices: o.removed.clone(),
        });
        for m in self.members.iter_mut() {
            if m.0 == o.group_id && o.removed.contains(&m.1) && m.3.is_none() {
                m.3 = Some(s)
            }
        }
        for d in &o.added {
            self.members.push((o.group_id.clone(), d.clone(), s, None))
        }
        for d in &o.added {
            let w = self.next();
            self.welcomes.push((
                d.clone(),
                ChangeItem {
                    seq: w,
                    kind: ChangeKind::Welcome,
                    group_id: o.group_id.clone(),
                    body: o.welcome.clone().unwrap(),
                    sender_device: Some(sender.into()),
                    added_devices: vec![],
                    removed_devices: vec![],
                },
            ));
        }
        self.set_epoch(&o.group_id, cur + 1);
        Ok(s)
    }
    fn send(&mut self, sender: &str, g: &[u8], body: Vec<u8>) -> Result<u64, &'static str> {
        if !self.is_member(g, sender) {
            return Err("not a member");
        }
        let s = self.next();
        self.log.push(ChangeItem {
            seq: s,
            kind: ChangeKind::App,
            group_id: g.to_vec(),
            body,
            sender_device: Some(sender.into()),
            added_devices: vec![],
            removed_devices: vec![],
        });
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
    fn new(address: &str, device: &str) -> Self {
        Client { dev: Device::new(address, device).unwrap(), cursor: 0, read: vec![], events: vec![] }
    }
    fn id(&self) -> String {
        self.dev.device_id().to_string()
    }
    fn sync(&mut self, r: &Relay) -> Vec<Result<Event, CoreError>> {
        let items = r.changes(&self.id(), self.cursor);
        if let Some(last) = items.last() {
            self.cursor = last.seq
        }
        let res = self.dev.ingest(&items);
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
        let (bytes, _epoch) = self.dev.encrypt(g, &Envelope::text(id, 1_767_000_000_000, text)).unwrap();
        r.send(&self.id(), g, bytes)
    }
}

const CANARY: &str = "HEARTH-PLAINTEXT-CANARY-core-test";

fn pair() -> (Relay, Client, Client, Vec<u8>) {
    let mut r = Relay::default();
    let mut ann = Client::new("ann@example.com", "ann-device-000000000000");
    let mut bob = Client::new("bob@example.com", "bob-device-000000000000");
    r.upload(&bob.dev, 3);
    let entries = r.claim("bob@example.com");
    assert_eq!(entries.len(), 1);
    let o = ann.dev.create(&entries).unwrap();
    assert_eq!(o.added, vec![bob.id()]);
    r.create(&ann.id(), &o);
    let res = bob.sync(&r);
    assert!(matches!(res[0], Ok(Event::Joined { .. })), "{res:?}");
    let _ = ann.sync(&r);
    (r, ann, bob, o.group_id)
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
    // nothing the relay holds carries the plaintext
    for i in r.log.iter().chain(r.welcomes.iter().map(|(_, w)| w)) {
        assert!(!i.body.windows(CANARY.len()).any(|w| w == CANARY.as_bytes()), "plaintext on the relay");
    }
}

#[test]
fn add_a_third_then_remove_one() {
    let (mut r, mut ann, mut bob, g) = pair();
    let mut cat = Client::new("cat@example.com", "cat-device-000000000000");
    r.upload(&cat.dev, 2);
    let e = r.claim("cat@example.com");
    let o = ann.dev.add(&g, &e).unwrap();
    r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
    bob.sync(&r);
    cat.sync(&r);
    assert!(bob
        .events
        .iter()
        .any(|e| matches!(e, Event::Commit { added, .. } if added.len() == 1 && added[0].address == "cat@example.com")));
    assert_eq!(cat.dev.members(&g).unwrap().len(), 3);
    cat.say(&mut r, &g, "hi from cat").unwrap();
    ann.sync(&r);
    bob.sync(&r);
    assert_eq!(ann.read, vec!["hi from cat"]);
    assert_eq!(bob.read, vec!["hi from cat"]);

    // ann removes bob; bob learns he was removed (he may fetch up to his removal), then nothing more
    let o = ann.dev.remove(&g, &[bob.id()]).unwrap();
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
    let mut cat = Client::new("cat@example.com", "cat-device-000000000000");
    let mut dan = Client::new("dan@example.com", "dan-device-000000000000");
    r.upload(&cat.dev, 1);
    r.upload(&dan.dev, 1);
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
fn tampered_messages_and_lying_servers_are_caught() {
    let (mut r, mut ann, mut bob, g) = pair();
    ann.say(&mut r, &g, "intact").unwrap();
    let mut item = r.changes(&bob.id(), bob.cursor).pop().unwrap();
    let n = item.body.len();
    item.body[n - 5] ^= 1;
    assert!(bob.dev.ingest_one(&item).is_err(), "a flipped ciphertext byte does not decrypt");

    // the server claims a commit added nobody, but it adds cat: bob refuses it and stays where he was
    let mut cat = Client::new("cat@example.com", "cat-device-000000000000");
    r.upload(&cat.dev, 1);
    let o = ann.dev.add(&g, &r.claim("cat@example.com")).unwrap();
    let seq = r.commit(&ann.id(), &o).unwrap();
    ann.dev.commit_accepted(&g).unwrap();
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
    bob.say(&mut r, &g, "still here").unwrap();
    ann.sync(&r);
    assert_eq!(ann.read, vec!["still here"]);
    assert!(Device::restore(&saved[..saved.len() / 2]).is_err(), "a cut state is refused");
}
