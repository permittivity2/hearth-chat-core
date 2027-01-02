// The Swift bindings end to end on the iOS simulator, through the relay stub (tests/relay-stub/relay.mjs on the
// Mac's loopback, which the simulator shares): the same scenario as tests/kotlin/Scenario.kt and the web client's
// tests/wasm/scenario.mjs. Each device: a ChatClient over its own ChatStore file in the app container (format v3),
// locked by a 32-byte device key from generateDeviceKey() that the test keeps in memory (the Keychain's stand-in). The relay's address comes from RELAY_URL (xcodebuild passes TEST_RUNNER_RELAY_URL through).
//   tests/swift/run-simulator.sh   (on the Mac: builds, starts the relay, runs xcodebuild test on a simulator)

import CryptoKit
import Foundation
import XCTest
@testable import HearthChat

struct RelayError: Error, CustomStringConvertible { let description: String }

final class Relay {
    let base: String
    init(_ base: String) { self.base = base }
    func call(_ who: String, _ device: String?, _ method: String, _ path: String, _ body: String? = nil) throws -> String {
        var rq = URLRequest(url: URL(string: base + path)!)
        rq.httpMethod = method
        rq.setValue("Bearer \(who)", forHTTPHeaderField: "authorization")
        if let d = device { rq.setValue(d, forHTTPHeaderField: "x-hearth-device") }
        if let b = body { rq.httpBody = Data(b.utf8); rq.setValue("application/json", forHTTPHeaderField: "content-type") }
        let done = DispatchSemaphore(value: 0)
        var out: (Data?, URLResponse?, Error?) = (nil, nil, nil)
        URLSession.shared.dataTask(with: rq) { d, r, e in out = (d, r, e); done.signal() }.resume()
        done.wait()
        if let e = out.2 { throw e }
        let status = (out.1 as? HTTPURLResponse)?.statusCode ?? 0
        let text = String(decoding: out.0 ?? Data(), as: UTF8.self)
        if status != 200 { throw RelayError(description: "\(method) \(path): \(status) \(text)") }
        return text
    }
}

func field(_ json: String, _ name: String) throws -> String {
    let o = try JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any]
    guard let v = o?[name] as? String else { throw RelayError(description: "no \(name) in the answer") }
    return v
}

func enc(_ s: String) -> String { s.addingPercentEncoding(withAllowedCharacters: .alphanumerics) ?? s }

final class Dev {
    let relay: Relay
    let address: String
    let deviceKey: Data
    let path: String
    var store: ChatStore
    var deviceId = ""
    var client: ChatClient
    var cursor = ""
    var read: [String] = []

    init(_ relay: Relay, _ address: String, _ dir: URL) throws {
        self.relay = relay
        deviceKey = try generateDeviceKey()
        self.address = address
        path = dir.appendingPathComponent("\(address).store").path
        store = try ChatStore.open(path: path)
        XCTAssertFalse(try store.exists(), "\(address): no store before first use")
        XCTAssertEqual(deviceKey.count, 32, "\(address): a device key is 32 random bytes")
        try store.createWithDeviceKey(deviceKey: deviceKey)
        deviceId = try field(relay.call(address, nil, "POST", "/chat/devices", #"{"label":"ios","kind":"phone"}"#), "device_id")
        client = try ChatClient(address: address, deviceId: deviceId)
        _ = try api("PUT", "/chat/identity", client.createIdentity(kind: "phone", label: "ios"))
        _ = try api("POST", "/chat/keypackages", client.keyPackagesBody(count: 5))
        try store.saveClient(client: client)
    }

    func api(_ method: String, _ path: String, _ body: String? = nil) throws -> String {
        try relay.call(address, deviceId, method, path, body)
    }
    func trust(_ addrs: [String]) throws {
        for a in addrs { _ = try client.trustIdentity(address: a, answerJson: api("GET", "/chat/identity/\(enc(a))")) }
    }
    @discardableResult
    func sync() throws -> IngestResult {
        let page = try api("GET", "/chat/changes?since=\(enc(cursor))")
        let r = try client.ingest(pageJson: page)
        if !r.listsNeeded.isEmpty { try trust(r.listsNeeded) }
        for e in r.events {
            if case let .message(_, _, _, id, _, _, text?, _, _, _) = e {
                read.append(text)
                try store.index(doc: id, text: text)
            }
        }
        try store.saveClient(client: client)  // before the ack: the relay deletes what every device acked
        if let c = r.cursor { cursor = c }
        if r.items > 0 { _ = try api("POST", "/chat/ack", #"{"cursor":"\#(cursor)"}"#) }
        return r
    }
    @discardableResult
    func send(_ gid: String, _ text: String, _ replyTo: String? = nil) throws -> OutgoingMessage {
        let m = try client.sendText(groupId: gid, text: text, replyTo: replyTo)
        try store.saveClient(client: client)
        _ = try api("POST", "/chat/conversations/\(gid)/messages", m.bodyJson)
        return m
    }
    func commit(_ gid: String, _ body: String) throws {
        try store.saveClient(client: client)
        _ = try api("POST", "/chat/conversations/\(gid)/commits", body)
        try client.commitAccepted(groupId: gid)
        try store.saveClient(client: client)
    }
}

final class ScenarioTests: XCTestCase {
    func testTheScenarioThroughTheRelayStub() throws {
        guard let url = ProcessInfo.processInfo.environment["RELAY_URL"] else {
            throw XCTSkip("RELAY_URL is not set: run tests/swift/run-simulator.sh")
        }
        let relay = Relay(url)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hearth-chat-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let canary = "HEARTH-PLAINTEXT-CANARY-swift-\(UInt64(Date().timeIntervalSince1970 * 1000))"

        XCTAssertEqual(selfTest(), "ok", "the library's self test")
        XCTAssertTrue(alphaNotice().hasPrefix("Hearth Chat is alpha software."))
        XCTAssertEqual(animalNames().count, 24)
        XCTAssertThrowsError(try checkPasscode(passcode: .pin(digits: "12345")), "a 5-digit PIN is refused")
        XCTAssertLessThan(passcodeStrength(passcode: .pin(digits: "123456")), passcodeStrength(passcode: .pin(digits: "402917")))

        XCTAssertEqual(retryDelayMs(failed: 5), 0, "retryDelayMs is inert since 0.3.0")
        let ann = try Dev(relay, "ann@example.com", dir)
        let bob = try Dev(relay, "bob@example.com", dir)
        let cat = try Dev(relay, "cat@example.com", dir)
        XCTAssertTrue(try ann.store.isOpen(), "a new store is open: nothing was typed")

        // ann starts a conversation with bob: a message request on bob's side
        try ann.trust(["bob@example.com", "ann@example.com"])
        let claim = try ann.api("POST", "/chat/keypackages/claim", #"{"addresses":["bob@example.com","ann@example.com"]}"#)
        let created = try ann.client.createConversation(claimJson: claim)
        XCTAssertTrue(created.skippedDevices.isEmpty, "no device of bob's was skipped (all listed)")
        let gid = created.groupId
        try ann.store.saveClient(client: ann.client)
        _ = try ann.api("POST", "/chat/conversations", created.bodyJson)
        var r = try bob.sync()
        guard case let .joined(_, _, _, inviter, request, _, _)? = r.events.first else { return XCTFail("bob did not join") }
        XCTAssertTrue(request, "a first chat from a stranger is a message request")
        XCTAssertEqual(inviter, "ann@example.com")
        XCTAssertEqual(try bob.client.requests(), [gid])
        XCTAssertEqual(try bob.client.checkGroup(groupId: gid), [], "every member is on its account's signed list")
        try bob.client.accept(groupId: gid)

        // both ways, a reply, a name
        let s1 = try ann.send(gid, "hello bob \(canary)")
        try bob.sync()
        XCTAssertTrue(bob.read.contains("hello bob \(canary)"), "bob read ann's message")
        try bob.send(gid, "hello ann", s1.messageId)
        let rn = try bob.client.rename(groupId: gid, name: "Lunch crew")
        try bob.store.saveClient(client: bob.client)
        _ = try bob.api("POST", "/chat/conversations/\(gid)/messages", rn.bodyJson)
        r = try ann.sync()
        XCTAssertTrue(ann.read.contains("hello ann"))
        XCTAssertTrue(r.events.contains { if case let .message(_, _, _, _, _, kind, _, to, _, _) = $0 { return kind == "reply" && to == s1.messageId }; return false }, "ann read bob's reply")
        XCTAssertEqual(try ann.client.conversations().first { $0.groupId == gid }?.name, "Lunch crew")
        XCTAssertEqual(try ann.client.safetyNumber(address: "bob@example.com"), try bob.client.safetyNumber(address: "ann@example.com"))
        XCTAssertEqual(try bob.store.search(query: "hello").count, 1, "bob's search index finds the message")

        // a group of three
        try ann.trust(["cat@example.com"])
        let claim3 = try ann.api("POST", "/chat/keypackages/claim", #"{"addresses":["cat@example.com"]}"#)
        try ann.commit(gid, ann.client.add(groupId: gid, claimJson: claim3))
        r = try cat.sync()
        XCTAssertTrue(r.events.contains { if case let .joined(g, _, _, _, _, _, _) = $0 { return g == gid }; return false }, "cat joined")
        try cat.client.accept(groupId: gid)
        try bob.sync()
        XCTAssertEqual(try bob.client.checkGroup(groupId: gid), [])
        XCTAssertEqual(try cat.client.checkGroup(groupId: gid), [])
        try cat.send(gid, "hi both")
        try ann.sync(); try bob.sync()
        XCTAssertTrue(ann.read.contains("hi both") && bob.read.contains("hi both"), "cat's message reached both")

        // leave, then added back
        for p in try bob.client.leave(groupId: gid) { _ = try bob.api("POST", "/chat/conversations/\(gid)/proposals", p) }
        try bob.store.saveClient(client: bob.client)
        r = try ann.sync()
        XCTAssertTrue(r.events.contains { if case .proposal = $0 { return true }; return false }, "ann sees bob's leave")
        let lc = try ann.client.commitPending(groupId: gid)
        XCTAssertTrue(lc?.contains(bob.deviceId) ?? false, "ann commits bob's leave")
        try ann.commit(gid, lc!)
        r = try bob.sync()
        XCTAssertTrue(r.events.contains { if case let .commit(_, _, _, _, _, removedMe, _) = $0 { return removedMe }; return false }, "bob learns he is out")
        try cat.sync()
        _ = try bob.api("POST", "/chat/keypackages", bob.client.keyPackagesBody(count: 2))
        let claimB = try ann.api("POST", "/chat/keypackages/claim", #"{"addresses":["bob@example.com"]}"#)
        try ann.commit(gid, ann.client.add(groupId: gid, claimJson: claimB))
        r = try bob.sync()
        XCTAssertTrue(r.errors.isEmpty, "\(r.errors)")
        XCTAssertTrue(r.events.contains { if case let .joined(g, _, _, _, _, _, replaced) = $0 { return g == gid && replaced?.needsConfirmation == false }; return false }, "bob is welcomed back (his state was inactive: replaced at once)")
        try cat.sync()
        try ann.send(gid, "welcome back")
        try bob.send(gid, "glad to be back")
        try bob.sync(); try ann.sync(); try cat.sync()
        XCTAssertTrue(bob.read.contains("welcome back") && ann.read.contains("glad to be back") && cat.read.contains("glad to be back"))

        // a wrong key does not open it (and counts nothing); the right one does, at once, after the app ends
        try bob.store.saveClient(client: bob.client)
        try bob.store.closeStore()
        XCTAssertFalse(try bob.store.isOpen())
        bob.store = try ChatStore.open(path: bob.path)
        XCTAssertEqual(try bob.store.format(), .current)
        XCTAssertFalse(try bob.store.isOpen())
        for _ in 0..<5 {
            XCTAssertThrowsError(try bob.store.openWithDeviceKey(deviceKey: generateDeviceKey())) { e in XCTAssertEqual(e as? ChatError, .WrongDeviceKey) }
        }
        try bob.store.openWithDeviceKey(deviceKey: bob.deviceKey)
        bob.client = try bob.store.loadClient()!
        XCTAssertEqual(try bob.client.deviceId(), bob.deviceId)
        try ann.send(gid, "after the restart")
        try bob.sync()
        XCTAssertTrue(bob.read.contains("after the restart"))

        // verified marks
        try bob.client.setVerified(address: "ann@example.com", verified: true)
        try bob.store.saveClient(client: bob.client)
        XCTAssertTrue(try bob.store.loadClient()!.isVerified(address: "ann@example.com"))

        // several threads at once
        let group = DispatchGroup()
        let ok = NSLock(); var good = 0
        for _ in 0..<12 {
            DispatchQueue.global().async(group: group) {
                if (try? cat.client.keyPackagesBody(count: 1).contains("key_packages")) == true, (try? cat.store.keys(ns: "state").isEmpty) == false {
                    ok.lock(); good += 1; ok.unlock()
                }
            }
        }
        group.wait()
        XCTAssertEqual(good, 12, "twelve calls from background queues")

        // typed errors
        XCTAssertThrowsError(try ann.client.ingest(pageJson: "not json")) { e in
            guard case ChatError.Invalid = e else { return XCTFail("\(e)") }
        }

        // nothing in clear in the store files; the canary did reach the clients
        for d in [ann, bob, cat] {
            try d.store.flush()
            let bytes = try Data(contentsOf: URL(fileURLWithPath: d.path))
            for needle in [canary, "Lunch crew", "hello"] {
                XCTAssertNil(bytes.range(of: Data(needle.utf8)), "\(d.address): '\(needle.prefix(12))' not in clear in the store file")
            }
        }
        XCTAssertTrue(bob.read.contains("hello bob \(canary)"))
        try cat.store.erase()
        XCTAssertFalse(FileManager.default.fileExists(atPath: cat.path))
        print("# swift scenario ok; core \(coreVersion())")
    }
}
