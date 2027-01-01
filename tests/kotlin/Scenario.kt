// The Kotlin bindings end to end on the JVM, through the relay stub (tests/relay-stub/relay.mjs) over HTTP: the same
// scenario as the web client's (tests/wasm/scenario.mjs), plus a group of three, the restart rule, the two-step calls
// and calls from several threads. Each device: a ChatClient over its own ChatStore file, whose DeviceSecret is a
// Kotlin HMAC key (the Android Keystore's stand-in on a JVM) and whose BootIdProvider the test can "restart".
// Checks: the canary reaches the clients and is in none of the store files.
//   tests/kotlin/run.sh   (builds the host library, generates the bindings, compiles this, starts the relay, runs)

import com.silverliningsllc.hearth.chat.core.*
import java.io.File
import java.net.URI
import java.net.URLEncoder
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.security.SecureRandom
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

var failures = 0
fun check(cond: Boolean, what: String) {
    println("${if (cond) "ok" else "NOT OK"} - $what")
    if (!cond) failures++
}

class Relay(val base: String) {
    private val http = HttpClient.newHttpClient()
    fun call(who: String, device: String?, method: String, path: String, body: String? = null): String {
        val b = HttpRequest.newBuilder(URI.create(base + path)).header("authorization", "Bearer $who")
        if (device != null) b.header("x-hearth-device", device)
        if (body != null) b.header("content-type", "application/json")
        b.method(method, if (body != null) HttpRequest.BodyPublishers.ofString(body) else HttpRequest.BodyPublishers.noBody())
        val r = http.send(b.build(), HttpResponse.BodyHandlers.ofString())
        if (r.statusCode() != 200) throw IllegalStateException("$method $path: ${r.statusCode()} ${r.body()}")
        return r.body()
    }
}

/** The Keystore's stand-in: an HMAC-SHA-256 key that stays in this object (on Android: a hardware-backed key). */
class HmacSecret : DeviceSecret {
    private val key = ByteArray(32).also { SecureRandom().nextBytes(it) }
    @Volatile var calls = 0
    override fun mix(challenge: ByteArray): ByteArray {
        calls++
        val m = Mac.getInstance("HmacSHA256")
        m.init(SecretKeySpec(key, "HmacSHA256"))
        return m.doFinal(challenge)
    }
}

class TestBoot(@Volatile var id: String) : BootIdProvider {
    override fun bootId(): String = id
}

fun field(json: String, name: String): String =
    Regex("\"$name\"\\s*:\\s*\"([^\"]*)\"").find(json)?.groupValues?.get(1) ?: error("no $name in the answer")

class Dev(val relay: Relay, val address: String, val dir: File, val passcode: Passcode, window: UnlockWindow) {
    val secret = HmacSecret()
    val boot = TestBoot("boot-1")
    val path = File(dir, "$address.store").path
    var store: ChatStore = ChatStore.open(path, secret, boot)
    val deviceId: String
    var client: ChatClient
    var cursor = ""
    val read = mutableListOf<String>()

    init {
        check(!store.exists(), "$address: no store before first use")
        store.create(passcode, window, 0u)
        deviceId = field(relay.call(address, null, "POST", "/chat/devices", """{"label":"jvm","kind":"phone"}"""), "device_id")
        client = ChatClient(address, deviceId)
        api("PUT", "/chat/identity", client.createIdentity("phone", "jvm"))
        api("POST", "/chat/keypackages", client.keyPackagesBody(5u))
        store.saveClient(client)
    }

    fun api(method: String, path: String, body: String? = null) = relay.call(address, deviceId, method, path, body)

    fun trust(vararg addrs: String) {
        for (a in addrs) client.trustIdentity(a, api("GET", "/chat/identity/${URLEncoder.encode(a, "UTF-8")}"))
    }

    fun sync(): IngestResult {
        val page = api("GET", "/chat/changes?since=${URLEncoder.encode(cursor, "UTF-8")}")
        val r = client.ingest(page)
        if (r.listsNeeded.isNotEmpty()) trust(*r.listsNeeded.toTypedArray())
        for (e in r.events) if (e is ChatEvent.Message && e.text != null) {
            read.add(e.text!!)
            store.index(e.id, e.text!!)
        }
        // saved (and flushed) before the ack: the relay deletes what every device acked
        store.saveClient(client)
        if (r.cursor != null) cursor = r.cursor!!
        if (r.items > 0u) api("POST", "/chat/ack", """{"cursor":"$cursor"}""")
        return r
    }

    fun send(gid: String, text: String, replyTo: String? = null): OutgoingMessage {
        val m = client.sendText(gid, text, replyTo)
        store.saveClient(client) // the ratchet moved: written before anything leaves
        api("POST", "/chat/conversations/$gid/messages", m.bodyJson)
        return m
    }

    fun commit(gid: String, body: String) {
        store.saveClient(client)
        api("POST", "/chat/conversations/$gid/commits", body)
        client.commitAccepted(gid)
        store.saveClient(client)
    }
}

inline fun <reified T : Throwable> throws(block: () -> Unit): T? =
    try { block(); null } catch (e: Throwable) { if (e is T) e else throw e }

fun main(args: Array<String>) {
    val relay = Relay(args[0])
    val dir = File(args[1]).also { it.mkdirs() }
    val canary = "HEARTH-PLAINTEXT-CANARY-kotlin-${System.nanoTime()}"
    val t0 = System.currentTimeMillis()

    check(selfTest() == "ok", "the library's self test (core ${coreVersion()})")
    check(alphaNotice().startsWith("Hearth Chat is alpha software."), "the alpha notice is the core's constant")
    check(animalNames().size == 24 && passcodeRules().minPinDigits == 6u, "the passcode helpers")
    check(throws<ChatException.Passcode> { checkPasscode(Passcode.Pin("12345")) } != null, "a 5-digit PIN is refused")
    check(passcodeStrength(Passcode.Pin("123456")) < passcodeStrength(Passcode.Pin("402917")), "the strength meter sees a run")

    val annPass = Passcode.Words("abacus zoning hurry mango")
    val bobPass = Passcode.Passphrase("correct horse battery staple")
    val ann = Dev(relay, "ann@example.com", dir, annPass, UnlockWindow.EVERY_OPEN)
    val bob = Dev(relay, "bob@example.com", dir, bobPass, UnlockWindow.DAILY)
    val cat = Dev(relay, "cat@example.com", dir, Passcode.Words("abdomen zoom hurry mango"), UnlockWindow.WEEKLY)
    check(ann.secret.calls >= 1 && bob.secret.calls >= 2, "the stores asked the device secret (the wrap; the cached unlock for daily)")

    // ann starts a conversation with bob: a message request on bob's side
    ann.trust("bob@example.com", "ann@example.com")
    val claim = ann.api("POST", "/chat/keypackages/claim", """{"addresses":["bob@example.com","ann@example.com"]}""")
    val created = ann.client.createConversation(claim)
    check(created.skippedDevices.isEmpty(), "no device of bob's was skipped (all listed)")
    val gid = created.groupId
    ann.store.saveClient(ann.client)
    ann.api("POST", "/chat/conversations", created.bodyJson)
    var r = bob.sync()
    val joined = r.events.firstOrNull() as? ChatEvent.Joined
    check(joined != null && joined.request && joined.inviter == "ann@example.com", "bob joined; a first chat from a stranger is a message request")
    check(bob.client.requests() == listOf(gid), "it waits in Requests")
    check(bob.client.checkGroup(gid).isEmpty(), "every member is on its account's signed device list")
    bob.client.accept(gid)

    // both ways, a reply, a name
    val s1 = ann.send(gid, "hello bob $canary")
    bob.sync()
    check(bob.read.contains("hello bob $canary"), "bob read ann's message")
    bob.send(gid, "hello ann", s1.messageId)
    val rn = bob.client.rename(gid, "Lunch crew")
    bob.store.saveClient(bob.client)
    bob.api("POST", "/chat/conversations/$gid/messages", rn.bodyJson)
    r = ann.sync()
    check(ann.read.contains("hello ann") && r.events.any { it is ChatEvent.Message && it.kind == "reply" && it.to == s1.messageId }, "ann read bob's reply")
    check(ann.client.conversations().first { it.groupId == gid }.name == "Lunch crew", "the conversation's name reached ann")
    check(ann.client.safetyNumber("bob@example.com") == bob.client.safetyNumber("ann@example.com"), "both see the same safety number")
    check(bob.store.search("hello") .size == 1, "bob's search index finds the message (on the device)")

    // a group of three: ann adds cat
    ann.trust("cat@example.com")
    val claim3 = ann.api("POST", "/chat/keypackages/claim", """{"addresses":["cat@example.com"]}""")
    ann.commit(gid, ann.client.add(gid, claim3))
    r = cat.sync()
    check(r.events.any { it is ChatEvent.Joined && it.groupId == gid }, "cat joined the conversation")
    cat.client.accept(gid)
    r = bob.sync()
    check(r.events.any { it is ChatEvent.Commit && it.added.any { m -> m.address == "cat@example.com" } }, "bob saw cat added")
    check(bob.client.checkGroup(gid).isEmpty() && cat.client.checkGroup(gid).isEmpty(), "three members, every one on its signed list")
    cat.send(gid, "hi both")
    ann.sync(); bob.sync()
    check(ann.read.contains("hi both") && bob.read.contains("hi both"), "cat's message reached ann and bob")
    check(ann.client.conversations().first { it.groupId == gid }.members.map { it.address }.toSet().size == 3, "three people in the conversation")

    // leave, then added back: bob leaves; ann commits the leave; bob learns he is out; ann adds him again
    for (p in bob.client.leave(gid)) bob.api("POST", "/chat/conversations/$gid/proposals", p)
    bob.store.saveClient(bob.client)
    r = ann.sync()
    check(r.events.any { it is ChatEvent.Proposal }, "ann sees bob's leave")
    val lc = ann.client.commitPending(gid)
    check(lc != null && lc.contains(bob.deviceId), "ann commits bob's leave")
    ann.commit(gid, lc!!)
    r = bob.sync()
    check(r.events.any { it is ChatEvent.Commit && it.removedMe }, "bob learns he is out")
    check(bob.client.conversations().first { it.groupId == gid }.active == false, "the conversation is inactive on bob's device")
    cat.sync()
    bob.api("POST", "/chat/keypackages", bob.client.keyPackagesBody(2u))
    val claimB = ann.api("POST", "/chat/keypackages/claim", """{"addresses":["bob@example.com"]}""")
    ann.commit(gid, ann.client.add(gid, claimB))
    r = bob.sync()
    check(r.errors.isEmpty() && r.events.any { it is ChatEvent.Joined && it.groupId == gid && it.replaced?.needsConfirmation == false }, "bob is welcomed back into the same conversation (inactive state: replaced at once)")
    cat.sync()
    ann.send(gid, "welcome back")
    bob.send(gid, "glad to be back")
    bob.sync(); ann.sync(); cat.sync()
    check(bob.read.contains("welcome back") && ann.read.contains("glad to be back") && cat.read.contains("glad to be back"), "messages flow after the re-add")

    // the lock: background and back (daily: resume, same boot), a wrong passcode, the right one
    bob.store.lock()
    check(bob.store.isLocked() && bob.store.status().resumable, "locked; daily: a reopen on this boot may resume")
    bob.store.resume()
    check(!bob.store.isLocked(), "resumed without the passcode")
    bob.store.lock()
    val wrong = throws<ChatException.WrongPasscode> { bob.store.unlock(annPass) }
    check(wrong != null && wrong.failed == 1u, "a wrong passcode does not open it, and counts")
    bob.store.unlock(bobPass)
    check(bob.store.status().failed == 0u, "the right one opens it and clears the count")

    // the restart rule: the app ends, the phone restarts (a new boot id): the cached unlock is refused
    bob.store.saveClient(bob.client)
    bob.store.close()
    bob.boot.id = "boot-2"
    bob.store = ChatStore.open(bob.path, bob.secret, bob.boot)
    check(bob.store.isLocked() && !bob.store.status().resumable, "after a restart: locked, nothing to resume")
    check(throws<ChatException.RestartNeedsPasscode> { bob.store.resume() } != null, "resume refused: the device restarted")
    bob.store.unlock(bobPass)
    bob.client = bob.store.loadClient()!!
    check(bob.client.deviceId() == bob.deviceId, "the device came back from the encrypted store")
    ann.send(gid, "after the restart")
    bob.sync()
    check(bob.read.contains("after the restart"), "bob reads after the restart")

    // verified: kept in the client's state
    bob.client.setVerified("ann@example.com", true)
    bob.store.saveClient(bob.client)
    check(bob.store.loadClient()!!.isVerified("ann@example.com") && bob.client.trustInfo("ann@example.com").verified, "the verified mark is kept in the client state")

    // the passcode changed in three steps around two device-secret answers (a key behind a prompt), then lockHard
    val c1 = bob.store.beginChangePasscode(bobPass, Passcode.Words("acorn zoom hurry mango"))
    val c2 = bob.store.continueChangePasscode(bob.secret.mix(c1))
    bob.store.finishChangePasscode(bob.secret.mix(c2))
    bob.store.lock()
    check(throws<ChatException.WrongPasscode> { bob.store.unlock(bobPass) } != null, "the old passcode no longer opens the store")
    val ch = bob.store.beginUnlock(Passcode.Words("acorn zoom hurry mango"))
    bob.store.finishUnlock(bob.secret.mix(ch))
    bob.store.cacheUnlock(bob.secret.mix(bob.store.sessionChallenge()))
    check(bob.store.loadClient()!!.deviceId() == bob.deviceId, "the new passcode opens it (two steps), the data kept")
    bob.store.lock()
    check(bob.store.status().resumable, "the unlock was cached for this boot")
    bob.store.lockHard()
    check(throws<ChatException.NoSession> { bob.store.resume() } != null, "lockHard: the next open needs the passcode")
    bob.store.unlock(Passcode.Words("acorn zoom hurry mango"))

    // several threads at once on one client and one store (the apps' background dispatchers)
    val pool = Executors.newFixedThreadPool(6)
    val jobs = (1..12).map { i -> pool.submit<Boolean> { cat.client.keyPackagesBody(1u).contains("key_packages") && cat.store.keys("state").isNotEmpty() && i > 0 } }
    pool.shutdown(); pool.awaitTermination(60, TimeUnit.SECONDS)
    check(jobs.all { it.get() }, "twelve calls from six threads on one client and one store")

    // errors are typed, never a crash
    check(throws<ChatException.Invalid> { ann.client.ingest("not json") } != null, "a malformed page is ChatException.Invalid")
    check(throws<ChatException.UnknownConversation> { ann.client.sendText("AAAA", "x", null) } != null, "an unknown conversation is said")

    // nothing in clear in the store files
    for (d in listOf(ann, bob, cat)) {
        d.store.flush()
        val bytes = File(d.path).readBytes().toString(Charsets.ISO_8859_1)
        check(d.read.isNotEmpty() || d === ann, "${d.address} read messages (the check below is not vacuous)")
        check(!bytes.contains(canary) && !bytes.contains("Lunch crew") && !bytes.contains("hello"), "${d.address}: nothing in clear in the store file")
    }
    check(bob.read.contains("hello bob $canary"), "the canary did reach bob")

    // forget chat on this device
    cat.store.erase()
    check(!cat.store.exists() && !File(cat.path).exists(), "erase: the store file is gone")

    println("# kotlin ${KotlinVersion.CURRENT}, JVM ${System.getProperty("java.version")}; the run took ${System.currentTimeMillis() - t0} ms")
    if (failures > 0) { println("# $failures failure(s)"); kotlin.system.exitProcess(1) }
    println("# all ok")
}
