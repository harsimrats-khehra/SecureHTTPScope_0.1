import com.securehttpscope.core.*
import java.io.File
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.cert.CertificateFactory
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread

var failures = 0
fun check(ok: Boolean, name: String) {
    println((if (ok) "PASS  " else "FAIL  ") + name)
    if (!ok) failures++
}

fun hexBytes(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
val LOCAL = byteArrayOf(127, 0, 0, 1)
val CLIENT = byteArrayOf(10, 8, 0, 2)

class FakeTun : PacketSource, PacketSink {
    val toEngine = LinkedBlockingQueue<ByteArray>()
    val fromEngine = LinkedBlockingQueue<ByteArray>()
    override fun read(buffer: ByteArray): Int {
        val p = toEngine.take()
        if (p.isEmpty()) return -1
        System.arraycopy(p, 0, buffer, 0, p.size); return p.size
    }
    override fun write(packet: ByteArray) { fromEngine.put(packet.copyOf()) }
}

object NoProtect : SocketProtector {
    override fun protect(socket: Socket) = true
    override fun protect(socket: DatagramSocket) = true
}

fun validChecksums(p: ByteArray): Boolean {
    if (PacketBuilder.checksum(p, 0, 20) != 0) return false
    val proto = p[9].toInt() and 255
    val len = p.size - 20
    var pseudo = 0L
    fun w(i: Int) = ((p[i].toInt() and 255) shl 8) or (p[i + 1].toInt() and 255)
    pseudo += w(12) + w(14) + w(16) + w(18) + proto + len
    return PacketBuilder.checksum(p, 20, len, pseudo) == 0
}

/** Plays the role of an app's TCP stack talking through the tunnel. */
class FakeClient(val tun: FakeTun, val port: Int, val dstPort: Int) {
    var seq = 1000L
    var ack = 0L
    var badChecksums = 0
    var sawReset = false
    var sawFin = false
    var mssSeen = 0

    fun send(flags: Int, payload: ByteArray = ByteArray(0)) {
        tun.toEngine.put(PacketBuilder.tcp(CLIENT, LOCAL, port, dstPort, seq, ack, flags, payload))
    }

    fun next(timeoutMs: Long = 5000): ParsedPacket? {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (true) {
            val left = deadline - System.currentTimeMillis()
            if (left <= 0) return null
            val raw = tun.fromEngine.poll(left, TimeUnit.MILLISECONDS) ?: return null
            if (!validChecksums(raw)) badChecksums++
            val parsed = PacketParser.parse(raw, raw.size) ?: continue
            if (parsed.dstPort != port) { tun.fromEngine.put(raw); continue } // another client's packet
            if (parsed.has(FLAG_RST)) sawReset = true
            if (parsed.has(FLAG_FIN)) sawFin = true
            return parsed
        }
    }

    fun connect(): Boolean {
        send(FLAG_SYN); seq++
        val synAck = next() ?: return false
        if (!synAck.has(FLAG_SYN) || !synAck.has(FLAG_ACK) || synAck.ack != seq) return false
        // MSS option: kind 2, length 4
        mssSeen = ((synAck.data[42].toInt() and 255) shl 8) or (synAck.data[43].toInt() and 255)
        ack = synAck.seq + 1
        send(FLAG_ACK)
        return true
    }

    fun write(data: ByteArray) { send(FLAG_PSH or FLAG_ACK, data); seq += data.size }

    /** Collects server bytes (ACKing them) until [expected] bytes or a quiet period. */
    fun read(expected: Int, quietMs: Long = 3000): ByteArray {
        val out = java.io.ByteArrayOutputStream()
        while (out.size() < expected) {
            val p = next(quietMs) ?: break
            if (p.payloadLength > 0 && p.seq == ack) {
                out.write(p.data, p.payloadOffset, p.payloadLength)
                ack += p.payloadLength
                send(FLAG_ACK)
            } else if (p.has(FLAG_FIN)) { ack += 1; send(FLAG_ACK); break }
        }
        return out.toByteArray()
    }
}

fun startEngine(tun: FakeTun, collector: MetadataCollector, dnsPorts: Set<Int> = setOf(53)): Thread {
    val engine = VpnEngine(tun, tun, NoProtect, collector, dnsPorts)
    return thread(isDaemon = true) { engine.run() }
}

fun main(args: Array<String>) {
    val fixtures = File(args[0])
    val tls12Port = args[1].toInt()
    val snapshotOut = File(args[2])

    // 1. Packet building / parsing / checksums
    val built = PacketBuilder.tcp(CLIENT, LOCAL, 4000, 443, 5, 6, FLAG_SYN or FLAG_ACK, "abc".toByteArray(), mss = 1400)
    val parsed = PacketParser.parse(built, built.size)!!
    check(validChecksums(built) && parsed.srcPort == 4000 && parsed.dstPort == 443 &&
        parsed.seq == 5L && parsed.ack == 6L && parsed.payload().decodeToString() == "abc",
        "TCP packet round trip with valid checksums")
    val udpPacket = PacketBuilder.udp(CLIENT, LOCAL, 5000, 53, byteArrayOf(1, 2, 3))
    check(validChecksums(udpPacket) && PacketParser.parse(udpPacket, udpPacket.size)!!.payloadLength == 3,
        "UDP packet round trip with valid checksums")
    check(PacketParser.parse(ByteArray(10), 10) == null && PacketParser.parse(ByteArray(40), 40) == null,
        "garbage packets are rejected")

    // 2. TLS parser on real OpenSSL handshakes
    for (version in listOf("tls13", "tls12")) {
        val sink = TlsObservation()
        val client = TlsStreamParser(true, sink)
        val server = TlsStreamParser(false, sink)
        client.feed(hexBytes(File(fixtures, "${version}_client.hex").readText()))
        // feed the server stream one byte at a time to prove reassembly works
        hexBytes(File(fixtures, "${version}_server.hex").readText()).forEach { server.feed(byteArrayOf(it)) }
        val hello = sink.clientHello
        val reply = sink.serverHello
        check(hello?.sni == "localhost", "$version: SNI extracted")
        check(hello != null && hello.ciphers.size >= 3 && hello.versions.isNotEmpty(), "$version: offered ciphers/versions")
        if (version == "tls13") {
            check(reply?.selectedVersion == "0x0304", "tls13: selected version from supported_versions extension")
            check(sink.certificates.isEmpty(), "tls13: certificate is encrypted so none is reported")
        } else {
            check(reply?.selectedVersion == null && reply?.legacyVersion == "0x0303", "tls12: legacy version only")
            check(sink.certificates.size == 1, "tls12: one certificate extracted")
            val cert = CertificateFactory.getInstance("X.509")
                .generateCertificate(sink.certificates[0].inputStream())
            check(cert.toString().contains("CN=localhost"), "tls12: extracted DER parses as an X.509 certificate")
        }
        check(server.stopped, "$version: parser stops at the first encrypted record")
    }
    val junk = TlsObservation(); TlsStreamParser(true, junk).feed("GET / HTTP/1.1\r\n".toByteArray())
    check(junk.clientHello == null, "non-TLS bytes are ignored")

    // 3. DNS parser (response with a compressed answer name)
    val dnsResponse = hexBytes("1234818000010001000000000377777707657861" + "6d706c6503636f6d0000010001" +
        "c00c000100010000003c000401020304")
    val dns = DnsParser.parse(dnsResponse, 0, dnsResponse.size)!!
    check(dns.isResponse && dns.name == "www.example.com" && dns.answers == listOf("1.2.3.4"), "DNS response parsed")
    check(DnsParser.parse(ByteArray(5), 0, 5) == null, "short DNS message rejected")

    // 4. Relay: echo server, end to end through the user-space TCP stack
    val echo = ServerSocket(0, 5, InetAddress.getByAddress(LOCAL))
    thread(isDaemon = true) {
        while (true) {
            val s = echo.accept()
            thread(isDaemon = true) {
                val data = s.getInputStream().readBytes()  // until client FIN
                s.getOutputStream().write(data); s.close()
            }
        }
    }
    val collector = MetadataCollector()
    val tun = FakeTun(); startEngine(tun, collector)
    val c = FakeClient(tun, 40001, echo.localPort)
    check(c.connect(), "relay: SYN -> SYN-ACK handshake")
    check(c.mssSeen == 1400, "relay: SYN-ACK advertises MSS 1400")
    c.write("hello world".toByteArray())
    val acked = c.next()
    check(acked != null && acked.has(FLAG_ACK) && acked.ack == c.seq, "relay: client data is acknowledged")
    c.send(FLAG_FIN or FLAG_ACK); c.seq++
    val got = c.read(Int.MAX_VALUE)   // reads until the server FIN
    check(got.decodeToString() == "hello world", "relay: server reply returns to the client intact")
    check(c.sawFin, "relay: server FIN is propagated")
    check(c.badChecksums == 0, "relay: every emitted packet has valid checksums")

    // 5. Relay: large download exercises segmentation and the client window
    val big = ByteArray(300_000) { (it % 251).toByte() }
    val bigServer = ServerSocket(0, 5, InetAddress.getByAddress(LOCAL))
    thread(isDaemon = true) { bigServer.accept().use { it.getOutputStream().write(big) } }
    val c2 = FakeClient(tun, 40002, bigServer.localPort)
    check(c2.connect(), "download: connected")
    val received = c2.read(big.size, 8000)
    check(received.size == big.size && received.contentEquals(big), "download: 300 KB arrives byte-exact")
    check(c2.badChecksums == 0, "download: valid checksums on every segment")

    // 6. Relay: refused connection becomes RST
    val closedPort = ServerSocket(0).use { it.localPort }
    val c3 = FakeClient(tun, 40003, closedPort)
    c3.send(FLAG_SYN); c3.seq++
    val rst = c3.next()
    check(rst != null && rst.has(FLAG_RST), "refused connection is reported to the app as RST")

    // 7. Relay + collector: real TLS 1.2 server (OpenSSL) seen through the tunnel
    val tlsCollector = MetadataCollector()
    val tun2 = FakeTun(); startEngine(tun2, tlsCollector)
    val c4 = FakeClient(tun2, 40004, tls12Port)
    check(c4.connect(), "tls: connected to OpenSSL s_server through the relay")
    c4.write(hexBytes(File(fixtures, "tls12_client.hex").readText()))
    val flight = c4.read(3000, 3000)
    check(flight.size > 1000 && (flight[0].toInt() and 255) == 22, "tls: server flight relayed (ServerHello + Certificate)")
    val json = tlsCollector.snapshotJson()
    check(json.contains("\"sni\":\"localhost\"") && json.contains("\"certificates_der_b64\":[\"") &&
        json.contains("\"cipher\":\"0xc02f\""), "tls: collector captured SNI, cipher and certificate")
    check(!json.contains("GET /"), "tls: no payload text in the snapshot")
    snapshotOut.writeText(json)

    // 8. UDP relay with DNS observation
    val dnsServer = DatagramSocket(0, InetAddress.getByAddress(LOCAL))
    thread(isDaemon = true) {
        val buf = ByteArray(512)
        val q = DatagramPacket(buf, buf.size); dnsServer.receive(q)
        dnsServer.send(DatagramPacket(dnsResponse, dnsResponse.size, q.socketAddress))
    }
    val dnsCollector = MetadataCollector()
    val tun3 = FakeTun(); startEngine(tun3, dnsCollector, setOf(dnsServer.localPort))
    tun3.toEngine.put(PacketBuilder.udp(CLIENT, LOCAL, 50000, dnsServer.localPort, hexBytes("1234010000010000000000000377777707657861" + "6d706c6503636f6d0000010001")))
    val reply = tun3.fromEngine.poll(5, TimeUnit.SECONDS)
    val replyPacket = reply?.let { PacketParser.parse(it, it.size) }
    check(replyPacket != null && validChecksums(reply!!) && replyPacket.payload().contentEquals(dnsResponse),
        "udp: reply is relayed back to the app")
    check(dnsCollector.snapshotJson().contains("\"name\":\"www.example.com\"") &&
        dnsCollector.snapshotJson().contains("1.2.3.4"), "udp: DNS answer recorded")

    // 9. Pause stops recording but not traffic
    val pauseCollector = MetadataCollector(); pauseCollector.paused = true
    val tun4 = FakeTun(); startEngine(tun4, pauseCollector)
    val c5 = FakeClient(tun4, 40005, echo.localPort)
    check(c5.connect(), "pause: traffic still flows while paused")
    c5.write("x".toByteArray())
    check(!pauseCollector.hasData() && pauseCollector.stats().flows == 0, "pause: nothing is recorded while paused")

    // 10. Snapshot is valid JSON-ish and escapes strings
    check(Json.str("a\"b\\c\n") == "\"a\\\"b\\\\c\\u000a\"", "JSON string escaping")

    println(if (failures == 0) "\nALL CORE TESTS PASSED" else "\n$failures TEST(S) FAILED")
    System.exit(if (failures == 0) 0 else 1)
}
