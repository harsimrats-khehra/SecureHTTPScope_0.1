package com.securehttpscope.core

import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import kotlin.random.Random

/** Reads one raw IP packet per call from the VPN tunnel; returns -1 at the end. */
fun interface PacketSource { fun read(buffer: ByteArray): Int }

/** Writes one raw IP packet into the VPN tunnel. */
fun interface PacketSink { fun write(packet: ByteArray) }

/** Exempts our own outgoing sockets from the VPN (VpnService.protect on Android). */
interface SocketProtector {
    fun protect(socket: Socket): Boolean
    fun protect(socket: DatagramSocket): Boolean
}

/** 32-bit sequence-number difference a - b, correct across wrap-around. */
private fun diff(a: Long, b: Long): Int = (a - b).toInt()

private const val MSS = 1400
private const val CLIENT_WINDOW_FALLBACK = 65535
private val EOF_MARKER = ByteArray(0)

/**
 * Keeps the phone online while observing metadata.
 *
 * Android hands a VPN app raw IP packets. This class terminates each TCP
 * connection from the apps in user space, opens a normal (protected) socket to
 * the real server and copies the byte streams in both directions. Because it
 * handles the stream rather than raw packets, TLS hello messages can be read
 * in order. Payload bytes are relayed and then discarded.
 *
 * Supported: IPv4 TCP and UDP. Not supported: IPv6 (not routed into the VPN),
 * ICMP, IP fragments, TCP options such as window scaling and SACK.
 */
class VpnEngine(
    private val source: PacketSource,
    private val sink: PacketSink,
    private val protector: SocketProtector,
    private val collector: MetadataCollector,
    private val dnsPorts: Set<Int> = setOf(53),
    private val idleTimeoutMs: Long = 120_000,
) {
    private val pool = Executors.newCachedThreadPool { r -> Thread(r).apply { isDaemon = true } }
    private val sweeper: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { r -> Thread(r).apply { isDaemon = true } }
    private val tcp = ConcurrentHashMap<String, TcpSession>()
    private val udp = ConcurrentHashMap<String, UdpSession>()
    private val sinkLock = Any()
    @Volatile private var running = true

    /** Blocks, relaying packets, until the tunnel closes or [stop] is called. */
    fun run() {
        sweeper.scheduleWithFixedDelay(::sweep, 15, 15, TimeUnit.SECONDS)
        val buffer = ByteArray(32767)
        try {
            while (running) {
                val n = source.read(buffer)
                if (n < 0) break
                if (n == 0) continue
                val packet = PacketParser.parse(buffer, n) ?: continue
                when (packet.protocol) {
                    PROTO_TCP -> handleTcp(packet, buffer.copyOf(n))
                    PROTO_UDP -> handleUdp(packet)
                }
            }
        } finally {
            stop()
        }
    }

    fun stop() {
        running = false
        sweeper.shutdownNow()
        tcp.values.forEach { it.close() }
        udp.values.forEach { it.close() }
        tcp.clear(); udp.clear()
        pool.shutdownNow()
    }

    private fun emit(flow: FlowRecord?, packet: ByteArray) {
        flow?.countIn(packet.size)
        synchronized(sinkLock) { sink.write(packet) }
    }

    private fun sweep() {
        val limit = System.currentTimeMillis() - idleTimeoutMs
        tcp.values.filter { it.lastActivity < limit }.forEach { it.close() }
        udp.values.filter { it.lastActivity < limit }.forEach { it.close() }
    }

    // ------------------------------------------------------------------ TCP

    private fun handleTcp(p: ParsedPacket, raw: ByteArray) {
        val key = "${p.srcPort}>${ipv4String(p.dstIp)}:${p.dstPort}"
        val session = tcp[key]

        if (p.has(FLAG_SYN) && !p.has(FLAG_ACK)) {
            if (session == null) {
                val created = TcpSession(key, p)
                tcp[key] = created
                created.flow.countOut(p.totalLength)
                pool.execute(created::connect)
            }
            return
        }
        if (session == null) {
            if (!p.has(FLAG_RST)) sendReset(p)
            return
        }
        session.lastActivity = System.currentTimeMillis()
        session.flow.countOut(p.totalLength)
        if (p.has(FLAG_RST)) {
            session.flow.countReset()
            session.close()
            return
        }
        session.onSegment(p, raw)
    }

    private fun sendReset(p: ParsedPacket) {
        val ackSet = p.has(FLAG_ACK)
        val packet = PacketBuilder.tcp(
            p.dstIp, p.srcIp, p.dstPort, p.srcPort,
            if (ackSet) p.ack else 0,
            if (ackSet) 0 else p.seq + p.payloadLength + (if (p.has(FLAG_SYN)) 1 else 0),
            if (ackSet) FLAG_RST else FLAG_RST or FLAG_ACK,
        )
        emit(null, packet)
    }

    private inner class TcpSession(val key: String, syn: ParsedPacket) {
        val clientIp = syn.srcIp
        val serverIp = syn.dstIp
        val clientPort = syn.srcPort
        val serverPort = syn.dstPort
        val flow = collector.openFlow("TCP", ipv4String(syn.dstIp), syn.dstPort)
        @Volatile var lastActivity = System.currentTimeMillis()
        @Volatile var closed = false
        @Volatile var established = false
        @Volatile var rcvNext = (syn.seq + 1) and 0xFFFFFFFFL
        @Volatile var sndNext = Random.nextLong(1, 0x7FFFFFFF)
        @Volatile var sndUna = sndNext
        @Volatile var clientWindow = CLIENT_WINDOW_FALLBACK
        @Volatile var finSent = false
        @Volatile var clientFinSeen = false
        private var socket: Socket? = null
        private val outbox = LinkedBlockingQueue<ByteArray>()
        private val windowLock = Object()

        private fun send(flags: Int, payload: ByteArray = EOF_MARKER, mss: Int? = null) {
            emit(flow, PacketBuilder.tcp(serverIp, clientIp, serverPort, clientPort,
                sndNext, rcvNext, flags, payload, mss = mss))
        }

        fun connect() {
            try {
                val s = Socket()
                protector.protect(s)
                socket = s
                s.tcpNoDelay = true
                s.connect(InetSocketAddress(InetAddress.getByAddress(serverIp), serverPort), 10_000)
                if (closed) { s.close(); return }
            } catch (_: Exception) {
                if (!closed) {
                    flow.countReset()
                    emit(flow, PacketBuilder.tcp(serverIp, clientIp, serverPort, clientPort, 0,
                        rcvNext, FLAG_RST or FLAG_ACK))
                }
                close()
                return
            }
            sndUna = sndNext
            // Mark established BEFORE the SYN-ACK leaves: a client may send data
            // the instant it receives it, and that data must not be dropped.
            established = true
            send(FLAG_SYN or FLAG_ACK, mss = MSS)
            sndNext = (sndNext + 1) and 0xFFFFFFFFL
            pool.execute(::pumpToClient)
            pool.execute(::pumpToServer)
        }

        fun onSegment(p: ParsedPacket, raw: ByteArray) {
            if (!established) return
            if (p.has(FLAG_ACK)) {
                if (diff(p.ack, sndUna) > 0) sndUna = p.ack
                clientWindow = if (p.window > 0) p.window else 1
                synchronized(windowLock) { windowLock.notifyAll() }
            }

            var accepted = false
            var payloadEnd = p.seq
            if (p.payloadLength > 0) {
                val behind = diff(rcvNext, p.seq)           // >0: client resent old bytes
                val skip = if (behind > 0) behind else 0
                if (diff(p.seq, rcvNext) > 0) {
                    send(FLAG_ACK)                           // gap: ask for a resend
                    return
                }
                if (skip < p.payloadLength) {
                    val data = raw.copyOfRange(p.payloadOffset + skip, p.payloadOffset + p.payloadLength)
                    rcvNext = (rcvNext + data.size) and 0xFFFFFFFFL
                    flow.clientBytes(data)
                    outbox.put(data)
                    accepted = true
                }
                payloadEnd = (p.seq + p.payloadLength) and 0xFFFFFFFFL
            }

            var finAccepted = false
            if (p.has(FLAG_FIN) && !clientFinSeen && diff(payloadEnd, rcvNext) == 0) {
                rcvNext = (rcvNext + 1) and 0xFFFFFFFFL
                clientFinSeen = true
                outbox.put(EOF_MARKER)
                finAccepted = true
            }

            if (accepted || finAccepted || p.payloadLength > 0 || p.has(FLAG_FIN)) send(FLAG_ACK)
            if (finSent && clientFinSeen && diff(sndUna, sndNext) >= 0) close()
        }

        /** Server -> client: read the real socket, write segments into the tunnel. */
        private fun pumpToClient() {
            val buf = ByteArray(MSS)
            try {
                val input = socket!!.getInputStream()
                while (!closed) {
                    val n = input.read(buf)
                    if (n < 0) break
                    if (!waitForWindow(n)) { close(); return }
                    val chunk = buf.copyOf(n)
                    flow.serverBytes(chunk, n)
                    send(FLAG_PSH or FLAG_ACK, chunk)
                    sndNext = (sndNext + n) and 0xFFFFFFFFL
                    lastActivity = System.currentTimeMillis()
                }
                if (!closed) {
                    send(FLAG_FIN or FLAG_ACK)
                    sndNext = (sndNext + 1) and 0xFFFFFFFFL
                    finSent = true
                    if (clientFinSeen && diff(sndUna, sndNext) >= 0) close()
                }
            } catch (_: Exception) {
                if (!closed) { flow.countReset(); send(FLAG_RST or FLAG_ACK) }
                close()
            }
        }

        private fun waitForWindow(n: Int): Boolean {
            val deadline = System.currentTimeMillis() + 30_000
            synchronized(windowLock) {
                while (!closed && diff(sndNext, sndUna) + n > clientWindow) {
                    if (System.currentTimeMillis() > deadline) return false
                    windowLock.wait(500)
                }
            }
            return !closed
        }

        /** Client -> server: drain the queue into the real socket. */
        private fun pumpToServer() {
            try {
                val output = socket!!.getOutputStream()
                while (!closed) {
                    val data = outbox.poll(1, TimeUnit.SECONDS) ?: continue
                    if (data === EOF_MARKER) { socket!!.shutdownOutput(); return }
                    output.write(data)
                    output.flush()
                }
            } catch (_: Exception) {
                if (!closed) { flow.countReset(); send(FLAG_RST or FLAG_ACK) }
                close()
            }
        }

        fun close() {
            if (closed) return
            closed = true
            tcp.remove(key, this)
            try { socket?.close() } catch (_: Exception) {}
            synchronized(windowLock) { windowLock.notifyAll() }
        }
    }

    // ------------------------------------------------------------------ UDP

    private fun handleUdp(p: ParsedPacket) {
        if (p.payloadLength == 0) return
        val key = "${p.srcPort}>${ipv4String(p.dstIp)}:${p.dstPort}"
        val session = udp.getOrPut(key) { UdpSession(key, p) }
        session.lastActivity = System.currentTimeMillis()
        session.flow.countOut(p.totalLength)
        session.send(p.payload())
    }

    private inner class UdpSession(val key: String, first: ParsedPacket) {
        val clientIp = first.srcIp
        val serverIp = first.dstIp
        val clientPort = first.srcPort
        val serverPort = first.dstPort
        val flow = collector.openFlow("UDP", ipv4String(first.dstIp), first.dstPort)
        @Volatile var lastActivity = System.currentTimeMillis()
        @Volatile var closed = false
        private val socket = DatagramSocket()

        init {
            protector.protect(socket)
            socket.connect(InetAddress.getByAddress(serverIp), serverPort)
            socket.soTimeout = 5_000
            pool.execute(::receiveLoop)
        }

        fun send(payload: ByteArray) {
            try { socket.send(DatagramPacket(payload, payload.size)) } catch (_: Exception) { close() }
        }

        private fun receiveLoop() {
            val buf = ByteArray(2048)
            while (!closed) {
                try {
                    val reply = DatagramPacket(buf, buf.size)
                    socket.receive(reply)
                    lastActivity = System.currentTimeMillis()
                    if (serverPort in dnsPorts) {
                        DnsParser.parse(buf, 0, reply.length)?.let {
                            if (it.isResponse && it.name != null) collector.addDns(it.name, it.answers)
                        }
                    }
                    if (reply.length <= MSS) {
                        emit(flow, PacketBuilder.udp(serverIp, clientIp, serverPort, clientPort,
                            buf.copyOf(reply.length)))
                    }
                } catch (_: SocketTimeoutException) {
                    // idle: the sweeper closes us when too old
                } catch (_: Exception) {
                    close()
                }
            }
        }

        fun close() {
            if (closed) return
            closed = true
            udp.remove(key, this)
            socket.close()
        }
    }
}
