package com.securehttpscope.core

import java.util.Base64
import java.util.Locale
import java.util.concurrent.atomic.AtomicInteger

/** Counters for the live dashboard. */
data class LiveStats(val flows: Int, val packets: Long, val bytes: Long, val tlsFlows: Int)

/** Metadata for one connection. Never stores payload bytes. */
class FlowRecord(
    val id: String,
    val protocol: String,
    val dstIp: String,
    val dstPort: Int,
    private val collector: MetadataCollector,
    now: Long,
) {
    @Volatile var firstSeen = now
    @Volatile var lastSeen = now
    @Volatile var packetsOut = 0L
    @Volatile var packetsIn = 0L
    @Volatile var bytesOut = 0L
    @Volatile var bytesIn = 0L
    @Volatile var resets = 0
    val tls = TlsObservation()
    private val clientParser = TlsStreamParser(true, tls)
    private val serverParser = TlsStreamParser(false, tls)

    @Synchronized fun countOut(bytes: Int) {
        if (collector.paused) return
        packetsOut++; bytesOut += bytes; lastSeen = collector.now()
    }

    @Synchronized fun countIn(bytes: Int) {
        if (collector.paused) return
        packetsIn++; bytesIn += bytes; lastSeen = collector.now()
    }

    @Synchronized fun countReset() { if (!collector.paused) resets++ }

    @Synchronized fun clientBytes(b: ByteArray) {
        if (!collector.paused && protocol == "TCP") clientParser.feed(b)
    }

    @Synchronized fun serverBytes(b: ByteArray, len: Int) {
        if (!collector.paused && protocol == "TCP") serverParser.feed(b, 0, len)
    }

    @Synchronized fun hasTls() = tls.clientHello != null || tls.serverHello != null
}

/**
 * Collects flow metadata in memory and serializes it as schema v1 JSON for the
 * analysis backend. Pausing stops all recording while traffic keeps flowing.
 */
class MetadataCollector(
    private val clock: () -> Long = System::currentTimeMillis,
    private val maxFlows: Int = 2000,
    private val maxDns: Int = 2000,
) {
    @Volatile var paused = false
    @Volatile var sessionStart = clock()
        private set
    private val counter = AtomicInteger(1)
    private val flows = object : LinkedHashMap<String, FlowRecord>() {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, FlowRecord>?) =
            size > maxFlows
    }
    private val dns = LinkedHashMap<String, Pair<String, List<String>>>()

    fun now() = clock()

    /** Returns a record that is stored only while recording is active. */
    fun openFlow(protocol: String, dstIp: String, dstPort: Int): FlowRecord {
        val id = "${protocol.lowercase()}-${counter.getAndIncrement()}"
        val record = FlowRecord(id, protocol, dstIp, dstPort, this, clock())
        if (!paused) synchronized(flows) { flows[id] = record }
        return record
    }

    fun addDns(name: String, answers: List<String>) {
        if (paused || answers.isEmpty()) return
        synchronized(dns) {
            dns["$name|${answers.joinToString(",")}"] = name to answers
            while (dns.size > maxDns) dns.remove(dns.keys.first())
        }
    }

    fun stats(): LiveStats = synchronized(flows) {
        LiveStats(
            flows.size,
            flows.values.sumOf { it.packetsIn + it.packetsOut },
            flows.values.sumOf { it.bytesIn + it.bytesOut },
            flows.values.count { it.hasTls() },
        )
    }

    fun reset() {
        synchronized(flows) { flows.clear() }
        synchronized(dns) { dns.clear() }
        sessionStart = clock()
    }

    fun hasData() = synchronized(flows) { flows.values.any { it.packetsIn + it.packetsOut > 0 } }

    private fun seconds(millis: Long) = String.format(Locale.ROOT, "%.3f", millis / 1000.0)

    /** Schema v1 JSON. Contains no payload data and no device identifiers. */
    fun snapshotJson(): String {
        val sb = StringBuilder("{\"schema_version\":1,\"source\":\"android\",\"flows\":[")
        val live = synchronized(flows) { flows.values.toList() }.filter { it.packetsIn + it.packetsOut > 0 }
        live.forEachIndexed { index, f ->
            if (index > 0) sb.append(',')
            sb.append("{\"flow_id\":").append(Json.str(f.id))
                .append(",\"protocol\":").append(Json.str(f.protocol))
                .append(",\"dst_ip\":").append(Json.str(f.dstIp))
                .append(",\"dst_port\":").append(f.dstPort)
                .append(",\"first_seen\":").append(seconds(f.firstSeen))
                .append(",\"last_seen\":").append(seconds(f.lastSeen))
                .append(",\"packets_out\":").append(f.packetsOut)
                .append(",\"packets_in\":").append(f.packetsIn)
                .append(",\"bytes_out\":").append(f.bytesOut)
                .append(",\"bytes_in\":").append(f.bytesIn)
                .append(",\"tcp_resets\":").append(f.resets)
            if (f.hasTls()) sb.append(",\"tls\":").append(tlsJson(f.tls))
            sb.append('}')
        }
        sb.append("],\"dns\":[")
        val names = synchronized(dns) { dns.values.toList() }
        names.forEachIndexed { index, (name, answers) ->
            if (index > 0) sb.append(',')
            sb.append("{\"name\":").append(Json.str(name)).append(",\"answers\":[")
                .append(answers.joinToString(",") { Json.str(it) }).append("]}")
        }
        return sb.append("]}").toString()
    }

    private fun tlsJson(t: TlsObservation): String = synchronized(t) {
        val parts = ArrayList<String>()
        t.clientHello?.let {
            parts += "\"client_hello\":{" +
                (if (it.sni != null) "\"sni\":${Json.str(it.sni)}," else "") +
                "\"offered_versions\":[${it.versions.joinToString(",") { v -> Json.str(v) }}]," +
                "\"offered_ciphers\":[${it.ciphers.joinToString(",") { c -> Json.str(c) }}]}"
        }
        t.serverHello?.let {
            parts += "\"server_hello\":{\"legacy_version\":${Json.str(it.legacyVersion)}," +
                (if (it.selectedVersion != null) "\"selected_version\":${Json.str(it.selectedVersion)}," else "") +
                "\"cipher\":${Json.str(it.cipher)}}"
        }
        if (t.certificates.isNotEmpty()) {
            parts += "\"certificates_der_b64\":[" +
                t.certificates.joinToString(",") { c -> Json.str(Base64.getEncoder().encodeToString(c)) } + "]"
        }
        if (t.alerts.isNotEmpty()) {
            parts += "\"alerts\":[" + t.alerts.joinToString(",") { (l, d) ->
                "{\"level\":$l,\"description\":$d}"
            } + "]"
        }
        "{" + parts.joinToString(",") + "}"
    }
}

object Json {
    fun str(s: String): String {
        val sb = StringBuilder("\"")
        for (c in s) when {
            c == '"' -> sb.append("\\\"")
            c == '\\' -> sb.append("\\\\")
            c < ' ' -> sb.append(String.format("\\u%04x", c.code))
            else -> sb.append(c)
        }
        return sb.append('"').toString()
    }
}
