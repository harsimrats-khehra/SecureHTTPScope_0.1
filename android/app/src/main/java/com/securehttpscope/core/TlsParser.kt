package com.securehttpscope.core

class ClientHelloInfo(val sni: String?, val versions: List<String>, val ciphers: List<String>)

class ServerHelloInfo(val legacyVersion: String, val selectedVersion: String?, val cipher: String)

/** Everything we could passively learn about one TLS connection. */
class TlsObservation {
    var clientHello: ClientHelloInfo? = null
    var serverHello: ServerHelloInfo? = null
    val certificates = mutableListOf<ByteArray>()
    val alerts = mutableListOf<Pair<Int, Int>>()
}

private fun hex16(v: Int) = "0x%04x".format(v)

private class Reader(val b: ByteArray, var pos: Int = 0, val end: Int = b.size) {
    fun u8(): Int { need(1); return b[pos++].toInt() and 0xFF }
    fun u16(): Int = (u8() shl 8) or u8()
    fun u24(): Int = (u8() shl 16) or u16()
    fun skip(n: Int) { need(n); pos += n }
    fun bytes(n: Int): ByteArray { need(n); val r = b.copyOfRange(pos, pos + n); pos += n; return r }
    fun need(n: Int) { if (n < 0 || pos + n > end) throw IndexOutOfBoundsException() }
    fun left() = end - pos
}

/**
 * Passive parser for ONE direction of a TCP stream. It reads only the
 * plaintext part of a TLS handshake and stops at the first ChangeCipherSpec or
 * application-data record, because everything after that is encrypted.
 * It never decrypts anything.
 */
class TlsStreamParser(private val isClient: Boolean, private val sink: TlsObservation) {
    private var records = ByteArray(0)
    private var handshake = ByteArray(0)
    private var consumed = 0
    var stopped = false
        private set

    fun feed(data: ByteArray, off: Int = 0, len: Int = data.size) {
        if (stopped || len <= 0) return
        consumed += len
        if (consumed > MAX_STREAM_BYTES) { stopped = true; return }
        records += data.copyOfRange(off, off + len)
        parseRecords()
    }

    private fun parseRecords() {
        while (!stopped && records.size >= 5) {
            val type = records[0].toInt() and 0xFF
            val major = records[1].toInt() and 0xFF
            val length = ((records[3].toInt() and 0xFF) shl 8) or (records[4].toInt() and 0xFF)
            if (type !in 20..23 || major != 3 || length > 16640) { stopped = true; return }
            if (records.size < 5 + length) return
            val payload = records.copyOfRange(5, 5 + length)
            records = records.copyOfRange(5 + length, records.size)
            when (type) {
                22 -> { handshake += payload; parseHandshakes() }
                21 -> if (payload.size == 2) {
                    sink.alerts += (payload[0].toInt() and 0xFF) to (payload[1].toInt() and 0xFF)
                }
                else -> stopped = true // ChangeCipherSpec / application data
            }
        }
    }

    private fun parseHandshakes() {
        while (handshake.size >= 4) {
            val type = handshake[0].toInt() and 0xFF
            val length = ((handshake[1].toInt() and 0xFF) shl 16) or
                ((handshake[2].toInt() and 0xFF) shl 8) or (handshake[3].toInt() and 0xFF)
            if (length > MAX_HANDSHAKE_BYTES) { stopped = true; return }
            if (handshake.size < 4 + length) return
            val body = handshake.copyOfRange(4, 4 + length)
            handshake = handshake.copyOfRange(4 + length, handshake.size)
            try {
                when {
                    isClient && type == 1 -> sink.clientHello = parseClientHello(body)
                    !isClient && type == 2 -> sink.serverHello = parseServerHello(body)
                    !isClient && type == 11 -> parseCertificates(body)
                }
            } catch (_: IndexOutOfBoundsException) {
                // Malformed or unusual message: keep what we already have.
            }
        }
    }

    private fun parseClientHello(body: ByteArray): ClientHelloInfo {
        val r = Reader(body)
        val legacy = r.u16()
        r.skip(32)
        r.skip(r.u8())
        val ciphers = ArrayList<String>()
        val cipherBytes = r.u16()
        repeat(cipherBytes / 2) { ciphers += hex16(r.u16()) }
        r.skip(r.u8())
        var sni: String? = null
        val versions = ArrayList<String>()
        if (r.left() >= 2) {
            val extEnd = r.pos + r.u16()
            while (r.pos + 4 <= extEnd) {
                val extType = r.u16()
                val extLen = r.u16()
                val ext = Reader(body, r.pos, r.pos + extLen)
                r.skip(extLen)
                when (extType) {
                    0 -> { // server_name
                        ext.u16()
                        if (ext.u8() == 0) {
                            val name = String(ext.bytes(ext.u16()), Charsets.US_ASCII).lowercase()
                            if (name.length <= 253 && name.all { it.isLetterOrDigit() || it in ".-_" }) sni = name
                        }
                    }
                    43 -> { // supported_versions
                        repeat(ext.u8() / 2) { versions += hex16(ext.u16()) }
                    }
                }
            }
        }
        if (versions.isEmpty()) versions += hex16(legacy)
        return ClientHelloInfo(sni, versions, ciphers)
    }

    private fun parseServerHello(body: ByteArray): ServerHelloInfo {
        val r = Reader(body)
        val legacy = r.u16()
        r.skip(32)
        r.skip(r.u8())
        val cipher = r.u16()
        r.skip(1)
        var selected: String? = null
        if (r.left() >= 2) {
            val extEnd = r.pos + r.u16()
            while (r.pos + 4 <= extEnd) {
                val extType = r.u16()
                val extLen = r.u16()
                if (extType == 43 && extLen == 2) selected = hex16(Reader(body, r.pos, r.pos + 2).u16())
                r.skip(extLen)
            }
        }
        return ServerHelloInfo(hex16(legacy), selected, hex16(cipher))
    }

    private fun parseCertificates(body: ByteArray) {
        val r = Reader(body)
        val listEnd = r.pos + r.u24()
        while (r.pos + 3 <= listEnd && sink.certificates.size < MAX_CERTIFICATES) {
            val der = r.bytes(r.u24())
            if (der.size <= MAX_CERT_BYTES) sink.certificates += der
        }
    }

    companion object {
        const val MAX_STREAM_BYTES = 65536
        const val MAX_HANDSHAKE_BYTES = 200_000
        const val MAX_CERTIFICATES = 10
        const val MAX_CERT_BYTES = 16384
    }
}
