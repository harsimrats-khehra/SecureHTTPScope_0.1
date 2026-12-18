package com.securehttpscope.core

import java.net.InetAddress

class DnsMessage(val isResponse: Boolean, val name: String?, val answers: List<String>)

object DnsParser {
    fun parse(b: ByteArray, off: Int, len: Int): DnsMessage? {
        val end = off + len
        if (len < 12) return null
        try {
            val flags = u16(b, off + 2)
            val questions = u16(b, off + 4)
            val answers = u16(b, off + 6)
            var pos = off + 12
            var name: String? = null
            repeat(questions) {
                val (n, next) = readName(b, off, pos, end)
                if (name == null) name = n
                pos = next + 4
            }
            val addresses = ArrayList<String>()
            repeat(minOf(answers, 64)) {
                val (_, next) = readName(b, off, pos, end)
                pos = next
                val type = u16(b, pos)
                val rdLength = u16(b, pos + 8)
                val data = pos + 10
                if (data + rdLength > end) return null
                if (type == 1 && rdLength == 4) addresses += ipv4String(b.copyOfRange(data, data + 4))
                if (type == 28 && rdLength == 16) {
                    addresses += InetAddress.getByAddress(b.copyOfRange(data, data + 16)).hostAddress
                }
                pos = data + rdLength
            }
            return DnsMessage(flags and 0x8000 != 0, name?.lowercase(), addresses)
        } catch (_: IndexOutOfBoundsException) {
            return null
        }
    }

    private fun u16(b: ByteArray, i: Int) = ((b[i].toInt() and 0xFF) shl 8) or (b[i + 1].toInt() and 0xFF)

    /** Reads a (possibly compressed) name; returns the text and the position after it. */
    private fun readName(b: ByteArray, base: Int, start: Int, end: Int): Pair<String, Int> {
        val labels = ArrayList<String>()
        var pos = start
        var next = -1
        var jumps = 0
        while (true) {
            if (pos >= end) throw IndexOutOfBoundsException()
            val length = b[pos].toInt() and 0xFF
            if (length == 0) { pos++; break }
            if (length and 0xC0 == 0xC0) {
                if (++jumps > 10) throw IndexOutOfBoundsException()
                if (next < 0) next = pos + 2
                pos = base + (((length and 0x3F) shl 8) or (b[pos + 1].toInt() and 0xFF))
                continue
            }
            if (pos + 1 + length > end) throw IndexOutOfBoundsException()
            labels += String(b, pos + 1, length, Charsets.US_ASCII)
            pos += 1 + length
        }
        return labels.joinToString(".") to (if (next >= 0) next else pos)
    }
}
