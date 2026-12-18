package com.securehttpscope.core

import java.util.concurrent.atomic.AtomicInteger

const val PROTO_TCP = 6
const val PROTO_UDP = 17
const val FLAG_FIN = 0x01
const val FLAG_SYN = 0x02
const val FLAG_RST = 0x04
const val FLAG_PSH = 0x08
const val FLAG_ACK = 0x10

/** A parsed IPv4 TCP or UDP packet. [data] is the original buffer (not copied). */
class ParsedPacket(
    val protocol: Int,
    val totalLength: Int,
    val srcIp: ByteArray,
    val dstIp: ByteArray,
    val srcPort: Int,
    val dstPort: Int,
    val seq: Long,
    val ack: Long,
    val flags: Int,
    val window: Int,
    val data: ByteArray,
    val payloadOffset: Int,
    val payloadLength: Int,
) {
    fun has(flag: Int) = flags and flag != 0
    fun payload(): ByteArray = data.copyOfRange(payloadOffset, payloadOffset + payloadLength)
}

fun ipv4String(b: ByteArray): String =
    "${b[0].toInt() and 255}.${b[1].toInt() and 255}.${b[2].toInt() and 255}.${b[3].toInt() and 255}"

private fun u8(b: ByteArray, i: Int) = b[i].toInt() and 0xFF
private fun u16(b: ByteArray, i: Int) = (u8(b, i) shl 8) or u8(b, i + 1)
private fun u32(b: ByteArray, i: Int) =
    (u16(b, i).toLong() shl 16) or u16(b, i + 2).toLong()

object PacketParser {
    /** Returns null for anything that is not an unfragmented IPv4 TCP/UDP packet. */
    fun parse(data: ByteArray, length: Int): ParsedPacket? {
        if (length < 20 || length > data.size) return null
        if (u8(data, 0) shr 4 != 4) return null
        val ihl = (u8(data, 0) and 0x0F) * 4
        val total = u16(data, 2)
        if (ihl < 20 || total < ihl || total > length) return null
        val fragment = u16(data, 6) and 0x3FFF // MF flag or offset
        if (fragment != 0) return null
        val protocol = u8(data, 9)
        val src = data.copyOfRange(12, 16)
        val dst = data.copyOfRange(16, 20)

        return when (protocol) {
            PROTO_TCP -> {
                if (total < ihl + 20) return null
                val offset = (u8(data, ihl + 12) shr 4) * 4
                if (offset < 20 || ihl + offset > total) return null
                ParsedPacket(
                    protocol, total, src, dst, u16(data, ihl), u16(data, ihl + 2),
                    u32(data, ihl + 4), u32(data, ihl + 8), u8(data, ihl + 13),
                    u16(data, ihl + 14), data, ihl + offset, total - ihl - offset,
                )
            }
            PROTO_UDP -> {
                if (total < ihl + 8) return null
                ParsedPacket(
                    protocol, total, src, dst, u16(data, ihl), u16(data, ihl + 2),
                    0, 0, 0, 0, data, ihl + 8, total - ihl - 8,
                )
            }
            else -> null
        }
    }
}

object PacketBuilder {
    private val ids = AtomicInteger(1)

    private fun put16(b: ByteArray, i: Int, v: Int) {
        b[i] = (v shr 8).toByte(); b[i + 1] = v.toByte()
    }

    private fun put32(b: ByteArray, i: Int, v: Long) {
        b[i] = (v shr 24).toByte(); b[i + 1] = (v shr 16).toByte()
        b[i + 2] = (v shr 8).toByte(); b[i + 3] = v.toByte()
    }

    /** Internet checksum over [len] bytes starting at [off]. */
    fun checksum(b: ByteArray, off: Int, len: Int, initial: Long = 0): Int {
        var sum = initial
        var i = off
        while (i + 1 < off + len) { sum += u16(b, i); i += 2 }
        if (len % 2 == 1) sum += u8(b, off + len - 1) shl 8
        while (sum shr 16 != 0L) sum = (sum and 0xFFFF) + (sum shr 16)
        return sum.inv().toInt() and 0xFFFF
    }

    private fun pseudoHeader(src: ByteArray, dst: ByteArray, proto: Int, len: Int): Long {
        var sum = 0L
        sum += u16(src, 0) + u16(src, 2) + u16(dst, 0) + u16(dst, 2)
        return sum + proto + len
    }

    private fun ipHeader(b: ByteArray, total: Int, proto: Int, src: ByteArray, dst: ByteArray) {
        b[0] = 0x45; b[1] = 0
        put16(b, 2, total)
        put16(b, 4, ids.getAndIncrement() and 0xFFFF)
        put16(b, 6, 0x4000) // Don't Fragment
        b[8] = 64; b[9] = proto.toByte()
        System.arraycopy(src, 0, b, 12, 4)
        System.arraycopy(dst, 0, b, 16, 4)
        put16(b, 10, checksum(b, 0, 20))
    }

    fun tcp(
        src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int,
        seq: Long, ack: Long, flags: Int, payload: ByteArray = ByteArray(0),
        window: Int = 65535, mss: Int? = null,
    ): ByteArray {
        val tcpLen = 20 + (if (mss != null) 4 else 0)
        val total = 20 + tcpLen + payload.size
        val b = ByteArray(total)
        ipHeader(b, total, PROTO_TCP, src, dst)
        put16(b, 20, srcPort); put16(b, 22, dstPort)
        put32(b, 24, seq and 0xFFFFFFFFL); put32(b, 28, ack and 0xFFFFFFFFL)
        b[32] = ((tcpLen / 4) shl 4).toByte()
        b[33] = flags.toByte()
        put16(b, 34, window)
        if (mss != null) { b[40] = 2; b[41] = 4; put16(b, 42, mss) }
        System.arraycopy(payload, 0, b, 20 + tcpLen, payload.size)
        val segment = tcpLen + payload.size
        put16(b, 36, checksum(b, 20, segment, pseudoHeader(src, dst, PROTO_TCP, segment)))
        return b
    }

    fun udp(src: ByteArray, dst: ByteArray, srcPort: Int, dstPort: Int, payload: ByteArray): ByteArray {
        val total = 28 + payload.size
        val b = ByteArray(total)
        ipHeader(b, total, PROTO_UDP, src, dst)
        put16(b, 20, srcPort); put16(b, 22, dstPort); put16(b, 24, 8 + payload.size)
        System.arraycopy(payload, 0, b, 28, payload.size)
        var c = checksum(b, 20, 8 + payload.size, pseudoHeader(src, dst, PROTO_UDP, 8 + payload.size))
        if (c == 0) c = 0xFFFF
        put16(b, 26, c)
        return b
    }
}
