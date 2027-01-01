package com.vaultkey.s3

import com.vaultkey.s3.transport.UsbReplyReader
import java.util.ArrayDeque
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
class UsbReplyReaderTest {
    @Test
    fun poll_stripsPrefix() {
        val fake = FakeRead(reply(0, byteArrayOf(4, 5)), reply(1), reply(0x0100))
        val reader = UsbReplyReader(fake::read)

        assertArrayEquals(byteArrayOf(4, 5), reader.poll())
        assertFalse(reader.moreWaiting)
        reader.poll()
        assertTrue(reader.moreWaiting)
        reader.poll()
        assertTrue(reader.moreWaiting)
    }

    @Test
    fun poll_emptyAnswer() {
        val reader = UsbReplyReader(FakeRead(reply(0))::read)
        assertArrayEquals(ByteArray(0), reader.poll()!!)
    }
    @Test
    fun poll_shortLengths() {
        for (length in listOf(-1, 0, 1)) {
            val fake = FakeRead(reply(0x0101), reply(0x0101, length = length))
            val reader = UsbReplyReader(fake::read)
            reader.poll()
            assertTrue(reader.moreWaiting)
            assertNull(reader.poll())
            assertFalse(reader.moreWaiting)
        }
    }

    @Test
    fun dropUnread_flags() {
        val fake = FakeRead(reply(1), reply(0))
        val reader = UsbReplyReader(fake::read)
        reader.poll()
        assertTrue(reader.moreWaiting)
        reader.dropUnread()
        assertFalse(reader.moreWaiting)
        assertEquals(listOf(false, true), fake.dropUnread)
    }

    @Test
    fun dropUnread_result() {
        val fake = FakeRead(reply(0), reply(0, length = -1), reply(0, length = 0), reply(0, length = 1))
        val reader = UsbReplyReader(fake::read)
        assertTrue(reader.dropUnread())
        assertFalse(reader.dropUnread())
        assertFalse(reader.dropUnread())
        assertFalse(reader.dropUnread())
    }

    @Test
    fun poll_ignoresBytesBeyondLength() {
        val fake = FakeRead(reply(0, ByteArray(8) { it.toByte() }), reply(0, byteArrayOf(9, 8)))
        val reader = UsbReplyReader(fake::read)
        reader.poll()
        assertArrayEquals(byteArrayOf(9, 8), reader.poll())
    }

    @Test
    fun poll_usesFullBuffer() {
        val data = ByteArray(510) { it.toByte() }
        val fake = FakeRead(reply(0, data))
        val reader = UsbReplyReader(fake::read)
        assertArrayEquals(data, reader.poll())
        assertEquals(listOf(512), fake.bufferSizes)
    }
}
private data class Reply(val bytes: ByteArray, val length: Int)

private fun reply(waiting: Int, data: ByteArray = ByteArray(0), length: Int = data.size + 2): Reply {
    val bytes = ByteArray(data.size + 2)
    bytes[0] = waiting.toByte()
    bytes[1] = (waiting ushr 8).toByte()
    data.copyInto(bytes, 2)
    return Reply(bytes, length)
}

private class FakeRead(vararg replies: Reply) {
    private val replies = ArrayDeque(replies.toList())
    val dropUnread = mutableListOf<Boolean>()
    val bufferSizes = mutableListOf<Int>()

    fun read(drop: Boolean, buffer: ByteArray): Int {
        dropUnread += drop
        bufferSizes += buffer.size
        val reply = replies.removeFirst()
        reply.bytes.copyInto(buffer, endIndex = reply.length.coerceIn(0, reply.bytes.size))    // A failed transfer keeps the old bytes
        return reply.length
    }
}
