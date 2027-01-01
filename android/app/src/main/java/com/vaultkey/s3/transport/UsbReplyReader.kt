package com.vaultkey.s3.transport

/**
 * Reads the dongle's replies over USB control transfers. Newer firmware needs its last bulk IN endpoint for the smart card.
 *
 * Every answer starts with the number of bytes that still wait after it (2 bytes, little-endian).
 *
 * @param read performs the transfer into the buffer and returns the number of bytes, or a negative value when it failed
 */
class UsbReplyReader(private val read: (dropUnread: Boolean, buffer: ByteArray) -> Int) {

    private val buffer = ByteArray(BUFFER_SIZE)

    /** True when the last [poll] left data behind, so the next one should follow at once. */
    var moreWaiting = false
        private set

    /** Discards replies that an earlier connection did not read. Returns false when the dongle did not answer. */
    fun dropUnread(): Boolean {
        moreWaiting = false
        return read(true, buffer) >= PREFIX_SIZE
    }

    /** Returns the next bytes, empty when nothing waits, or null when the transfer failed or the answer was too short. */
    fun poll(): ByteArray? {
        val length = read(false, buffer)
        if (length < PREFIX_SIZE) {
            moreWaiting = false
            return null
        }
        moreWaiting = buffer[0].toInt() != 0 || buffer[1].toInt() != 0
        return buffer.copyOfRange(PREFIX_SIZE, length)
    }

    private companion object {
        const val PREFIX_SIZE = 2
        const val BUFFER_SIZE = 512
    }
}
