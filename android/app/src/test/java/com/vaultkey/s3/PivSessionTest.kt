package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.data.VaultSessionManager
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.Opcode
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.ProtocolFrame
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.transport.ConnectionState
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.RuntimeEnvironment
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
class PivSessionTest {
    private val transport = ScriptedDongleTransport()
    private val manager: VaultSessionManager = (RuntimeEnvironment.getApplication() as VaultKeyApplication).sessionManager

    @After fun tearDown() = runBlocking { manager.disconnect() }

    @Test fun pivSupportIsReadWhenConnecting() = runBlocking {
        val cases = listOf(
            byteArrayOf(1, 0, 0, 0) to true,
            byteArrayOf(0, 0, 0, 0) to false,       // Built without PIV
            byteArrayOf(-2, -1, -1, -1) to false,   // Every other feature
            byteArrayOf() to false                  // Older firmware
        )
        cases.forEach { (bytes, supported) ->
            transport.helloFeatures = bytes
            transport.reply(StatusCode.OK, """{"entries":[]}""")
            manager.connectWithTransport(transport)
            assertEquals(bytes.contentToString(), supported, manager.session.value.pivSupported)
        }
    }

    @Test fun statusIsClearedOnLock() = runBlocking {
        connectWithStatus()
        transport.reply(StatusCode.OK)
        manager.lock()
        assertNull(manager.session.value.pivStatus)
    }

    @Test fun statusIsClearedOnDisconnect() = runBlocking {
        connectWithStatus()
        manager.disconnect()
        assertNull(manager.session.value.pivStatus)
    }

    @Test fun statusIsClearedWhenTheLinkDrops() = runBlocking {
        connectWithStatus()
        transport.connectionState.value = ConnectionState.Error("cable")
        assertNull(await { it.connectionState is ConnectionState.Error }.pivStatus)
    }

    @Test fun statusIsClearedOnDesync() = runBlocking {
        connectWithStatus()
        transport.incomingFrames.emit(ProtocolFrame(flags = 1, seq = 200u, payload = ByteArray(40)))
        assertNull(await { it.connectionState is ConnectionState.Error }.pivStatus)
    }

    @Test fun lateStatusIsIgnoredAfterTheLinkDropped() = runBlocking {
        connectWithStatus()
        val pending = async(Dispatchers.IO) { runCatching { manager.refreshPivStatus() } }
        awaitRequests(3)
        transport.connectionState.value = ConnectionState.Error("cable")
        await { it.connectionState is ConnectionState.Error }
        transport.emitReply(Opcode.CMD_PIV_GET_STATUS, StatusCode.OK, STATUS)
        pending.await()
        assertNull(manager.session.value.pivStatus)
    }

    @Test fun wrongMasterPasswordStartsTheLockoutCountdown() = runBlocking {
        connectWithStatus()
        transport.reply(StatusCode.ERR_BAD_PASSWORD, """{"retry_after_sec":30}""")
        assertThrows(DongleProtocolException::class.java) { runBlocking { manager.setPivPin("wrong", "654321") } }
        assertEquals(30, await { it.lockoutRemainingSeconds > 0 }.lockoutRemainingSeconds)
    }

    @Test fun touchHintIsShownOnlyWhileWaiting() = runBlocking {
        connectWithStatus()
        val job = async(Dispatchers.IO) { runCatching { manager.generatePivKey(PivSlot.SIGNATURE, PivAlgorithm.P256, false, false) } }
        awaitRequests(3)
        assertTrue(manager.session.value.waitingForBootTouch)
        transport.emitReply(Opcode.CMD_PIV_GENERATE_KEY, StatusCode.ERR_TOUCH_TIMEOUT, "")
        assertEquals(StatusCode.ERR_TOUCH_TIMEOUT, (job.await().exceptionOrNull() as DongleProtocolException).statusCode)
        assertFalse(manager.session.value.waitingForBootTouch)
    }

    @Test fun certificateDeletionNeedsNoTouchHint() = runBlocking {
        connectWithStatus()
        val job = async(Dispatchers.IO) { manager.deletePiv(PivSlot.SIGNATURE, key = false, cert = true) }
        awaitRequests(3)
        assertFalse(manager.session.value.waitingForBootTouch)
        transport.reply(StatusCode.OK, STATUS)
        transport.emitReply(Opcode.CMD_PIV_DELETE, StatusCode.OK, "")
        job.await()
        assertEquals(Opcode.CMD_PIV_GET_STATUS, transport.requests.last().first)
    }

    private suspend fun connectWithStatus() {
        transport.reply(StatusCode.OK, """{"entries":[]}""")
        manager.connectWithTransport(transport)
        transport.reply(StatusCode.OK, STATUS)
        manager.refreshPivStatus()
        assertNotNull(manager.session.value.pivStatus)
    }

    private suspend fun awaitRequests(count: Int) = withTimeout(WAIT_MS) { while (transport.requests.size < count) delay(5) }

    private suspend fun await(condition: (VaultSessionSnapshot) -> Boolean): VaultSessionSnapshot =
        withTimeout(WAIT_MS) { manager.session.first(condition) }

    private companion object {
        const val WAIT_MS = 5_000L
        const val STATUS = """{"configured":true,"manageable":true,"pin_retries":5,"puk_retries":3,"slots":[]}"""
    }
}
