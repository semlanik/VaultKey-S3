package com.vaultkey.s3

import android.os.Build
import com.vaultkey.s3.protocol.DongleClient
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.SessionDesyncException
import com.vaultkey.s3.protocol.StatusCode
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestScope
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [Build.VERSION_CODES.UPSIDE_DOWN_CAKE])
@OptIn(ExperimentalCoroutinesApi::class)
class PivClientTimeoutTest {

    private suspend fun TestScope.timeoutOf(block: suspend (DongleClient) -> Unit): Long {
        val transport = ScriptedDongleTransport()
        val client = DongleClient(
            transport,
            dispatcher = StandardTestDispatcher(testScheduler)
        )
        client.connectAndHandshake()
        val start = testScheduler.currentTime
        try {
            block(client)
        } catch (expected: SessionDesyncException) {
            return testScheduler.currentTime - start
        }
        error("Expected SessionDesyncException")
    }

    @Test
    fun statusAndCertificateCommandsTimeOutAfterFiveSeconds() = runTest {
        assertEquals(5_000L, timeoutOf { it.pivGetStatus() })
        assertEquals(
            5_000L,
            timeoutOf { it.pivPutCertificate(PivSlot.AUTHENTICATION, ByteArray(100)) }
        )
        assertEquals(5_000L, timeoutOf { it.pivGetCertificate(PivSlot.AUTHENTICATION) })
        assertEquals(
            5_000L,
            timeoutOf { it.pivDelete(PivSlot.AUTHENTICATION, key = false, cert = true) }
        )
    }

    @Test
    fun keyOperationsTimeOutAfterFifteenSeconds() = runTest {
        assertEquals(
            15_000L,
            timeoutOf {
                it.pivGenerateKey(
                    PivSlot.SIGNATURE,
                    PivAlgorithm.P256,
                    touch = false,
                    overwrite = false
                )
            }
        )
        assertEquals(15_000L, timeoutOf { it.pivSign(PivSlot.SIGNATURE, ByteArray(32)) })
        assertEquals(
            15_000L,
            timeoutOf { it.pivDelete(PivSlot.SIGNATURE, key = true, cert = false) }
        )
        assertEquals(
            15_000L,
            timeoutOf { it.pivDelete(PivSlot.SIGNATURE, key = true, cert = true) }
        )
    }

    @Test
    fun credentialCommandsTimeOutAfterTwentySeconds() = runTest {
        assertEquals(20_000L, timeoutOf { it.pivSetup("123456", "12345678") })
        assertEquals(20_000L, timeoutOf { it.pivSetPin("master", "123456") })
        assertEquals(20_000L, timeoutOf { it.pivSetPuk("master", "12345678") })
    }

    @Test
    fun resetTimesOutAfterThirtySeconds() = runTest {
        assertEquals(30_000L, timeoutOf { it.pivReset("master") })
    }

    @Test
    fun queuedResetReplyReturnsWithoutAdvancingPastTimeout() = runTest {
        val transport = ScriptedDongleTransport()
        val client = DongleClient(
            transport,
            dispatcher = StandardTestDispatcher(testScheduler)
        )
        client.connectAndHandshake()
        transport.reply(StatusCode.OK, "{}")
        val start = testScheduler.currentTime
        client.pivReset("master")
        assertTrue(testScheduler.currentTime - start < 30_000L)
    }
}
