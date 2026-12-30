package com.vaultkey.s3.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider.AndroidViewModelFactory.Companion.APPLICATION_KEY
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import com.vaultkey.s3.VaultKeyApplication
import com.vaultkey.s3.data.VaultSessionManager
import com.vaultkey.s3.data.VaultSessionSnapshot
import com.vaultkey.s3.piv.PemCodec
import com.vaultkey.s3.piv.PivCertificateBuilder
import com.vaultkey.s3.piv.PivPublicKey
import com.vaultkey.s3.protocol.DongleProtocolException
import com.vaultkey.s3.protocol.PivAlgorithm
import com.vaultkey.s3.protocol.PivJobState
import com.vaultkey.s3.protocol.PivSlot
import com.vaultkey.s3.protocol.StatusCode
import com.vaultkey.s3.ui.components.PivPinSheetMode
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.InputStream
import java.io.OutputStream
import java.security.SecureRandom

/** A certificate or request that the user can save to a file. It holds public data only. */
data class PivExport(val fileName: String, val pem: String)

/** The bottom sheet that is open. It closes when its action succeeds and stays open on an error. */
sealed interface PivSheet {
    data class Pin(val mode: PivPinSheetMode) : PivSheet
    data class Generate(val slot: PivSlot) : PivSheet
    data class Certificate(val slot: PivSlot, val isRequest: Boolean) : PivSheet
}

data class PivUiState(
    val sheet: PivSheet? = null,
    val busyText: String? = null,
    val message: String? = null,
    val error: String? = null,
    val export: PivExport? = null
)

class PivViewModel(
    private val sessionManager: VaultSessionManager,
    private val nowEpochSec: () -> Long = { System.currentTimeMillis() / 1_000L },
    private val pollIntervalMs: Long = 1_500L
) : ViewModel() {
    val session: StateFlow<VaultSessionSnapshot> = sessionManager.session

    private val _uiState = MutableStateFlow(PivUiState())
    private var pickerExport: PivExport? = null
    val uiState: StateFlow<PivUiState> = _uiState.asStateFlow()

    fun refresh() = run("Reading smart card…") {
        sessionManager.refreshPivStatus()
        if (jobState() == PivJobState.RUNNING) followKeyGeneration() else null
    }

    fun setup(newPin: String, newPuk: String) = run("Setting up PIV…") {
        sessionManager.setupPiv(newPin, newPuk)
        "PIV is ready"
    }

    fun changePin(masterPassword: String, newPin: String) = run("Changing PIN…") {
        sessionManager.setPivPin(masterPassword, newPin)
        "PIN changed"
    }

    fun changePuk(masterPassword: String, newPuk: String) = run("Changing PUK…") {
        sessionManager.setPivPuk(masterPassword, newPuk)
        "PUK changed"
    }

    fun generateKey(slot: PivSlot, algorithm: PivAlgorithm, touch: Boolean, overwrite: Boolean) = run("Generating key…") {
        sessionManager.generatePivKey(slot, algorithm, touch, overwrite)
        closeSheet()
        followKeyGeneration()
    }

    fun createCertificate(slot: PivSlot, commonName: String, validityDays: Int) = run("Creating certificate…") {
        val now = nowEpochSec()
        val der = PivCertificateBuilder.selfSignedCertificate(
            commonName = commonName,
            publicKey = publicKey(slot),
            serialNumber = ByteArray(16).also(SecureRandom()::nextBytes),
            notBeforeEpochSec = now,
            notAfterEpochSec = now + validityDays * 86_400L,
            sign = { digest -> sessionManager.signWithPiv(slot, digest) }
        )
        sessionManager.putPivCertificate(slot, der)
        "Certificate stored"
    }

    fun createRequest(slot: PivSlot, commonName: String) = run("Creating certificate request…") {
        val der = PivCertificateBuilder.certificationRequest(commonName, publicKey(slot)) { digest ->
            sessionManager.signWithPiv(slot, digest)
        }
        offer("piv-${slot.wireValue}.csr", PemCodec.LABEL_CERTIFICATE_REQUEST, der)
    }

    fun importCertificate(slot: PivSlot, open: () -> InputStream?) = run("Importing certificate…") {
        val certificate = PemCodec.decodeCertificate(withContext(Dispatchers.IO) { readCertificateFile(open) })
        require(PivCertificateBuilder.isFor(certificate, publicKey(slot))) {
            "This certificate belongs to a different key, not to the one in ${slot.wireValue.uppercase()}."
        }
        sessionManager.putPivCertificate(slot, certificate)
        "Certificate imported"
    }

    fun exportCertificate(slot: PivSlot) = run("Reading certificate…") {
        offer("piv-${slot.wireValue}.pem", PemCodec.LABEL_CERTIFICATE, sessionManager.getPivCertificate(slot))
    }

    /** A certificate is useless without its key, so deleting the key deletes both. The dongle does not do that itself. */
    fun deleteKey(slot: PivSlot) = run("Deleting…") {
        sessionManager.deletePiv(slot, key = true, cert = true)
        "Key deleted"
    }

    fun deleteCertificate(slot: PivSlot) = run("Deleting…") {
        sessionManager.deletePiv(slot, key = false, cert = true)
        "Certificate deleted"
    }

    fun reset(masterPassword: String) = run("Erasing PIV…") {
        sessionManager.resetPiv(masterPassword)
        "PIV erased"
    }

    fun openSheet(sheet: PivSheet) = _uiState.update { it.copy(sheet = sheet, message = null, error = null) }

    /** Forgets the sheet and the messages of a session that has ended. */
    fun onSessionEnded() {
        closeSheet()
        clearMessages()
    }

    fun closeSheet() = _uiState.update { it.copy(sheet = null) }

    fun clearMessages() = _uiState.update { it.copy(message = null, error = null) }

    fun saveExport(open: () -> OutputStream?) = run("Saving file…") {
        val pem = checkNotNull(_uiState.value.export) { "Nothing to save. Export again." }.pem
        cancelExport()
        withContext(Dispatchers.IO) {
            checkNotNull(open()) { "The file cannot be written" }.use { it.write(pem.toByteArray()) }
        }
        "File saved"
    }

    fun cancelExport() = _uiState.update { it.copy(export = null) }

    /**
     * The export to open the "save as" picker for: each one is handed out once. The screen cannot remember this
     * itself, because after a rotation the picker's result arrives while the old export is still on display.
     */
    fun takeExportForPicker(): PivExport? = _uiState.value.export?.takeIf { it !== pickerExport }?.also { pickerExport = it }

    private fun offer(fileName: String, label: String, der: ByteArray): String? {
        _uiState.update { it.copy(export = PivExport(fileName, PemCodec.encode(label, der))) }
        return null
    }

    /** Reads one byte more than allowed, so that a large file picked by mistake is refused and not loaded. */
    private fun readCertificateFile(open: () -> InputStream?): ByteArray {
        val file = checkNotNull(open()) { "The file cannot be read" }.use { input ->
            val buffer = ByteArray(MAX_CERTIFICATE_FILE + 1)
            var size = 0
            while (size < buffer.size) {
                val count = input.read(buffer, size, buffer.size - size)
                if (count < 0) break
                size += count
            }
            buffer.copyOf(size)
        }
        require(file.size <= MAX_CERTIFICATE_FILE) { "This file is too large for a certificate" }
        return file
    }

    private fun publicKey(slot: PivSlot): PivPublicKey {
        val status = session.value.pivStatus?.slot(slot)
        val algorithm = status?.parsedAlgorithm
        val bytes = status?.publicKeyBytes()
        check(algorithm != null && bytes != null) { "This slot has no key" }
        return PivPublicKey(algorithm, bytes)
    }

    /** Polls until the dongle has generated a key. A short job can be over before the first status arrives. */
    private suspend fun followKeyGeneration(): String? {
        _uiState.update { it.copy(busyText = "Generating key…") }
        while (jobState() == PivJobState.RUNNING) {
            delay(pollIntervalMs)
            if (!session.value.isUnlocked) return null
            sessionManager.refreshPivStatus()
        }
        check(jobState() != PivJobState.FAILED) { "Key generation failed. Try again." }
        return "Key generated".takeIf { jobState() == PivJobState.DONE }
    }

    private fun jobState(): PivJobState? = session.value.pivStatus?.job?.parsedState

    /** One action at a time. [action] returns the message to show on success, or null. */
    private fun run(busyText: String, action: suspend () -> String?) {
        if (_uiState.value.busyText != null) return
        _uiState.update { it.copy(busyText = busyText, message = null, error = null) }
        viewModelScope.launch {
            try {
                val message = action()
                _uiState.update { it.copy(message = message, sheet = null) }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                _uiState.update { it.copy(error = errorText(e)) }
            } finally {
                _uiState.update { it.copy(busyText = null) }
            }
        }
    }

    /** The general texts speak of vault entries and backups, so PIV has its own where they would mislead. */
    private fun errorText(e: Exception): String = when ((e as? DongleProtocolException)?.statusCode) {
        StatusCode.ERR_LOCKED -> "The vault is locked, or this smart card belongs to another vault."
        StatusCode.ERR_NOT_FOUND -> "The slot is empty, or the smart card is not set up."
        StatusCode.ERR_TOUCH_TIMEOUT -> "BOOT was not pressed in time."
        StatusCode.ERR_INVALID_FORMAT -> "The dongle refused the request. It may be busy with another key."
        StatusCode.ERR_STORAGE_FULL -> "The dongle could not complete the operation."
        StatusCode.ERR_NO_SPACE ->
            "The dongle's storage is full. Delete logins, passkeys or certificates you no longer need, then try again."
        else -> formatProtocolError(e)
    }

    companion object {
        private const val MAX_CERTIFICATE_FILE = 64 * 1024

        val Factory = viewModelFactory {
            initializer { PivViewModel((this[APPLICATION_KEY] as VaultKeyApplication).sessionManager) }
        }
    }
}
