package com.vaultkey.s3.transport

import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.hardware.usb.UsbConstants
import android.hardware.usb.UsbDevice
import android.hardware.usb.UsbDeviceConnection
import android.hardware.usb.UsbEndpoint
import android.hardware.usb.UsbInterface
import android.hardware.usb.UsbManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.vaultkey.s3.protocol.FrameCodec
import com.vaultkey.s3.protocol.FrameReassembler
import com.vaultkey.s3.protocol.ProtocolConstants
import com.vaultkey.s3.protocol.ProtocolFrame
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.channels.BufferOverflow
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeout
import java.util.concurrent.atomic.AtomicInteger

/**
 * Native Android USB-OTG transport using UsbManager. Requests go to the Vendor Bulk OUT endpoint. Replies come from control
 * transfers ([UsbReplyReader]), or from the Bulk IN endpoint of older firmware.
 * Targets PROTOCOL.md Section 1.2:
 * - VID 0x303A, PID 0x4005 (or any matching interface: Class 0xFF, SubClass 0x56, Protocol 0x01)
 * - 64-byte Full-Speed Bulk endpoints on Interface 1.
 */
class UsbOtgTransport(
    private val context: Context,
    private val targetDevice: UsbDevice? = null
) : DongleTransport {

    override val transportType: TransportType = TransportType.USB_OTG

    private val appContext = context.applicationContext
    private val usbManager = appContext.getSystemService(Context.USB_SERVICE) as UsbManager
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val writeMutex = Mutex()
    private val reassembler = FrameReassembler()

    private val _connectionState = MutableStateFlow<ConnectionState>(ConnectionState.Disconnected)
    override val connectionState: StateFlow<ConnectionState> = _connectionState.asStateFlow()

    private val _incomingFrames = MutableSharedFlow<ProtocolFrame>(
        replay = 0,
        extraBufferCapacity = 64,
        onBufferOverflow = BufferOverflow.DROP_OLDEST
    )
    override val incomingFrames: SharedFlow<ProtocolFrame> = _incomingFrames.asSharedFlow()

    private var usbDevice: UsbDevice? = null
    private var usbInterface: UsbInterface? = null
    private var usbConnection: UsbDeviceConnection? = null
    private var bulkOutEndpoint: UsbEndpoint? = null
    private var readerJob: Job? = null

    @Volatile
    private var awaitingReply = false
    private var detachReceiverRegistered = false
    private var negotiatedPacketSize: Int = ProtocolConstants.USB_BULK_MAX_PACKET_SIZE
    private val lastTxBytes = AtomicInteger(0)
    private val lastRxChunks = AtomicInteger(0)
    private val lastRxRawBytes = AtomicInteger(0)

    private val detachReceiver = object : BroadcastReceiver() {
        override fun onReceive(ctx: Context?, intent: Intent?) {
            if (intent?.action == UsbManager.ACTION_USB_DEVICE_DETACHED) {
                val detached = intent.getUsbDeviceCompat()
                if (detached == null || detached.deviceId == usbDevice?.deviceId) {
                    scope.launch { disconnect() }
                }
            }
        }
    }

    override suspend fun connect() {
        disconnect()
        val device = targetDevice ?: findVaultKeyUsbDevice(appContext)
            ?: throw IllegalStateException("No VaultKey-S3 USB-OTG device detected")

        val label = device.productName?.takeIf { it.isNotBlank() } ?: "VaultKey-S3 (USB)"
        _connectionState.value = ConnectionState.Connecting(label)

        try {
            if (!usbManager.hasPermission(device)) {
                val granted = requestUsbPermission(device)
                if (!granted) {
                    throw SecurityException("USB permission was denied for $label")
                }
            }

            val vendorInterface = findVendorBulkInterface(device)
                ?: throw IllegalStateException(
                    "USB Vendor Bulk interface (Class 0xFF, SubClass 0x56, Protocol 0x01) not found"
                )

            var epIn: UsbEndpoint? = null
            var epOut: UsbEndpoint? = null
            for (i in 0 until vendorInterface.endpointCount) {
                val ep = vendorInterface.getEndpoint(i)
                if (ep.type == UsbConstants.USB_ENDPOINT_XFER_BULK) {
                    if (ep.direction == UsbConstants.USB_DIR_IN) {
                        epIn = ep
                    } else if (ep.direction == UsbConstants.USB_DIR_OUT) {
                        epOut = ep
                    }
                }
            }
            if (epOut == null) {
                throw IllegalStateException("Vendor Bulk OUT endpoint missing on interface")
            }

            val conn = usbManager.openDevice(device)
                ?: throw IllegalStateException("Unable to open USB device connection")

            if (!conn.claimInterface(vendorInterface, false)) {
                conn.close()
                throw IllegalStateException("Unable to claim USB Vendor Bulk interface")
            }

            usbDevice = device
            usbInterface = vendorInterface
            usbConnection = conn
            bulkOutEndpoint = epOut
            reassembler.reset()

            registerDetachReceiver()
            if (epIn != null) {
                startReaderLoop(conn, epIn, device.deviceId)
            } else {
                val replies = UsbReplyReader { dropUnread, buffer -> conn.readReply(vendorInterface.id, dropUnread, buffer) }
                // Before the first request is sent, or this could discard its reply
                if (!withContext(Dispatchers.IO) { replies.dropUnread() }) {
                    throw IllegalStateException("The dongle does not answer over USB")
                }
                startReplyLoop(replies, device.deviceId)
            }

            val packetSize = epOut.maxPacketSize.takeIf { it > 0 }
                ?: ProtocolConstants.USB_BULK_MAX_PACKET_SIZE
            negotiatedPacketSize = packetSize

            _connectionState.value = ConnectionState.Connected(
                label = label,
                transportType = TransportType.USB_OTG,
                negotiatedMtu = packetSize
            )
        } catch (e: Exception) {
            cleanup()
            _connectionState.value = ConnectionState.Error(e.message ?: "USB-OTG connection failed")
            throw e
        }
    }

    override suspend fun disconnect() {
        cleanup()
        _connectionState.value = ConnectionState.Disconnected
    }

    override suspend fun sendFrame(frame: ProtocolFrame) {
        val conn = usbConnection ?: throw IllegalStateException("USB connection is not open")
        val epOut = bulkOutEndpoint ?: throw IllegalStateException("USB Bulk OUT endpoint missing")
        val chunkSize = epOut.maxPacketSize.takeIf { it > 0 }
            ?: ProtocolConstants.USB_BULK_MAX_PACKET_SIZE
        val encoded = FrameCodec.encode(frame)
        lastTxBytes.set(encoded.size)
        val chunks = FrameCodec.chunk(encoded, chunkSize)

        writeMutex.withLock {
            awaitingReply = true
            withContext(Dispatchers.IO) {
                for (chunk in chunks) {
                    val transferred = conn.bulkTransfer(epOut, chunk, chunk.size, WRITE_TIMEOUT_MS)
                    if (transferred < 0 || transferred != chunk.size) {
                        throw IllegalStateException(
                            "USB bulkTransfer write failed (transferred=$transferred, expected=${chunk.size})"
                        )
                    }
                }
            }
        }
    }

    override fun resetRequestTelemetry() {
        lastTxBytes.set(0)
        lastRxChunks.set(0)
        lastRxRawBytes.set(0)
    }

    override fun debugSnapshot(): TransportDebugSnapshot {
        val (buffered, expected) = reassembler.peekProgress()
        return TransportDebugSnapshot(
            negotiatedMtu = negotiatedPacketSize,
            txBytes = lastTxBytes.get(),
            rxChunks = lastRxChunks.get(),
            rxRawBytes = lastRxRawBytes.get(),
            expectedFrameLen = expected,
            bufferedBytes = buffered,
            connected = (_connectionState.value is ConnectionState.Connected) && (usbConnection != null)
        )
    }

    private fun startReaderLoop(conn: UsbDeviceConnection, epIn: UsbEndpoint, deviceId: Int) {
        val packetSize = epIn.maxPacketSize.takeIf { it > 0 }
            ?: ProtocolConstants.USB_BULK_MAX_PACKET_SIZE
        val readBuffer = ByteArray(packetSize)

        readerJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                val readCount = conn.bulkTransfer(epIn, readBuffer, readBuffer.size, READ_TIMEOUT_MS)
                if (!isActive) break    // Closed meanwhile: the state below may belong to the next connection
                if (readCount > 0) {
                    onBytesReceived(readBuffer.copyOf(readCount))
                } else if (readCount < 0 && !checkStillAttached(deviceId)) {
                    // Timeout (-1) is normal on bulkTransfer when idle
                    break
                }
            }
        }
    }

    private fun startReplyLoop(replies: UsbReplyReader, deviceId: Int) {
        readerJob = scope.launch(Dispatchers.IO) {
            while (isActive) {
                val bytes = replies.poll()
                if (!isActive) break
                if (bytes == null && !checkStillAttached(deviceId)) {
                    break
                }
                if (bytes != null && bytes.isNotEmpty()) {
                    onBytesReceived(bytes)
                }
                if (!replies.moreWaiting) {
                    delay(if (awaitingReply) REPLY_POLL_MS else IDLE_POLL_MS)
                }
            }
        }
    }

    private fun UsbDeviceConnection.readReply(interfaceId: Int, dropUnread: Boolean, buffer: ByteArray): Int =
        controlTransfer(
            UsbConstants.USB_DIR_IN or UsbConstants.USB_TYPE_VENDOR or USB_RECIPIENT_INTERFACE,
            REQUEST_READ_REPLY,
            if (dropUnread) 1 else 0,
            interfaceId,
            buffer,
            buffer.size,
            READ_TIMEOUT_MS
        )

    private suspend fun onBytesReceived(bytes: ByteArray) {
        lastRxChunks.incrementAndGet()
        lastRxRawBytes.addAndGet(bytes.size)
        for (frame in reassembler.feed(bytes)) {
            awaitingReply = false
            _incomingFrames.emit(frame)
        }
    }

    private fun checkStillAttached(deviceId: Int): Boolean {
        val attached = usbManager.deviceList.values.any { it.deviceId == deviceId }
        if (!attached) {
            _connectionState.value = ConnectionState.Disconnected
        }
        return attached
    }

    private suspend fun requestUsbPermission(device: UsbDevice): Boolean {
        val permissionAction = "${appContext.packageName}.USB_PERMISSION"
        val deferred = CompletableDeferred<Boolean>()
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(ctx: Context?, intent: Intent?) {
                if (intent?.action == permissionAction) {
                    val granted = intent.getBooleanExtra(UsbManager.EXTRA_PERMISSION_GRANTED, false)
                    deferred.complete(granted)
                }
            }
        }

        val filter = IntentFilter(permissionAction)
        ContextCompat.registerReceiver(
            appContext,
            receiver,
            filter,
            ContextCompat.RECEIVER_NOT_EXPORTED
        )

        return try {
            val permissionIntent = Intent(permissionAction).setPackage(appContext.packageName)
            val flags = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_MUTABLE
            } else {
                PendingIntent.FLAG_UPDATE_CURRENT
            }
            val pendingIntent = PendingIntent.getBroadcast(appContext, 0, permissionIntent, flags)
            usbManager.requestPermission(device, pendingIntent)
            withTimeout(PERMISSION_TIMEOUT_MS) { deferred.await() }
        } finally {
            runCatching { appContext.unregisterReceiver(receiver) }
        }
    }

    private fun registerDetachReceiver() {
        if (!detachReceiverRegistered) {
            val filter = IntentFilter(UsbManager.ACTION_USB_DEVICE_DETACHED)
            ContextCompat.registerReceiver(
                appContext,
                detachReceiver,
                filter,
                ContextCompat.RECEIVER_EXPORTED
            )
            detachReceiverRegistered = true
        }
    }

    private fun cleanup() {
        readerJob?.cancel()
        readerJob = null
        if (detachReceiverRegistered) {
            runCatching { appContext.unregisterReceiver(detachReceiver) }
            detachReceiverRegistered = false
        }
        val intf = usbInterface
        val conn = usbConnection
        if (conn != null) {
            if (intf != null) {
                runCatching { conn.releaseInterface(intf) }
            }
            runCatching { conn.close() }
        }
        usbConnection = null
        usbInterface = null
        usbDevice = null
        bulkOutEndpoint = null
        awaitingReply = false
        reassembler.reset()
    }

    companion object {
        private const val READ_TIMEOUT_MS = 250
        private const val REPLY_POLL_MS = 5L
        private const val IDLE_POLL_MS = 50L
        private const val USB_RECIPIENT_INTERFACE = 0x01
        private const val REQUEST_READ_REPLY = 0x01
        private const val WRITE_TIMEOUT_MS = 2000
        private const val PERMISSION_TIMEOUT_MS = 30_000L

        fun findVaultKeyUsbDevice(context: Context): UsbDevice? {
            val manager = context.applicationContext.getSystemService(Context.USB_SERVICE) as UsbManager
            return manager.deviceList.values.firstOrNull { device ->
                isVaultKeyUsbDevice(device)
            }
        }

        fun isVaultKeyUsbDevice(device: UsbDevice): Boolean {
            if (device.vendorId == ProtocolConstants.USB_VID &&
                device.productId == ProtocolConstants.USB_PID
            ) {
                return true
            }
            return findVendorBulkInterface(device) != null
        }

        fun findVendorBulkInterface(device: UsbDevice): UsbInterface? {
            for (i in 0 until device.interfaceCount) {
                val intf = device.getInterface(i)
                if (intf.interfaceClass == ProtocolConstants.USB_INTERFACE_CLASS &&
                    intf.interfaceSubclass == ProtocolConstants.USB_INTERFACE_SUBCLASS &&
                    intf.interfaceProtocol == ProtocolConstants.USB_INTERFACE_PROTOCOL
                ) {
                    return intf
                }
            }
            return null
        }

        @Suppress("DEPRECATION")
        fun Intent.getUsbDeviceCompat(): UsbDevice? {
            return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                getParcelableExtra(UsbManager.EXTRA_DEVICE, UsbDevice::class.java)
            } else {
                getParcelableExtra(UsbManager.EXTRA_DEVICE)
            }
        }
    }
}
