package com.diego.apppad.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import android.util.Log
import com.diego.apppad.pairing.PairingProtocol
import com.diego.apppad.pairing.PhoneIdentity
import com.diego.apppad.pairing.PhonePairingSession
import com.diego.apppad.pairing.TrustedMac
import com.diego.apppad.pairing.TrustedMacStore
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.concurrent.CopyOnWriteArrayList

/**
 * GATT server (peripheral) side of AirPad. Owns the secure session:
 *
 *  - The Mac (central) writes control frames to the characteristic; they are
 *    reassembled and fed to [PhonePairingSession].
 *  - Handshake replies and encrypted traffic frames go out as notifications.
 *  - Gesture traffic (15-byte v1 packets) is only sent once the session is
 *    ready, and always encrypted ([PairingProtocol.TrafficCipher], 36-byte
 *    frames — requires the negotiated MTU to be at least 39; macOS centrals
 *    negotiate ~185 automatically).
 *  - Traffic is flow-controlled: one acknowledged notification in flight,
 *    newer move/scroll deltas merge while waiting for the ack (latest wins).
 *    Without this the stack's notify queue grows unbounded under load and
 *    the Mac receives packets seconds-to-minutes old (seen as growing lag
 *    and cursor drift after the fingers lift).
 */
class BleServerManager(
    private val context: Context,
    identity: PhoneIdentity,
    private val macStore: TrustedMacStore
) {

    companion object {
        private const val TAG = "BleServerManager"
        private const val AUTO_RECONNECT_DELAY_MS = 200L
        private const val MAX_RECONNECT_ATTEMPTS = 5

        /** Flush if the Mac's TX ack never arrives (flaky stacks). */
        private const val TX_ACK_TIMEOUT_MS = 100L

        /** Connect->drop cycles shorter than this hint at a bond mismatch. */
        private const val RAPID_DROP_WINDOW_MS = 2000L
        private const val RAPID_DROPS_FOR_HINT = 3

        /** Consecutive TX timeouts before warning about a degraded link. */
        private const val DEGRADED_LINK_TX_TIMEOUTS = 5
    }

    enum class SessionPhase {
        IDLE,             // not connected
        NEGOTIATING,      // connected, handshake in progress
        READY,            // encrypted session live
        PAIRING_NEEDED,   // Mac rejected us (unknown device / verify failed)
        FAILED            // local handshake error
    }

    private val bluetoothManager: BluetoothManager? =
        context.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager

    private val bluetoothAdapter: BluetoothAdapter? = bluetoothManager?.adapter

    private var gattServer: BluetoothGattServer? = null
    private var advertiser: BluetoothLeAdvertiser? = null
    private var touchCharacteristic: BluetoothGattCharacteristic? = null

    private val connectedDevices = CopyOnWriteArrayList<BluetoothDevice>()
    private val negotiatedMtu = mutableMapOf<String, Int>()

    private val session = PhonePairingSession(identity) { macId -> macStore.find(macId) }
    private val defragmenter = PairingProtocol.Defragmenter()

    private val scope = CoroutineScope(Dispatchers.Main + Job())
    private var reconnectJob: Job? = null
    private var reconnectAttempts = 0
    private var wasConnected = false
    private var hadReadySession = false
    private var serviceReady = false

    // Flow control: one acknowledged notification in flight at a time. While
    // waiting for the Mac's ack, newer move/scroll deltas merge (latest wins)
    // and clicks/gestures queue in order. This keeps the stack's notify queue
    // empty, so cursor packets can never lag behind real-time input — the
    // unbounded queue is what produced seconds of lag and post-lift drift.
    private val txLock = Any()
    private var txInFlight = false
    private var txTimeoutJob: Job? = null
    private val pendingEvents = ArrayDeque<ByteArray>()
    private var pendingMoveDirty = false
    private var pendingMoveDx = 0f
    private var pendingMoveDy = 0f
    private var pendingMoveFingers = 1
    private var pendingScrollDirty = false
    private var pendingScrollDx = 0f
    private var pendingScrollDy = 0f
    private var pendingScrollFingers = 2

    private var connectedAtUptime = 0L
    private var rapidDropCount = 0
    private var consecutiveTxTimeouts = 0

    private val _isAdvertising = MutableStateFlow(false)
    val isAdvertising: StateFlow<Boolean> = _isAdvertising.asStateFlow()

    /** True while the GATT server is open (advertising or connected). */
    private val _isRunning = MutableStateFlow(false)
    val isRunning: StateFlow<Boolean> = _isRunning.asStateFlow()

    private val _isConnected = MutableStateFlow(false)
    val isConnected: StateFlow<Boolean> = _isConnected.asStateFlow()

    private val _statusMessage = MutableStateFlow("Initializing BLE...")
    val statusMessage: StateFlow<String> = _statusMessage.asStateFlow()

    private val _sessionPhase = MutableStateFlow(SessionPhase.IDLE)
    val sessionPhase: StateFlow<SessionPhase> = _sessionPhase.asStateFlow()

    private val _trustedMacs = MutableStateFlow(macStore.loadAll())
    val trustedMacs: StateFlow<List<TrustedMac>> = _trustedMacs.asStateFlow()

    private val _pairingMacName = MutableStateFlow<String?>(null)
    val pairingMacName: StateFlow<String?> = _pairingMacName.asStateFlow()

    /** True when the user initiated pairing before the Mac connected. */
    private val _isWaitingToPair = MutableStateFlow(false)
    val isWaitingToPair: StateFlow<Boolean> = _isWaitingToPair.asStateFlow()

    /** OTP captured from QR/PIN while offline; flushed once the Mac subscribes. */
    private var pendingPairingOtp: ByteArray? = null

    private val advertiseCallback = object : AdvertiseCallback() {
        override fun onStartSuccess(settingsInEffect: AdvertiseSettings?) {
            Log.d(TAG, "BLE Advertising started successfully")
            _isAdvertising.value = true
            _statusMessage.value = "Advertising AirPad Service... Ready to connect."
        }

        override fun onStartFailure(errorCode: Int) {
            Log.e(TAG, "BLE Advertising failed with code: $errorCode")
            _isAdvertising.value = false
            _statusMessage.value = "Advertising failed ($errorCode)"
        }
    }

    private val gattServerCallback = object : BluetoothGattServerCallback() {
        override fun onConnectionStateChange(device: BluetoothDevice, status: Int, newState: Int) {
            Log.d(TAG, "onConnectionStateChange: device=${device.address}, status=$status, newState=$newState")
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                if (!connectedDevices.contains(device)) {
                    connectedDevices.add(device)
                }
                connectedAtUptime = SystemClock.uptimeMillis()
                _isConnected.value = true
                wasConnected = true
                reconnectAttempts = 0
                reconnectJob?.cancel()
                _statusMessage.value = "Connected to ${device.name ?: device.address}"
                _sessionPhase.value = SessionPhase.NEGOTIATING
                // A pairing started while offline (scan/PIN before connect)
                // is sent as soon as a Mac attaches; if the client has not
                // subscribed to notifications yet the CCCD hook retries.
                trySendPendingPairing()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                connectedDevices.remove(device)
                _isConnected.value = connectedDevices.isNotEmpty()
                _statusMessage.value = if (connectedDevices.isEmpty()) {
                    "Disconnected. Waiting for connection..."
                } else {
                    "Connected to ${connectedDevices.size} device(s)"
                }
                if (connectedDevices.isEmpty()) {
                    resetTxPipeline()
                    noteDisconnectDuration()
                    // Check if we should auto-reconnect BEFORE resetting phase
                    val shouldReconnect = wasConnected && _isRunning.value && hadReadySession
                    _sessionPhase.value = SessionPhase.IDLE
                    _pairingMacName.value = null
                    clearPendingPairing()
                    // Only auto-reconnect if we had a fully established session
                    if (shouldReconnect) {
                        scheduleAutoReconnect()
                    }
                }
            }
        }

        @SuppressLint("MissingPermission")
        override fun onDescriptorWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            descriptor: BluetoothGattDescriptor,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            if (descriptor.uuid == BleConstants.CCCD_UUID) {
                Log.d(TAG, "CCCD updated by ${device.address}")
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                }
                // The Mac is now subscribed to notifications: any pairing
                // captured while offline can be delivered safely.
                trySendPendingPairing()
            }
        }

        @SuppressLint("MissingPermission")
        // Read requests have no responseNeeded parameter; always reply with
        // the current CCCD value so central-side subscription reads succeed.
        override fun onDescriptorReadRequest(
            device: BluetoothDevice,
            requestId: Int,
            offset: Int,
            descriptor: BluetoothGattDescriptor
        ) {
            if (descriptor.uuid == BleConstants.CCCD_UUID) {
                gattServer?.sendResponse(
                    device,
                    requestId,
                    BluetoothGatt.GATT_SUCCESS,
                    offset,
                    BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                )
            }
        }

        @SuppressLint("MissingPermission")
        override fun onCharacteristicWriteRequest(
            device: BluetoothDevice,
            requestId: Int,
            characteristic: BluetoothGattCharacteristic,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray
        ) {
            Log.d(TAG, "onCharacteristicWriteRequest: device=${device.address}, uuid=${characteristic.uuid}, size=${value.size}, preparedWrite=$preparedWrite")
            if (characteristic.uuid == BleConstants.TOUCH_CHARACTERISTIC_UUID) {
                if (responseNeeded) {
                    gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
                }
                if (!preparedWrite) {
                    Log.d(TAG, "handleControlFrame: ${value.size}B: ${value.joinToString("") { "%02x".format(it) }}")
                    handleControlFrame(value)
                }
            } else if (responseNeeded) {
                gattServer?.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value)
            }
        }

        override fun onServiceAdded(status: Int, service: BluetoothGattService?) {
            super.onServiceAdded(status, service)
            Log.d(TAG, "onServiceAdded: uuid=${service?.uuid}, status=$status")
            if (status == BluetoothGatt.GATT_SUCCESS && service?.uuid == BleConstants.SERVICE_UUID) {
                serviceReady = true
                startAdvertising()
            } else {
                _statusMessage.value = "Failed to register GATT Service ($status)"
            }
        }

        /** Called when the central completes an ATT MTU exchange (API 24+). */
        override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
            negotiatedMtu[device.address] = mtu
            Log.d(TAG, "onMtuChanged: ${device.address} MTU=$mtu (payload ${mtu - 3}B)")
        }

        /** The Mac acked the in-flight packet: send the next one, if any. */
        override fun onNotificationSent(device: BluetoothDevice, status: Int) {
            if (status != BluetoothGatt.GATT_SUCCESS) {
                Log.w(TAG, "onNotificationSent: status=$status from ${device.address}")
            }
            synchronized(txLock) {
                if (consecutiveTxTimeouts >= DEGRADED_LINK_TX_TIMEOUTS) {
                    _statusMessage.value = "Secure session active"
                }
                consecutiveTxTimeouts = 0
                txTimeoutJob?.cancel()
                txInFlight = false
                pumpTxLocked()
            }
        }
    }

    /** Connect->drop cycles under [RAPID_DROP_WINDOW_MS] ms in a row point
     *  at a system-bond mismatch (e.g. the Mac and phone got paired as audio
     *  devices, then unpaired on one side only). Surface the fix in the UI. */
    private fun noteDisconnectDuration() {
        val sessionMs = SystemClock.uptimeMillis() - connectedAtUptime
        if (sessionMs in 0 until RAPID_DROP_WINDOW_MS) {
            rapidDropCount++
            if (rapidDropCount == RAPID_DROPS_FOR_HINT) {
                _statusMessage.value = "Bluetooth pairing mismatch — forget the Mac on this phone AND the phone on the Mac, then restart both apps"
            }
        } else {
            rapidDropCount = 0
        }
    }

    @SuppressLint("MissingPermission")
    fun startServer(): Boolean {
        // Idempotent: a second call (e.g. Activity recreation) must not open a
        // second GATT server on top of the running one.
        if (gattServer != null) {
            Log.d(TAG, "startServer: already running")
            _isRunning.value = true
            return true
        }
        val adapter = bluetoothAdapter
        // isEnabled is false when Bluetooth was toggled off via quick
        // settings on many devices (Samsung et al.), yet the stack stays in
        // the hidden STATE_BLE_ON (value 15) and LE advertising/GATT still
        // work — only bail out when the stack is definitively off.
        val state = adapter?.state ?: BluetoothAdapter.STATE_OFF
        val bleAvailable = adapter != null &&
            (adapter.isEnabled ||
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O &&
                    state != BluetoothAdapter.STATE_OFF &&
                    state != BluetoothAdapter.STATE_TURNING_OFF))
        if (!bleAvailable) {
            Log.e(TAG, "startServer: no usable Bluetooth (state=$state)")
            _statusMessage.value = "Bluetooth is disabled — turn it on to use AirPad"
            return false
        }
        Log.d(TAG, "startServer: opening GATT server (state=$state)")

        // Reset reconnect state for fresh start
        wasConnected = false
        hadReadySession = false
        serviceReady = false
        reconnectAttempts = 0
        reconnectJob?.cancel()

        gattServer = bluetoothManager?.openGattServer(context, gattServerCallback)
        if (gattServer == null) {
            Log.e(TAG, "startServer: openGattServer returned null")
            _statusMessage.value = "Failed to open GATT Server"
            return false
        }

        // Create AirPad Service & Characteristic
        val service = BluetoothGattService(
            BleConstants.SERVICE_UUID,
            BluetoothGattService.SERVICE_TYPE_PRIMARY
        )

        touchCharacteristic = BluetoothGattCharacteristic(
            BleConstants.TOUCH_CHARACTERISTIC_UUID,
            BluetoothGattCharacteristic.PROPERTY_READ or
                BluetoothGattCharacteristic.PROPERTY_NOTIFY or
                BluetoothGattCharacteristic.PROPERTY_WRITE,
            BluetoothGattCharacteristic.PERMISSION_READ or
                BluetoothGattCharacteristic.PERMISSION_WRITE
        )

        val cccd = BluetoothGattDescriptor(
            BleConstants.CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ or BluetoothGattDescriptor.PERMISSION_WRITE
        )
        touchCharacteristic?.addDescriptor(cccd)
        service.addCharacteristic(touchCharacteristic)

        val serviceAdded = gattServer?.addService(service) ?: false
        if (!serviceAdded) {
            _statusMessage.value = "Failed to add GATT Service"
            return false
        }

        // Advertising starts asynchronously from onServiceAdded() once the
        // service is actually registered on the local GATT server.
        _statusMessage.value = "Registering GATT Service..."
        _isRunning.value = true
        return true
    }

    @SuppressLint("MissingPermission")
    private fun startAdvertising() {
        advertiser = bluetoothAdapter?.bluetoothLeAdvertiser
        if (advertiser == null) {
            _statusMessage.value = "BLE Advertiser unavailable on this device"
            return
        }

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .build()

        // Keep the legacy 31-byte packet small: a 128-bit service UUID plus
        // the device name overflows on many phones, and the UUID then lands
        // in the scan response where macOS's filtered scan can miss it.
        // Manufacturer data ("AP" marker, vendor ID 0xFFFF) identifies us to
        // the Mac even if a ROM drops the UUID entirely.
        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(BleConstants.SERVICE_UUID))
            .addManufacturerData(0xFFFF, byteArrayOf(0x41, 0x50))
            .build()

        advertiser?.startAdvertising(settings, data, advertiseCallback)
    }

    @SuppressLint("MissingPermission")
    fun stopServer() {
        try {
            reconnectJob?.cancel()
            resetTxPipeline()
            wasConnected = false
            hadReadySession = false
            serviceReady = false
            advertiser?.stopAdvertising(advertiseCallback)
            _isAdvertising.value = false
            gattServer?.close()
            gattServer = null
            connectedDevices.clear()
            _isConnected.value = false
            _sessionPhase.value = SessionPhase.IDLE
            _isRunning.value = false
            _statusMessage.value = "Trackpad stopped — tap Start trackpad to go back online"
        } catch (e: Exception) {
            Log.e(TAG, "Error stopping BLE Server", e)
        }
    }

    @SuppressLint("MissingPermission")
    fun restartServer() {
        Log.d(TAG, "restartServer: restarting GATT server")
        _statusMessage.value = "Reconnecting..."
        stopServer()
        scope.launch {
            kotlinx.coroutines.delay(1000)
            startServer()
        }
    }

    private fun scheduleAutoReconnect() {
        if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) {
            Log.w(TAG, "Max reconnect attempts reached, stopping auto-reconnect")
            _statusMessage.value = "Connection lost. Restart trackpad to reconnect."
            return
        }

        reconnectJob?.cancel()
        reconnectJob = scope.launch {
            delay(AUTO_RECONNECT_DELAY_MS)
            reconnectAttempts++
            Log.d(TAG, "Auto-reconnect attempt $reconnectAttempts/$MAX_RECONNECT_ATTEMPTS")
            _statusMessage.value = "Reconnecting... (attempt $reconnectAttempts/$MAX_RECONNECT_ATTEMPTS)"
            restartAdvertising()
        }
    }

    @SuppressLint("MissingPermission")
    private fun restartAdvertising() {
        if (gattServer == null || !_isRunning.value) {
            Log.w(TAG, "Cannot restart advertising: server not running")
            return
        }

        // Don't restart if already advertising
        if (_isAdvertising.value) {
            Log.d(TAG, "Already advertising, skipping restart")
            return
        }

        advertiser?.stopAdvertising(advertiseCallback)
        _isAdvertising.value = false

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_LATENCY)
            .setConnectable(true)
            .setTimeout(0)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_HIGH)
            .build()

        val data = AdvertiseData.Builder()
            .addServiceUuid(ParcelUuid(BleConstants.SERVICE_UUID))
            .addManufacturerData(0xFFFF, byteArrayOf(0x41, 0x50))
            .build()

        advertiser?.startAdvertising(settings, data, advertiseCallback)
        Log.d(TAG, "Advertising restarted for auto-reconnect")
    }

    // MARK: - Pairing actions (called from the UI)

    /** Starts phone-initiated pairing with the OTP from a scanned QR code. */
    fun startPairingWithQr(qrText: String): Boolean {
        val offer = PairingProtocol.decodeOfferQR(qrText)
        if (offer == null) {
            _statusMessage.value = "Not an AirPad QR code"
            return false
        }
        _pairingMacName.value = offer.macName
        return sendPairingRequest(offer.otp)
    }

    /** Starts phone-initiated pairing with the PIN shown under the Mac's QR. */
    fun startPairingWithPin(pin: String, macName: String?): Boolean {
        _pairingMacName.value = macName
        return sendPairingRequest(PairingProtocol.otpFromPin(pin))
    }

    /**
     * Sends the pairing request now, or parks the OTP until the Mac connects
     * and subscribes (the phone cannot initiate a BLE connection itself).
     */
    private fun sendPairingRequest(otp: ByteArray): Boolean {
        if (connectedDevices.isEmpty()) {
            pendingPairingOtp = otp
            _isWaitingToPair.value = true
            _statusMessage.value = "Waiting for Mac — pairing starts automatically once it connects"
            return true
        }
        return sendPairingRequestNow(otp)
    }

    private fun trySendPendingPairing() {
        val otp = pendingPairingOtp ?: return
        if (connectedDevices.isEmpty()) return
        pendingPairingOtp = null
        _isWaitingToPair.value = false
        sendPairingRequestNow(otp)
    }

    private fun clearPendingPairing() {
        pendingPairingOtp = null
        _isWaitingToPair.value = false
    }

    @SuppressLint("MissingPermission")
    private fun sendPairingRequestNow(otp: ByteArray): Boolean {
        if (connectedDevices.isEmpty()) {
            _statusMessage.value = "Not connected to a Mac yet"
            return false
        }
        _sessionPhase.value = SessionPhase.NEGOTIATING
        for (message in session.startPairing(otp)) {
            notifyControl(message.type, message.payload)
        }
        return true
    }

    fun removeMac(mac: TrustedMac) {
        macStore.remove(mac.macId)
        _trustedMacs.value = macStore.loadAll()
    }

    // MARK: - Control path (handshake)

    @SuppressLint("MissingPermission")
    private fun handleControlFrame(frame: ByteArray) {
        val message = defragmenter.feed(frame) ?: return
        Log.d(TAG, "handleControlFrame: assembled type=0x${message.type.toString(16)} payload=${message.payload.size}B")
        _sessionPhase.value = SessionPhase.NEGOTIATING
        val result = session.onMessage(message.type, message.payload)
        Log.d(TAG, "handleControlFrame: result has ${result.messages.size} messages and ${result.events.size} events")

        for (out in result.messages) {
            Log.d(TAG, "handleControlFrame: sending response type=0x${out.type.toString(16)}")
            notifyControl(out.type, out.payload)
        }
        for (event in result.events) {
            Log.d(TAG, "handleControlFrame: event=${event::class.simpleName}")
            when (event) {
                is PhonePairingSession.Event.MacPaired -> {
                    macStore.add(event.mac)
                    _trustedMacs.value = macStore.loadAll()
                }
                is PhonePairingSession.Event.Ready -> {
                    _sessionPhase.value = SessionPhase.READY
                    hadReadySession = true
                    _statusMessage.value = "Secure session active"
                }
                is PhonePairingSession.Event.Failed -> {
                    _sessionPhase.value = SessionPhase.FAILED
                    _statusMessage.value = "Pairing failed: ${event.reason}"
                }
                is PhonePairingSession.Event.MacError -> {
                    // unknownDevice / verifyFailed -> offer QR/PIN pairing.
                    _sessionPhase.value = SessionPhase.PAIRING_NEEDED
                    _statusMessage.value = "Pair with the Mac via QR or PIN"
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun notifyControl(type: Byte, payload: ByteArray) {
        for (frame in PairingProtocol.chunkMessage(type, payload)) {
            notifyRaw(frame)
        }
    }

    // MARK: - Gesture traffic (encrypted, flow-controlled)

    fun sendMove(dx: Float, dy: Float, fingerCount: Int = 1) {
        synchronized(txLock) {
            pendingMoveDx += dx
            pendingMoveDy += dy
            pendingMoveFingers = fingerCount
            pendingMoveDirty = true
            pumpTxLocked()
        }
    }

    fun sendScroll(dx: Float, dy: Float, fingerCount: Int = 2) {
        synchronized(txLock) {
            pendingScrollDx += dx
            pendingScrollDy += dy
            pendingScrollFingers = fingerCount
            pendingScrollDirty = true
            pumpTxLocked()
        }
    }

    fun sendClick(button: Int, pressed: Boolean) {
        val packet = ByteArray(15)
        packet[0] = BleConstants.PROTOCOL_VERSION
        packet[1] = BleConstants.PACKET_TYPE_CLICK
        packet[2] = button.toByte()
        packet[3] = if (pressed) BleConstants.PHASE_PRESS else BleConstants.PHASE_RELEASE
        ByteBuffer.wrap(packet).apply {
            order(ByteOrder.LITTLE_ENDIAN)
            position(4)
            putInt(currentTimestamp())
        }
        synchronized(txLock) {
            pendingEvents.addLast(packet)
            pumpTxLocked()
        }
    }

    /** Gesture event (PROTOCOL.md §8, packet 0x04): action, origin, direction. */
    fun sendGesture(actionCode: Int, origin: Int, direction: Int) {
        val packet = ByteArray(15)
        packet[0] = BleConstants.PROTOCOL_VERSION
        packet[1] = BleConstants.PACKET_TYPE_GESTURE
        packet[2] = actionCode.toByte()
        packet[3] = origin.toByte()
        packet[4] = direction.toByte()
        ByteBuffer.wrap(packet).apply {
            order(ByteOrder.LITTLE_ENDIAN)
            position(5)
            putInt(currentTimestamp())
        }
        synchronized(txLock) {
            pendingEvents.addLast(packet)
            pumpTxLocked()
        }
    }

    /** Must hold [txLock]. Sends at most one packet: if one is already
     *  un-acked the new state simply waits in the pending buffers. */
    private fun pumpTxLocked() {
        if (txInFlight) return
        if (connectedDevices.isEmpty() || !session.isReady) {
            resetTxDeltasLocked()
            return
        }
        val packet: ByteArray = when {
            pendingEvents.isNotEmpty() -> pendingEvents.removeFirst()
            pendingMoveDirty -> {
                pendingMoveDirty = false
                val p = headerBuffer(BleConstants.PACKET_TYPE_MOVE, pendingMoveFingers, pendingMoveDx, pendingMoveDy).array()
                resetMoveDeltaLocked()
                p
            }
            pendingScrollDirty -> {
                pendingScrollDirty = false
                val p = headerBuffer(BleConstants.PACKET_TYPE_SCROLL, pendingScrollFingers, pendingScrollDx, pendingScrollDy).array()
                resetScrollDeltaLocked()
                p
            }
            else -> return
        }
        txInFlight = true
        armTxTimeout()
        sendAcked(session.encryptV1(packet) ?: run {
            txInFlight = false
            return
        })
    }

    /** Safety valve: if the ack never fires, keep the pipeline moving. */
    private fun armTxTimeout() {
        txTimeoutJob?.cancel()
        txTimeoutJob = scope.launch {
            delay(TX_ACK_TIMEOUT_MS)
            synchronized(txLock) {
                if (txInFlight) {
                    Log.w(TAG, "TX ack timeout after ${TX_ACK_TIMEOUT_MS}ms — flushing pipeline")
                    consecutiveTxTimeouts++
                    if (consecutiveTxTimeouts == DEGRADED_LINK_TX_TIMEOUTS) {
                        _statusMessage.value = "LE link degraded — check the Bluetooth pairing between this phone and the Mac"
                    }
                    txInFlight = false
                    pumpTxLocked()
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun sendAcked(frame: ByteArray) {
        val char = touchCharacteristic ?: return
        val server = gattServer ?: return
        for (device in connectedDevices) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val status = server.notifyCharacteristicChanged(device, char, true, frame)
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Log.w(TAG, "acked notify failed (${frame.size}B): status=$status")
                }
            } else {
                @Suppress("DEPRECATION")
                char.value = frame
                @Suppress("DEPRECATION")
                val sent = server.notifyCharacteristicChanged(device, char, true)
                if (!sent) {
                    Log.w(TAG, "acked notify failed (${frame.size}B)")
                }
            }
        }
    }

    /** Drops any in-flight state — called on disconnect / server stop. */
    private fun resetTxPipeline() {
        synchronized(txLock) {
            txTimeoutJob?.cancel()
            txTimeoutJob = null
            txInFlight = false
            consecutiveTxTimeouts = 0
            pendingEvents.clear()
            resetTxDeltasLocked()
        }
    }

    private fun resetTxDeltasLocked() {
        resetMoveDeltaLocked()
        resetScrollDeltaLocked()
    }

    private fun resetMoveDeltaLocked() {
        pendingMoveDx = 0f
        pendingMoveDy = 0f
        pendingMoveFingers = 1
    }

    private fun resetScrollDeltaLocked() {
        pendingScrollDx = 0f
        pendingScrollDy = 0f
        pendingScrollFingers = 2
    }

    private fun headerBuffer(type: Byte, fingerCount: Int, dx: Float, dy: Float): ByteBuffer =
        ByteBuffer.allocate(15).apply {
            order(ByteOrder.LITTLE_ENDIAN)
            put(BleConstants.PROTOCOL_VERSION)
            put(type)
            put(fingerCount.toByte())
            putInt(currentTimestamp())
            putFloat(dx)
            putFloat(dy)
        }

    private fun currentTimestamp(): Int = (SystemClock.uptimeMillis() and 0xFFFFFFFFL).toInt()

    @SuppressLint("MissingPermission")
    private fun notifyRaw(frame: ByteArray) {
        if (connectedDevices.isEmpty()) return
        val char = touchCharacteristic ?: return
        val server = gattServer ?: return

        for (device in connectedDevices) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                val status = server.notifyCharacteristicChanged(device, char, false, frame)
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    Log.w(TAG, "notify failed (${frame.size}B): status=$status — MTU too small?")
                }
            } else {
                @Suppress("DEPRECATION")
                char.value = frame
                @Suppress("DEPRECATION")
                server.notifyCharacteristicChanged(device, char, false)
            }
        }
    }
}
