package com.example.adshield

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread

class AdShieldVpnService : VpnService() {

    @Volatile
    private var tunnel: ParcelFileDescriptor? = null

    private val running = AtomicBoolean(false)

    @Volatile
    private var terminationReason: String? = null

    private val domainBlocklist by lazy { DomainBlocklist(this) }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {

        if (intent?.action == ACTION_STOP) {
            stopFiltering()
            publishStatus(STATUS_DISCONNECTED)
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return START_NOT_STICKY
        }

        startForeground(NOTIFICATION_ID, buildNotification())

        if (running.compareAndSet(false, true)) {
            terminationReason = null
            publishStatus(STATUS_STARTING)
            startTunnel()
        } else if (tunnel != null) {
            publishStatus(STATUS_CONNECTED)
        }

        return START_STICKY
    }

    private fun startTunnel() {
        thread(name = "AdShield-Blocklist-Update") {
            val updated = domainBlocklist.update()
            val state = when {
                updated -> "Updated"
                domainBlocklist.lastUpdatedMillis() > 0L -> "Update failed; using saved list"
                else -> "Update failed; using built-in list"
            }
            getSharedPreferences(PREFS_NAME, MODE_PRIVATE).edit()
                .putString(KEY_BLOCKLIST_STATUS, state).apply()
            sendBroadcast(Intent(ACTION_STATUS).setPackage(packageName)
                .putExtra(EXTRA_STATUS, STATUS_BLOCKLIST)
                .putExtra(EXTRA_ERROR, state))
        }
        thread(name = "AdShield-DNS") {
            var errorMessage: String? = null

            try {
                val builder = Builder()
                    .setSession("AdShield DNS protection")
                    .setMtu(1500)
                    .addAddress("10.77.0.1", 32)
                    .addDnsServer("10.77.0.2")
                    .addRoute("10.77.0.2", 32)
                    .addAddress("fd77:77::1", 128)
                    .addDnsServer("fd77:77::2")
                    .addRoute("fd77:77::2", 128)

                val establishedTunnel = builder.establish()
                    ?: throw IllegalStateException("Android could not establish the VPN tunnel")

                tunnel = establishedTunnel

                // Report Connected only after establish() succeeds.
                publishStatus(STATUS_CONNECTED)

                val input = FileInputStream(establishedTunnel.fileDescriptor)
                val output = FileOutputStream(establishedTunnel.fileDescriptor)
                val buffer = ByteArray(32767)

                while (running.get()) {
                    val length = input.read(buffer)

                    if (length <= 0) {
                        throw IllegalStateException("VPN tunnel closed unexpectedly")
                    }

                    val packet = buffer.copyOf(length)
                    val response = when ((packet[0].toInt() ushr 4) and 0x0F) {
                        4 -> processIpv4DnsPacket(packet)
                        6 -> processIpv6DnsPacket(packet)
                        else -> null
                    } ?: continue

                    output.write(response)
                    output.flush()
                }

            } catch (e: Exception) {
    if (running.get()) {
        errorMessage = e.message ?: "VPN service failed to start"
    }
} finally {
                running.set(false)

                try {
                    tunnel?.close()
                } catch (_: Exception) {
                }

                tunnel = null

                val finalError = errorMessage ?: terminationReason
                if (finalError != null) {
                    publishStatus(STATUS_ERROR, finalError)
                } else {
                    publishStatus(STATUS_DISCONNECTED)
                }

                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
        }
    }

    private fun processIpv4DnsPacket(packet: ByteArray): ByteArray? {
        if (packet.size < 28) return null

        val version = (packet[0].toInt() ushr 4) and 0x0F
        if (version != 4) return null

        val ihl = (packet[0].toInt() and 0x0F) * 4
        if (ihl < 20 || packet.size < ihl + 8) return null

        if ((packet[9].toInt() and 0xFF) != 17) return null

        val destIp = packet.copyOfRange(16, 20)
        if (!destIp.contentEquals(byteArrayOf(10, 77, 0, 2))) return null

        val udpOffset = ihl
        val sourcePort = u16(packet, udpOffset)
        val destPort = u16(packet, udpOffset + 2)

        if (destPort != 53) return null

        val udpLength = u16(packet, udpOffset + 4)
        if (udpLength < 8 || udpOffset + udpLength > packet.size) return null

        val dns = packet.copyOfRange(udpOffset + 8, udpOffset + udpLength)
        if (dns.size < 12) return null

        val domain = readQuestionName(dns) ?: return null
        val blocked = domainBlocklist.isBlocked(domain)
        recordDnsQuery(domain, blocked)

        val dnsResponse = if (blocked) makeNxDomain(dns) else forwardDns(dns) ?: makeServFail(dns)

        val sourceIp = packet.copyOfRange(12, 16)

        return buildIpv4UdpResponse(
            sourceIp = byteArrayOf(10, 77, 0, 2),
            destinationIp = sourceIp,
            sourcePort = 53,
            destinationPort = sourcePort,
            payload = dnsResponse
        )
    }


    /**
     * IPv6 UDP/53 support. IPv6 extension headers and TCP DNS are intentionally
     * not intercepted; packets using those transports are ignored.
     */
    private fun processIpv6DnsPacket(packet: ByteArray): ByteArray? {
        if (packet.size < 48 || ((packet[0].toInt() ushr 4) and 0x0F) != 6) return null
        if ((packet[6].toInt() and 0xFF) != 17) return null // UDP only; no extension headers
        val destination = packet.copyOfRange(24, 40)
        val virtualDns = InetAddress.getByName("fd77:77::2").address
        if (!destination.contentEquals(virtualDns)) return null

        val udpOffset = 40
        val sourcePort = u16(packet, udpOffset)
        val destinationPort = u16(packet, udpOffset + 2)
        if (destinationPort != 53) return null
        val udpLength = u16(packet, udpOffset + 4)
        if (udpLength < 20 || udpOffset + udpLength > packet.size) return null
        val dns = packet.copyOfRange(udpOffset + 8, udpOffset + udpLength)
        if (dns.size < 12) return null

        val domain = readQuestionName(dns) ?: return null
        val blocked = domainBlocklist.isBlocked(domain)
        recordDnsQuery(domain, blocked)
        val dnsResponse = if (blocked) makeNxDomain(dns) else forwardDns(dns) ?: makeServFail(dns)

        return buildIpv6UdpResponse(
            sourceIp = virtualDns,
            destinationIp = packet.copyOfRange(8, 24),
            sourcePort = 53,
            destinationPort = sourcePort,
            payload = dnsResponse
        )
    }

    private fun buildIpv6UdpResponse(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val out = ByteArray(40 + udpLength)
        out[0] = 0x60
        put16(out, 4, udpLength)
        out[6] = 17
        out[7] = 64
        System.arraycopy(sourceIp, 0, out, 8, 16)
        System.arraycopy(destinationIp, 0, out, 24, 16)
        put16(out, 40, sourcePort)
        put16(out, 42, destinationPort)
        put16(out, 44, udpLength)
        put16(out, 46, 0)
        System.arraycopy(payload, 0, out, 48, payload.size)

        // UDP checksum is mandatory for IPv6 and includes the IPv6 pseudo-header.
        val pseudo = ByteArray(40 + udpLength)
        System.arraycopy(sourceIp, 0, pseudo, 0, 16)
        System.arraycopy(destinationIp, 0, pseudo, 16, 16)
        pseudo[32] = (udpLength ushr 24).toByte()
        pseudo[33] = (udpLength ushr 16).toByte()
        pseudo[34] = (udpLength ushr 8).toByte()
        pseudo[35] = udpLength.toByte()
        pseudo[39] = 17
        System.arraycopy(out, 40, pseudo, 40, udpLength)
        var udpChecksum = checksum(pseudo, 0, pseudo.size)
        if (udpChecksum == 0) udpChecksum = 0xFFFF
        put16(out, 46, udpChecksum)
        return out
    }

    private fun recordDnsQuery(domain: String, blocked: Boolean) {
        val prefs = getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
        val editor = prefs.edit().putLong(KEY_TOTAL_QUERIES, prefs.getLong(KEY_TOTAL_QUERIES, 0L) + 1)
        if (blocked) {
            editor.putLong(KEY_BLOCKED_QUERIES, prefs.getLong(KEY_BLOCKED_QUERIES, 0L) + 1)
                .putString(KEY_RECENT_BLOCKED, domain)
        }
        editor.apply()
    }

    private fun readQuestionName(dns: ByteArray): String? {
        var p = 12
        val labels = mutableListOf<String>()

        while (p < dns.size) {
            val size = dns[p++].toInt() and 0xFF

            if (size == 0) break
            if ((size and 0xC0) != 0 || size > 63 || p + size > dns.size) {
                return null
            }

            labels.add(String(dns, p, size, Charsets.US_ASCII).lowercase())
            p += size
        }

        if (labels.isEmpty() || p + 4 > dns.size) return null

        return labels.joinToString(".")
    }

    private fun makeNxDomain(query: ByteArray): ByteArray {
        val qEnd = findQuestionEnd(query) ?: return query
        val out = query.copyOfRange(0, qEnd)

        out[2] = ((query[2].toInt() and 0x01) or 0x80).toByte()
        out[3] = ((query[3].toInt() and 0xF0) or 0x80 or 0x03).toByte()

        out[6] = 0
        out[7] = 0
        out[8] = 0
        out[9] = 0
        out[10] = 0
        out[11] = 0

        return out
    }

    private fun makeServFail(query: ByteArray): ByteArray {
        val qEnd = findQuestionEnd(query) ?: return query
        val out = query.copyOfRange(0, qEnd)
        out[2] = ((query[2].toInt() and 0x01) or 0x80).toByte()
        out[3] = ((query[3].toInt() and 0xF0) or 0x80 or 0x02).toByte()
        for (i in 6..11) out[i] = 0
        return out
    }

    private fun findQuestionEnd(dns: ByteArray): Int? {
        if (dns.size < 17) return null

        var p = 12

        while (p < dns.size) {
            val n = dns[p++].toInt() and 0xFF

            if (n == 0) break
            if ((n and 0xC0) != 0 || p + n > dns.size) return null

            p += n
        }

        return if (p + 4 <= dns.size) p + 4 else null
    }

    /**
     * Forward DNS outside the VPN tunnel. Try more than one public resolver so
     * a network that blocks or cannot reach one resolver does not break DNS.
     * A response is accepted only when its transaction ID matches the query
     * and it is marked as a DNS response.
     */
    private fun forwardDns(query: ByteArray): ByteArray? {
        if (query.size < 12) return null

        val resolverAddresses = arrayOf("1.1.1.1", "8.8.8.8", "9.9.9.9")

        for (resolverAddress in resolverAddresses) {
            var socket: DatagramSocket? = null

            try {
                socket = DatagramSocket()

                // Exclude this socket from the VPN before connecting/sending.
                if (!protect(socket)) continue

                socket.soTimeout = 1200
                val upstream = InetAddress.getByName(resolverAddress)
                socket.connect(upstream, 53)
                socket.send(DatagramPacket(query, query.size))

                val response = ByteArray(4096)
                val reply = DatagramPacket(response, response.size)
                socket.receive(reply)

                if (reply.length < 12) continue

                val received = response.copyOf(reply.length)
                val sameTransaction =
                    received[0] == query[0] && received[1] == query[1]
                val isDnsResponse = (received[2].toInt() and 0x80) != 0

                if (sameTransaction && isDnsResponse) {
                    return received
                }
            } catch (_: Exception) {
                // Try the next resolver; do not leave the VPN in a half-started state.
            } finally {
                socket?.close()
            }
        }

        return null
    }

    private fun buildIpv4UdpResponse(
        sourceIp: ByteArray,
        destinationIp: ByteArray,
        sourcePort: Int,
        destinationPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLength = 8 + payload.size
        val totalLength = 20 + udpLength
        val out = ByteArray(totalLength)

        out[0] = 0x45
        out[1] = 0
        put16(out, 2, totalLength)
        put16(out, 4, 0)
        put16(out, 6, 0x4000)

        out[8] = 64
        out[9] = 17

        System.arraycopy(sourceIp, 0, out, 12, 4)
        System.arraycopy(destinationIp, 0, out, 16, 4)

        put16(out, 10, checksum(out, 0, 20))
        put16(out, 20, sourcePort)
        put16(out, 22, destinationPort)
        put16(out, 24, udpLength)
        put16(out, 26, 0)

        System.arraycopy(payload, 0, out, 28, payload.size)

        return out
    }

    private fun checksum(data: ByteArray, offset: Int, length: Int): Int {
        var sum = 0L
        var i = offset

        while (i < offset + length) {
            val hi = (data[i].toInt() and 0xFF) shl 8
            val lo = if (i + 1 < offset + length) {
                data[i + 1].toInt() and 0xFF
            } else {
                0
            }

            sum += (hi or lo).toLong()
            i += 2
        }

        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }

        return sum.inv().toInt() and 0xFFFF
    }

    private fun u16(b: ByteArray, p: Int): Int {
        return ((b[p].toInt() and 0xFF) shl 8) or
            (b[p + 1].toInt() and 0xFF)
    }

    private fun put16(b: ByteArray, p: Int, value: Int) {
        b[p] = (value ushr 8).toByte()
        b[p + 1] = value.toByte()
    }

    private fun publishStatus(state: String, message: String = "") {
        getSharedPreferences(PREFS_NAME, MODE_PRIVATE)
            .edit()
            .putString(KEY_STATUS, state)
            .putString(KEY_ERROR, message)
            .apply()

        val statusIntent = Intent(ACTION_STATUS).apply {
            setPackage(packageName)
            putExtra(EXTRA_STATUS, state)
            putExtra(EXTRA_ERROR, message)
        }

        sendBroadcast(statusIntent)
    }

    private fun buildNotification(): Notification {
        val channelId = "adshield_vpn"

        if (Build.VERSION.SDK_INT >= 26) {
            val channel = NotificationChannel(
                channelId,
                "AdShield protection",
                NotificationManager.IMPORTANCE_LOW
            )

            getSystemService(NotificationManager::class.java)
                .createNotificationChannel(channel)
        }

        val pending = PendingIntent.getActivity(
            this,
            0,
            Intent(this, MainActivity::class.java),
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, channelId)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }

        return builder
            .setContentTitle("AdShield is active")
            .setContentText("Filtering known advertising domains")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setContentIntent(pending)
            .setOngoing(true)
            .build()
    }

    private fun stopFiltering() {
        running.set(false)

        try {
            tunnel?.close()
        } catch (_: Exception) {
        }

        tunnel = null
    }

    override fun onRevoke() {
        // Android calls this when the system revokes this app's VPN connection.
        // Preserve the reason so the packet-reader thread cannot overwrite it
        // with a generic Disconnected status while the tunnel is being closed.
        terminationReason = "Android revoked the AdShield VPN connection. Tap Start protection to try again."
        running.set(false)
        try {
            tunnel?.close()
        } catch (_: Exception) {
        }
        tunnel = null
        publishStatus(STATUS_ERROR, terminationReason!!)
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    override fun onDestroy() {
        val wasActive = running.get() || tunnel != null

        stopFiltering()

        if (wasActive) {
            publishStatus(STATUS_DISCONNECTED)
        }

        super.onDestroy()
    }

    companion object {
        const val ACTION_START = "com.example.adshield.START"
        const val ACTION_STOP = "com.example.adshield.STOP"
        const val ACTION_STATUS = "com.example.adshield.STATUS"

        const val EXTRA_STATUS = "status"
        const val EXTRA_ERROR = "error"

        const val STATUS_STARTING = "Starting"
        const val STATUS_CONNECTED = "Connected"
        const val STATUS_DISCONNECTED = "Disconnected"
        const val STATUS_ERROR = "Error"

        const val PREFS_NAME = "adshield_prefs"
        const val KEY_STATUS = "vpn_status"
        const val KEY_ERROR = "vpn_error"
        const val KEY_TOTAL_QUERIES = "total_dns_queries"
        const val KEY_BLOCKED_QUERIES = "blocked_dns_queries"
        const val KEY_RECENT_BLOCKED = "recent_blocked_domain"
        const val KEY_BLOCKLIST_STATUS = "blocklist_status"
        const val STATUS_BLOCKLIST = "BlocklistUpdate"

        private const val NOTIFICATION_ID = 77
    }
}
