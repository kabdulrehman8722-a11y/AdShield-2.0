package com.example.adshield

import android.app.Activity
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.view.Gravity
import android.graphics.Typeface
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var errorText: TextView
    private lateinit var totalQueriesText: TextView
    private lateinit var blockedQueriesText: TextView
    private lateinit var recentBlockedText: TextView
    private lateinit var blocklistText: TextView

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == AdShieldVpnService.ACTION_STATUS) {
                val state = intent.getStringExtra(
                    AdShieldVpnService.EXTRA_STATUS
                ) ?: AdShieldVpnService.STATUS_DISCONNECTED

                val error = intent.getStringExtra(
                    AdShieldVpnService.EXTRA_ERROR
                ) ?: ""

                if (state != AdShieldVpnService.STATUS_BLOCKLIST) showStatus(state, error)
                refreshDashboard()
            }
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            gravity = Gravity.CENTER_HORIZONTAL
            setPadding(32, 48, 32, 32)
        }

        val title = TextView(this).apply {
            text = "AdShield"
            textSize = 30f
            typeface = Typeface.DEFAULT_BOLD
        }

        status = TextView(this).apply {
            text = "Status: Disconnected"
            textSize = 17f
            setPadding(0, 28, 0, 16)
        }

        errorText = TextView(this).apply {
            textSize = 13f
        }

        totalQueriesText = TextView(this).apply { textSize = 16f; setPadding(0, 20, 0, 4) }
        blockedQueriesText = TextView(this).apply { textSize = 16f; setPadding(0, 4, 0, 4) }
        recentBlockedText = TextView(this).apply { textSize = 14f; setPadding(0, 4, 0, 4) }
        blocklistText = TextView(this).apply { textSize = 14f; setPadding(0, 4, 0, 12) }

        val start = Button(this).apply {
            text = "Start protection"

            setOnClickListener {
                val permissionIntent = VpnService.prepare(this@MainActivity)

                if (permissionIntent != null) {
                    status.text = "Status: Waiting for VPN permission"

                    @Suppress("DEPRECATION")
                    startActivityForResult(permissionIntent, REQUEST_VPN)
                } else {
                    startProtection()
                }
            }
        }

        val stop = Button(this).apply {
            text = "Stop protection"

            setOnClickListener {
                status.text = "Status: Stopping"

                stopService(
                    Intent(
                        this@MainActivity,
                        AdShieldVpnService::class.java
                    )
                )

                showStatus(AdShieldVpnService.STATUS_DISCONNECTED)
            }
        }

        val info = TextView(this).apply {
            text = "AdShield filters known ad and tracker domains through DNS. DNS over TCP and encrypted DNS (Chrome Secure DNS) can bypass this filter. For Chrome, open Settings > Privacy and security > Use Secure DNS and turn it off or select your current service provider. This cannot block every JavaScript redirect, first-party ad, or video ad."
            textSize = 14f
            setPadding(0, 24, 0, 0)
        }

        layout.addView(title)
        layout.addView(status)
        layout.addView(errorText)
        layout.addView(totalQueriesText)
        layout.addView(blockedQueriesText)
        layout.addView(recentBlockedText)
        layout.addView(blocklistText)
        layout.addView(start)
        layout.addView(stop)
        layout.addView(info)

        setContentView(layout)
    }

    override fun onStart() {
        super.onStart()

        val filter = IntentFilter(AdShieldVpnService.ACTION_STATUS)

        if (Build.VERSION.SDK_INT >= 33) {
            registerReceiver(
                statusReceiver,
                filter,
                Context.RECEIVER_NOT_EXPORTED
            )
        } else {
            @Suppress("DEPRECATION")
            registerReceiver(statusReceiver, filter)
        }

        val prefs = getSharedPreferences(
            AdShieldVpnService.PREFS_NAME,
            MODE_PRIVATE
        )

        val savedStatus = prefs.getString(
            AdShieldVpnService.KEY_STATUS,
            AdShieldVpnService.STATUS_DISCONNECTED
        ) ?: AdShieldVpnService.STATUS_DISCONNECTED

        val savedError = prefs.getString(
            AdShieldVpnService.KEY_ERROR,
            ""
        ) ?: ""

        showStatus(savedStatus, savedError)
        refreshDashboard()
    }

    override fun onStop() {
        try {
            unregisterReceiver(statusReceiver)
        } catch (_: Exception) {
        }

        super.onStop()
    }

    @Deprecated("Deprecated by Android; retained for compatibility")
    override fun onActivityResult(
        requestCode: Int,
        resultCode: Int,
        data: Intent?
    ) {
        super.onActivityResult(requestCode, resultCode, data)

        if (requestCode == REQUEST_VPN) {
            if (resultCode == RESULT_OK) {
                startProtection()
            } else {
                showStatus(
                    AdShieldVpnService.STATUS_ERROR,
                    "VPN permission was not granted."
                )
            }
        }
    }

    private fun refreshDashboard() {
        val prefs = getSharedPreferences(AdShieldVpnService.PREFS_NAME, MODE_PRIVATE)
        val total = prefs.getLong(AdShieldVpnService.KEY_TOTAL_QUERIES, 0L)
        val blocked = prefs.getLong(AdShieldVpnService.KEY_BLOCKED_QUERIES, 0L)
        val recent = prefs.getString(AdShieldVpnService.KEY_RECENT_BLOCKED, null)
        val updated = DomainBlocklist(this).lastUpdatedMillis()
        val listState = prefs.getString(AdShieldVpnService.KEY_BLOCKLIST_STATUS, "Not checked") ?: "Not checked"
        totalQueriesText.text = "DNS queries processed: $total"
        blockedQueriesText.text = "Known ad/tracker domains blocked: $blocked"
        recentBlockedText.text = "Most recent blocked domain: ${recent ?: "None yet"}"
        val updateLabel = if (updated > 0L) {
            SimpleDateFormat("dd MMM yyyy, hh:mm a", Locale.getDefault()).format(Date(updated))
        } else {
            "Not downloaded yet (built-in list active)"
        }
        blocklistText.text = "Blocklist: $listState\\nLast successful update: $updateLabel"
    }

    private fun startProtection() {
        val intent = Intent(
            this,
            AdShieldVpnService::class.java
        ).setAction(AdShieldVpnService.ACTION_START)

        try {
            if (Build.VERSION.SDK_INT >= 26) {
                startForegroundService(intent)
            } else {
                startService(intent)
            }

            showStatus(AdShieldVpnService.STATUS_STARTING)

        } catch (e: Exception) {
            showStatus(
                AdShieldVpnService.STATUS_ERROR,
                e.message ?: "Could not start VPN service."
            )
        }
    }

    private fun showStatus(state: String, error: String = "") {
        status.text = "Status: $state"

        errorText.text = if (state == AdShieldVpnService.STATUS_ERROR) {
            error
        } else {
            ""
        }
    }

    companion object {
        private const val REQUEST_VPN = 1001
    }
}
