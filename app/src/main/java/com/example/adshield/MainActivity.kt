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

class MainActivity : Activity() {

    private lateinit var status: TextView
    private lateinit var errorText: TextView

    private val statusReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            if (intent?.action == AdShieldVpnService.ACTION_STATUS) {
                val state = intent.getStringExtra(
                    AdShieldVpnService.EXTRA_STATUS
                ) ?: AdShieldVpnService.STATUS_DISCONNECTED

                val error = intent.getStringExtra(
                    AdShieldVpnService.EXTRA_ERROR
                ) ?: ""

                showStatus(state, error)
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
            text = "AdShield filters known advertising and tracking domains using local DNS filtering. It cannot guarantee that every advertisement or website redirect will be blocked."
            textSize = 14f
            setPadding(0, 24, 0, 0)
        }

        layout.addView(title)
        layout.addView(status)
        layout.addView(errorText)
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
