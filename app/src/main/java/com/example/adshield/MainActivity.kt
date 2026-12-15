package com.example.adshield

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import android.view.Gravity
import android.graphics.Typeface

class MainActivity : Activity() {
    private lateinit var status: TextView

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
            text = "Status: Not connected"
            textSize = 17f
            setPadding(0, 28, 0, 28)
        }
        val start = Button(this).apply {
            text = "Start protection"
            setOnClickListener {
                val permissionIntent = VpnService.prepare(this@MainActivity)
                if (permissionIntent != null) {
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
                stopService(Intent(this@MainActivity, AdShieldVpnService::class.java))
                status.text = "Status: Stopped"
            }
        }
        val info = TextView(this).apply {
            text = "Filters known advertising and tracking domains using local DNS filtering. It does not inspect encrypted page content or guarantee that every ad is removed."
            textSize = 14f
            setPadding(0, 24, 0, 0)
        }
        layout.addView(title)
        layout.addView(status)
        layout.addView(start)
        layout.addView(stop)
        layout.addView(info)
        setContentView(layout)
    }

    @Deprecated("Deprecated by Android; retained for broad device compatibility")
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == REQUEST_VPN && resultCode == RESULT_OK) startProtection()
    }

    private fun startProtection() {
        val intent = Intent(this, AdShieldVpnService::class.java).setAction(AdShieldVpnService.ACTION_START)
        if (android.os.Build.VERSION.SDK_INT >= 26) startForegroundService(intent) else startService(intent)
        status.text = "Status: Protection requested"
    }

    companion object { private const val REQUEST_VPN = 1001 }
}
