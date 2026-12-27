package com.tinyvpn.app

import android.Manifest
import android.app.Activity
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.pm.PackageManager
import android.graphics.Color
import android.os.Build
import android.os.Bundle
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import android.widget.Toast
import com.tinyvpn.R

class MainActivity : Activity() {

    private companion object {
        const val REQ_NOTIFICATIONS = 2001
    }

    private lateinit var tvStatusBadge: TextView
    private lateinit var btnToggleHost: Button
    private lateinit var tvOfferCode: TextView
    private lateinit var btnCopyOffer: Button
    private lateinit var etAnswerInput: EditText
    private lateinit var btnPasteAnswer: Button
    private lateinit var btnConnect: Button
    private lateinit var cardTelemetry: LinearLayout
    private lateinit var tvFlows: TextView
    private lateinit var tvTraffic: TextView
    private lateinit var tvError: TextView
    private lateinit var tvLogs: TextView
    private lateinit var svLogs: ScrollView

    private var lastLogCount = -1
    private val stateListener: (HostUiState) -> Unit = { state ->
        runOnUiThread { render(state) }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatusBadge = findViewById(R.id.tvStatusBadge)
        btnToggleHost = findViewById(R.id.btnToggleHost)
        tvOfferCode = findViewById(R.id.tvOfferCode)
        btnCopyOffer = findViewById(R.id.btnCopyOffer)
        etAnswerInput = findViewById(R.id.etAnswerInput)
        btnPasteAnswer = findViewById(R.id.btnPasteAnswer)
        btnConnect = findViewById(R.id.btnConnect)
        cardTelemetry = findViewById(R.id.cardTelemetry)
        tvFlows = findViewById(R.id.tvFlows)
        tvTraffic = findViewById(R.id.tvTraffic)
        tvError = findViewById(R.id.tvError)
        tvLogs = findViewById(R.id.tvLogs)
        svLogs = findViewById(R.id.svLogs)

        requestNotificationPermissionIfNeeded()

        btnToggleHost.setOnClickListener {
            val snap = HostStateHolder.snapshot()
            if (snap.running) {
                HostForegroundService.stop(this)
            } else {
                HostForegroundService.start(this)
            }
        }

        btnCopyOffer.setOnClickListener {
            val offer = HostStateHolder.snapshot().offerCode
            if (offer.isEmpty()) {
                Toast.makeText(this, "No offer code yet", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            cm.setPrimaryClip(ClipData.newPlainText("TinyVPN Offer", offer))
            Toast.makeText(this, "Offer copied to clipboard", Toast.LENGTH_SHORT).show()
        }

        btnPasteAnswer.setOnClickListener {
            val cm = getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
            val text = cm.primaryClip?.getItemAt(0)?.coerceToText(this)?.toString()?.trim().orEmpty()
            if (text.isEmpty()) {
                Toast.makeText(this, "Clipboard is empty", Toast.LENGTH_SHORT).show()
            } else {
                etAnswerInput.setText(text)
            }
        }

        btnConnect.setOnClickListener {
            val answer = etAnswerInput.text.toString().trim()
            if (answer.isEmpty()) {
                Toast.makeText(this, "Paste a tvpn2a:... reply code first", Toast.LENGTH_SHORT).show()
                return@setOnClickListener
            }
            val ok = try {
                NativeBridge.submitAnswer(answer)
            } catch (t: Throwable) {
                HostStateHolder.appendClientLog("[ERROR] submitAnswer failed: ${t.message}")
                false
            }
            if (ok) {
                HostStateHolder.appendClientLog("Submitted client reply code.")
                Toast.makeText(this, "Reply submitted", Toast.LENGTH_SHORT).show()
            } else {
                Toast.makeText(this, "Host is not waiting for a reply", Toast.LENGTH_SHORT).show()
            }
        }
    }

    override fun onStart() {
        super.onStart()
        HostStateHolder.addListener(stateListener)
    }

    override fun onStop() {
        HostStateHolder.removeListener(stateListener)
        super.onStop()
    }

    private fun requestNotificationPermissionIfNeeded() {
        if (Build.VERSION.SDK_INT >= 33) {
            val granted = checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) ==
                PackageManager.PERMISSION_GRANTED
            if (!granted) {
                requestPermissions(arrayOf(Manifest.permission.POST_NOTIFICATIONS), REQ_NOTIFICATIONS)
            }
        }
    }

    private fun render(state: HostUiState) {
        val displayStatus = HostStateHolder.statusDisplay(state.status)
        tvStatusBadge.text = "●  $displayStatus"
        tvStatusBadge.setTextColor(
            when (state.status) {
                "Connected" -> Color.parseColor("#6EE7B7")
                "WaitingForAnswer", "Discovering", "Punching", "Handshaking" -> Color.parseColor("#FCD34D")
                "Error" -> Color.parseColor("#FCA5A5")
                else -> Color.parseColor("#CBD5E1")
            }
        )

        if (state.running) {
            btnToggleHost.text = "Stop Hosting"
            btnToggleHost.setBackgroundResource(R.drawable.bg_btn_stop)
            btnToggleHost.setTextColor(Color.WHITE)
        } else {
            btnToggleHost.text = "Start Hosting"
            btnToggleHost.setBackgroundResource(R.drawable.bg_btn_primary)
            btnToggleHost.setTextColor(Color.parseColor("#042F2E"))
        }

        tvOfferCode.text = if (state.offerCode.isNotEmpty()) {
            state.offerCode
        } else {
            "Tap \"Start Hosting\" to generate an offer code (tvpn2o:...)"
        }
        btnCopyOffer.isEnabled = state.offerCode.isNotEmpty()
        btnConnect.isEnabled = state.running

        if (state.errorMessage.isNotEmpty()) {
            tvError.visibility = View.VISIBLE
            tvError.text = state.errorMessage
        } else {
            tvError.visibility = View.GONE
        }

        if (state.status == "Connected") {
            cardTelemetry.visibility = View.VISIBLE
            tvFlows.text = "Active Flows: TCP ${state.activeTcp} · UDP ${state.activeUdp}"
            tvTraffic.text = "Traffic: ↓ ${HostStateHolder.formatBytes(state.rxBytes)} · ↑ ${HostStateHolder.formatBytes(state.txBytes)} · Retransmits: ${state.tcpRetransmits}"
        } else {
            cardTelemetry.visibility = View.GONE
        }

        val logText = if (state.logs.isEmpty()) "No activity yet." else state.logs.joinToString("\n")
        if (tvLogs.text.toString() != logText) {
            tvLogs.text = logText
            if (state.logs.size != lastLogCount) {
                lastLogCount = state.logs.size
                svLogs.post { svLogs.fullScroll(View.FOCUS_DOWN) }
            }
        }
    }
}
