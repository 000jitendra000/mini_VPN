package com.tinyvpn.app

import java.util.concurrent.CopyOnWriteArraySet

data class HostUiState(
    val running: Boolean = false,
    val status: String = "Idle",
    val offerCode: String = "",
    val errorMessage: String = "",
    val activeTcp: Long = 0L,
    val activeUdp: Long = 0L,
    val rxBytes: Long = 0L,
    val txBytes: Long = 0L,
    val tcpRetransmits: Long = 0L,
    val logs: List<String> = emptyList(),
)

object HostStateHolder {
    private const val MAX_LOGS = 100

    @Volatile
    private var current = HostUiState()

    private val lock = Any()
    private val listeners = CopyOnWriteArraySet<(HostUiState) -> Unit>()

    fun snapshot(): HostUiState = current

    fun addListener(listener: (HostUiState) -> Unit) {
        listeners.add(listener)
        listener(current)
    }

    fun removeListener(listener: (HostUiState) -> Unit) {
        listeners.remove(listener)
    }

    fun resetForStart() {
        update {
            HostUiState(
                running = true,
                status = "Discovering",
                logs = listOf("Starting Userspace NAT host...")
            )
        }
    }

    fun markStopped(finalStatus: String? = null) {
        update { prev ->
            val nextStatus = finalStatus ?: if (prev.status == "Error") "Error" else "Idle"
            prev.copy(running = false, status = nextStatus)
        }
    }

    fun applyEventLine(rawLine: String) {
        val line = rawLine.trim()
        if (line.isEmpty()) return

        val parts = line.split('|')
        val kind = parts[0]

        update { prev ->
            when (kind) {
                "STATE" -> {
                    val state = parts.getOrNull(1).orEmpty()
                    val isStopped = state == "Idle" || state == "Error"
                    prev.copy(
                        status = if (state.isNotEmpty()) state else prev.status,
                        running = !isStopped,
                        errorMessage = if (state == "Connected" || state == "WaitingForAnswer" || state == "Discovering") "" else prev.errorMessage,
                    )
                }
                "OFFER" -> {
                    val offer = line.removePrefix("OFFER|")
                    prev.copy(offerCode = offer)
                }
                "STATS" -> {
                    prev.copy(
                        activeTcp = parts.getOrNull(1)?.toLongOrNull() ?: prev.activeTcp,
                        activeUdp = parts.getOrNull(2)?.toLongOrNull() ?: prev.activeUdp,
                        rxBytes = parts.getOrNull(3)?.toLongOrNull() ?: prev.rxBytes,
                        txBytes = parts.getOrNull(4)?.toLongOrNull() ?: prev.txBytes,
                        tcpRetransmits = parts.getOrNull(5)?.toLongOrNull() ?: prev.tcpRetransmits,
                    )
                }
                "ERROR" -> {
                    val msg = line.removePrefix("ERROR|")
                    prev.copy(
                        status = "Error",
                        running = false,
                        errorMessage = msg,
                        logs = appendLog(prev.logs, "[ERROR] $msg"),
                    )
                }
                "LOG" -> {
                    val msg = line.removePrefix("LOG|")
                    prev.copy(logs = appendLog(prev.logs, msg))
                }
                else -> prev.copy(logs = appendLog(prev.logs, line))
            }
        }
    }

    fun appendClientLog(msg: String) {
        update { prev -> prev.copy(logs = appendLog(prev.logs, msg)) }
    }

    private fun appendLog(existing: List<String>, line: String): List<String> {
        val next = existing + line
        return if (next.size > MAX_LOGS) next.subList(next.size - MAX_LOGS, next.size) else next
    }

    private fun update(transform: (HostUiState) -> HostUiState) {
        val updated = synchronized(lock) {
            val next = transform(current)
            current = next
            next
        }
        for (listener in listeners) {
            listener(updated)
        }
    }

    fun formatBytes(bytes: Long): String {
        val kb = 1024.0
        val mb = kb * 1024.0
        val gb = mb * 1024.0
        return when {
            bytes >= gb -> String.format("%.2f GB", bytes / gb)
            bytes >= mb -> String.format("%.2f MB", bytes / mb)
            bytes >= kb -> String.format("%.1f KB", bytes / kb)
            else -> "$bytes B"
        }
    }

    fun statusDisplay(status: String): String = when (status) {
        "WaitingForAnswer" -> "Waiting for Client Reply"
        "Discovering", "Punching", "Handshaking" -> "Connecting"
        "Connected" -> "Connected"
        "Error" -> "Error"
        "Stopping" -> "Stopping"
        else -> "Idle"
    }
}
