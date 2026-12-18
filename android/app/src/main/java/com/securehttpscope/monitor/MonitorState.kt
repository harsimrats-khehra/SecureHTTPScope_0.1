package com.securehttpscope.monitor

import com.securehttpscope.core.LiveStats
import com.securehttpscope.core.MetadataCollector
import com.securehttpscope.data.AnalysisSummary
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

enum class Protection { STOPPED, STARTING, RUNNING, PAUSED, PERMISSION_NEEDED }

/** Process-wide state shared by the service (writer) and the screens (readers). */
object MonitorState {
    val collector = MetadataCollector()

    private val _status = MutableStateFlow(Protection.STOPPED)
    val status: StateFlow<Protection> = _status.asStateFlow()

    private val _stats = MutableStateFlow(LiveStats(0, 0, 0, 0))
    val stats: StateFlow<LiveStats> = _stats.asStateFlow()

    /** Bytes per second for the last 60 seconds, oldest first. */
    private val _traffic = MutableStateFlow<List<Long>>(emptyList())
    val traffic: StateFlow<List<Long>> = _traffic.asStateFlow()

    private val _summary = MutableStateFlow<AnalysisSummary?>(null)
    val summary: StateFlow<AnalysisSummary?> = _summary.asStateFlow()

    private val _lastError = MutableStateFlow<String?>(null)
    val lastError: StateFlow<String?> = _lastError.asStateFlow()

    private var lastBytes = 0L

    fun setStatus(value: Protection) { _status.value = value }
    fun setSummary(value: AnalysisSummary?) { _summary.value = value }
    fun setError(value: String?) { _lastError.value = value }

    fun sample() {
        val now = collector.stats()
        val delta = (now.bytes - lastBytes).coerceAtLeast(0)
        lastBytes = now.bytes
        _stats.value = now
        _traffic.value = (_traffic.value + delta).takeLast(60)
    }

    fun newSession() {
        collector.reset()
        lastBytes = 0
        _traffic.value = emptyList()
        _stats.value = LiveStats(0, 0, 0, 0)
        _summary.value = null
    }
}
