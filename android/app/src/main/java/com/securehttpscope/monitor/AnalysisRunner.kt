package com.securehttpscope.monitor

import android.content.Context
import com.securehttpscope.data.BackendClient
import com.securehttpscope.data.Settings

/** Sends the current session to the user's backend. Used by the button and the schedule. */
object AnalysisRunner {
    suspend fun run(context: Context): Result<Unit> {
        val settings = Settings(context)
        if (!MonitorState.collector.hasData()) {
            return Result.failure(IllegalStateException("No traffic has been observed yet."))
        }
        val result = BackendClient(settings).analyze(MonitorState.collector.snapshotJson())
        return result.fold(
            onSuccess = { MonitorState.setSummary(it); MonitorState.setError(null); Result.success(Unit) },
            onFailure = { MonitorState.setError(it.message ?: "Analysis failed."); Result.failure(it) },
        )
    }
}
