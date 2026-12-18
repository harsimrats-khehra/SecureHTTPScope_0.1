package com.securehttpscope.data

import android.content.Context
import java.io.File
import java.net.HttpURLConnection
import java.net.URL
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

class BackendException(message: String) : Exception(message)

/** Talks to the user's own SecureHTTPScope backend. Nothing is sent unless this is called. */
class BackendClient(private val settings: Settings) {

    private fun base(): String {
        val url = settings.backendUrl.trimEnd('/')
        if (url.isBlank()) throw BackendException("Set your analysis backend address in Settings first.")
        val local = url.startsWith("http://10.0.2.2") || url.startsWith("http://localhost")
        if (!url.startsWith("https://") && !local) {
            throw BackendException("The backend address must start with https://")
        }
        return url
    }

    private fun open(path: String, method: String): HttpURLConnection =
        (URL(base() + path).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 10_000
            readTimeout = 60_000
            if (settings.apiKey.isNotBlank()) setRequestProperty("X-API-Key", settings.apiKey)
        }

    private fun HttpURLConnection.readError(): BackendException {
        val detail = try { errorStream?.bufferedReader()?.readText() } catch (_: Exception) { null }
        return BackendException(
            when (responseCode) {
                401 -> "The backend rejected the API key."
                413 -> "The session is too large for the backend."
                else -> "Backend error $responseCode" + (detail?.let { ": ${it.take(160)}" } ?: "")
            },
        )
    }

    suspend fun health(): Result<String> = withContext(Dispatchers.IO) {
        runCatching {
            val c = open("/api/v1/health", "GET")
            try {
                if (c.responseCode != 200) throw c.readError()
                "Connected (server ${c.inputStream.bufferedReader().readText().take(80)})"
            } finally { c.disconnect() }
        }
    }

    suspend fun analyze(metadataJson: String): Result<AnalysisSummary> = withContext(Dispatchers.IO) {
        runCatching {
            val c = open("/api/v1/assessments", "POST")
            try {
                c.doOutput = true
                c.setRequestProperty("Content-Type", "application/json")
                c.outputStream.use { it.write(metadataJson.toByteArray(Charsets.UTF_8)) }
                if (c.responseCode != 200) throw c.readError()
                AnalysisSummary.parse(c.inputStream.bufferedReader().readText())
            } finally { c.disconnect() }
        }
    }

    suspend fun downloadPdf(context: Context, assessmentId: String): Result<File> =
        withContext(Dispatchers.IO) {
            runCatching {
                val c = open("/api/v1/assessments/$assessmentId/report.pdf", "GET")
                try {
                    if (c.responseCode != 200) throw c.readError()
                    val folder = File(context.cacheDir, "reports").apply { mkdirs() }
                    File(folder, "securehttpscope-report.pdf").also { file ->
                        c.inputStream.use { input -> file.outputStream().use { input.copyTo(it) } }
                    }
                } finally { c.disconnect() }
            }
        }
}
