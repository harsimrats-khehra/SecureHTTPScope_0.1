package com.securehttpscope.data

import org.json.JSONArray
import org.json.JSONObject

data class Finding(
    val ruleId: String, val severity: String, val title: String,
    val description: String, val recommendation: String,
)

data class Certificate(
    val issuer: String?, val subject: String?, val validUntil: String?,
    val key: String?, val chainStatus: String, val chainMessage: String?,
)

data class Website(
    val hostname: String, val confidence: String, val ips: List<String>,
    val tlsVersions: List<String>, val ciphers: List<String>, val status: String,
    val connections: Int, val packets: Long, val bytes: Long, val durationSeconds: Double,
    val certificate: Certificate?, val certificateNote: String?, val findings: List<Finding>,
)

data class RecentConnection(val host: String, val address: String, val protocol: String, val status: String)

/** What the backend returns for one analysis; every card on screen comes from this. */
data class AnalysisSummary(
    val assessmentId: String,
    val generatedAt: String,
    val score: Int?, val scoreLabel: String, val scoreNote: String,
    val connections: Int, val tlsVersion: String, val securePercent: Double?,
    val alerts: Int, val unusualFlows: Int, val certificateIssues: Int,
    val recent: List<RecentConnection>, val websites: List<Website>,
    val totalPackets: Long, val totalBytes: Long, val durationSeconds: Double,
    val info: Int, val medium: Int, val high: Int,
    val findings: List<Finding>, val executiveSummary: String,
    val recommendations: List<String>, val limitations: List<String>,
) {
    companion object {
        fun parse(json: String): AnalysisSummary {
            val o = JSONObject(json)
            val totals = o.getJSONObject("totals")
            val counts = o.getJSONObject("finding_counts")
            return AnalysisSummary(
                assessmentId = o.getString("assessment_id"),
                generatedAt = o.getString("report_generated_at"),
                score = o.optIntOrNull("security_score"),
                scoreLabel = o.getString("score_label"),
                scoreNote = o.getString("score_note"),
                connections = o.getInt("connections"),
                tlsVersion = o.getString("tls_version"),
                securePercent = if (o.isNull("secure_percent")) null else o.getDouble("secure_percent"),
                alerts = o.getInt("alerts"),
                unusualFlows = o.getInt("unusual_flows"),
                certificateIssues = o.optInt("certificate_issues", 0),
                recent = o.getJSONArray("recent_connections").map {
                    RecentConnection(it.getString("host"), it.getString("address"),
                        it.getString("protocol"), it.getString("status"))
                },
                websites = o.getJSONArray("websites").map(::website),
                totalPackets = totals.getLong("packets"),
                totalBytes = totals.getLong("bytes"),
                durationSeconds = totals.getDouble("duration_seconds"),
                info = counts.getInt("info"), medium = counts.getInt("medium"), high = counts.getInt("high"),
                findings = o.getJSONArray("findings").map(::finding),
                executiveSummary = o.getString("executive_summary"),
                recommendations = o.getJSONArray("recommendations").strings(),
                limitations = o.getJSONArray("limitations").strings(),
            )
        }

        private fun finding(f: JSONObject) = Finding(
            f.getString("rule_id"), f.getString("severity"), f.getString("title"),
            f.getString("description"), f.optString("recommendation", ""),
        )

        private fun website(w: JSONObject): Website {
            val cert = w.optJSONObject("certificate")?.let {
                Certificate(it.optStringOrNull("issuer"), it.optStringOrNull("subject"),
                    it.optStringOrNull("valid_until"), it.optStringOrNull("key"),
                    it.optString("chain_status", "not_checked"), it.optStringOrNull("chain_message"))
            }
            return Website(
                w.getString("hostname"), w.getString("confidence"),
                w.getJSONArray("destination_ips").strings(), w.getJSONArray("tls_versions").strings(),
                w.getJSONArray("ciphers").strings(), w.getString("status"),
                w.getInt("connections"), w.getLong("packets"), w.getLong("bytes"),
                w.getDouble("duration_seconds"), cert, w.optStringOrNull("certificate_note"),
                w.getJSONArray("findings").map(::finding),
            )
        }
    }
}

private fun <T> JSONArray.map(transform: (JSONObject) -> T): List<T> =
    (0 until length()).map { transform(getJSONObject(it)) }

private fun JSONArray.strings(): List<String> = (0 until length()).map { getString(it) }
private fun JSONObject.optIntOrNull(key: String): Int? = if (isNull(key)) null else getInt(key)
private fun JSONObject.optStringOrNull(key: String): String? = if (isNull(key)) null else getString(key)
