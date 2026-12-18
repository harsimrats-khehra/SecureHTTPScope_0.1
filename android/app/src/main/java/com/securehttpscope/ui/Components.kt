package com.securehttpscope.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

@Composable
fun GlassCard(modifier: Modifier = Modifier, content: @Composable ColumnScope.() -> Unit) {
    Card(
        modifier = modifier.fillMaxWidth(),
        shape = RoundedCornerShape(22.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White.copy(alpha = 0.85f)),
    ) { Column(Modifier.padding(16.dp), content = content) }
}

@Composable
fun SectionTitle(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)

@Composable
fun Muted(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, fontSize = 13.sp, color = Palette.Muted)

enum class Tone(val fg: Color, val bg: Color) {
    Good(Palette.Green, Palette.GreenSoft),
    Warn(Palette.Amber, Palette.AmberSoft),
    Bad(Palette.Red, Palette.RedSoft),
    Info(Palette.Blue, Palette.BlueSoft),
    Neutral(Palette.Grey, Palette.GreySoft),
}

@Composable
fun Pill(text: String, tone: Tone) {
    Text(
        text, color = tone.fg, fontSize = 12.sp, fontWeight = FontWeight.SemiBold,
        modifier = Modifier.background(tone.bg, RoundedCornerShape(50)).padding(horizontal = 12.dp, vertical = 4.dp),
    )
}

/** Maps the backend's neutral status words to wording that does not overclaim. */
fun statusPill(status: String): Pair<String, Tone> = when (status) {
    "ok" -> "No issues" to Tone.Good
    "review" -> "Review" to Tone.Warn
    "unusual" -> "Unusual" to Tone.Info
    else -> "No TLS seen" to Tone.Neutral
}

@Composable
fun StatTile(icon: ImageVector, value: String, label: String, tone: Tone, modifier: Modifier = Modifier) {
    Card(
        modifier, shape = RoundedCornerShape(18.dp),
        colors = CardDefaults.cardColors(containerColor = Color.White.copy(alpha = 0.85f)),
    ) {
        Column(Modifier.padding(vertical = 12.dp).fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(icon, null, tint = tone.fg)
            Spacer(Modifier.height(4.dp))
            Text(value, fontSize = 17.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
            Text(label, fontSize = 11.sp, color = Palette.Muted)
        }
    }
}

@Composable
fun SeverityTile(count: Int, label: String, icon: ImageVector, tone: Tone, modifier: Modifier = Modifier) {
    Column(
        modifier.background(tone.bg, RoundedCornerShape(16.dp)).padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Icon(icon, null, tint = tone.fg)
        Text("$count", fontSize = 20.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
        Text(label, fontSize = 12.sp, color = Palette.Ink)
    }
}

@Composable
fun KeyValue(key: String, value: String?) {
    Row(Modifier.fillMaxWidth().padding(vertical = 5.dp), horizontalArrangement = Arrangement.SpaceBetween) {
        Text(key, color = Palette.Ink, fontSize = 15.sp)
        Text(
            value ?: "Not observed", color = Palette.Ink, fontSize = 15.sp,
            fontWeight = FontWeight.Medium, modifier = Modifier.weight(1f).padding(start = 16.dp),
            textAlign = androidx.compose.ui.text.style.TextAlign.End,
        )
    }
}

@Composable
fun CheckLine(text: String, ok: Boolean) {
    Row(Modifier.fillMaxWidth().padding(vertical = 4.dp), verticalAlignment = Alignment.CenterVertically) {
        Text(text, Modifier.weight(1f), color = Palette.Ink)
        Icon(
            Icons.Default.CheckCircle, null,
            tint = if (ok) Palette.GreenBright else Palette.GreySoft,
        )
    }
}

@Composable
fun LetterBadge(text: String, size: Dp = 34.dp) {
    Box(
        Modifier.size(size).background(Palette.BlueSoft, CircleShape),
        contentAlignment = Alignment.Center,
    ) {
        Text(text.take(1).uppercase(), color = Palette.Blue, fontWeight = FontWeight.Bold)
    }
}

/** Semi-circular score gauge. A null score means there was not enough data to rate. */
@Composable
fun ScoreGauge(score: Int?, label: String, modifier: Modifier = Modifier) {
    Column(modifier.fillMaxWidth(), horizontalAlignment = Alignment.CenterHorizontally) {
        Box(Modifier.size(230.dp), contentAlignment = Alignment.Center) {
            Canvas(Modifier.fillMaxSize()) {
                val stroke = 24.dp.toPx()
                val inset = stroke / 2
                val arcSize = Size(size.width - stroke, size.height - stroke)
                val topLeft = Offset(inset, inset)
                drawArc(
                    Color(0xFFD7E3F4), 150f, 240f, false, topLeft, arcSize,
                    style = Stroke(stroke, cap = StrokeCap.Round),
                )
                if (score != null) {
                    drawArc(
                        Brush.sweepGradient(listOf(Palette.GreenBright, Palette.Blue, Palette.GreenBright)),
                        150f, 240f * score.coerceIn(0, 100) / 100f, false, topLeft, arcSize,
                        style = Stroke(stroke, cap = StrokeCap.Round),
                    )
                }
            }
            Column(horizontalAlignment = Alignment.CenterHorizontally) {
                Row(verticalAlignment = Alignment.Bottom) {
                    Text(score?.toString() ?: "--", fontSize = 56.sp, fontWeight = FontWeight.Bold, color = Palette.Ink)
                    if (score != null) Text("/100", fontSize = 22.sp, color = Palette.Ink, modifier = Modifier.padding(bottom = 10.dp))
                }
                Text("Security Score", fontSize = 16.sp, color = Palette.Ink)
            }
        }
        Pill(label, if (score == null) Tone.Neutral else if (score >= 70) Tone.Good else if (score >= 50) Tone.Warn else Tone.Bad)
    }
}

/** Line chart of bytes per second. Values are oldest first. */
@Composable
fun TrafficChart(values: List<Long>, modifier: Modifier = Modifier) {
    val peak = (values.maxOrNull() ?: 0L).coerceAtLeast(1024L)
    Column(modifier) {
        Canvas(Modifier.fillMaxWidth().height(130.dp)) {
            for (i in 0..3) {
                val y = size.height * i / 3
                drawLine(Color(0xFFD7E3F4), Offset(0f, y), Offset(size.width, y), 1.dp.toPx())
            }
            if (values.size >= 2) {
                val step = size.width / (values.size - 1)
                val line = Path()
                val area = Path()
                values.forEachIndexed { i, v ->
                    val point = Offset(i * step, size.height - size.height * v / peak)
                    if (i == 0) { line.moveTo(point.x, point.y); area.moveTo(point.x, size.height); area.lineTo(point.x, point.y) }
                    else { line.lineTo(point.x, point.y); area.lineTo(point.x, point.y) }
                }
                area.lineTo(size.width, size.height); area.close()
                drawPath(area, Brush.verticalGradient(listOf(Palette.Blue.copy(alpha = 0.25f), Color.Transparent)))
                drawPath(line, Palette.Blue, style = Stroke(3.dp.toPx(), cap = StrokeCap.Round))
            }
        }
        Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.SpaceBetween) {
            Muted("60 s ago"); Muted("peak ${formatBytes(peak)}/s"); Muted("now")
        }
    }
}

fun formatBytes(bytes: Long): String = when {
    bytes >= 1_048_576 -> "%.1f MB".format(bytes / 1_048_576.0)
    bytes >= 1024 -> "%.0f KB".format(bytes / 1024.0)
    else -> "$bytes B"
}
