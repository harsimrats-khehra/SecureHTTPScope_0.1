package com.securehttpscope.ui

/** Everything the screens can ask the app to do. */
class Actions(
    val start: () -> Unit,
    val stop: () -> Unit,
    val pause: () -> Unit,
    val resume: () -> Unit,
    val analyze: () -> Unit,
    val exportPdf: () -> Unit,
    val newSession: () -> Unit,
)
