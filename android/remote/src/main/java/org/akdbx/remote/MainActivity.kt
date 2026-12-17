package org.akdbx.remote

import android.app.Activity
import android.content.Intent
import android.content.pm.ApplicationInfo
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.provider.Settings
import android.text.InputType
import android.view.View
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.*
import org.akdbx.provider.BrokerLink
import org.json.JSONObject
import java.util.concurrent.Executors

internal val networking = Executors.newSingleThreadExecutor()

class MainActivity : Activity() {
    private lateinit var page: LinearLayout
    private var link: BrokerLink? = null
    private var starting = false
    private var awaitingSettings = false
    private val Int.dp get() = (this * resources.displayMetrics.density).toInt()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        page = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        setContentView(ScrollView(this).apply {
            addView(page)
            setOnApplyWindowInsetsListener { _, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                setPadding(24.dp + bars.left, 24.dp + bars.top, 24.dp + bars.right, 24.dp + bars.bottom)
                insets
            }
        })
        home()
    }

    override fun onResume() {
        super.onResume()
        if (awaitingSettings) {
            awaitingSettings = false
            link?.let { pairing(it) }
        } else if (AssistanceService.current?.active == true) {
            header("Session active")
            button("Stop assistance") { AssistanceService.current?.stop(); home() }
        } else if (!starting && link == null) home()
    }

    private fun header(title: String) {
        page.removeAllViews()
        page.addView(ImageView(this).apply {
            setImageResource(R.drawable.wordmark)
            contentDescription = "AKDBX"
            adjustViewBounds = true
        }, -2, -2)
        text(title, 28).setTypeface(null, Typeface.BOLD)
    }

    private fun text(value: String, size: Int = 16) = TextView(this).apply {
        text = value
        textSize = size.toFloat()
        setTextColor(getColor(if (size > 16) R.color.text_primary else R.color.text_secondary))
        setPadding(0, 8.dp, 0, 8.dp)
        setLineSpacing(2.dp.toFloat(), 1f)
        page.addView(this)
    }

    private fun button(label: String, primary: Boolean = true, action: () -> Unit) {
        page.addView(Button(this).apply {
            text = label
            textSize = 16f
            isAllCaps = false
            filterTouchesWhenObscured = true
            setTextColor(getColor(if (primary) R.color.on_accent else R.color.text_primary))
            background = GradientDrawable().apply {
                cornerRadius = 14.dp.toFloat()
                setColor(getColor(if (primary) R.color.accent else R.color.button_surface))
            }
            setOnClickListener { action() }
        }, LinearLayout.LayoutParams(-1, -2).apply { topMargin = 10.dp })
    }

    private fun home(message: String = "") {
        link = null
        header("Remote assistance")
        text("Let a paired agent request taps and scrolling in one app. You choose the app and approve each action.")
        if (message.isNotEmpty()) text(message, 17)
        text("Broker address", 18)
        val address = EditText(this).apply {
            hint = "https://your-broker.example"
            inputType = InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_URI
            isSingleLine = true
            isSaveEnabled = false
            importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO
            filterTouchesWhenObscured = true
            page.addView(this)
        }
        button("Get device code") {
            val origin = address.text.toString().trim()
            header("Checking broker…")
            starting = true
            networking.execute {
                val result = runCatching { BrokerLink.discover(origin, assistance = true) }
                runOnUiThread {
                    starting = false
                    if (!isDestroyed && !isFinishing) result.fold(::pairing) {
                        home("Could not connect. Check the address and certificate.")
                    }
                }
            }
        }
        text("How it works", 18)
        text("Use the public HTTPS address only. Keep the private unlock link on your computer.")
        text("Remote has no vault access. Each session lasts up to five minutes and ends when you stop it or lock the device.")
    }

    private fun pairing(broker: BrokerLink) {
        link = broker
        header("Pair Remote")
        text(broker.origin)
        text(broker.code.chunked(4).joinToString(" "), 18).typeface = Typeface.MONOSPACE
        text("On the broker computer, run this command and approve the matching code on the private page.")
        text("akdbx android remote-pair ${broker.code}", 15).typeface = Typeface.MONOSPACE
        text("Accessibility access", 18)
        text(getString(R.string.disclosure))
        button("Open accessibility settings", false) {
            awaitingSettings = true
            runCatching { startActivity(Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS)) }
                .onFailure { awaitingSettings = false; text("Open Accessibility in Android settings.") }
        }
        button("Choose an app") {
            if (AssistanceService.current == null) {
                Toast.makeText(this, "Enable AKDBX Remote in Accessibility first.", Toast.LENGTH_LONG).show()
            } else choose(broker)
        }
        button("Cancel", false) {
            AssistanceService.current?.takeUnless { it.active }?.disableSelf()
            home()
        }
    }

    private fun choose(broker: BrokerLink) {
        header("Choose one app")
        text("Selecting an app starts a five-minute session with ${broker.origin}. Only installed user apps appear here.")
        val launcher = Intent(Intent.ACTION_MAIN).addCategory(Intent.CATEGORY_LAUNCHER)
        val apps = packageManager.queryIntentActivities(launcher, 0).map { it.activityInfo.applicationInfo }
            .distinctBy { it.packageName }.filter {
                it.flags and ApplicationInfo.FLAG_SYSTEM == 0 && !it.packageName.startsWith("org.akdbx.") &&
                    packageManager.getLaunchIntentForPackage(it.packageName) != null
            }.sortedBy { it.loadLabel(packageManager).toString() }
        if (apps.isEmpty()) text("No supported apps found.")
        for (app in apps) {
            val target = app.packageName
            button("${app.loadLabel(packageManager)}\n$target", false) {
                val launch = packageManager.getLaunchIntentForPackage(target)
                if (launch == null) { choose(broker); return@button }
                starting = true
                header("Starting assistance…")
                networking.execute {
                    val session = runCatching {
                        broker.call(JSONObject().put("kind", "remote-start")).getString("session")
                    }.getOrNull()
                    runOnUiThread {
                        starting = false
                        val service = AssistanceService.current
                        if (session == null || service == null || !hasWindowFocus() || isDestroyed || isFinishing) {
                            if (session != null) networking.execute { runCatching { broker.endSession(session) } }
                            if (isDestroyed || isFinishing) return@runOnUiThread
                            pairing(broker)
                            text("Check the pairing approval and Accessibility setting, then try again.", 17)
                        } else {
                            link = null
                            runCatching {
                                service.begin(broker, session, target)
                                startActivity(launch)
                            }.onFailure { service.stop(); home("Could not open this app.") }
                        }
                    }
                }
            }
        }
        button("Back") { pairing(broker) }
    }
}
