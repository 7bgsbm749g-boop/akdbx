package org.akdbx.remote

import android.accessibilityservice.AccessibilityService
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Bitmap
import android.graphics.Canvas
import android.graphics.Color
import android.graphics.Paint
import android.graphics.PixelFormat
import android.graphics.Rect
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.view.Gravity
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo as Node
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import org.akdbx.remote.Screen.Companion.box
import org.json.JSONArray
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.util.Base64
import kotlin.math.roundToInt

/** Runs the session that the user allowed in [MainActivity]. Rebinding never restores one. */
class AssistanceService : AccessibilityService() {
    companion object {
        var current: AssistanceService? = null
            private set
    }

    private val handler = Handler(Looper.getMainLooper())
    private val windows get() = getSystemService(WindowManager::class.java)
    @Volatile private var session: Session? = null
    val active get() = session != null
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) = stop()
    }

    override fun onServiceConnected() {
        current = this
        registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), RECEIVER_NOT_EXPORTED)
    }

    override fun onDestroy() {
        if (current === this) current = null
        stop()
        runCatching { unregisterReceiver(screenOff) }
        super.onDestroy()
    }

    // Another app asked to stop spoken feedback, and Remote gives none.
    override fun onInterrupt() = Unit

    override fun onAccessibilityEvent(event: AccessibilityEvent) { session?.inFront() }

    fun stop() {
        val ended = session ?: return
        session = null
        handler.removeCallbacksAndMessages(null)
        runCatching { windows.removeViewImmediate(ended.bar) }
        networking.execute { runCatching { ended.broker.endSession(ended.id) } }
    }

    internal fun begin(broker: BrokerLink, id: String, seconds: Long, app: String, label: String) {
        check(!active && current === this)
        val running = Session(broker, id, SystemClock.elapsedRealtime() + seconds * 1000, app, label)
        session = running
        windows.addView(running.bar, WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            // The agent's actions do not count as use of the phone: without this the display turns off.
            WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON or WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or
                WindowManager.LayoutParams.FLAG_SECURE,
            PixelFormat.OPAQUE
        ).apply { gravity = Gravity.TOP })
        handler.postDelayed({ running.next() }, 1000)
    }

    private inner class Session(val broker: BrokerLink, val id: String, val ends: Long, val app: String, val label: String) {
        private val state = TextView(this@AssistanceService).apply {
            textSize = 14f
            setTextColor(Color.WHITE)
        }
        val bar = LinearLayout(this@AssistanceService).apply {
            gravity = Gravity.CENTER_VERTICAL
            setBackgroundColor(Color.rgb(16, 18, 16))
            setPadding(36, 8, 18, 8)
            addView(state, LinearLayout.LayoutParams(0, -2, 1f))
            addView(Button(this@AssistanceService).apply {
                text = getString(R.string.stop)
                isAllCaps = false
                filterTouchesWhenObscured = true
                setOnClickListener { stop() }
            })
        }
        private var heard = SystemClock.elapsedRealtime()
        private var last = ""
        private val passwords = mutableSetOf<Node>()
        private var view: Screen? = null
        private var viewKey = ""

        /** The app's active window, or null while the session is paused. Ends the session when the phone locks. */
        fun inFront(): Node? {
            if (session !== this) return null
            if (SystemClock.elapsedRealtime() >= ends || !getSystemService(PowerManager::class.java).isInteractive ||
                getSystemService(KeyguardManager::class.java).isKeyguardLocked) {
                stop()
                return null
            }
            val root = rootInActiveWindow?.takeIf { it.packageName == app }
            state.text = getString(if (root != null) R.string.visible else R.string.paused, label)
            return root
        }

        // One lost connection must not cost the user another approval: try again for a while.
        private fun send(body: JSONObject, done: (JSONObject?) -> Unit) {
            body.put("session", id)
            networking.execute {
                // Stop also holds back a picture that waits here.
                if (session !== this) return@execute
                val reply = runCatching { broker.call(body) }
                handler.post {
                    if (session !== this) return@post
                    val error = reply.exceptionOrNull()
                    if (error is IOException) {
                        if (SystemClock.elapsedRealtime() - heard > 25_000) stop()
                        else handler.postDelayed({ if (session === this) send(body, done) }, 1000)
                    } else {
                        if (error == null) heard = SystemClock.elapsedRealtime()
                        done(reply.getOrNull())
                    }
                }
            }
        }

        fun next() {
            inFront()
            if (session !== this) return
            send(JSONObject().put("kind", "remote-next")) { reply ->
                if (reply == null) return@send stop()
                val request = reply.optJSONObject("request")
                // The broker repeats a request until it has the result.
                if (request != null && request.getString("id") != last) {
                    last = request.getString("id")
                    runCatching { run(last, request) }.onFailure { finish(last, "unavailable") }
                }
                handler.postDelayed({ next() }, 1000)
            }
        }

        private fun finish(key: String, result: String, screen: JSONObject? = null) {
            // A refused result needs no answer: the next poll shows if the session is over.
            send(JSONObject().put("kind", "remote-result").put("id", key).put("result", result).put("screen", screen)) {}
        }

        private fun run(key: String, request: JSONObject) {
            clearCache()
            val root = inFront() ?: return finish(key, "paused")
            val op = request.getString("op")
            if (op == "view") return view(key, root)
            val screen = Screen(root, app, passwords)
            val element = if (request.isNull("ref")) null
                else current(screen, request.getString("ref")) ?: return finish(key, "unavailable")
            val done = when (op) {
                "tap" -> element!!.tap && element.node.performAction(Node.ACTION_CLICK)
                "scroll" -> {
                    val down = request.getString("value") == "down"
                    val area = element?.node ?: screen.elements.map { it.node }
                        .filter { it.isEnabled && it.isScrollable && Screen.scrollAction(it, down) != null }
                        .maxByOrNull { it.box().run { width() * height() } }
                    val action = area?.let { Screen.scrollAction(it, down) }
                    action != null && area.performAction(action)
                }
                else -> false
            }
            finish(key, if (done) "performed" else "unavailable")
        }

        /** The element of the last view, only while it is still what the agent saw. */
        private fun current(screen: Screen, ref: String): Element? {
            val (prefix, number) = ref.split('-')
            val last = view?.takeIf { prefix == viewKey.take(6) } ?: return null
            return last.elements.getOrNull(number.toInt() - 1)?.let { screen.find(it, last) }
        }

        private fun view(key: String, root: Node) {
            view = null
            val before = Screen(root, app, passwords)
            takeScreenshotOfWindow(root.windowId, mainExecutor, object : TakeScreenshotCallback {
                override fun onFailure(code: Int) {
                    finish(key, if (code == ERROR_TAKE_SCREENSHOT_SECURE_WINDOW) "protected" else "unavailable")
                }

                override fun onSuccess(shot: ScreenshotResult) {
                    val image = shot.hardwareBuffer.use { buffer ->
                        Bitmap.wrapHardwareBuffer(buffer, shot.colorSpace)?.copy(Bitmap.Config.ARGB_8888, true)
                    }
                    clearCache()
                    val now = inFront()
                    if (image == null || now == null) return finish(key, if (now == null) "paused" else "unavailable")
                    if (now.windowId != root.windowId) return finish(key, "unavailable")
                    runCatching {
                        val after = Screen(now, app, passwords)
                        // A field that moves can be anywhere in the picture.
                        if (before.covers != after.covers) return finish(key, "unavailable")
                        val result = picture(image, now, after)
                        view = after
                        viewKey = key
                        finish(key, "performed", result)
                    }.onFailure { finish(key, "unavailable") }
                }
            })
        }

        private fun picture(shot: Bitmap, root: Node, screen: Screen): JSONObject {
            // The window's place on the display. The root is not there while Android moves the content above the keyboard.
            val size = root.box()
            val inWindow = Rect().also { root.getBoundsInWindow(it) }
            val window = Rect(size).apply { offset(-inWindow.left, -inWindow.top) }
            // The picture of a dialog has an equal margin for its shadow on each side. Without this, the covers miss.
            val margin = (shot.width - window.width()) / 2
            require(margin >= 0 && shot.height - window.height() == shot.width - window.width())
            val image = Bitmap.createBitmap(shot, margin, margin, window.width(), window.height())
            val canvas = Canvas(image)
            for (field in screen.covers) canvas.drawRect(Rect(field).apply { offset(-window.left, -window.top) }, Paint())
            val scale = minOf(1f, 1600f / maxOf(image.width, image.height))
            val small = Bitmap.createScaledBitmap(image, (image.width * scale).roundToInt(),
                (image.height * scale).roundToInt(), true)
            var quality = 85
            var bytes: ByteArray
            do {
                bytes = ByteArrayOutputStream().also { small.compress(Bitmap.CompressFormat.JPEG, quality, it) }.toByteArray()
                quality -= 15
            } while (bytes.size > 500_000 && quality > 0)
            fun edge(value: Int, limit: Int) = (value * scale).roundToInt().coerceIn(0, limit)
            return JSONObject().put("width", small.width).put("height", small.height).put("truncated", screen.truncated)
                .put("image", Base64.getEncoder().encodeToString(bytes))
                .put("elements", JSONArray(screen.elements.map {
                    JSONObject().put("text", it.text).put("tap", it.tap).put("scroll", it.scroll).put("box", JSONArray(listOf(
                        edge(it.box.left - window.left, small.width), edge(it.box.top - window.top, small.height),
                        edge(it.box.right - window.left, small.width), edge(it.box.bottom - window.top, small.height))))
                }))
        }
    }
}

internal fun BrokerLink.endSession(id: String) {
    call(JSONObject().put("kind", "remote-stop").put("session", id))
}
