package org.akdbx.remote

import android.accessibilityservice.AccessibilityService
import android.app.KeyguardManager
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.graphics.Color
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
import org.akdbx.provider.BrokerLink
import org.json.JSONObject

/** Only the foreground chooser creates a session. Rebinding never restores one. */
class AssistanceService : AccessibilityService() {
    companion object {
        var current: AssistanceService? = null
            private set
    }

    private val handler = Handler(Looper.getMainLooper())
    private val windows get() = getSystemService(WindowManager::class.java)
    private var session: Session? = null
    val active get() = session != null
    private val screenOff = object : BroadcastReceiver() {
        override fun onReceive(context: Context, intent: Intent) {
            if (active) stop()
        }
    }

    override fun onServiceConnected() {
        current = this
        registerReceiver(screenOff, IntentFilter(Intent.ACTION_SCREEN_OFF), RECEIVER_NOT_EXPORTED)
    }

    override fun onDestroy() {
        if (current === this) current = null
        if (active) stop()
        runCatching { unregisterReceiver(screenOff) }
        super.onDestroy()
    }

    override fun onInterrupt() { if (active) stop() }

    override fun onAccessibilityEvent(event: AccessibilityEvent) {
        val running = session ?: return
        if (event.packageName != packageName) running.checkApp()
    }

    fun stop() {
        val ended = session ?: return
        session = null
        handler.removeCallbacksAndMessages(null)
        runCatching { windows.removeViewImmediate(ended.bar) }
        networking.execute { runCatching { ended.broker.endSession(ended.id) } }
        disableSelf()
    }

    internal fun begin(broker: BrokerLink, id: String, target: String) {
        check(!active && current === this)
        val running = Session(broker, id, target)
        session = running
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT, WindowManager.LayoutParams.WRAP_CONTENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_NOT_FOCUSABLE or WindowManager.LayoutParams.FLAG_SECURE,
            PixelFormat.OPAQUE
        ).apply { gravity = Gravity.TOP }
        running.show()
        windows.addView(running.bar, params)
        handler.postDelayed({ if (session === running) stop() }, 300_000)
        handler.postDelayed({ running.next() }, 1500)
    }

    private inner class Session(val broker: BrokerLink, val id: String, val target: String) {
        val bar = LinearLayout(this@AssistanceService).apply {
            orientation = LinearLayout.VERTICAL
            setBackgroundColor(Color.rgb(16, 18, 16))
            setPadding(18, 12, 18, 8)
        }
        private val started = SystemClock.elapsedRealtime()
        private var foreground = false
        private var pending: String? = null
        private var deciding = false
        private val refresh = Runnable { next() }

        fun checkApp(): Boolean {
            if (session !== this) return false
            val elapsed = SystemClock.elapsedRealtime() - started
            if (elapsed >= 300_000 || !getSystemService(PowerManager::class.java).isInteractive ||
                getSystemService(KeyguardManager::class.java).isKeyguardLocked || !bar.isShown) {
                stop()
                return false
            }
            if (rootInActiveWindow?.packageName == target) {
                foreground = true
                return true
            }
            if (foreground || elapsed >= 8000) stop()
            return false
        }

        fun show(question: String? = null, answer: ((Boolean) -> Unit)? = null) {
            bar.removeAllViews()
            bar.addView(TextView(this@AssistanceService).apply {
                text = "AKDBX Remote · $target\n" + (question ?: "Waiting for a request")
                textSize = 15f
                setTextColor(Color.WHITE)
            })
            val row = LinearLayout(this@AssistanceService)
            bar.addView(row)
            fun option(title: String, delay: Boolean = false, run: () -> Unit) {
                row.addView(Button(this@AssistanceService).apply {
                    text = title
                    isAllCaps = false
                    filterTouchesWhenObscured = true
                    // A touch already aimed at the underlying app must not accept a new prompt.
                    if (delay) {
                        isEnabled = false
                        postDelayed({ isEnabled = true }, 800)
                    }
                    setOnClickListener { if (session === this@Session && isShown) run() }
                }, LinearLayout.LayoutParams(0, -2, 1f))
            }
            option("Stop") { stop() }
            if (answer != null) {
                option("Decline") { answer(false) }
                option("Allow once", delay = true) { answer(true) }
            }
        }

        private fun send(body: JSONObject, done: (JSONObject) -> Unit) {
            body.put("session", id)
            val sent = SystemClock.elapsedRealtime()
            networking.execute {
                val reply = runCatching { broker.call(body) }.getOrNull()
                handler.post {
                    if (session !== this) return@post
                    if (reply == null || SystemClock.elapsedRealtime() - sent >= 10_000) stop()
                    else if (checkApp()) runCatching { done(reply) }.onFailure { stop() }
                }
            }
        }

        fun next() {
            if (session !== this || deciding) return
            if (!checkApp()) {
                if (session === this) handler.postDelayed(refresh, 300)
                return
            }
            send(JSONObject().put("kind", "remote-next")) { response ->
                if (deciding) return@send
                val request = response.optJSONObject("request")
                if (request == null) {
                    if (pending != null) show()
                    pending = null
                } else if (pending != request.getString("id")) offer(request)
                handler.postDelayed(refresh, 2000)
            }
        }

        private fun offer(request: JSONObject) {
            val key = request.getString("id")
            val value = request.getString("value")
            val action = when (request.getString("op")) {
                "scroll" -> when (value) {
                    "up" -> Node.AccessibilityAction.ACTION_SCROLL_UP.id
                    "down" -> Node.AccessibilityAction.ACTION_SCROLL_DOWN.id
                    else -> error("Unknown direction")
                }
                "tap" -> {
                    require(value.matches(Regex("""[\p{L}\p{N}_][\p{L}\p{N}_ .,'&()+/?!-]{0,47}""")))
                    Node.ACTION_CLICK
                }
                else -> error("Unknown request")
            }
            val tap = action == Node.ACTION_CLICK
            val original = match(action, value)
            val bounds = Rect().also { original?.getBoundsInScreen(it) }
            pending = key
            show(if (tap) "Tap “$value”?" else "Scroll $value?") { allow ->
                if (pending != key || deciding || !checkApp()) return@show
                deciding = true
                handler.removeCallbacks(refresh)
                show("Checking request…")
                if (!allow) finish(key, "declined")
                else if (original == null) finish(key, "unavailable")
                else send(JSONObject().put("kind", "remote-approve").put("id", key)) { reply ->
                    check(reply.getString("id") == key)
                    val selected = match(action, value)
                    val performed = selected != null && selected == original && selected.windowId == original.windowId &&
                        Rect().also { selected.getBoundsInScreen(it) } == bounds && checkApp() && selected.performAction(action)
                    finish(key, if (performed) "performed" else "unavailable")
                }
            }
        }

        private fun finish(key: String, result: String) {
            send(JSONObject().put("kind", "remote-result").put("id", key).put("result", result)) {
                pending = null
                deciding = false
                show()
                next()
            }
        }

        // No gesture injection, coordinates, editable fields or screen content in replies.
        private fun match(action: Int, value: String): Node? {
            val root = rootInActiveWindow ?: return null
            if (root.packageName != target) return null
            val queue = ArrayDeque<Node>()
            queue.add(root)
            var remaining = 400
            var found: Node? = null
            while (queue.isNotEmpty()) {
                val node = queue.removeFirst()
                if (node.packageName != target || node.windowId != root.windowId ||
                    node.isPassword || node.isEditable || node.isAccessibilityDataSensitive) continue
                if (node.isVisibleToUser && node.isEnabled && node.actionList.any { it.id == action } &&
                    (if (action == Node.ACTION_CLICK) node.isClickable && node.text?.toString() == value
                    else node.isScrollable)) {
                    if (found != null) return null
                    found = node
                }
                if (node.childCount > remaining) return null
                remaining -= node.childCount
                for (index in 0 until node.childCount) node.getChild(index)?.let(queue::add)
            }
            return found
        }
    }
}

internal fun BrokerLink.endSession(id: String) {
    call(JSONObject().put("kind", "remote-stop").put("session", id))
}
