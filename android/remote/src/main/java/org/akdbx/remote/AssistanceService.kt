package org.akdbx.remote

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
import android.accessibilityservice.InputMethod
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
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.os.PowerManager
import android.os.SystemClock
import android.view.Gravity
import android.view.KeyEvent
import android.view.WindowManager
import android.view.accessibility.AccessibilityEvent
import android.view.accessibility.AccessibilityNodeInfo as Node
import android.view.inputmethod.EditorInfo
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

/**
 * What the agent may use in a session: one app, or each of [apps] and the [home] screen when the user allowed the whole
 * device. A window of any other package pauses the session, such as a permission request or the notification panel.
 */
internal class Scope(val label: String, val apps: Map<String, String>, private val home: Set<String>? = null) {
    val whole get() = home != null
    operator fun contains(app: String) = app in apps || home != null && app in home
}

private const val MAX_FIELD = 100_000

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

    /** The connection to the text field that has the focus, as a keyboard has it. */
    private fun keyboard(on: Boolean) {
        val info = serviceInfo ?: return
        val editor = AccessibilityServiceInfo.FLAG_INPUT_METHOD_EDITOR
        serviceInfo = info.apply { flags = if (on) flags or editor else flags and editor.inv() }
    }

    fun stop() {
        val ended = session ?: return
        session = null
        keyboard(false)
        ended.broker.cancel()
        handler.removeCallbacksAndMessages(null)
        runCatching { windows.removeViewImmediate(ended.bar) }
        networking.execute { runCatching { ended.broker.endSession(ended.id) } }
    }

    internal fun begin(broker: BrokerLink, id: String, seconds: Long, scope: Scope) {
        check(!active && current === this)
        val running = Session(broker, id, SystemClock.elapsedRealtime() + seconds * 1000, scope)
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

    private inner class Session(val broker: BrokerLink, val id: String, val ends: Long, val scope: Scope) {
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
        private var taken = 0L
        private val passwords = mutableSetOf<Node>()
        private var view: Screen? = null
        private var viewKey = ""

        /** The active window of an app in the scope, or null while the session is paused. Ends the session when the phone locks. */
        fun inFront(): Node? {
            if (session !== this) return null
            if (SystemClock.elapsedRealtime() >= ends || !getSystemService(PowerManager::class.java).isInteractive ||
                getSystemService(KeyguardManager::class.java).isKeyguardLocked) {
                stop()
                return null
            }
            val root = rootInActiveWindow?.takeIf { it.packageName.toString() in scope }
            state.text = getString(when {
                root != null -> R.string.visible
                scope.whole -> R.string.paused_device
                else -> R.string.paused
            }, scope.label)
            return root
        }

        // One lost connection must not cost the user another approval: try again for a while.
        private fun send(body: JSONObject, until: Long = ends, done: (JSONObject?) -> Unit) {
            body.put("session", id)
            networking.execute {
                // Stop also holds back a picture that waits here.
                if (session !== this) return@execute
                val reply = runCatching { broker.call(body) { session === this } }
                handler.post {
                    if (session !== this) return@post
                    val error = reply.exceptionOrNull()
                    if (error is IOException) {
                        if (SystemClock.elapsedRealtime() - heard > 25_000) stop()
                        else if (SystemClock.elapsedRealtime() < until)
                            handler.postDelayed({ if (session === this) send(body, until, done) }, 1000)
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
                    taken = SystemClock.elapsedRealtime()
                    runCatching { run(last, request) }.onFailure { finish(last, "unavailable") }
                }
                handler.postDelayed({ next() }, 1000)
            }
        }

        private fun finish(key: String, result: String, name: String = "screen", value: Any? = null) {
            // A refused result needs no answer: the next poll shows if the session is over. The broker takes no late one.
            send(JSONObject().put("kind", "remote-result").put("id", key).put("result", result).put(name, value),
                taken + 30_000) {}
        }

        private fun run(key: String, request: JSONObject) {
            clearCache()
            val root = inFront()
            val op = request.getString("op")
            fun done(done: Boolean) = finish(key, if (done) "performed" else "unavailable")
            if (!scope.whole && op in setOf("home", "open", "apps")) return done(false)
            // For the whole device also while the session is paused: these leave a system screen, and cannot approve it.
            val leave = mapOf("home" to GLOBAL_ACTION_HOME, "back" to GLOBAL_ACTION_BACK)[op]
            if (leave != null && (scope.whole || root != null)) return done(performGlobalAction(leave))
            if (root == null) return finish(key, "paused")
            when (op) {
                "view" -> return view(key, root)
                "open" -> return done(open(request.getString("value")))
                "apps" -> return finish(key, "performed", "apps", JSONArray(
                    scope.apps.map { (app, name) -> JSONObject().put("package", app).put("name", name.take(100)) }))
            }
            val (prefix, number) = request.getString("ref").split('-')
            val last = view?.takeIf { prefix == viewKey.take(6) } ?: return finish(key, "unavailable")
            val screen = Screen(root, passwords, covering = false)
            val element = last.elements.getOrNull(number.toInt() - 1)?.let { screen.find(it) }
                ?: return finish(key, "unavailable")
            val value = request.optString("value")
            // A list uses its views again: the same button can belong to another item later. Only the texts show that.
            val same = value == "anyway" || screen.shown == last.shown
            done(when (op) {
                "tap" -> element.tap && same && element.node.performAction(Node.ACTION_CLICK)
                "type" -> if (element.type && same) return type(key, element.node, request.getString("text")) else false
                "enter" -> if (element.type && same && element.node.isFocused) return enter(key, element.node) else false
                "scroll" -> element.scroll && element.node.performAction(
                    if (value == "forward") Node.ACTION_SCROLL_FORWARD else Node.ACTION_SCROLL_BACKWARD)
                else -> false
            })
        }

        private fun open(app: String): Boolean {
            if (app !in scope.apps) return false
            startActivity(packageManager.getLaunchIntentForPackage(app) ?: return false)
            return true
        }

        /**
         * Runs [use] with the connection that a keyboard has to [node], the field with the focus, or with null when that
         * is dead: Android ends the connection when the text of a field with the focus is set, and gives no new one.
         */
        private fun keyboard(key: String, node: Node, use: (EditorInfo, InputMethod.AccessibilityInputConnection?) -> Boolean) {
            keyboard(true)
            handler.postDelayed({
                if (session !== this) return@postDelayed
                val editor = inputMethod?.currentInputEditorInfo?.takeIf { it.packageName == node.packageName }
                val field = inputMethod?.currentInputConnection?.takeIf { it.getSurroundingText(1, 1, 0) != null }
                val done = inFront() != null && editor != null && node.refresh() && node.isFocused && use(editor, field)
                if (session !== this) return@postDelayed
                keyboard(false)
                finish(key, if (done) "performed" else "unavailable")
            }, 500)
        }

        private fun type(key: String, node: Node, text: String) {
            fun set() = node.performAction(Node.ACTION_SET_TEXT, Bundle().apply {
                putCharSequence(Node.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            })
            if (!node.isFocused) {
                val done = set()
                node.performAction(Node.ACTION_FOCUS)
                return finish(key, if (done) "performed" else "unavailable")
            }
            keyboard(key, node) { _, field ->
                field?.run {
                    deleteSurroundingText(MAX_FIELD, MAX_FIELD)
                    commitText(text, 1, null)
                    true
                } ?: set()
            }
        }

        /** The key at the end of a keyboard. A field's own action for it does not tell the app which action it is. */
        private fun enter(key: String, node: Node) = keyboard(key, node) { editor, field ->
            val action = editor.imeOptions and (EditorInfo.IME_MASK_ACTION or EditorInfo.IME_FLAG_NO_ENTER_ACTION)
            when {
                field == null -> node.performAction(Node.AccessibilityAction.ACTION_IME_ENTER.id)
                action in EditorInfo.IME_ACTION_GO..EditorInfo.IME_ACTION_PREVIOUS -> {
                    field.performEditorAction(action)
                    true
                }
                else -> {
                    for (press in listOf(KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP))
                        field.sendKeyEvent(KeyEvent(press, KeyEvent.KEYCODE_ENTER))
                    true
                }
            }
        }

        private fun view(key: String, root: Node) {
            view = null
            val before = Screen(root, passwords)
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
                        val after = Screen(now, passwords)
                        // A field that moves can be anywhere in the picture.
                        if (before.covers != after.covers) return finish(key, "unavailable")
                        val result = picture(image, now, after)
                        view = after
                        viewKey = key
                        finish(key, "performed", value = result)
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
            return JSONObject().put("app", root.packageName).put("width", small.width).put("height", small.height).put("truncated", screen.truncated)
                .put("image", Base64.getEncoder().encodeToString(bytes))
                .put("elements", JSONArray(screen.elements.map {
                    JSONObject().put("text", it.text).put("tap", it.tap).put("scroll", it.scroll)
                        .put("type", it.type).put("box", JSONArray(listOf(
                        edge(it.box.left - window.left, small.width), edge(it.box.top - window.top, small.height),
                        edge(it.box.right - window.left, small.width), edge(it.box.bottom - window.top, small.height))))
                }))
        }
    }
}

internal fun BrokerLink.endSession(id: String) {
    call(JSONObject().put("kind", "remote-stop").put("session", id))
}
