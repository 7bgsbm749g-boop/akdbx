package org.akdbx.remote

import android.accessibilityservice.AccessibilityService
import android.accessibilityservice.AccessibilityServiceInfo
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

    /** The connection to the text field that has the focus, as a keyboard has it. Android renews it only while this is on. */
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
        keyboard(true)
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
            val root = rootInActiveWindow?.takeIf { it.packageName.toString() in scope && !showsRecents(it) }
            state.text = getString(when {
                root != null -> R.string.visible
                scope.whole -> R.string.paused_device
                else -> R.string.paused
            }, scope.label)
            return root
        }

        // Most home apps also show the recent apps. Their small pictures have no covers, and can be of an app outside the scope.
        private fun showsRecents(root: Node) =
            root.findAccessibilityNodeInfosByViewId("${root.packageName}:id/overview_panel").any { it.isVisibleToUser }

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
                    scope.apps.safe().map { (app, name) -> JSONObject().put("package", app).put("name", name.take(100)) }))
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
                // The agent does not know the text that is cut, so it cannot put it back.
                "type" -> element.type && same && (value == "anyway" || !element.cut) &&
                    type(element.node, request.getString("text"))
                "enter" -> element.type && same && enter(element.node)
                "scroll" -> element.scroll && element.node.performAction(
                    if (value == "forward") Node.ACTION_SCROLL_FORWARD else Node.ACTION_SCROLL_BACKWARD)
                else -> false
            })
        }

        private fun open(app: String): Boolean {
            if (app !in scope.apps.safe(app)) return false
            startActivity(packageManager.getLaunchIntentForPackage(app) ?: return false)
            return true
        }

        /** The connection that a keyboard has to [node], or null while the field does not have the focus. */
        private fun keyboard(node: Node) = inputMethod
            ?.takeIf { node.isFocused && it.currentInputEditorInfo?.packageName == node.packageName }
            ?.currentInputConnection?.takeIf { it.getSurroundingText(1, 1, 0) != null }

        /** Puts [text] in place of everything in the field, and leaves the focus there for [enter]. */
        private fun type(node: Node, text: String): Boolean {
            val field = keyboard(node)
            if (field != null) {
                // One edit: an app can set its own text when a field becomes empty, and Android then drops the next edit.
                field.performContextMenuAction(android.R.id.selectAll)
                field.commitText(text, 1, null)
                return true
            }
            // The focus first: an address bar shows another text when it gets the focus.
            node.performAction(Node.ACTION_FOCUS)
            return node.performAction(Node.ACTION_SET_TEXT, Bundle().apply {
                putCharSequence(Node.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
            })
        }

        /** The key at the end of a keyboard. A field's own action for it does not tell the app which action it is. */
        private fun enter(node: Node): Boolean {
            val field = keyboard(node) ?: return false
            val options = inputMethod?.currentInputEditorInfo?.imeOptions ?: return false
            val action = options and (EditorInfo.IME_MASK_ACTION or EditorInfo.IME_FLAG_NO_ENTER_ACTION)
            if (action in EditorInfo.IME_ACTION_GO..EditorInfo.IME_ACTION_PREVIOUS) field.performEditorAction(action)
            else for (press in listOf(KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP))
                field.sendKeyEvent(KeyEvent(press, KeyEvent.KEYCODE_ENTER))
            return true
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
                        .put("type", it.type).put("cut", it.cut).put("box", JSONArray(listOf(
                        edge(it.box.left - window.left, small.width), edge(it.box.top - window.top, small.height),
                        edge(it.box.right - window.left, small.width), edge(it.box.bottom - window.top, small.height))))
                }))
        }
    }
}

internal fun BrokerLink.endSession(id: String) {
    call(JSONObject().put("kind", "remote-stop").put("session", id))
}
