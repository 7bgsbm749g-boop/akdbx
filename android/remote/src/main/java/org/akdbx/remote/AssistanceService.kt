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

    /** True while the keyboard composes a word at the cursor: a web page then leaves Enter to the keyboard. */
    private var composing = false

    override fun onCreateInputMethod() = object : InputMethod(this) {
        override fun onStartInput(attribute: EditorInfo, restarting: Boolean) { composing = false }
        override fun onUpdateSelection(oldStart: Int, oldEnd: Int, start: Int, end: Int, wordStart: Int, wordEnd: Int) {
            composing = wordStart >= 0 && start == end
        }
    }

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
        private var lastWindow = -1

        /** The active window of an app in the scope, or null while the session is paused. Ends the session when the phone locks. */
        fun inFront(): Node? {
            if (session !== this) return null
            if (SystemClock.elapsedRealtime() >= ends || !getSystemService(PowerManager::class.java).isInteractive ||
                getSystemService(KeyguardManager::class.java).isKeyguardLocked) {
                stop()
                return null
            }
            val front = rootInActiveWindow
            // When a window of another process comes to the front, Android turns off the connection of the last one for good.
            if (front != null && front.windowId != lastWindow) {
                lastWindow = front.windowId
                keyboard(false)
                keyboard(true)
            }
            val root = front?.takeIf { it.packageName.toString() in scope && !showsRecents(it) }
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
            if (op in setOf("type", "add", "enter")) {
                // The agent does not know the text that is cut, so it cannot put it back.
                if (!element.type || !same || op == "type" && element.cut && value != "anyway") return done(false)
                val text = request.optString("text")
                var moved = false
                return write(key, element.node, text.takeIf { op == "type" }) {
                    // Only a text ends the word. An empty one would delete a selection, and can move the cursor of a web editor.
                    if (op == "enter" && composing) it.commitText("", 1, null)
                    when {
                        op == "type" -> replace(element.node, it, text)
                        op == "enter" && action(it) -> true
                        else -> atEnd(element.node, it, text.takeIf { op == "add" }, moved).also { moved = true }
                    }
                }
            }
            done(when (op) {
                "tap" -> element.tap && same && element.node.performAction(Node.ACTION_CLICK)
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

        /**
         * Gives [node] the focus and runs [edit] through the connection that a keyboard has to it, so that the app takes this
         * as typing of the owner. Android gives the connection some time after the focus. If [edit] gives null, it runs again.
         * If no connection comes, a field that takes [setText] gets [whole].
         */
        private fun write(key: String, node: Node, whole: String?, tries: Int = 10, edit: (InputMethod.AccessibilityInputConnection) -> Boolean?) {
            val root = inFront()
            if (session !== this) return
            // A field in a web view keeps its own focus when another field of the app gets the keyboard, and Android's cache
            // then gives either of them.
            setCacheEnabled(false)
            val focus = root?.findFocus(Node.FOCUS_INPUT)
            setCacheEnabled(true)
            val field = inputMethod?.currentInputConnection?.takeIf {
                inputMethod?.currentInputEditorInfo?.packageName == node.packageName && node.refresh() && node.isFocused &&
                    focus != null && (focus == node || !focus.isEditable) && it.getSurroundingText(1, 1, 0) != null
            }
            val done = when {
                field != null -> edit(field)
                tries > 0 -> null
                // After a change of app, Firefox can have no focus or connection for its pages. It still takes a whole text.
                else -> whole != null && root?.windowId == node.windowId && node.refresh() && setText(node, whole)
            }
            if (done != null || tries <= 0) return finish(key, if (done == true) "performed" else "unavailable")
            // The app's view first, then the field: Firefox needs both, and some toolkits take the focus only from a tap.
            if (field == null && tries > 8) node.performAction(if (tries == 10) Node.ACTION_FOCUS else Node.ACTION_CLICK)
            handler.postDelayed({
                runCatching { write(key, node, whole, tries - 1, edit) }.onFailure { finish(key, "unavailable") }
            }, 300)
        }

        /** Puts [text] in place of everything in the field, as one edit: an app can fill a field that becomes empty. */
        private fun replace(node: Node, field: InputMethod.AccessibilityInputConnection, text: String): Boolean {
            field.performContextMenuAction(android.R.id.selectAll)
            val all = field.getSurroundingText(1, MAX_FIELD, 0)
            // The text after the selection does not count: a web editor can report its placeholder there.
            if (all?.selectionStart == 0 && (all.selectionEnd > 0 || all.text.empty)) {
                field.commitText(text, 1, null)
                return true
            }
            // Some fields move or refuse a selection. In Chrome, a web editor changes with this action, but its page gets no event.
            return setText(node, text)
        }

        /** An empty web editor, and an empty line in one, can report line breaks and characters without a width. */
        private val CharSequence.empty get() = all { it in "\n\u200B\uFEFF" }

        private fun setText(node: Node, text: String) = !node.isMultiLine && node.performAction(Node.ACTION_SET_TEXT, Bundle().apply {
            putCharSequence(Node.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE, text)
        })

        private fun press(field: InputMethod.AccessibilityInputConnection, key: Int, with: Int = 0) {
            for (press in listOf(KeyEvent.ACTION_DOWN, KeyEvent.ACTION_UP)) field.sendKeyEvent(KeyEvent(0, 0, press, key, 0, with))
        }

        /**
         * Puts [text] at the end, or presses Enter there without one. The key Ctrl+End goes to the end: a selection of
         * everything would tell where the end is, but some web editors do not hear when it ends, and the next text or key
         * then replaces the whole document. A web editor hears the new place of the cursor some time later, so [moved] is
         * for the next try. Only line breaks and characters without a width can follow the cursor: editors put these in
         * empty lines and can keep the cursor before them. Then Enter needs no move, which a terminal would take as input.
         */
        private fun atEnd(node: Node, field: InputMethod.AccessibilityInputConnection, text: String?, moved: Boolean): Boolean? {
            val now = field.getSurroundingText(MAX_FIELD, MAX_FIELD, 0) ?: return false
            // The text of the node leaves out a placeholder, which Slate has after the cursor. Chrome can also give no text there
            // for an editor that has some, so it counts only after the move.
            val last = now.selectionStart == now.selectionEnd && (moved && node.text?.empty == true || now.text.drop(now.selectionEnd).empty)
            when {
                last && text != null && moved -> field.commitText(text, 1, null)
                last && text == null -> press(field, KeyEvent.KEYCODE_ENTER)
                else -> {
                    // Jetpack Compose and a field with one line in Firefox do not know Ctrl+End.
                    if (moved) (maxOf(now.offset, 0) + now.text.length).let { field.setSelection(it, it) }
                    else press(field, KeyEvent.KEYCODE_MOVE_END, KeyEvent.META_CTRL_ON or KeyEvent.META_CTRL_LEFT_ON)
                    return null
                }
            }
            return true
        }

        /** The action at the end of a keyboard, such as Search. A field's own action for it does not tell the app which one it is. */
        private fun action(field: InputMethod.AccessibilityInputConnection): Boolean {
            val options = inputMethod?.currentInputEditorInfo?.imeOptions ?: return false
            val action = options and (EditorInfo.IME_MASK_ACTION or EditorInfo.IME_FLAG_NO_ENTER_ACTION)
            return (action in EditorInfo.IME_ACTION_GO..EditorInfo.IME_ACTION_PREVIOUS).also { if (it) field.performEditorAction(action) }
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
