package org.akdbx.provider

import android.app.Activity
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Bundle
import android.text.InputType
import android.view.View
import android.view.ViewGroup.LayoutParams.WRAP_CONTENT
import android.view.WindowInsets
import android.view.WindowManager
import android.widget.*
import java.util.concurrent.Executors

private val muted = Color.rgb(72, 82, 75)
private val tint = Color.rgb(228, 232, 224)
private val tasks = Executors.newSingleThreadExecutor()

abstract class Screen : Activity() {
    private val ink get() = getColor(R.color.ink)
    private lateinit var column: LinearLayout
    private var version = 0
    private val Int.dp get() = (this * resources.displayMetrics.density).toInt()

    override fun onCreate(state: Bundle?) {
        super.onCreate(state)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.setHideOverlayWindows(true)
        column = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(this).apply {
            addView(column)
            setOnApplyWindowInsetsListener { _, insets ->
                val bars = insets.getInsets(WindowInsets.Type.systemBars() or WindowInsets.Type.ime())
                setPadding(24.dp + bars.left, 24.dp + bars.top, 24.dp + bars.right, 24.dp + bars.bottom)
                insets
            }
        }
        setContentView(scroll)
    }

    fun header(title: String, subtitle: String = "") {
        version++
        column.removeAllViews()
        column.addView(ImageView(this).apply {
            setImageResource(R.drawable.wordmark)
            contentDescription = applicationInfo.loadLabel(packageManager)
            adjustViewBounds = true
            setPadding(0, 0, 0, 12.dp)
        }, WRAP_CONTENT, WRAP_CONTENT)
        label(title, 28, ink, true)
        if (subtitle.isNotEmpty()) label(subtitle)
    }

    fun label(text: String, size: Int = 15, color: Int = muted, bold: Boolean = false): TextView =
        TextView(this).also {
            it.text = text
            it.textSize = size.toFloat()
            it.setTextColor(color)
            it.setLineSpacing(2.dp.toFloat(), 1f)
            it.setPadding(0, 6.dp, 0, 8.dp)
            if (bold) it.typeface = Typeface.DEFAULT_BOLD
            column.addView(it)
        }

    fun button(text: String, primary: Boolean = false, click: () -> Unit) {
        val view = Button(this).apply {
            this.text = text
            isAllCaps = false
            textSize = 16f
            setPadding(14.dp, 12.dp, 14.dp, 12.dp)
            setTextColor(if (primary) getColor(R.color.volt) else ink)
            background = GradientDrawable().apply {
                cornerRadius = 14.dp.toFloat()
                setColor(if (primary) ink else tint)
            }
            filterTouchesWhenObscured = true
            setOnClickListener { click() }
        }
        column.addView(view, LinearLayout.LayoutParams(-1, -2).apply { topMargin = 10.dp })
    }

    fun edit(title: String, secret: Boolean = false) = EditText(this).apply {
        hint = title
        isSingleLine = true
        inputType = InputType.TYPE_CLASS_TEXT or if (secret) InputType.TYPE_TEXT_VARIATION_PASSWORD
            else InputType.TYPE_TEXT_VARIATION_URI
        importantForAutofill = View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
        isSaveEnabled = false
        filterTouchesWhenObscured = true
        setTextColor(ink)
        setHintTextColor(muted)
        column.addView(this)
    }

    fun <T> work(title: String, failure: String, task: () -> T, done: (T) -> Unit) {
        header(title)
        val current = version
        column.addView(ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal).apply {
            isIndeterminate = true
        })
        tasks.execute {
            if (isDestroyed || isFinishing) return@execute
            val result = runCatching(task)
            runOnUiThread {
                if (isDestroyed || isFinishing || current != version) return@runOnUiThread
                result.fold(done) { refused(failure) }
            }
        }
    }

    open fun refused(reason: String) {
        header("Could not continue", reason)
        button("Close") { finish() }
    }
}
