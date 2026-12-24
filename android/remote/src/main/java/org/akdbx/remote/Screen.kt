package org.akdbx.remote

import android.graphics.Rect
import android.view.accessibility.AccessibilityNodeInfo as Node

/** An element the agent may refer to, as it was when the agent saw it. */
internal class Element(val node: Node, val text: String, val box: Rect, val tap: Boolean, val scroll: Boolean)

/** What an app's active window shows, and where its password fields are. */
internal class Screen(root: Node, private val app: String) {
    val elements = mutableListOf<Element>()
    val passwords = mutableListOf<Rect>()
    var truncated = false
        private set
    private var remaining = 2000

    init { visit(root, false) }

    private fun visit(node: Node, inside: Boolean) {
        if (remaining-- <= 0 || elements.size >= 300) {
            truncated = true
            return
        }
        if (!shown(node)) return
        if (node.isPassword) passwords += node.box()
        val tap = node.isEnabled && node.isClickable
        val scroll = node.isEnabled && node.isScrollable && node.actionList.any { it.id in SCROLLS }
        val text = if (tap) label(node, app) else name(node)
        // The text of an element that can be tapped is already part of it.
        if (tap || scroll || text.isNotEmpty() && !inside) elements += Element(node, text, node.box(), tap, scroll)
        for (index in 0 until node.childCount) node.getChild(index)?.let { visit(it, inside || tap) }
    }

    private fun shown(node: Node) = shown(node, app)

    companion object {
        private val UP = Node.AccessibilityAction.ACTION_SCROLL_UP.id
        private val DOWN = Node.AccessibilityAction.ACTION_SCROLL_DOWN.id
        private val SCROLLS = setOf(UP, DOWN, Node.ACTION_SCROLL_BACKWARD, Node.ACTION_SCROLL_FORWARD)

        fun Node.box() = Rect().also { getBoundsInScreen(it) }

        fun shown(node: Node, app: String) =
            node.packageName == app && node.isVisibleToUser && !node.isAccessibilityDataSensitive

        // Never the content of a password field.
        private fun name(node: Node): String =
            (if (node.isPassword) "Password field" else (node.text?.ifBlank { null } ?: node.contentDescription?.ifBlank { null }
                ?: node.hintText ?: "").toString()).trim().take(200)

        /** The element's own name, or the text inside it. */
        fun label(node: Node, app: String): String {
            name(node).let { if (it.isNotEmpty()) return it }
            val texts = mutableListOf<String>()
            var remaining = 40
            fun visit(parent: Node) {
                for (index in 0 until parent.childCount) {
                    if (remaining-- <= 0) return
                    val child = parent.getChild(index)?.takeIf { shown(it, app) } ?: continue
                    name(child).let { if (it.isNotEmpty()) texts += it else visit(child) }
                }
            }
            visit(node)
            return texts.joinToString(" · ").take(200)
        }

        /** Many lists offer only forward and backward; a sideways list is never the answer to up or down. */
        fun scrollAction(node: Node, down: Boolean): Int? {
            val actions = node.actionList.map { it.id }
            val direct = if (down) DOWN else UP
            if (direct in actions) return direct
            val sideways = node.collectionInfo?.let { it.rowCount == 1 && it.columnCount > 1 } == true ||
                Node.AccessibilityAction.ACTION_SCROLL_LEFT.id in actions ||
                Node.AccessibilityAction.ACTION_SCROLL_RIGHT.id in actions
            val other = if (down) Node.ACTION_SCROLL_FORWARD else Node.ACTION_SCROLL_BACKWARD
            // An offered opposite direction means that the area is already at its end.
            return other.takeIf { it in actions && !sideways && UP !in actions && DOWN !in actions }
        }
    }
}
