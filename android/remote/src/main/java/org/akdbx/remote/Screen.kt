package org.akdbx.remote

import android.graphics.Rect
import android.text.InputType
import android.view.accessibility.AccessibilityNodeInfo as Node

/** The type stays when an app makes the text of a password field visible. */
internal fun isPasswordType(type: Int) = type and (InputType.TYPE_MASK_CLASS or InputType.TYPE_MASK_VARIATION) in setOf(
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_PASSWORD,
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
    InputType.TYPE_CLASS_TEXT or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD,
    InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD)

/** True for a pager or a sideways list. Some of them offer only forward and backward. */
internal fun isSideways(type: String, rows: Int?, columns: Int?) =
    if (rows != null && columns != null) rows <= 1 && columns > 1
    else type.endsWith("ViewPager") || type.endsWith("HorizontalScrollView")

/** An element the agent may refer to, as it was when the agent saw it. [row] is the list item that holds it. */
internal class Element(
    val node: Node, val text: String, val box: Rect, val tap: Boolean, val scroll: Boolean, val row: Rect?
)

/**
 * What an app's active window shows, and which parts of its picture to cover.
 * [passwords] holds the password fields of the whole session. An app can turn one into a plain field to show its text.
 */
internal class Screen(root: Node, private val app: String, private val passwords: MutableSet<Node>) {
    val elements = mutableListOf<Element>()
    val covers = mutableListOf<Rect>()
    var truncated = false
        private set
    private var remaining = 3000

    private val window = root.box()

    init { visit(root, false, null) }

    private fun visit(node: Node, inside: Boolean, row: Rect?) {
        if (!readable(node)) return
        val box = node.box()
        // The picture also shows what is behind the keyboard. Android can report that as not visible.
        val visible = node.isVisibleToUser
        if (!visible && !Rect.intersects(box, window)) return
        if (isPassword(node)) covers += box
        val tap = visible && node.isEnabled && node.isClickable
        val scroll = visible && node.isEnabled && node.isScrollable && node.actionList.any { it.id in SCROLLS }
        val text = if (tap) label(node) else name(node)
        // The text of an element that can be tapped is already part of it.
        if (tap || scroll || visible && text.isNotEmpty() && !inside) {
            if (elements.size < 300) elements += Element(node, text, box, tap, scroll, row) else truncated = true
        }
        for (index in 0 until node.childCount) {
            if (remaining-- <= 0) {
                // The rest was not read, so it can hold a password field.
                truncated = true
                covers += box
                break
            }
            val child = node.getChild(index) ?: continue
            // An item that fills its list is a page.
            val item = if (node.collectionInfo == null) row else child.box().takeIf { it != box } ?: row
            visit(child, inside || tap, item)
        }
    }

    private fun readable(node: Node) = node.packageName == app && !node.isAccessibilityDataSensitive

    private fun isPassword(node: Node): Boolean {
        if (node.isPassword || isPasswordType(node.inputType)) passwords += node
        return node in passwords
    }

    private fun name(node: Node): String =
        (if (isPassword(node)) "Password field" else (node.text?.ifBlank { null } ?: node.contentDescription?.ifBlank { null }
            ?: node.hintText ?: "").toString()).trim().take(200)

    /** The element's own name, or the text inside it. */
    private fun label(node: Node): String {
        name(node).let { if (it.isNotEmpty()) return it }
        val texts = mutableListOf<String>()
        var remaining = 40
        fun visit(parent: Node) {
            for (index in 0 until parent.childCount) {
                if (remaining-- <= 0) return
                val child = parent.getChild(index)?.takeIf { readable(it) && it.isVisibleToUser } ?: continue
                name(child).let { if (it.isNotEmpty()) texts += it else visit(child) }
            }
        }
        visit(node)
        return texts.joinToString(" · ").take(200)
    }

    /** The same element as [old] of an earlier screen, only while the agent would see the same thing. */
    fun find(old: Element, earlier: Screen) = elements.find { it.node == old.node }?.takeIf {
        it.box == old.box && it.tap == old.tap && it.scroll == old.scroll &&
            (!it.tap || it.text == old.text && rowText(it) == earlier.rowText(old))
    }

    // A list uses its views again: the same button can belong to another item later.
    private fun rowText(element: Element): List<String> {
        val row = element.row ?: return emptyList()
        return elements.filter { it.row != null && it.box.top < row.bottom && it.box.bottom > row.top }.map { it.text }
    }

    companion object {
        private val UP = Node.AccessibilityAction.ACTION_SCROLL_UP.id
        private val DOWN = Node.AccessibilityAction.ACTION_SCROLL_DOWN.id
        private val SIDES = setOf(Node.AccessibilityAction.ACTION_SCROLL_LEFT.id, Node.AccessibilityAction.ACTION_SCROLL_RIGHT.id)
        private val SCROLLS = setOf(UP, DOWN, Node.ACTION_SCROLL_BACKWARD, Node.ACTION_SCROLL_FORWARD)

        fun Node.box() = Rect().also { getBoundsInScreen(it) }

        /** Many lists offer only forward and backward; a sideways list is never the answer to up or down. */
        fun scrollAction(node: Node, down: Boolean): Int? {
            val actions = node.actionList.map { it.id }
            val direct = if (down) DOWN else UP
            if (direct in actions) return direct
            val sideways = actions.any { it in SIDES } ||
                isSideways(node.className?.toString() ?: "", node.collectionInfo?.rowCount, node.collectionInfo?.columnCount)
            val other = if (down) Node.ACTION_SCROLL_FORWARD else Node.ACTION_SCROLL_BACKWARD
            // An offered opposite direction means that the area is already at its end.
            return other.takeIf { it in actions && !sideways && UP !in actions && DOWN !in actions }
        }
    }
}
