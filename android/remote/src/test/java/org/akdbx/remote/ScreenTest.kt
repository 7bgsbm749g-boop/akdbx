package org.akdbx.remote

import android.text.InputType
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScreenTest {
    private val text = InputType.TYPE_CLASS_TEXT

    @Test
    fun `a password type stays one with other flags`() {
        val numbers = InputType.TYPE_CLASS_NUMBER or InputType.TYPE_NUMBER_VARIATION_PASSWORD
        for (type in listOf(text or InputType.TYPE_TEXT_VARIATION_PASSWORD, text or InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD,
            text or InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD, numbers)) {
            assertTrue(isPasswordType(type))
            assertTrue(isPasswordType(type or InputType.TYPE_TEXT_FLAG_NO_SUGGESTIONS))
        }
        for (type in listOf(InputType.TYPE_NULL, text, text or InputType.TYPE_TEXT_VARIATION_EMAIL_ADDRESS,
            text or InputType.TYPE_TEXT_VARIATION_WEB_EDIT_TEXT, InputType.TYPE_CLASS_NUMBER, InputType.TYPE_CLASS_PHONE))
            assertFalse(isPasswordType(type))
    }

    @Test
    fun `pagers and sideways lists do not scroll up or down`() {
        assertTrue(isSideways("androidx.viewpager.widget.ViewPager", null, null))
        assertTrue(isSideways("android.support.v4.view.ViewPager", null, null))
        assertTrue(isSideways("android.widget.HorizontalScrollView", null, null))
        // ViewPager2 1.0.0 reports no rows for a sideways pager. A vertical pager has the same class name.
        assertTrue(isSideways("androidx.viewpager.widget.ViewPager", 0, 3))
        assertTrue(isSideways("androidx.recyclerview.widget.RecyclerView", 1, 8))
        assertFalse(isSideways("androidx.viewpager.widget.ViewPager", 3, 0))
        assertFalse(isSideways("androidx.recyclerview.widget.RecyclerView", 8, 1))
        assertFalse(isSideways("android.widget.ScrollView", null, null))
    }
}
