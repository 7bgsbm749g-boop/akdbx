package org.akdbx.remote

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScopeTest {
    private val apps = mapOf("org.example.mail" to "Mail")

    @Test
    fun `one app does not include the home screen`() {
        val scope = Scope("Mail", apps)
        assertFalse(scope.whole)
        assertTrue("org.example.mail" in scope)
        assertFalse("org.example.home" in scope)
    }

    @Test
    fun `the whole device is the listed apps and the home screen, and no system window`() {
        val scope = Scope("this device", apps, setOf("org.example.home"))
        assertTrue(scope.whole)
        assertTrue("org.example.mail" in scope && "org.example.home" in scope)
        for (app in listOf("com.android.systemui", "com.android.permissioncontroller", "org.akdbx.remote", "null"))
            assertFalse(app in scope)
    }
}
