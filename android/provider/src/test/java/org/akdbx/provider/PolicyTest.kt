package org.akdbx.provider

import org.json.JSONArray
import org.json.JSONObject
import org.junit.Assert.*
import org.junit.Test

class PolicyTest {
    @Test fun exactSecureOrigins() {
        assertEquals("https://login.example.com:8443", site("https://login.example.com:8443/path?a=1"))
        for (url in listOf("http://example.com", "https://user@example.com", "file:///tmp")) {
            assertThrows(Exception::class.java) { site(url) }
        }
    }

    @Test fun webPasskeysNeedTheRelyingPartyAndBrowserHash() {
        val caller = Caller("browser", "", emptySet(), "https://accounts.example.com")
        val hash = ByteArray(32)
        val request = caller.verified("get", "example.com", "{}", hash)
        assertEquals("https://accounts.example.com", request.getString("origin"))
        for (rp in listOf("com", "ample.com", "example.net", "EXAMPLE.com", "co.uk")) {
            assertThrows(Exception::class.java) { caller.verified("get", rp, "{}", hash) }
        }
        assertThrows(Exception::class.java) { caller.verified("get", "example.com", "{}", null) }
        assertThrows(Exception::class.java) { caller.verified("get", "example.com", "{}", ByteArray(31)) }
    }

    @Test fun linksMustAuthorizeThatAppAndSignerForLogins() {
        val target = JSONObject().put("namespace", "android_app").put("package_name", "com.example.login")
            .put("sha256_cert_fingerprints", JSONArray().put("AA:11"))
        val item = JSONObject().put("target", target)
        val statements = JSONArray().put(item)
        item.put("relation", JSONArray().put("delegate_permission/common.handle_all_urls"))
        assertFalse(permits(statements, "com.example.login", setOf("aa11")))
        item.put("relation", JSONArray().put("delegate_permission/common.get_login_creds"))
        assertFalse(permits(statements, "com.example.other", setOf("aa11")))
        assertFalse(permits(statements, "com.example.login", setOf("bb22")))
        assertTrue(permits(statements, "com.example.login", setOf("aa11")))
    }

    @Test fun rfc6238() {
        val uri = "otpauth://totp/Lab?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8"
        assertEquals("94287082", otp(uri, 59))
        assertEquals("07081804", otp(uri, 1111111109))
        for (bad in listOf(uri.replace("totp", "hotp"), "$uri&digits=6", "$uri&period=0", "$uri&algorithm=MD5")) {
            assertThrows(Exception::class.java) { otp(bad, 59) }
        }
    }
}
