package org.akdbx.provider

import androidx.credentials.provider.CallingAppInfo
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.Request
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress

// Release Chrome from Google's privileged-caller list. Never accept a package name alone.
private const val CHROME = "com.android.chrome"
private const val SIGNER = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
private const val BROWSERS = """{"apps":[{"type":"android","info":{"package_name":"$CHROME",
    "signatures":[{"build":"release","cert_fingerprint_sha256":"$SIGNER"}]}}]}"""

internal fun validDomain(domain: String): String {
    require(domain.length <= 253 && domain.matches(Regex("[a-z0-9.-]+")) && !domain.endsWith('.'))
    val url = "https://$domain/".toHttpUrl()
    require(url.host == domain && url.topPrivateDomain() != null)
    return domain
}

internal fun permits(statements: JSONArray, app: String, certs: Set<String>): Boolean {
    for (i in 0 until statements.length()) {
        val statement = statements.optJSONObject(i) ?: continue
        val target = statement.optJSONObject("target") ?: continue
        val relations = statement.optJSONArray("relation") ?: continue
        val hashes = target.optJSONArray("sha256_cert_fingerprints") ?: continue
        if (target.optString("namespace") == "android_app" && target.optString("package_name") == app &&
            (0 until relations.length()).any { relations.optString(it) == "delegate_permission/common.get_login_creds" } &&
            (0 until hashes.length()).any { hashes.optString(it).replace(":", "").lowercase() in certs }) return true
    }
    return false
}

internal fun verifyApp(domain: String, app: String, certs: Set<String>) {
    val request = Request.Builder().url("https://${validDomain(domain)}/.well-known/assetlinks.json").build()
    val client = http.newBuilder().dns(object : okhttp3.Dns {
        override fun lookup(hostname: String) = InetAddress.getAllByName(hostname).toList().also { ips ->
            require(ips.none { it.isAnyLocalAddress || it.isLoopbackAddress || it.isSiteLocalAddress ||
                it.isLinkLocalAddress || it.isMulticastAddress || (it.address.size == 16 && it.address[0].toInt() and 254 == 252) })
        }
    }).build()
    client.newCall(request).execute().use {
        val source = it.body!!.source()
        require(it.code == 200 && !source.request(262145))
        require(permits(JSONArray(source.readUtf8()), app, certs))
    }
}

internal data class Caller(val app: String, val current: String, val certs: Set<String>, val web: String?) {
    companion object {
        fun from(info: CallingAppInfo): Caller {
            val sig = info.signingInfo
            val current = sig.apkContentsSigners.single().toByteArray().hash()
            val certs = sig.signingCertificateHistory.map { it.toByteArray().hash().hex() }.toSet()
            val origin = info.getOrigin(BROWSERS)
            if (origin != null) require(origin == site(origin) || origin == site(origin) + "/")
            return Caller(info.packageName, current.url64(), certs, origin?.let(::site))
        }

        fun form(app: String, signature: android.content.pm.SigningInfo, domain: String?): Caller {
            val cert = signature.apkContentsSigners.single().toByteArray().hash()
            val web = if (domain == null) null else {
                require(app == CHROME && cert.hex() == SIGNER.replace(":", "").lowercase())
                "https://${validDomain(domain)}"
            }
            return Caller(app, cert.url64(), signature.signingCertificateHistory.map {
                it.toByteArray().hash().hex()
            }.toSet(), web)
        }
    }

    fun verified(kind: String, rp: String, options: String?, hash: ByteArray?): JSONObject {
        val address = if (web == null) {
            require(hash == null)
            verifyApp(rp, app, certs)
            if (options != null) "android:apk-key-hash:$current" else "https://$rp"
        } else {
            if (options != null) {
                val host = web.toHttpUrl().host
                require(hash?.size == 32 && (host == validDomain(rp) || host.endsWith(".$rp")))
            }
            web
        }
        return JSONObject().put("kind", kind).put("origin", address).put("app", app)
            .put("options", options).put("hash", hash?.url64())
    }
}
