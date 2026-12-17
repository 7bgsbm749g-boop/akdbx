package org.akdbx.provider

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import okhttp3.CertificatePinner
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import org.json.JSONObject
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.concurrent.TimeUnit

fun ByteArray.hash() = MessageDigest.getInstance("SHA-256").digest(this)
fun ByteArray.url64(): String = Base64.getUrlEncoder().withoutPadding().encodeToString(this)
fun String.bytes64(): ByteArray = Base64.getUrlDecoder().decode(this)
fun ByteArray.hex() = joinToString("") { "%02x".format(it) }

val Context.config get() = getSharedPreferences("provider", Context.MODE_PRIVATE)
val Context.localMode get() = config.getBoolean("local", false)
val Context.ready get() = if (localMode) vaultFile.exists() else config.contains("pin")

// Last confirmed grant controls the chooser. The broker still checks every operation.
val Context.canFillPasswords get() = ready && (localMode || config.getBoolean("passwords", false))
val Context.canRegister get() = ready && (localMode || config.getBoolean("register", false))

private const val DEVICE = "akdbx-device-v1"
private val domain = "akdbx-android-v1\u0000".toByteArray()
internal val http = OkHttpClient.Builder()
    .followRedirects(false).followSslRedirects(false).retryOnConnectionFailure(false)
    .callTimeout(15, TimeUnit.SECONDS).build()

fun site(raw: String): String {
    require(raw.length <= 4096 && raw.all { it.code in 33..126 && it != '\\' })
    require(raw.startsWith("https://", ignoreCase = true))
    val url = raw.toHttpUrl()
    require(url.isHttps && url.username.isEmpty() && url.password.isEmpty() && '*' !in url.host)
    return url.newBuilder().encodedPath("/").query(null).fragment(null).build().toString().dropLast(1)
}

internal fun JSONObject.array(name: String): List<JSONObject> {
    val list = getJSONArray(name)
    return List(list.length()) { list.getJSONObject(it) }
}

internal fun interface Vault {
    fun call(request: JSONObject): JSONObject
}

internal class Remote private constructor(val origin: String, val pin: String, val code: String, transport: OkHttpClient = http) : Vault {
    companion object {
        private fun store() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        // Only the public broker identity endpoint is used before pinning.
        fun discover(address: String, transport: OkHttpClient = http): Remote {
            val origin = site(address)
            require(address.trimEnd('/') == origin)
            val cert = transport.newCall(Request.Builder().url("$origin/.well-known/akdbx-identity").build())
                .execute().use { response ->
                    require(response.isSuccessful)
                    response.handshake!!.peerCertificates.first()
                }
            if (!store().containsAlias(DEVICE)) {
                KeyPairGenerator.getInstance("EC", "AndroidKeyStore").apply {
                    initialize(KeyGenParameterSpec.Builder(DEVICE, KeyProperties.PURPOSE_SIGN)
                        .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                        .setDigests(KeyProperties.DIGEST_SHA256).build())
                    generateKeyPair()
                }
            }
            val public = store().getCertificate(DEVICE).publicKey.encoded
            val device = (domain + cert.publicKey.encoded + public).hash().hex().take(32)
            return Remote(origin, CertificatePinner.pin(cert), device, transport)
        }

        fun load(context: Context) = with(context.config) {
            Remote(getString("origin", null)!!, getString("pin", null)!!, getString("code", null)!!)
        }

        fun forget(context: Context) {
            store().deleteEntry(DEVICE)
            context.config.edit().remove("code").remove("pin").remove("origin")
                .remove("register").remove("passwords").apply()
        }
    }

    private val client = transport.newBuilder().certificatePinner(
        CertificatePinner.Builder().add(origin.toHttpUrl().host, pin).build()).build()

    // A passkey registration makes the broker commit the vault, which re-runs the vault's Argon2
    // KDF; a hardened vault (e.g. 119 iterations) holds the socket open, without writing a byte,
    // well past the default timeouts, so the READ timeout must cover it. Only the signed create
    // call uses these longer deadlines: discovery, Digital Asset Links checks and sign-in keep the
    // short ones, so a slow site or broker cannot tie up the provider's worker for minutes.
    private val registerClient = client.newBuilder()
        .connectTimeout(30, TimeUnit.SECONDS).writeTimeout(60, TimeUnit.SECONDS)
        .readTimeout(150, TimeUnit.SECONDS).callTimeout(180, TimeUnit.SECONDS).build()

    fun save(context: Context, status: JSONObject) {
        context.config.edit().putString("origin", origin).putString("pin", pin)
            .putBoolean("register", status.getBoolean("register"))
            .putBoolean("passwords", status.getBoolean("passwords"))
            .putString("code", code).putBoolean("local", false).apply()
    }

    private fun post(body: JSONObject, slow: Boolean = false): JSONObject {
        body.put("public", store().getCertificate(DEVICE).publicKey.encoded.url64())
        val req = Request.Builder().url("$origin/android/v1")
            .post(body.toString().toByteArray().toRequestBody("application/json".toMediaType())).build()
        return (if (slow) registerClient else client).newCall(req).execute().use {
            require(it.isSuccessful)
            val source = it.body!!.source()
            require(!source.request(1024 * 1024))
            JSONObject(source.readUtf8()).also { reply -> require(reply.getBoolean("ok")) }
        }
    }

    fun check() = call(JSONObject().put("kind", "status"))

    override fun call(request: JSONObject): JSONObject {
        // Only a registration commits the vault and can take minutes; the nonce fetch stays quick.
        val slow = request.optString("kind") == "create"
        val data = JSONObject(request.toString()).put("nonce", post(JSONObject()).getString("nonce")).toString()
        val signature = Signature.getInstance("SHA256withECDSA").run {
            initSign(store().getKey(DEVICE, null) as PrivateKey)
            update(domain)
            update(data.toByteArray())
            sign()
        }
        return post(JSONObject().put("message", data).put("signature", signature.url64()), slow = slow)
    }
}
