package org.akdbx.provider

import android.content.Context
import okhttp3.OkHttpClient
import org.json.JSONObject

val Context.config get() = getSharedPreferences("provider", Context.MODE_PRIVATE)
val Context.localMode get() = config.getBoolean("local", false)
val Context.ready get() = if (localMode) vaultFile.exists() else config.contains("pin")

// Last confirmed grant controls the chooser. The broker still checks every operation.
val Context.canFillPasswords get() = ready && (localMode || config.getBoolean("passwords", false))
val Context.canRegister get() = ready && (localMode || config.getBoolean("register", false))

internal fun JSONObject.array(name: String): List<JSONObject> {
    val list = getJSONArray(name)
    return List(list.length()) { list.getJSONObject(it) }
}

internal fun interface Vault {
    fun call(request: JSONObject): JSONObject
}

internal class Remote private constructor(private val link: BrokerLink) : Vault {
    val origin get() = link.origin
    val code get() = link.code

    companion object {
        fun discover(address: String, transport: OkHttpClient = http) =
            Remote(BrokerLink.discover(address, transport))

        fun load(context: Context) = with(context.config) {
            Remote(BrokerLink.restore(getString("origin", null)!!, getString("pin", null)!!, getString("code", null)!!))
        }

        fun forget(context: Context) {
            BrokerLink.forget()
            context.config.edit().remove("code").remove("pin").remove("origin")
                .remove("register").remove("passwords").apply()
        }
    }

    fun save(context: Context, status: JSONObject) {
        context.config.edit().putString("origin", origin).putString("pin", link.pin)
            .putBoolean("register", status.getBoolean("register"))
            .putBoolean("passwords", status.getBoolean("passwords"))
            .putString("code", code).putBoolean("local", false).apply()
    }

    fun check() = call(JSONObject().put("kind", "status"))
    override fun call(request: JSONObject) = link.call(request)
}
