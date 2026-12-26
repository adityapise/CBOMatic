package dev.droidcbom.demobank

import android.app.Activity
import android.os.Bundle
import android.util.Log

/** Demo bank entry point: wires every §10 #2 element so all of it is reachable from the manifest. Never connects. */
class MainActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val insecure = getSharedPreferences("demo", MODE_PRIVATE).getBoolean("debug_insecure", false)
        val api = ApiClient.create(insecure)
        Log.d("demobank", "api=${api.javaClass.name}")
        runCatching { Log.d("demobank", "box=" + CryptoBox.seal("hello".toByteArray()).size) }
        runCatching { Log.d("demobank", "payload=" + PayloadEncryptor.encrypt("4111".toByteArray()).size) }
        runCatching { Log.d("demobank", "key=" + DeviceKeys.createAuthKey()) }
        runCatching { Log.d("demobank", "db=" + LocalStore.open(this)) }
        runCatching { Log.d("demobank", "root=" + EmbeddedRoot.load(this)) }
    }
}
