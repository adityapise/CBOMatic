package dev.droidcbom.demobank

import android.content.Context

/** Reads the embedded test root certificate assets/certs/demobank-root.der (§10 #2 "an embedded certificate"). */
object EmbeddedRoot {
    fun load(ctx: Context): Int = ctx.assets.open("certs/demobank-root.der").use { it.readBytes().size }
}
