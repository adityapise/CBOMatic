package dev.droidcbom.demobank

import android.content.Context
import net.zetetic.database.sqlcipher.SQLiteDatabase

/** SQLCipher database (component detection; passphrase sinks are v0.2). Test passphrase. */
object LocalStore {
    fun open(ctx: Context): Int {
        System.loadLibrary("sqlcipher")
        val db = SQLiteDatabase.openOrCreateDatabase(ctx.getDatabasePath("demo.db"), "demo-bank-db-passphrase", null, null)
        val v = db.version
        db.close()
        return v
    }
}
