package e1

/** Function names with a space: only legal in DEX 040+ (SimpleName may contain Zs since 040). */
object Spaced {
    @JvmStatic
    fun `hash with space`(s: String): Int = s.hashCode()

    @JvmStatic
    fun main(args: Array<String>) {
        println(`hash with space`(args.joinToString()))
    }
}
