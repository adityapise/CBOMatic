package dev.cbomatic.analyzers.jvm

import java.io.ByteArrayInputStream
import java.io.DataInputStream
import java.io.IOException

/**
 * The internal name (`com/bank/Login`) of a class file (JVMS §4), for a class whose outer structure is whole: the constant
 * pool, and the length of every field, method, attribute and code array. D8 allocates an array of the length an attribute
 * claims, so a claim past the end of the file must not reach it. Nothing is built that is larger than the pool index
 * (at most 65,535 slots).
 */
internal object ClassFileName {
    private const val MAGIC = 0xCAFEBABE.toInt()
    private const val POOL_START = 10

    private const val UTF8 = 1
    private const val CLASS = 7

    /** Where attributes may hold further attributes (JVMS §4.7). */
    private enum class Place { CLASS_FILE, METHOD, OTHER }

    private class Damaged : RuntimeException(null, null, false, false)

    /** Null if [b] is damaged in a way seen here, or names no legal binary class name. */
    fun read(b: ByteArray): String? = try {
        Reader(b).name()?.takeIf(::legal)
    } catch (_: Damaged) {
        null
    } catch (_: IOException) {
        null // the name is not modified UTF-8
    }

    /** The major version of a class file that [read] accepted. */
    fun major(b: ByteArray): Int = (b[6].toInt() and 0xff shl 8) or (b[7].toInt() and 0xff)

    /** JVMS §4.2.1: no `.`, `;` or `[`, and no empty part. */
    private fun legal(name: String): Boolean =
        name.none { it == '.' || it == ';' || it == '[' } && name.split('/').none { it.isEmpty() }

    private class Reader(private val b: ByteArray) {
        private var at = 0
        private var pool = IntArray(0) // the position of each entry's tag byte; 0 = no entry

        fun name(): String? {
            if (b.size < POOL_START || u2() != MAGIC ushr 16 || u2() != MAGIC and 0xffff) return null
            skip(4) // versions
            constantPool()
            skip(2) // access flags
            val thisClass = entry(u2(), CLASS) ?: return null
            val name = entry(u2At(thisClass + 1), UTF8) ?: return null
            skip(2) // super class
            skip(2L * u2()) // interfaces
            repeat(2) { // fields, then methods
                val place = if (it == 0) Place.OTHER else Place.METHOD
                repeat(u2()) {
                    skip(6)
                    attributes(place)
                }
            }
            attributes(Place.CLASS_FILE)
            return DataInputStream(ByteArrayInputStream(b, name + 1, 2 + u2At(name + 1))).readUTF() // modified UTF-8
        }

        private fun constantPool() {
            val count = u2()
            pool = IntArray(count)
            var i = 1
            while (i < count) {
                val start = at
                val tag = u1()
                pool[i] = start
                skip(
                    when (tag) {
                        UTF8 -> u2().toLong()
                        CLASS, 8, 16, 19, 20 -> 2L
                        15 -> 3L
                        3, 4, 9, 10, 11, 12, 17, 18 -> 4L
                        5, 6 -> 8L
                        else -> throw Damaged()
                    },
                )
                i += if (tag == 5 || tag == 6) 2 else 1 // long and double take two slots
            }
        }

        /** Every attribute ends where its length says; `Code` and `Record` are looked into. */
        private fun attributes(place: Place) {
            repeat(u2()) {
                val name = u2()
                val length = u4()
                val start = at
                skip(length)
                val end = at
                at = start
                if (place == Place.METHOD && isNamed(name, "Code")) {
                    code()
                } else if (place == Place.CLASS_FILE && isNamed(name, "Record")) {
                    repeat(u2()) {
                        skip(4)
                        attributes(Place.OTHER)
                    }
                }
                if (at > end) throw Damaged()
                at = end
            }
        }

        private fun code() {
            skip(4) // max stack, max locals
            skip(u4())
            skip(8L * u2()) // exception table
            attributes(Place.OTHER)
        }

        private fun isNamed(index: Int, text: String): Boolean {
            val e = entry(index, UTF8) ?: return false
            return u2At(e + 1) == text.length && text.indices.all { b[e + 3 + it] == text[it].code.toByte() }
        }

        private fun entry(index: Int, tag: Int): Int? = pool.getOrNull(index)?.takeIf { it > 0 && b[it].toInt() == tag }

        private fun skip(n: Long) {
            if (n > b.size - at) throw Damaged()
            at += n.toInt()
        }

        private fun skip(n: Int) = skip(n.toLong())

        private fun u1(): Int {
            skip(1)
            return b[at - 1].toInt() and 0xff
        }

        private fun u2(): Int = (u1() shl 8) or u1()

        private fun u4(): Long = (u2().toLong() shl 16) or u2().toLong()

        private fun u2At(i: Int): Int = ((b[i].toInt() and 0xff) shl 8) or (b[i + 1].toInt() and 0xff)
    }
}
