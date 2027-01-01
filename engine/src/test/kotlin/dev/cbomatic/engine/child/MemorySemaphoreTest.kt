package dev.cbomatic.engine.child

import dev.cbomatic.api.FactKey
import java.util.concurrent.CountDownLatch
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals

class MemorySemaphoreTest {
    private val mib = 1L shl 20

    @Test
    fun `a unit reserves weight times factor, at least 1 MiB and at most the whole heap`() {
        val s = MemorySemaphore(512 * mib, 8)
        assertEquals(8, s.permits(1), "rounded up to 1 MiB, times 8")
        assertEquals(64, s.permits(8 * mib))
        assertEquals(512, s.permits(100 * mib), "larger than the heap: runs alone")
        assertEquals(512, s.permits(Long.MAX_VALUE))
    }

    private fun peak(weight: Long, heap: Long = 100 * mib, units: Int = 4): Int {
        val s = MemorySemaphore(heap, 8)
        val running = AtomicInteger()
        val peak = AtomicInteger()
        val pool = Executors.newFixedThreadPool(4)
        val start = CountDownLatch(1)
        val done = CountDownLatch(units)
        repeat(units) {
            pool.execute {
                start.await()
                s.withPermits(weight) {
                    peak.accumulateAndGet(running.incrementAndGet(), ::maxOf)
                    Thread.sleep(100)
                    running.decrementAndGet()
                }
                done.countDown()
            }
        }
        start.countDown()
        done.await(10, TimeUnit.SECONDS)
        pool.shutdownNow()
        return peak.get()
    }

    @Test
    fun `units that each need more than half the heap never run together`() {
        assertEquals(1, peak(7 * mib))
    }

    /** A Hermes bundle weighs at least 160 MiB, so that two never run together in the default heap. */
    @Test
    fun `two units of 160 MiB do not fit into 2 GiB`() {
        assertEquals(1280, MemorySemaphore(2048 * mib, 8).permits(160 * mib))
        assertEquals(1, peak(160 * mib, heap = 2048 * mib, units = 2))
    }

    @Test
    fun `small units still run in parallel`() {
        assertEquals(4, peak(mib))
    }

    @Test
    fun `facts lists every value in analyzer-unit order, fact returns the first`() {
        val store = FactStore()
        val key = FactKey("k", String::class)
        store.commit("dex\u0000classes2.dex", mapOf(key to listOf("b")))
        store.commit("dex\u0000classes.dex", mapOf(key to listOf("a")))
        store.commit("dex\u0000classes3.dex", mapOf(key to listOf("c")))
        assertEquals(listOf("a", "b", "c"), store.all(key))
        assertEquals("a", store.get(key))
        assertEquals(emptyList(), store.all(FactKey("other", String::class)))
    }
}
