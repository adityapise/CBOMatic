package dev.cbomatic.engine.child

import java.lang.management.ManagementFactory
import java.lang.management.MemoryType

/**
 * The child's heap high-water mark for `scan.log` (NFR-4, T08 bench): the sum of the peak use of every heap pool. Pools
 * peak at different moments, so the sum is an upper bound of the real peak. Only `scan.log` shows it (it is not
 * deterministic, and `scan.log` is the one output that may differ between runs, §8.10).
 */
internal object HeapPeak {
    private const val MIB = 1L shl 20

    fun line(): String {
        val pools = ManagementFactory.getMemoryPoolMXBeans().filter { it.type == MemoryType.HEAP }
        val peak = pools.sumOf { it.peakUsage?.used ?: 0L }
        val max = Runtime.getRuntime().maxMemory()
        return "memory: heap peak ${peak / MIB} MiB of max ${max / MIB} MiB (sum of pool peaks)"
    }
}
