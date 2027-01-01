package dev.cbomatic.analyzers.hermes

import dev.cbomatic.analyzers.hermes.HbcBody.Child
import dev.cbomatic.analyzers.hermes.HbcBody.Scope
import dev.cbomatic.analyzers.hermes.HbcBody.SlotWrite
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Owners and captured variables, on functions that no compiler writes. Function 0 is the global one. */
class HbcScopesTest {
    private val own = HbcScope.Own(0)
    private val up = HbcScope.Up(0)
    private val text = HbcValue.Text(0)

    private fun body(children: List<Child> = emptyList(), writes: List<SlotWrite> = emptyList(), scope: Boolean = true) =
        HbcBody(true, children = children, scopes = if (scope) listOf(Scope(0, up)) else emptyList(), slotWrites = writes)

    /** Functions 1 to [modules] are module functions. */
    private fun scopes(modules: Int, bodies: List<HbcBody>, steps: Long = 100_000_000): HbcScopes {
        val zones = IntArray(bodies.size) { if (it in 1..modules) it - 1 else -1 }
        return HbcScopes(bodies.toTypedArray(), 0, zones, modules, HbcBudget(steps))
    }

    private fun HbcScopes.one(function: Int, scope: HbcScope, slot: Int): HbcScopes.Variable? = variables(function, scope, slot)?.single()

    @Test
    fun `one body of many modules has the variables of each`() {
        val shared = body(scope = false)
        val scopes = scopes(2, listOf(
            body(listOf(Child(1, own), Child(2, own))),
            body(listOf(Child(3, own)), listOf(SlotWrite(own, 0, text))),
            body(listOf(Child(4, own)), listOf(SlotWrite(own, 0, HbcValue.Null))),
            shared, shared,
        ))
        assertEquals(listOf(-1, 0, 1, 0, 1), scopes.owner.toList())
        assertEquals(text, scopes.one(3, up, 0)?.value)
        assertEquals(HbcValue.Null, scopes.one(4, up, 0)?.value)
    }

    @Test
    fun `a function made in two modules has no owner, and its writes count in both`() {
        val both = listOf(
            body(listOf(Child(1, own), Child(2, own))),
            body(listOf(Child(3, own)), listOf(SlotWrite(own, 0, text))),
            body(listOf(Child(3, own))),
        )
        val quiet = scopes(2, both + body())
        assertEquals(HbcScopes.SHARED, quiet.owner[3])
        assertEquals(listOf(1, 0), quiet.variables(3, up, 0)!!.map { it.writes })
        assertEquals(text, quiet.one(1, own, 0)?.value)
        val loud = scopes(2, both + body(writes = listOf(SlotWrite(up, 0, text))))
        assertEquals(listOf(2, 1), loud.variables(3, up, 0)!!.map { it.writes })
        // A write to an unknown scope can be in either module.
        assertNull(scopes(2, both + body(writes = listOf(SlotWrite(null, 0, text)))).one(1, own, 0))
    }

    @Test
    fun `a write to an unknown scope spoils the variables of its module and of no other`() {
        val writes = listOf(SlotWrite(own, 0, text))
        val scopes = scopes(2, listOf(
            body(listOf(Child(1, own), Child(2, own)), writes),
            body(listOf(Child(3, own)), writes),
            body(writes = writes),
            body(writes = listOf(SlotWrite(null, 0, text))),
        ))
        assertNull(scopes.one(1, own, 0))
        assertNotNull(scopes.one(2, own, 0))
        // Every function can reach the variables outside all modules.
        assertNull(scopes.one(0, own, 0))
    }

    @Test
    fun `a function that could not be read spoils its module`() {
        val writes = listOf(SlotWrite(own, 0, text))
        val scopes = scopes(2, listOf(body(listOf(Child(1, own), Child(2, own))), body(listOf(Child(3, own)), writes), body(writes = writes), HbcBody.UNREADABLE))
        assertNull(scopes.one(1, own, 0))
        assertNotNull(scopes.one(2, own, 0))
        assertTrue(scopes.isUnread(0) && !scopes.isUnread(1) && scopes.anyUnread)
    }

    @Test
    fun `functions that nothing makes do not count`() {
        val scopes = scopes(1, listOf(
            body(listOf(Child(1, own))),
            body(writes = listOf(SlotWrite(own, 0, text))),
            // Never made.
            body(listOf(Child(1, own)), listOf(SlotWrite(null, 0, text))),
        ))
        assertEquals(false, scopes.reached[2])
        assertEquals(text, scopes.one(1, own, 0)?.value)
    }

    @Test
    fun `a function put into itself belongs to its module and has two homes`() {
        // Function 1 is the module, 3 the function in it, and 2 its callback, which has a copy of 3 and so makes 2 again.
        val again = HbcBody(true, children = listOf(Child(2, own)), scopes = listOf(Scope(0, HbcScope.Up(1))), slotWrites = listOf(SlotWrite(own, 0, HbcValue.Null)))
        val module = body(listOf(Child(3, own)), listOf(SlotWrite(own, 0, text)))
        val walk = body(listOf(Child(2, own)), listOf(SlotWrite(own, 0, HbcValue.Bool(true))))
        val scopes = scopes(1, listOf(body(listOf(Child(1, own))), module, again, walk))
        assertEquals(listOf(-1, 0, 0, 0), scopes.owner.toList())
        assertEquals(setOf(HbcValue.Null, HbcValue.Bool(true)), scopes.variables(2, up, 0)!!.map { it.value }.toSet())
        // Above both is the scope of the module.
        assertEquals(text, scopes.one(2, HbcScope.Up(1), 0)?.value)
    }

    @Test
    fun `a function without a scope spoils nothing, unless it writes to one`() {
        fun scopes(vararg writes: SlotWrite) = scopes(1, listOf(
            body(listOf(Child(1, HbcScope.None))),
            body(listOf(Child(2, HbcScope.None), Child(3, own)), listOf(SlotWrite(own, 0, text))),
            HbcBody(true, scopes = listOf(Scope(0, HbcScope.None)), slotWrites = listOf(SlotWrite(own, 0, HbcValue.Null)) + writes),
            body(scope = false),
        ))
        assertEquals(text, scopes().one(3, up, 0)?.value)
        assertNull(scopes().variables(2, up, 0))
        assertNull(scopes(SlotWrite(up, 0, text)).variables(3, up, 0))
        assertNull(scopes(SlotWrite(HbcScope.Up(1), 0, text)).variables(3, up, 0))
        assertNull(scopes(SlotWrite(null, 0, text)).variables(3, up, 0))
    }

    /** Module 1 has a variable 0 and makes generator 2, which keeps its two environments in its own variables. */
    private fun generator(vararg more: SlotWrite, kept: HbcValue = HbcValue.Environment(HbcScope.Up(1))): HbcScopes {
        val inner = HbcScope.Own(8)
        return scopes(1, listOf(
            body(listOf(Child(1, own))),
            body(listOf(Child(2, own), Child(4, own)), listOf(SlotWrite(own, 0, text))),
            // The generator, with the body 3.
            body(listOf(Child(3, own))),
            HbcBody(
                true, scopes = listOf(Scope(8, HbcScope.None)), children = listOf(Child(5, HbcScope.Held(0, 2))),
                slotWrites = listOf(
                    SlotWrite(up, 3, kept), SlotWrite(up, 2, HbcValue.Environment(inner)),
                    SlotWrite(HbcScope.Held(0, 2), 0, HbcValue.Null), *more,
                ),
            ),
            body(scope = false), body(scope = false),
        ))
    }

    @Test
    fun `an environment kept in a variable is followed`() {
        val scopes = generator()
        assertEquals(text, scopes.one(3, HbcScope.Held(0, 3), 0)?.value)
        assertEquals(HbcValue.Null, scopes.one(3, HbcScope.Held(0, 2), 0)?.value)
        // A function made in it, and a neighbour of the generator.
        assertEquals(HbcValue.Null, scopes.one(5, up, 0)?.value)
        assertEquals(text, scopes.one(4, up, 0)?.value)
        assertNull(scopes.variables(3, HbcScope.Held(0, 7), 0))
        // One above the environment that the body made there is none; one above the module is the global one.
        assertNull(scopes.variables(3, HbcScope.Held(0, 2, above = 1), 0))
        assertEquals(0, scopes.one(3, HbcScope.Held(0, 3, above = 1), 0)?.writes)
    }

    @Test
    fun `an environment in a variable that can hold something else is not known`() {
        for (other in listOf(HbcValue.Null, HbcValue.Param(1), HbcValue.Unknown, HbcValue.Slot(up, 9))) {
            val scopes = generator(SlotWrite(up, 2, other))
            // The write through it can then go anywhere in the module.
            assertNull(scopes.variables(4, up, 0), "$other")
            assertNull(scopes.variables(3, HbcScope.Held(0, 3), 0), "$other")
        }
        assertNull(generator(SlotWrite(null, 5, text)).variables(3, HbcScope.Held(0, 3), 0))
        assertNull(generator(kept = HbcValue.Unknown).variables(3, HbcScope.Held(0, 3), 0))
        // The compiler writes `undefined` first.
        assertEquals(text, generator(SlotWrite(up, 3, HbcValue.Undefined)).one(3, HbcScope.Held(0, 3), 0)?.value)
    }

    @Test
    fun `a write through a variable that holds one of two environments counts in both`() {
        val scopes = generator(SlotWrite(up, 2, HbcValue.Environment(HbcScope.Up(1))))
        assertEquals(listOf(1, 2), scopes.variables(3, HbcScope.Held(0, 2), 0)?.map { it.writes }?.sorted())
        assertEquals(2, scopes.one(4, up, 0)?.writes)
    }

    @Test
    fun `a function made in many scopes, or in an unknown one, can have any`() {
        val many = List(20) { Child(2, HbcScope.Own(it)) }
        val module = HbcBody(true, children = many, scopes = List(20) { Scope(it, up) })
        assertNull(scopes(1, listOf(body(listOf(Child(1, own))), module, body())).variables(2, up, 0))
        val unknown = body(listOf(Child(2, own), Child(2, null)))
        assertNull(scopes(1, listOf(body(listOf(Child(1, own))), unknown, body())).variables(2, up, 0))
    }

    @Test
    fun `a million modules with one body, and a million functions in one another`() {
        val count = 1_000_000
        val module = body(writes = listOf(SlotWrite(own, 0, text)))
        val wide = scopes(count, listOf(body(List(count) { Child(it + 1, own) })) + List(count) { module })
        assertEquals(count - 1, wide.owner[count])
        assertEquals(text, wide.one(count, own, 0)?.value)

        val deep = scopes(1, List(count) { body(if (it < count - 1) listOf(Child(it + 1, own)) else emptyList(), module.slotWrites) })
        assertEquals(0, deep.owner[count - 1])
        assertEquals(1, deep.one(count - 1, HbcScope.Up(500), 0)?.writes)
        // Further than any compiler goes.
        assertNull(deep.one(count - 1, HbcScope.Up(5000), 0))

        val large = body(writes = List(1000) { SlotWrite(own, it, text) })
        assertFailsWith<HbcBudget.Over> { scopes(count, listOf(body(List(count) { Child(it + 1, own) })) + List(count) { large }) }
    }
}
