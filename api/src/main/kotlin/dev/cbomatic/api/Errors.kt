package dev.cbomatic.api

/** An internal error with a stable `CBM-E` code; the CLI maps it to [exitCode] (DESIGN §4.5, §11.4). */
public class CbomaticInternalException(public val code: String, message: String, public val exitCode: Int = 3) :
    RuntimeException("$code: $message")

/** Thrown by [AnalysisContext.checkpoint] when a unit uses up its work budget (A.5). */
public class BudgetExceeded(public val budget: String) : RuntimeException("budget exceeded: $budget")
