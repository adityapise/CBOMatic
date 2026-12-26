package dev.cbomatic.api

/** Marks the plug-in API of CBOMatic, which may change before 1.0 (DESIGN §4.1). */
@RequiresOptIn(message = "CBOMatic plug-in API: may change before 1.0.", level = RequiresOptIn.Level.WARNING)
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.CLASS, AnnotationTarget.TYPEALIAS)
public annotation class ExperimentalCbomaticApi
