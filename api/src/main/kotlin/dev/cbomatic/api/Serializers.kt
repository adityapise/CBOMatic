package dev.cbomatic.api

import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.SortedMap
import java.util.TreeMap
import kotlinx.serialization.KSerializer
import kotlinx.serialization.builtins.MapSerializer
import kotlinx.serialization.descriptors.PrimitiveKind
import kotlinx.serialization.descriptors.PrimitiveSerialDescriptor
import kotlinx.serialization.descriptors.SerialDescriptor
import kotlinx.serialization.encoding.Decoder
import kotlinx.serialization.encoding.Encoder

/** `LocalDate` as an ISO-8601 date (`2027-04-16`). */
public object LocalDateIsoSerializer : KSerializer<LocalDate> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("dev.cbomatic.LocalDate", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: LocalDate): Unit = encoder.encodeString(value.toString())
    override fun deserialize(decoder: Decoder): LocalDate = LocalDate.parse(decoder.decodeString())
}

/** `Instant` as ISO-8601 UTC with `Z`, whole seconds unless the value has a fraction (Appendix C). */
public object InstantUtcSerializer : KSerializer<Instant> {
    override val descriptor: SerialDescriptor = PrimitiveSerialDescriptor("dev.cbomatic.Instant", PrimitiveKind.STRING)
    override fun serialize(encoder: Encoder, value: Instant): Unit =
        encoder.encodeString(DateTimeFormatter.ISO_INSTANT.format(value.atOffset(ZoneOffset.UTC)))
    override fun deserialize(decoder: Decoder): Instant = Instant.parse(decoder.decodeString())
}

/** A `SortedMap`, written as a JSON object in key order and read back into a `TreeMap`. */
public class SortedMapSerializer<K : Comparable<K>, V>(keySerializer: KSerializer<K>, valueSerializer: KSerializer<V>) :
    KSerializer<SortedMap<K, V>> {
    private val delegate = MapSerializer(keySerializer, valueSerializer)
    override val descriptor: SerialDescriptor = delegate.descriptor
    override fun serialize(encoder: Encoder, value: SortedMap<K, V>): Unit = encoder.encodeSerializableValue(delegate, value)
    override fun deserialize(decoder: Decoder): SortedMap<K, V> = TreeMap(decoder.decodeSerializableValue(delegate))
}
