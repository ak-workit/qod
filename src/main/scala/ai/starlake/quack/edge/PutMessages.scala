package ai.starlake.quack.edge

import com.google.protobuf.{ByteString, CodedInputStream, CodedOutputStream}
import io.grpc.{MethodDescriptor, ServerMethodDefinition, ServerServiceDefinition, Status}
import org.apache.arrow.flight.FlightDescriptor
import org.apache.arrow.flight.impl.Flight.FlightData
import org.apache.arrow.memory.ArrowBuf

import java.io.{ByteArrayInputStream, IOException, InputStream}
import java.nio.{ByteBuffer, ByteOrder}
import scala.jdk.CollectionConverters.*

/** What Arrow is handed of a message a client uploads: its command, and in place of the rest the
  * message's size.
  *
  * Arrow believes what such a message says of itself. It makes an array of the length a field
  * claims before it reads any of it, so six bytes from a client with a login asked for 2 GiB and
  * ended a manager that runs with `-XX:+ExitOnOutOfMemoryError`, as the image does. It then makes
  * room for the rows and list items a batch claims (1 GiB for a few hundred bytes), and builds the
  * columns of a schema whose parts may name one another many times over. So Arrow never parses any
  * of that: [[FlightProducerImpl]] counts the sizes against its limit ([[sizeIn]]). The header and
  * the body of a DoPut message up to [[MaxValueBytes]] go along as bytes ([[valuesIn]]), for
  * [[UploadedValues]] to read under checks of its own. Those of any other message are skipped.
  *
  * gRPC has checked the message against `maxInboundMessageBytes` before it gets here.
  */
object PutMessages:

  /** The methods whose requests are Arrow messages. */
  private val Uploads = Set("DoPut", "DoExchange")

  /** `service`, Arrow's, with these messages read by [[commandOnly]] first. */
  def withoutValues(service: ServerServiceDefinition): ServerServiceDefinition =
    val guarded = ServerServiceDefinition.builder(service.getServiceDescriptor.getName)
    service.getMethods.asScala.foreach { method =>
      val name = method.getMethodDescriptor.getBareMethodName
      if Uploads(name) then guarded.addMethod(commandsOnly(method, keepValues = name == "DoPut"))
      else guarded.addMethod(method)
    }
    guarded.build()

  private def commandsOnly[Q, R](
      method: ServerMethodDefinition[Q, R],
      keepValues: Boolean
  ): ServerMethodDefinition[Q, R] =
    val descriptor = method.getMethodDescriptor
    val arrow      = descriptor.getRequestMarshaller
    val reader     = new MethodDescriptor.Marshaller[Q]:
      override def stream(value: Q): InputStream  = arrow.stream(value)
      override def parse(message: InputStream): Q =
        arrow.parse(new ByteArrayInputStream(commandOnly(message, keepValues)))
    ServerMethodDefinition.create(
      descriptor.toBuilder(reader, descriptor.getResponseMarshaller).build(),
      method.getServerCallHandler
    )

  /** The FlightData message to hand Arrow for `message`: its command, if any, and as the metadata
    * its size, then its values when they are kept. Protobuf's own reader checks every length
    * against what the message holds. A command Arrow cannot read is refused here, as Arrow throws
    * on it after it made room for the message and never gives that back.
    */
  private[edge] def commandOnly(
      message: InputStream,
      keepValues: Boolean = false
  ): Array[Byte] =
    try
      val in      = CodedInputStream.newInstance(message)
      var command = Option.empty[ByteString]
      var header  = Array.emptyByteArray
      var body    = Array.emptyByteArray
      var kept    = if keepValues then 0L else Dropped

      /** The field's bytes, or none once the message's values are over the limit. */
      def value(): Array[Byte] =
        val length = in.readRawVarint32()
        if kept != Dropped && length >= 0 && kept + length <= MaxValueBytes then
          kept += length
          in.readRawBytes(length)
        else
          in.skipRawBytes(length)
          if length > 0 then kept = Dropped
          Array.emptyByteArray
      var tag = in.readTag()
      while tag != 0 do
        if tag == CommandTag then command = Some(in.readBytes())
        else if tag == HeaderTag then header = value()
        else if tag == BodyTag then body = value()
        else if !in.skipField(tag) then throw new IOException("a group that never started")
        tag = in.readTag()
      command.foreach(bytes => FlightDescriptor.deserialize(bytes.asReadOnlyByteBuffer()))
      val size   = in.getTotalBytesRead.toLong
      val values =
        if kept != Dropped then withValues(header, body)
        else if keepValues then Array(TooLarge)
        else Array.emptyByteArray
      rebuilt(command, size, values)
    catch
      case malformed: (IOException | UnsupportedOperationException) =>
        throw Status.INVALID_ARGUMENT
          .withDescription("malformed message")
          .withCause(malformed)
          .asRuntimeException()

  private def rebuilt(
      command: Option[ByteString],
      size: Long,
      values: Array[Byte]
  ): Array[Byte] =
    val metadata = ByteBuffer
      .allocate(SizeBytes + values.length)
      .order(ByteOrder.LITTLE_ENDIAN)
      .putLong(size)
      .put(values)
    val length =
      command.fold(0)(CodedOutputStream.computeBytesSize(CommandField, _)) +
        CodedOutputStream.computeByteArraySize(SizeField, metadata.array())
    val bytes = new Array[Byte](length)
    val out   = CodedOutputStream.newInstance(bytes)
    command.foreach(out.writeBytes(CommandField, _))
    out.writeByteArray(SizeField, metadata.array())
    out.checkNoSpaceLeft()
    bytes

  /** The header's length, the header and the body, the last two from a multiple of 8 bytes. */
  private def withValues(header: Array[Byte], body: Array[Byte]): Array[Byte] =
    if header.isEmpty then Array.emptyByteArray
    else
      val from = padded(SizeBytes + header.length)
      ByteBuffer
        .allocate(from + body.length)
        .order(ByteOrder.LITTLE_ENDIAN)
        .putLong(header.length.toLong)
        .put(header)
        .position(from)
        .put(body)
        .array()

  private def padded(length: Int): Int = (length + 7) & ~7

  /** The header and the body of the message last read off a stream of these, from its metadata:
    * None when it had no header, Left when they were over [[MaxValueBytes]]. The body is a slice of
    * `metadata` and goes with it.
    */
  def valuesIn(metadata: ArrowBuf): Either[String, Option[(ByteBuffer, ArrowBuf)]] =
    val length = if metadata == null then 0L else metadata.readableBytes()
    if length <= SizeBytes then Right(None)
    else if length == SizeBytes + 1 then
      Left(s"too much data: one bind takes at most $MaxValueBytes bytes")
    else
      val header = new Array[Byte](metadata.getLong(SizeBytes).toInt)
      metadata.getBytes(2L * SizeBytes, header)
      val from = SizeBytes + padded(SizeBytes + header.length).toLong
      Right(
        Some(
          ByteBuffer.wrap(header).order(ByteOrder.LITTLE_ENDIAN) ->
            metadata.slice(from, length - from)
        )
      )

  /** The most a message's header and body may hold to be kept: room for a bind at each of its
    * limits ([[BoundStatement]]).
    */
  private[edge] val MaxValueBytes = 2 << 20

  /** What `kept` counts once the values are not kept. */
  private val Dropped = -1L

  /** In place of the values, alone, when there were too many. */
  private val TooLarge = 1.toByte

  /** The size of the message last read off a stream of these, from its metadata. */
  def sizeIn(metadata: ArrowBuf): Long =
    if metadata == null || metadata.readableBytes() < SizeBytes then 0L else metadata.getLong(0)

  private val CommandField = FlightData.FLIGHT_DESCRIPTOR_FIELD_NUMBER
  private val SizeField    = FlightData.APP_METADATA_FIELD_NUMBER
  private val SizeBytes    = java.lang.Long.BYTES

  /** A field holding bytes has wire type 2, in the tag's last three bits. */
  private val CommandTag = (CommandField << 3) | 2
  private val HeaderTag  = (FlightData.DATA_HEADER_FIELD_NUMBER << 3) | 2
  private val BodyTag    = (FlightData.DATA_BODY_FIELD_NUMBER << 3) | 2
