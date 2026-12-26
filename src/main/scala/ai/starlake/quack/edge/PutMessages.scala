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
  * columns of a schema whose parts may name one another many times over. The edge runs literal
  * updates only and never reads the values, so none of that is parsed: the bytes are skipped, and
  * [[FlightProducerImpl]] counts the sizes against its limit ([[sizeIn]]).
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
      if Uploads(method.getMethodDescriptor.getBareMethodName) then
        guarded.addMethod(commandsOnly(method))
      else guarded.addMethod(method)
    }
    guarded.build()

  private def commandsOnly[Q, R](
      method: ServerMethodDefinition[Q, R]
  ): ServerMethodDefinition[Q, R] =
    val descriptor = method.getMethodDescriptor
    val arrow      = descriptor.getRequestMarshaller
    val reader     = new MethodDescriptor.Marshaller[Q]:
      override def stream(value: Q): InputStream  = arrow.stream(value)
      override def parse(message: InputStream): Q =
        arrow.parse(new ByteArrayInputStream(commandOnly(message)))
    ServerMethodDefinition.create(
      descriptor.toBuilder(reader, descriptor.getResponseMarshaller).build(),
      method.getServerCallHandler
    )

  /** The FlightData message to hand Arrow for `message`: its command, if any, and its size as the
    * metadata. Protobuf's own reader checks every length against what the message holds. A command
    * Arrow cannot read is refused here, as Arrow throws on it after it made room for the message
    * and never gives that back.
    */
  private[edge] def commandOnly(message: InputStream): Array[Byte] =
    try
      val in      = CodedInputStream.newInstance(message)
      var command = Option.empty[ByteString]
      var tag     = in.readTag()
      while tag != 0 do
        if tag == CommandTag then command = Some(in.readBytes())
        else if !in.skipField(tag) then throw new IOException("a group that never started")
        tag = in.readTag()
      command.foreach(bytes => FlightDescriptor.deserialize(bytes.asReadOnlyByteBuffer()))
      rebuilt(command, in.getTotalBytesRead.toLong)
    catch
      case malformed: (IOException | UnsupportedOperationException) =>
        throw Status.INVALID_ARGUMENT
          .withDescription("malformed message")
          .withCause(malformed)
          .asRuntimeException()

  private def rebuilt(command: Option[ByteString], size: Long): Array[Byte] =
    val metadata = ByteBuffer.allocate(SizeBytes).order(ByteOrder.LITTLE_ENDIAN).putLong(size)
    val length   =
      command.fold(0)(CodedOutputStream.computeBytesSize(CommandField, _)) +
        CodedOutputStream.computeByteArraySize(SizeField, metadata.array())
    val bytes = new Array[Byte](length)
    val out   = CodedOutputStream.newInstance(bytes)
    command.foreach(out.writeBytes(CommandField, _))
    out.writeByteArray(SizeField, metadata.array())
    out.checkNoSpaceLeft()
    bytes

  /** The size of the message last read off a stream of these, from its metadata. */
  def sizeIn(metadata: ArrowBuf): Long =
    if metadata == null || metadata.readableBytes() < SizeBytes then 0L else metadata.getLong(0)

  private val CommandField = FlightData.FLIGHT_DESCRIPTOR_FIELD_NUMBER
  private val SizeField    = FlightData.APP_METADATA_FIELD_NUMBER
  private val SizeBytes    = java.lang.Long.BYTES

  /** A field holding bytes has wire type 2, in the tag's last three bits. */
  private val CommandTag = (CommandField << 3) | 2
