package fs2.io.net

import cats.effect.{IO, Resource}
import com.comcast.ip4s.GenSocketAddress
import fs2.{Chunk, Stream}

import java.util.concurrent.ThreadFactory
import scala.annotation.nowarn
import scala.concurrent.duration.FiniteDuration

/** fs2's own network with every read on an accepted connection bounded by a deadline, for an Ember
  * server whose builder takes it as its `Network`.
  *
  * In fs2's package because fs2 seals `Network` and `ServerSocket` for everyone else, and nothing
  * public bounds a read that Ember makes during a TLS handshake (Ember dropped its socket group in
  * 0.23.34: `withSocketGroup` compiles and does nothing). An fs2 that changes this seam breaks the
  * build, never the deadline, which `QuackFrontDoorServerSpec` pins.
  */
@nowarn("cat=deprecation")
object ReadDeadline:

  def network(deadline: FiniteDuration): Network[IO] =
    val network = Network[IO]
    new Network.AsyncNetwork[IO]:
      def bind(address: GenSocketAddress, options: List[SocketOption]) =
        network
          .bind(address, options)
          .map(server => ServerSocket(server, server.accept.map(bounded(_, deadline))))
      def connect(address: GenSocketAddress, options: List[SocketOption]) =
        network.connect(address, options)
      def bindDatagramSocket(address: GenSocketAddress, options: List[SocketOption]) =
        network.bindDatagramSocket(address, options)
      def socketGroup(threadCount: Int, threadFactory: ThreadFactory) =
        Resource.pure[IO, SocketGroup[IO]](this)
      def datagramSocketGroup(threadFactory: ThreadFactory) =
        Resource.pure[IO, DatagramSocketGroup[IO]](this)

  private def bounded(s: Socket[IO], deadline: FiniteDuration): Socket[IO] = new Socket[IO]:
    def address                                          = s.address
    def peerAddress                                      = s.peerAddress
    def supportedOptions                                 = s.supportedOptions
    def getOption[A](key: SocketOption.Key[A])           = s.getOption(key)
    def setOption[A](key: SocketOption.Key[A], value: A) = s.setOption(key, value)
    def read(maxBytes: Int)                              = s.read(maxBytes).timeout(deadline)
    def readN(numBytes: Int)                             = s.readN(numBytes).timeout(deadline)
    def reads                     = Stream.repeatEval(read(8192)).unNoneTerminate.unchunks
    def endOfInput                = s.endOfInput
    def endOfOutput               = s.endOfOutput
    def write(bytes: Chunk[Byte]) = s.write(bytes)
    def writes                    = s.writes
    def isOpen                    = s.isOpen
    def localAddress              = s.localAddress
    def remoteAddress             = s.remoteAddress
