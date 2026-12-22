package ai.starlake.quack.mcp.oauth

import java.net.{Inet4Address, Inet6Address, InetAddress}

/** Whether an address may be fetched from (issue #496, Q29): a client metadata document's host must
  * resolve only to public addresses. Refused: IPv4 `0/8` (this network, the unspecified address),
  * `10/8`, `100.64/10` (CGNAT), `127/8`, `169.254/16`, `172.16/12`, `192.0.0/24` (protocol
  * assignments), `192.168/16`, `198.18/15` (benchmarking), `224/4` (multicast) and `240/4`
  * (reserved, the broadcast address); IPv6 `::`, `::1` and the IPv4-compatible `::/96`, `100::/64`
  * (discard), `64:ff9b:1::/48` (local NAT64), `2001::/32` (Teredo, whose IPv4 address is obscured),
  * `2001:db8::/32` (documentation), `fc00::/7` (unique local), `fe80::/10` (link-local),
  * `fec0::/10` (site-local) and `ff00::/8` (multicast). The IPv4-mapped `::ffff:0:0/96`, NAT64
  * `64:ff9b::/96` and 6to4 `2002::/16` forms are judged by the IPv4 address they carry.
  */
object PublicAddress:

  def allowed(a: InetAddress): Boolean = a match
    case v4: Inet4Address => v4Allowed(v4.getAddress)
    case v6: Inet6Address => v6Allowed(v6.getAddress)
    case _                => false

  private def u(b: Byte): Int = b & 0xff

  private def v4Allowed(b: Array[Byte]): Boolean =
    val (a0, a1, a2) = (u(b(0)), u(b(1)), u(b(2)))
    !(a0 == 0 || a0 == 10 || a0 == 127 || a0 >= 224 ||
      (a0 == 100 && (a1 & 0xc0) == 64) ||
      (a0 == 169 && a1 == 254) ||
      (a0 == 172 && (a1 & 0xf0) == 16) ||
      (a0 == 192 && a1 == 0 && a2 == 0) ||
      (a0 == 192 && a1 == 168) ||
      (a0 == 198 && (a1 & 0xfe) == 18))

  private def v6Allowed(b: Array[Byte]): Boolean =
    val w            = (0 until 8).map(i => (u(b(2 * i)) << 8) | u(b(2 * i + 1)))
    def v4At(i: Int) = v4Allowed(b.slice(i, i + 4))
    if w.take(6).forall(_ == 0) then false
    else if w.take(5).forall(_ == 0) && w(5) == 0xffff then v4At(12)
    else if w(0) == 0x64 && w(1) == 0xff9b && w.slice(2, 6).forall(_ == 0) then v4At(12)
    else if w(0) == 0x64 && w(1) == 0xff9b && w(2) == 1 then false
    else if w(0) == 0x2002 then v4At(2)
    else if w(0) == 0x2001 && (w(1) == 0 || w(1) == 0xdb8) then false
    else if w(0) == 0x100 && w.slice(1, 4).forall(_ == 0) then false
    else
      val top = u(b(0))
      !((top & 0xfe) == 0xfc || top == 0xff || (top == 0xfe && (u(b(1)) & 0x80) == 0x80))
