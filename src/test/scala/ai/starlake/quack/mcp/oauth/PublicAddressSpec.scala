package ai.starlake.quack.mcp.oauth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

import java.net.{Inet6Address, InetAddress}

/** Which addresses a client metadata document may be fetched from (issue #496, Q29). */
class PublicAddressSpec extends AnyFlatSpec with Matchers:

  private def at(literal: String): InetAddress = InetAddress.getByName(literal)

  /** `v4` in the IPv4-mapped form, built from bytes so the JDK keeps it an IPv6 address. */
  private def mapped(v4: String): InetAddress =
    Inet6Address.getByAddress(
      null,
      Array.fill[Byte](10)(0) ++ Array[Byte](-1, -1) ++ at(v4).getAddress,
      -1
    )

  "PublicAddress.allowed" should "refuse every non-public IPv4 range" in
    List(
      "0.0.0.0",
      "0.1.2.3",
      "10.0.0.1",
      "100.64.0.1",
      "100.127.255.254",
      "127.0.0.1",
      "127.1.2.3",
      "169.254.169.254",
      "172.16.0.1",
      "172.31.255.255",
      "192.0.0.1",
      "192.168.1.1",
      "198.18.0.1",
      "198.19.255.255",
      "224.0.0.1",
      "239.255.255.255",
      "240.0.0.1",
      "255.255.255.255"
    ).foreach(a => withClue(s"$a: ")(PublicAddress.allowed(at(a)) shouldBe false))

  it should "take public IPv4 addresses, the neighbours of the ranges included" in
    List(
      "8.8.8.8",
      "1.1.1.1",
      "100.63.255.255",
      "100.128.0.1",
      "172.15.255.255",
      "172.32.0.1",
      "192.0.1.1",
      "192.169.0.1",
      "198.17.255.255",
      "198.20.0.1",
      "223.255.255.255"
    )
      .foreach(a => withClue(s"$a: ")(PublicAddress.allowed(at(a)) shouldBe true))

  it should "refuse every non-public IPv6 range" in
    List(
      "::",
      "::1",
      "::10.0.0.1",
      "100::1",
      "64:ff9b:1::1",
      "2001::1",
      "2001:db8::1",
      "fc00::1",
      "fd12:3456::1",
      "fe80::1",
      "febf::1",
      "fec0::1",
      "ff02::1"
    ).foreach(a => withClue(s"$a: ")(PublicAddress.allowed(at(a)) shouldBe false))

  it should "judge the mapped, NAT64 and 6to4 forms by the IPv4 address they carry" in {
    PublicAddress.allowed(mapped("10.0.0.1")) shouldBe false
    PublicAddress.allowed(mapped("127.0.0.1")) shouldBe false
    PublicAddress.allowed(mapped("8.8.8.8")) shouldBe true
    PublicAddress.allowed(at("64:ff9b::a00:1")) shouldBe false
    PublicAddress.allowed(at("64:ff9b::808:808")) shouldBe true
    PublicAddress.allowed(at("2002:a00:1::1")) shouldBe false
    PublicAddress.allowed(at("2002:808:808::1")) shouldBe true
  }

  it should "take public IPv6 addresses" in
    List("2606:4700:4700::1111", "2a00:1450:4007:80b::200e")
      .foreach(a => withClue(s"$a: ")(PublicAddress.allowed(at(a)) shouldBe true))
