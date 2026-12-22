package ai.starlake.quack.edge.auth

import org.scalatest.flatspec.AnyFlatSpec
import org.scalatest.matchers.should.Matchers

class CredentialNamesSpec extends AnyFlatSpec with Matchers:

  "isCredential" should "take every prefix QoD mints a credential under, padded or not" in
    List("qod_pat_x", "qod_oat_x", "qod_ort_x", "qod_oac_x", "  qod_pat_x\t").foreach(v =>
      withClue(v)(CredentialNames.isCredential(v) shouldBe true)
    )

  it should "leave every other name alone" in
    List("alice", "qod_admin", "QOD_PAT_x", "qod_patx", "x qod_pat_y", "").foreach(v =>
      withClue(v)(CredentialNames.isCredential(v) shouldBe false)
    )
