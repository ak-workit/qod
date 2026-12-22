package ai.starlake.quack.edge.auth

import ai.starlake.quack.mcp.oauth.OAuthTokens
import ai.starlake.quack.ondemand.state.PatStore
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

  it should "take every value minted under a prefix the PAT store or OAuth on MCP mints under" in {
    (OAuthTokens.Prefixes.map(OAuthTokens.mint) :+ (PatStore.TokenPrefix + "x")).foreach(v =>
      withClue(v.take(8))(CredentialNames.isCredential(v) shouldBe true)
    )
    CredentialNames.Prefixes shouldBe PatStore.TokenPrefix :: OAuthTokens.Prefixes
  }

  "ReservedNameRefusal" should "name every prefix, and no value" in {
    CredentialNames.ReservedNameRefusal shouldBe
      "a user name cannot start with qod_pat_, qod_oat_, qod_ort_ or qod_oac_ (credential prefixes)"
  }
