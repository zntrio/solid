/**
 * tokenexchange_test.qnt — deterministic scenario tests for the
 * tokenexchange model.
 * Run: quint test spec/tokenexchange_test.qnt --main tokenexchangeTest
 */

module tokenexchangeTest {

  import tokenexchange.* from "./tokenexchange"

  /** Happy path: plain exchange (no actor) of an ungated token mints an AT
   *  with the subject token's subject and the exchanging client. */
  run happyPathPlainTest =
    init
      .then(seedToken("owner", 11, Set("openid", "profile"), 0, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.exists(et =>
          et.subject == 11 and et.client == "c1" and et.actorChain.length() == 0),
      })

  /** Exchange with an actor whose subject is in the subject token's
   *  may_act list succeeds and records the act chain. */
  run actorAllowedByMayActTest =
    init
      .then(seedToken("owner", 11, Set("openid", "profile"), 0, Set(11), List(), 5, Set()))  // gated on 11
      .then(seedToken("c1", 11, Set("openid"), 0, Set(), List(12), 5, Set()))               // actor token
      .then(exchange("c1", 0, 0, Set(), 1, 0, Set(), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.exists(et =>
          et.actorChain == List(11, 12) and et.subject == 11),
      })

  /** may_act-gated token + actor NOT in the list: the exchange action is
   *  disabled (guard rejection — no token is minted). */
  run actorNotListedRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(12), List(), 5, Set()))  // gated on 12
      .then(seedToken("c1", 11, Set("openid"), 0, Set(), List(), 5, Set()))       // actor subject 11 ∉ {12}
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), 1, 0, Set(), "", false).fail())

  /** may_act-gated token exchanged WITHOUT any actor: disabled. */
  run actorRequiredWhenGatedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(11), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false).fail())

  /** cnf carried: bound subject token exchanged with the matching proof
   *  mints a token carrying the same jkt. */
  run jktCarriedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 1, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set(), -1, 1, Set(), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.exists(et => et.jkt == 1),
      })

  /** cnf swap attempt: bound subject token + proof from a different key —
   *  the exchange action is disabled (guard rejection). */
  run jktSwapRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 1, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 2, Set(), "", false).fail())

  /** cnf stripping attempt: bound subject token + no proof — disabled. */
  run jktNoProofRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 1, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false).fail())

  /** Scope narrowing: a subset of the subject scope mints fine. */
  run scopeNarrowingOkTest =
    init
      .then(seedToken("owner", 11, Set("openid", "profile"), 0, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set("profile"), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.exists(et => et.scopes == Set("profile")),
      })

  /** Scope escalation: requesting a scope outside the subject token's
   *  scope — the exchange action is disabled (no token minted). */
  run scopeEscalationRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set("openid", "admin"), "", false).fail())

  /** Unknown audience: not in the resource registry — disabled
   *  (invalid_target, no token minted). */
  run unknownAudienceRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "https://evil.example", false).fail())

  /** Registered audience: the minted audience is the registry URN. */
  run audienceRegistryUrnTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "https://rs.example/api", false))
      .expect(exchangeTokens.exists(et => et.audience == 100))

  /** Act chain depth cap: actor with a length-2 prior chain gives depth 3 — OK. */
  run chainDepth3OkTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(seedToken("c1", 12, Set("openid"), 0, Set(), List(11, 12), 5, Set()))  // actor, prior depth 2
      .then(exchange("c1", 0, 0, Set(), 1, 0, Set(), "", false))
      .expect(exchangeTokens.exists(et => et.actorChain.length() == 3))

  /** Act chain depth cap: actor with a length-3 prior chain gives depth 4 —
   *  fail closed: the exchange action is disabled (never truncated). */
  run chainDepth4RejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(seedToken("c1", 12, Set("openid"), 0, Set(), List(11, 12, 21), 5, Set())) // prior depth 3
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), 1, 0, Set(), "", false).fail())

  /** authorization_details are carried verbatim (RFC 9396 §6, mocked
   *  processing): an exchange requesting one entry mints a record whose
   *  details equal exactly the requested set — no narrowing, no drop. */
  run detailsCarriedVerbatimTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set("mcp_tools"), -1, 0, Set(), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.exists(et => et.details == Set("mcp_tools")),
        // The minted token record carries the same set (its id is 1 —
        // the seed took id 0).
        tokens.get(1).details == Set("mcp_tools"),
      })

  /** Client without the token_exchange capability (c2): the exchange
   *  action is disabled (validateGrantPreamble rejection). */
  run noCapabilityRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c2", 0, 0, Set(), -1, 0, Set(), "", false).fail())

  /** No refresh token: an exchange requesting an RT is disabled. */
  run noRefreshTokenRequestedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", true).fail())

  /** No refresh token: the successful mint is an access token only —
   *  no RT is ever minted from exchange. */
  run noRefreshTokenMintedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false))
      .expect(all {
        exchangeTokens.size() == 1,
        exchangeTokens.forall(et => tokens.get(et.id).kind == Access),
      })

  /** Expired subject token: exchange mints nothing (tick past expiry). */
  run expiredSubjectTokenTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(tick)  // clock 1... not yet
      .then(tick)  // clock 2
      .then(tick)  // clock 3
      .then(tick)  // clock 4
      .then(tick)  // clock 5 == expiresAt -> expired
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false).fail())

  /** requested_token_type other than access_token (the access-token
   *  path): disabled — the id_token / id-jag types dispatch to their
   *  own actions (modeled below and in spec/xaa.qnt). */
  run requestedTypeOtherRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(exchangeTokens.size() == 0)
      .then(exchange("c1", 0, 2, Set(), -1, 0, Set(), "", false).fail())

  // -----------------------------------------------------------------
  // ID-token issuance path ( grant_token_exchange_idtoken.go )
  // -----------------------------------------------------------------

  /** Happy path: an openid-scoped access token exchanged for an id_token
   *  mints a short-lived assertion addressed to the requesting client,
   *  carrying the subject token's subject and scope verbatim. */
  run idTokenHappyPathTest =
    init
      .then(seedToken("owner", 11, Set("openid", "profile"), 0, Set(), List(), 5, Set()))
      .then(exchangeForIDToken("c1", 0, false, 0, Set(), false, false))
      .expect(all {
        idTokenMints.size() == 1,
        idTokenMints.exists(m =>
          m.subject == 11 and m.client == "c1"
          and m.scopes == Set("openid", "profile")
          and m.expiresAt == 5),
        // NOT persisted: token storage unchanged.
        tokens.keys().size() == 1,
      })

  /** openid gate: a subject token WITHOUT the openid scope never mints
   *  an id_token — the action is disabled (guard rejection). */
  run idTokenNoOpenIDRejectedTest =
    init
      .then(seedToken("owner", 11, Set("profile"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 0, Set(), false, false).fail())

  /** actor_token on the ID-token path: disabled — delegation semantics
   *  belong to access tokens, not authentication assertions. */
  run idTokenActorRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, true, 0, Set(), false, false).fail())

  /** audience parameter on the ID-token path: disabled — aud is the
   *  requesting client_id, never a caller-supplied resource. */
  run idTokenAudienceRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 0, Set(), true, false).fail())

  /** authorization_details on the ID-token path: disabled — an ID Token
   *  carries no authorization details. */
  run idTokenDetailsRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 0, Set(), false, true).fail())

  /** cnf swap on the ID-token path: bound subject token + proof from a
   *  different key — disabled. */
  run idTokenJktSwapRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 1, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 2, Set(), false, false).fail())

  /** Scope narrowing on the ID-token path: a narrowed request passes the
   *  subset guard but the MINT keeps the subject token's scope (an
   *  id_token's scope mirrors the authorization context, not the
   *  caller's subset). */
  run idTokenScopeNotNarrowedTest =
    init
      .then(seedToken("owner", 11, Set("openid", "profile"), 0, Set(), List(), 5, Set()))
      .then(exchangeForIDToken("c1", 0, false, 0, Set("profile"), false, false))
      .expect(all {
        idTokenMints.size() == 1,
        idTokenMints.forall(m => m.scopes == Set("openid", "profile")),
      })

  /** Scope escalation on the ID-token path: requesting a scope outside
   *  the subject token's scope — disabled. */
  run idTokenScopeEscalationRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 0, Set("openid", "admin"), false, false).fail())

  /** Expired subject token on the ID-token path: mints nothing. */
  run idTokenExpiredSubjectTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(tick).then(tick).then(tick).then(tick).then(tick)  // clock == expiresAt
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c1", 0, false, 0, Set(), false, false).fail())

  /** Client without the token_exchange capability: disabled. */
  run idTokenNoCapabilityRejectedTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .expect(idTokenMints.size() == 0)
      .then(exchangeForIDToken("c2", 0, false, 0, Set(), false, false).fail())

  /** Subject is preserved even when the exchanging client owns a token
   *  with a different subject: T1 across clients. */
  run subjectPreservationAcrossClientsTest =
    init
      .then(seedToken("owner", 11, Set("openid"), 0, Set(), List(), 5, Set()))
      .then(seedToken("c1", 12, Set("openid"), 0, Set(), List(), 5, Set()))  // c1's own subject
      .then(exchange("c1", 0, 0, Set(), -1, 0, Set(), "", false))    // exchange owner's token
      .expect(exchangeTokens.exists(et => et.subject == 11 and et.client == "c1"))

}
