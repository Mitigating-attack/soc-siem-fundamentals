# SAML, OAuth 2.0 and OpenID Connect

> Part of the SOC & SIEM Fundamentals series, in the Authentication section. How identity crosses organisational and application boundaries: SAML for enterprise single sign-on, OAuth 2.0 for delegated API access, and OpenID Connect for authentication on top of OAuth — their flows, their tokens, and where each one fits. Previous: [Kerberos and NTLM](03-kerberos-and-ntlm.md). Next: [FIDO2, Passkeys and Modern Authentication](05-fido2-passkeys-modern.md).
>
> **Last verified: 2026-12.** Standards cited inline — OASIS SAML 2.0, RFC 6749/6750 (OAuth 2.0), RFC 7636 (PKCE), RFC 9700 (OAuth Security BCP), OpenID Connect Core. OAuth 2.1 is an IETF Internet-Draft, not an RFC — flagged **(verify current)** where it matters.

**In one line:** SAML carries *who you are* between enterprises, OAuth grants *what an app may do* on your behalf, and OpenID Connect adds *proof of who signed in* to OAuth — confusing the three is the most common federation design error.

## What you'll learn

- Federation vs delegation vs authentication, and the roles each protocol defines (IdP/SP, authorization server/client/resource server, OP/RP).
- The SAML Web Browser SSO flow and what an assertion contains.
- OAuth 2.0 authorization-code flow with PKCE, client credentials, and why implicit and password grants are retired.
- ID tokens vs access tokens vs refresh tokens: audience, lifetime, and theft value.
- The federation attack surface: token theft, AiTM session capture, consent phishing, device-code phishing, and assertion attacks.

Running example: Meridian Pay (`meridianpay.example`) — Entra ID as IdP, the payments portal, a partner bank's SAML-federated support portal, and Priya's mobile app.

## 1. Three protocols, three jobs

**In one line:** SAML federates enterprise logins, OAuth delegates API access, OIDC authenticates users — pick by job, not by fashion.

| | SAML 2.0 | OAuth 2.0 | OpenID Connect |
|---|---|---|---|
| Job | Federated SSO (authentication + attributes) | Delegated authorization (API access) | Authentication (identity layer on OAuth) |
| Output artefact | Signed XML assertion | Access token (+ refresh token) | ID token (JWT) + OAuth tokens |
| Who consumes it | Service provider (SP) | Resource server (API) | Client / relying party (RP) |
| Typical home | Enterprise SaaS, B2B federation | APIs, mobile/web apps calling APIs | "Sign in with…" for apps and APIs |
| Standard | OASIS SAML 2.0 (2005) | IETF RFC 6749 (2012) + RFC 9700 BCP | OpenID Foundation, OIDC Core |

The sentence that prevents a thousand bugs: **OAuth alone does not authenticate the user to the client.** An access token proves the *client* may call an API; it does not prove to the client who the user is, when they authenticated, or how. OIDC's ID token exists precisely to carry that proof. Apps that "log in with OAuth" by calling a profile endpoint with an access token have built authentication on an authorization artefact — workable only with care, and a recurring source of account-takeover bugs (token substitution across apps).

## 2. SAML 2.0: enterprise federation

**In one line:** SAML lets an identity provider (IdP) vouch for a user to a service provider (SP) with a signed XML assertion, so the user signs in once at the IdP and arrives at every SP already authenticated.

### Roles and trust

- **IdP** — authenticates the user (password, MFA, passkey), holds attributes (name, email, groups).
- **SP** — the application; trusts assertions signed by the IdP's key.
- **Metadata** — exchanged XML documents carrying entity IDs, endpoints, and signing certificates. Trust is established out of band by exchanging metadata; a changed IdP signing certificate without metadata update breaks (or, worse, silently re-roots) federation.

### Web Browser SSO flow (SP-initiated)

```
1. Priya -> SP (partner support portal): GET /support (no session)
2. SP -> Priya's browser: redirect to IdP with AuthnRequest
   (SP entity ID, assertion consumer URL, request ID)
3. Priya -> IdP (Entra ID): authenticates (passkey + device check)
4. IdP -> browser: auto-submit form POST to SP assertion consumer URL
   carrying SAMLResponse: signed <Assertion>:
     Subject (NameID = priya@meridianpay.example)
     Conditions (NotBefore/NotOnOrAfter ~5 min, Audience = SP entity ID)
     AuthnStatement (when + how: MFA, passkey)
     AttributeStatement (groups: payments-ops, region=IN)
     Signature (IdP key) over assertion/response
5. SP validates: signature vs IdP metadata cert, audience, time window,
   recipient URL, InResponseTo = request ID, one-time use
6. SP creates local session from attributes -> Priya is in, no SP password
```

Validation is the security boundary. Historic SAML failures are validation failures: signature-wrapping (extra unsigned assertion smuggled beside a signed one), audience not checked (assertion for app A replayed at app B), expiry ignored, or IdP-initiated flows accepted where unsolicited assertions enable login CSRF. The SP must verify the signature over the exact element it consumes, enforce audience/recipient/time, and track assertion IDs against replay within their short validity.

**SAML strengths:** mature enterprise federation, rich attribute release, IdP-side MFA and conditional access apply everywhere at once. **Weaknesses:** XML complexity (signature wrapping class), browser-redirect UX, no native mobile/API story — which is why new consumer and API-facing work defaults to OIDC, while SAML remains the enterprise/B2B incumbent.

> **SOC angle:** log assertion issuance at the IdP (user, SP, auth methods, source IP) and assertion *consumption* at SPs. Detections: assertions consumed with no matching IdP issuance (forgery/replay shape), audience mismatches, IdP signing-certificate changes outside change control, and first-time SP access by privileged users. Golden-SAML attacks (forged assertions after IdP signing-key theft, e.g. AD FS token-signing key compromise) present exactly as valid assertions with no IdP-side record — issuance/consumption reconciliation is the detection.

## 3. OAuth 2.0: delegated access

**In one line:** OAuth 2.0 (RFC 6749) lets a user grant an application limited access to an API without giving the application their password — the application receives tokens, scoped and revocable.

### Roles

- **Resource owner** — the user (Priya).
- **Client** — the application (Meridian mobile app, portal backend).
- **Authorization server (AS)** — issues tokens after authenticating the user and collecting consent (often the same product as the IdP).
- **Resource server** — the API that accepts access tokens (payments API).

### Authorization-code flow with PKCE (the default for user-facing apps)

```
1. Client -> AS /authorize (browser redirect):
     response_type=code, client_id, redirect_uri (exact match),
     scope=payments.read, state=<random>, 
     code_challenge=BASE64URL(SHA256(code_verifier)), code_challenge_method=S256
2. AS authenticates Priya (MFA/passkey), shows consent for scope
3. AS -> Client redirect_uri?code=<one-time code>&state=<same>
4. Client -> AS /token (direct, TLS): grant_type=authorization_code,
     code, redirect_uri, code_verifier (+ client authentication if confidential)
5. AS verifies: code unused + unexpired, verifier hashes to challenge,
     redirect_uri matches -> issues:
     access_token (short-lived, e.g. 45 min), refresh_token (rotating),
     id_token (if OIDC, §4)
6. Client -> API: Authorization: Bearer <access_token>
   API validates signature (JWT) or introspects, checks scope/audience/expiry
```

**PKCE** (RFC 7636, "pixy") binds the code to the client instance that requested it: an intercepted code is useless without the `code_verifier`. Originally for mobile/public clients, PKCE is now required for all authorization-code clients in the OAuth Security BCP (RFC 9700) and the OAuth 2.1 draft **(verify current draft status)**. The `state` parameter binds the response to the browser session (CSRF defence); exact `redirect_uri` matching prevents code leakage to attacker endpoints.

### The other grants (and the retired ones)

| Grant | Use | Status |
|---|---|---|
| Authorization code + PKCE | Web, mobile, SPA with a backend/BFF pattern | **Default** |
| Client credentials | Machine-to-machine, no user (service → API) | Current; authenticate the client strongly (mTLS/private_key_jwt preferred over shared secrets) |
| Refresh token | Renew access without re-login | Current; rotate on use, detect reuse |
| Device authorization (RFC 8628) | TVs, CLIs: user approves on a second device | Current; phishing-prone — see §5 |
| Implicit (`response_type=token`) | Legacy SPA token-in-URL | **Retired** (RFC 9700; removed in OAuth 2.1 draft) — tokens leak via URL/history/referrer |
| Resource-owner password (ROPC) | Client collects raw password | **Retired** — trains password sharing, breaks MFA/federation |

### Tokens: shape and custody

- **Access token** — presented to the API (`Authorization: Bearer …`, RFC 6750). Often a JWT: header, claims (`iss`, `sub`, `aud`, `exp`, `scope`), signature. Bearer means *possession is proof* — anyone holding it can use it until expiry. Short lifetimes (minutes to an hour) bound theft value; sender-constrained tokens (mTLS-bound, DPoP) bind use to a key.
- **Refresh token** — presented only to the AS to mint new access tokens. Long-lived, therefore high-value: rotate on every use, revoke the whole family on reuse detection (reuse means theft), store in secure storage (HttpOnly cookie for web backends, platform keystore for mobile), never in browser local storage for high-value apps.
- **Scopes** — the permission slice (`payments.read` vs `payments.write`). Consent screens must show meaningful scopes; over-broad scopes turn any client compromise into full API access.

> **SOC angle:** token issuance and token *use* are separate logs. Alert on: access-token use from a new ASN/device mid-lifetime, refresh-token reuse (family revocation event), consent grants to newly registered apps with broad scopes, and client-credentials tokens used from outside their expected network. The repo's [Entra ID rules 7–8](../../rules/entra-id.md) cover token replay and malicious consent grants.

Token-hardening standards worth naming in designs: revocation (RFC 7009), introspection (RFC 7662), authorization-server metadata (RFC 8414), pushed authorization requests (RFC 9126), and sender-constrained tokens via DPoP (RFC 9449) or mTLS-bound tokens (RFC 8705).

## 4. OpenID Connect: authentication on OAuth

**In one line:** OIDC adds an ID token — a signed JWT naming who authenticated, when, and how — to the OAuth flow, turning delegated access into verifiable sign-in.

OIDC Core runs the authorization-code flow with `scope=openid` and returns an **ID token** alongside OAuth tokens:

```
ID token (JWT, signed by OP):
  iss: https://login.meridianpay.example   (who issued it)
  sub: 88421193                              (stable user ID at this OP)
  aud: meridian-portal-client-id             (this client, and only this)
  exp / iat: expiry / issued-at              (short: minutes)
  auth_time: when Priya actually authenticated
  amr/acr: methods/assurance (e.g. ["pwd","mfa"], AAL2-equivalent)
  nonce: echoes client's random value (replay binding)
```

Client duties: fetch OP keys from the discovery document (`/.well-known/openid-configuration` → `jwks_uri`), verify signature, `iss`, `aud` (must equal its own client ID), `exp`, and `nonce`. The `sub` is the account key — never key accounts on email claims, which change and can be reassigned.

| | ID token | Access token |
|---|---|---|
| Audience | The client (RP) | The API (resource server) |
| Proves | "Priya authenticated at 09:02 with MFA" | "Bearer may call payments.read" |
| Sent to | Client only; never to APIs | APIs only; never parsed by clients for identity |
| Lifetime | Minutes | Minutes–hour |
| Misuse if confused | API accepting ID token as access proof | Client trusting access token as identity proof |

**Choosing:** SAML for enterprise/B2B federation where partners demand it and attributes are rich; OIDC for new web/mobile/API authentication; OAuth alone only where no user identity is needed by the client (pure API delegation). Many estates run all three from one IdP — the SOC normalizes sign-in, token, and assertion logs into one identity timeline.

## 5. Federation attacks the SOC must know

**In one line:** federation concentrates trust in tokens and assertions — steal the artefact or trick the consent, and MFA is behind you.

| Attack | Mechanism | Log signature | Defence / detection |
|---|---|---|---|
| AiTM session theft | Proxy phish relays real login + MFA, harvests session cookie/token | Successful MFA sign-in from proxy ASN; session used from second IP | Phishing-resistant auth (passkeys), token binding, session IP/device anomaly |
| Token replay | Stolen access/refresh token reused elsewhere | Token use from new ASN/device; refresh reuse | Short lifetimes, rotation + reuse detection, sender-constrained tokens |
| Consent phishing (illicit consent grant) | User grants a malicious app broad OAuth scopes | New app consent with high-privilege scopes (Mail.Read, offline_access) | Admin-consent workflows, app governance; Entra rule 8 |
| Device-code phishing | Attacker starts device flow, victim enters code on real IdP page | Device-code grant from unusual client/IP pairing | Restrict device-code flow, user warnings; Entra rule 14 |
| Golden SAML / assertion forgery | Stolen IdP signing key forges assertions | SP consumption with no IdP issuance record | Signing-key custody (HSM), issuance↔consumption reconciliation |
| Redirect/token leakage | Loose redirect_uri, implicit flow, tokens in URLs | Codes/tokens to unexpected hosts | Exact redirect matching, code+PKCE only, no tokens in URLs |

**Worked example — consent phishing at Meridian Pay.** Priya receives "shared document" mail; the link opens a genuine Entra ID consent page for app "DocuShare Viewer" requesting `Mail.Read`, `Files.Read.All`, `offline_access`. She consents — no password typed, no MFA fatigue, every prompt legitimate. The app now reads her mailbox via refresh token indefinitely. Detection: Entra ID rule 8 (consent grant to a new application with sensitive scopes) fires on the audit log within minutes. Response: revoke the grant and refresh tokens, disable the service principal, hunt mailbox access by that app ID, and ship admin-consent-required policy for high-privilege scopes. The lesson: in federation, *consent is an authentication-adjacent event* and must be monitored like one.

## Weakness → Attack → Successor (this guide's chain links)

| Mechanism | Weakness | Attack (verified example) | Successor fix | Residual weakness |
|---|---|---|---|---|
| SAML (IdP signing key) | One key vouches for every user to every SP | Golden SAML: SolarWinds campaign 2020 — SVR stole the AD FS token-signing certificate and forged assertions bypassing MFA (CISA AA20-352A) | HSM key custody, issuance↔consumption reconciliation, shorter assertion lifetimes | OAuth token/consent abuse |
| OAuth bearer tokens | Possession = proof, from any host | Token replay + AiTM session theft (Evilginx2 campaign, >10k orgs, 2021–22) | Short lifetimes, rotation + reuse detection, sender-constrained tokens (DPoP/mTLS), CAE | Endpoint malware rides live sessions |
| OAuth consent | Users can grant durable, broad API access | Consent phishing (illicit consent grants with `Mail.Read`/`offline_access`) | Admin-consent workflows, app governance, scope minimisation | Device-code and recovery social engineering |

## Key takeaways

- SAML = enterprise SSO assertions; OAuth = delegated API access; OIDC = OAuth + ID token proving who signed in. Never authenticate users with access tokens.
- Authorization code + PKCE is the default flow; implicit and password grants are retired (RFC 9700; OAuth 2.1 draft). Exact redirect matching and `state` are mandatory hygiene.
- ID tokens are for clients, access tokens for APIs, refresh tokens for renewal — rotate refresh tokens and treat reuse as theft.
- Validation is the security boundary in SAML (signature, audience, time, replay) and OIDC (signature, iss/aud/exp/nonce).
- Consent grants, device-code grants, and token use from new contexts are SOC events of the first rank.

## Things that change

- **OAuth 2.1.** Internet-Draft draft-ietf-oauth-v2-1-16 (September 2026), not yet an RFC; it consolidates RFC 6749/6750/7636/8252/9700, mandates PKCE (S256), and removes implicit/password grants. Major IdPs already implement its requirements **(verify current)**.
- **Sender-constrained tokens.** DPoP (RFC 9449) and mTLS-bound tokens (RFC 8705) adoption is growing; bearer-only assumptions age quickly **(verify current)**.
- **SAML vs OIDC balance.** Enterprise federation keeps migrating toward OIDC; SAML persists in B2B. IdP feature sets (claim rules, consent UX) change per release **(verify current)**.
- **Token lifetimes and CAE.** Continuous Access Evaluation and risk-based revocation shorten effective token life in major IdPs; static lifetime assumptions understate revocation speed **(verify current)**.

## Interview angles

**Q1. "OAuth vs OIDC — what's the difference?"** OAuth 2.0 is authorization: it issues access tokens so a client can call an API on the user's behalf; the token's audience is the API and it proves nothing to the client about who the user is. OIDC adds an identity layer: an ID token (signed JWT) whose audience is the client, carrying `sub`, `auth_time`, and authentication methods. "Login with OAuth" without OIDC is a category error that causes real account-takeover bugs.

**Q2. "Why PKCE, if the client has a secret?"** PKCE binds the authorization code to the specific client instance that started the flow, defeating code interception/injection even if a code leaks via redirect handling or logs. RFC 9700 and the OAuth 2.1 draft require it for all authorization-code clients, confidential ones included — the secret authenticates the client, PKCE authenticates the *flow instance*.

**Q3. "An access token and an ID token walk into an API…"** The API must accept only the access token (audience = API, scope-checked) and reject the ID token (audience = client). Accepting ID tokens at APIs lets any client that can obtain an ID token for a user call APIs as that user; parsing access tokens for identity in clients lets tokens minted for other apps impersonate users. Audience validation is the whole game.

**Q4. "How do you detect consent phishing?"** Audit-log detection on consent grants: new service principal/app, sensitive scopes (mail/files read, offline_access), grant by a non-admin user, followed by token use from app infrastructure. Response: revoke grant + tokens, disable the app, hunt data access by app ID. Prevention: admin-consent workflows for high-privilege scopes and app-governance policies — Entra ID rule 8 in this repo.

## Further reading

Official sources only:

- OASIS, *SAML 2.0 Core* — https://docs.oasis-open.org/security/saml/v2.0/saml-core-2.0-os.pdf
- IETF RFC 6749, *OAuth 2.0 Authorization Framework* — https://www.rfc-editor.org/rfc/rfc6749
- IETF RFC 6750, *OAuth 2.0 Bearer Token Usage* — https://www.rfc-editor.org/rfc/rfc6750
- IETF RFC 7636, *PKCE* — https://www.rfc-editor.org/rfc/rfc7636
- IETF RFC 8628, *OAuth 2.0 Device Authorization Grant* — https://www.rfc-editor.org/rfc/rfc8628
- IETF RFC 9700, *OAuth 2.0 Security Best Current Practice* — https://www.rfc-editor.org/rfc/rfc9700
- OpenID Foundation, *OpenID Connect Core 1.0* — https://openid.net/specs/openid-connect-core-1_0.html
- IETF, *OAuth 2.1 draft* — https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/
