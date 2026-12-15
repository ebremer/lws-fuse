package com.ebremer.lws.fuse.auth;

import static com.ebremer.lws.fuse.auth.MockOpenIdServer.tokens;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.ebremer.lws.fuse.LWSClient;
import com.ebremer.lws.fuse.LWSException;
import com.ebremer.lws.fuse.MockLwsServer;
import com.ebremer.lws.fuse.auth.MockOpenIdServer.Reply;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.PlainJWT;
import com.nimbusds.jwt.SignedJWT;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/**
 * LWS authorization (LWS OAuth Profile, Authorization): 401 challenge → protected resource
 * metadata, checked → authorization server metadata → token exchange → the token's audience,
 * checked against the realm. Servers of earlier drafts name a storage (with its description,
 * checked) or an {@code as_uri} instead.
 */
class LwsAuthProviderTest {

    private static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";

    private MockLwsServer storage;
    private MockOpenIdServer as;
    private final AtomicInteger issued = new AtomicInteger();
    /** A fixed credential, so the tests can see what was exchanged. */
    private final CredentialSource credential =
            server -> new CredentialSource.Credential("the-credential", CredentialSource.JWT, "https://id.example/agent");

    @BeforeEach
    void start() throws IOException {
        storage = new MockLwsServer();
        as = new MockOpenIdServer();
        storage.authorizationServer = as.issuer();
        storage.requiredToken = "AT-1";
        storage.putFile("/alice/a.txt", "secret");
        as.tokenHandler = req -> TOKEN_EXCHANGE.equals(req.form().get("grant_type"))
                ? Reply.ok(tokens(accessToken("AT-" + issued.incrementAndGet(), audienceOf(req.form().get("resource"))), null, 3600))
                : Reply.error(400, "unsupported_grant_type");
    }

    @AfterEach
    void stop() {
        storage.close();
        as.close();
    }

    @Test
    void theCredentialIsExchangedForATokenForTheRequestedUri() {
        storage.realm = storage.base().resolve("/");   // the protection space: here the whole origin
        LWSClient client = client(provider(null, null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(1, as.tokenRequests.size());
        Map<String, String> form = as.tokenRequests.get(0).form();
        assertEquals(TOKEN_EXCHANGE, form.get("grant_type"));
        assertEquals(storage.base().toString(), form.get("resource"), "resource is the URI whose request drew the 401, not the realm");
        assertEquals("the-credential", form.get("subject_token"));
        assertEquals(CredentialSource.JWT, form.get("subject_token_type"));
        assertEquals(0, storage.count("GET", "/storage"), "the storage plays no part");

        storage.putFile("/alice/sub/b.txt", "b");
        client.readAll("/a.txt");
        client.stat("/a.txt");
        client.readAll("/sub/b.txt");
        assertEquals(1, as.tokenRequests.size(), "the access token is reused within the realm");
        assertEquals(1, metadataReads(), "and sent ahead: no other request was refused");
    }

    // ------------------------------------------------------------------ the realm (LWS OAuth Profile, 2026-12-15)

    @Test
    void aTokenWhoseAudienceLeavesOutTheRealmIsNotPresented() {
        as.tokenHandler = req -> Reply.ok(tokens(accessToken("AT-1", "https://other.example/realm"), null, 3600));
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertFalse(as.tokenRequests.isEmpty());
        assertTrue(storage.presentedTokens.isEmpty(), "the token never reached the server");
    }

    @Test
    void anAccessTokenThatIsNotAJwtIsNotPresented() {
        as.tokenHandler = req -> Reply.ok(tokens("AT-1", null, 3600));   // its audience cannot be checked
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(storage.presentedTokens.isEmpty());
    }

    @Test
    void aRealmThatIsNotAnAbsoluteUriIsNotUsed() {
        storage.realm = URI.create("alice");
        assertRefused();
    }

    @Test
    void aRealmNeedsNoStorageLink() {
        storage.storageLinkOn401 = "";
        assertEquals("secret", new String(client(provider(null, null)).readAll("/a.txt"), UTF_8));
    }

    /** A realm URI need not locate anything: a URN scopes no URIs, so each URI first used costs one 401. */
    @Test
    void aRealmOnNoOriginStillLeadsToItsToken() {
        storage.realm = URI.create("urn:example:realm-1");
        storage.putFile("/alice/b.txt", "b");
        LWSClient client = client(provider(null, null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals("b", new String(client.readAll("/b.txt"), UTF_8));
        client.readAll("/a.txt");
        assertEquals(1, as.tokenRequests.size(), "one token for the realm");
        assertTrue(storage.presentedTokens.stream().distinct().count() == 1);
    }

    /**
     * A server of the drafts up to 2026-12-14 that already sends a realm, as {@code ../lws-server}
     * does: its authorization server takes only the storage as the resource.
     */
    @Test
    void aServerThatTakesOnlyTheStorageAsTheResourceIsAskedForIt() {
        String storageUri = storage.storageDescription().toString();
        as.tokenHandler = req -> storageUri.equals(req.form().get("resource"))
                ? Reply.ok(tokens(accessToken("AT-" + issued.incrementAndGet(), storageUri), null, 3600))
                : Reply.error(400, "invalid_target");
        LwsAuthProvider provider = provider(null, null);
        provider.minTokenAgeForRenewal = Duration.ZERO;
        LWSClient client = client(provider);

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(List.of(storage.base().toString(), storageUri),
                as.tokenRequests.stream().map(r -> r.form().get("resource")).toList());

        storage.requiredToken = "AT-2";   // AT-1 revoked: this origin now goes straight to the storage
        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(3, as.tokenRequests.size());
        assertEquals(storageUri, as.tokenRequests.get(2).form().get("resource"));
    }

    @Test
    void aRefusedResourceIsNotRetriedWithoutAStorage() {
        storage.storageLinkOn401 = "";
        as.tokenHandler = req -> Reply.error(400, "invalid_target");
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        as.tokenRequests.forEach(r -> assertTrue(r.form().get("resource").startsWith(storage.base().toString()),
                "only requested URIs were named: " + r.form().get("resource")));
    }

    @Test
    void anotherRefusalDoesNotLeadToTheStorage() {
        as.tokenHandler = req -> Reply.error(400, "invalid_request");
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertFalse(as.tokenRequests.isEmpty());
        as.tokenRequests.forEach(r -> assertFalse(storage.storageDescription().toString().equals(r.form().get("resource")),
                "only invalid_target says the server wants the storage"));
    }

    // ------------------------------------------------------------------ servers of earlier drafts

    /** The drafts from 2026-10-23 to 2026-12-14: no realm, and a token for the storage the 401 links to. */
    @Test
    void aServerOfTheDraftsUpTo20261214GetsTheStorageAsTheResource() {
        storage.storageChallenge = true;
        LwsAuthProvider provider = provider(null, null);
        provider.minTokenAgeForRenewal = Duration.ZERO;
        LWSClient client = client(provider);

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(storage.storageDescription().toString(), as.tokenRequests.get(0).form().get("resource"));

        storage.requiredToken = "AT-2";   // AT-1 revoked
        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(2, as.tokenRequests.size());
        assertEquals(1, storage.count("GET", "/storage"), "the storage description is read once");
    }

    @Test
    void theChallengeOfTheDraftsUpTo20261005IsStillFollowed() {
        storage.asUriChallenge = true;
        LWSClient client = client(provider(null, null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(storage.base().toString(), as.tokenRequests.get(0).form().get("resource"), "resource is the realm");
        assertEquals(0, metadataReads());
    }

    // ------------------------------------------------------------------ discovery validation (RFC 9728)

    @Test
    void resourceMetadataOnAnotherOriginIsNotUsed() {
        // The same server under another host name: it would serve metadata naming the requested
        // URI, so only the origin check stands in the way.
        storage.resourceMetadataUrl = storage.base().resolve("/.well-known/oauth-protected-resource/alice/").toString()
                .replace("127.0.0.1", "localhost");
        assertRefused();
        assertEquals(0, metadataReads(), "not even fetched");
    }

    @Test
    void metadataDescribingAnotherResourceIsNotUsed() {
        storage.metadataResource = storage.base() + "other.txt";
        assertRefused();
    }

    @Test
    void aStorageWhoseRootIsOnAnotherOriginIsNotUsed() {
        storage.storageChallenge = true;
        storage.descriptionRoot = storage.base().toString().replace("127.0.0.1", "localhost");
        assertRefused();
    }

    @Test
    void a401WithNeitherRealmNorStorageIsNotActedOn() {
        storage.storageChallenge = true;
        storage.storageLinkOn401 = "";
        assertRefused();
    }

    @Test
    void metadataNamingNoAuthorizationServerIsNotUsed() {
        storage.metadataAuthorizationServers = "[]";
        assertRefused();
    }

    @Test
    void theFirstAcceptableAuthorizationServerOfTheMetadataIsUsed() {
        storage.metadataAuthorizationServers = "[\"http://as.elsewhere.example\",\"" + as.issuer() + "\"]";   // plain http: refused
        assertEquals("secret", new String(client(provider(null, null)).readAll("/a.txt"), UTF_8));
        assertEquals(1, as.tokenRequests.size());
    }

    @Test
    void aUriOutsideTheStorageGetsTheTokenItsChallengeLedTo() {
        // URIs are opaque: the root (and the storage) need not contain every resource's URI.
        storage.storageChallenge = true;
        storage.descriptionRoot = storage.base().resolve("/elsewhere/").toString();
        LWSClient client = client(provider(null, null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8), "the retry carried the token");
        client.readAll("/a.txt");
        assertEquals(1, as.tokenRequests.size());
    }

    @Test
    void anOriginThatSentResourceMetadataCannotFallBackToTheEarlierChallenge() {
        LwsAuthProvider provider = provider(null, null);
        provider.minTokenAgeForRenewal = Duration.ZERO;
        LWSClient client = client(provider);
        client.readAll("/a.txt");

        storage.asUriChallenge = true;   // as if to downgrade the client
        storage.requiredToken = "AT-2";
        LWSException e = assertThrows(LWSException.class, () -> client.readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertEquals(1, as.tokenRequests.size());
    }

    @Test
    void resourceIdentity() {
        URI requested = URI.create("https://storage.example/s1/a.txt");
        assertTrue(LwsAuthProvider.sameResource("HTTPS://Storage.Example:443/s1/a.txt", requested));
        assertFalse(LwsAuthProvider.sameResource("https://storage.example/s1/a.txt/", requested));
        assertFalse(LwsAuthProvider.sameResource("https://storage.example/s1/A.txt", requested));
        assertFalse(LwsAuthProvider.sameResource("https://storage.example/s1/a.txt?x", requested));
        assertFalse(LwsAuthProvider.sameResource("https://storage.example:8443/s1/a.txt", requested));
        assertFalse(LwsAuthProvider.sameResource("/s1/a.txt", requested));
    }

    @Test
    void anExpiringTokenIsExchangedAgainBeforeUse() {
        as.tokenHandler = req -> Reply.ok(tokens(accessToken("AT-1", storage.realm().toString()), null, 1));   // inside the 30 s renewal margin
        LWSClient client = client(provider(null, null));

        client.readAll("/a.txt");
        client.readAll("/a.txt");
        assertTrue(as.tokenRequests.size() >= 2, "renewed: " + as.tokenRequests.size());
    }

    @Test
    void aTokenTheStorageRejectsIsReplaced() {
        LwsAuthProvider provider = provider(null, null);
        provider.minTokenAgeForRenewal = Duration.ZERO;
        LWSClient client = client(provider);
        client.readAll("/a.txt");

        storage.requiredToken = "AT-2";   // AT-1 revoked
        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(2, as.tokenRequests.size());
        assertEquals(2, metadataReads(), "each 401 is checked again");
    }

    @Test
    void aBrandNewTokenThatIsRefusedMeansNotPermitted() {
        LWSClient client = client(provider(null, null));
        client.readAll("/a.txt");

        storage.requiredToken = "AT-2";
        LWSException e = assertThrows(LWSException.class, () -> client.readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertEquals(1, as.tokenRequests.size(), "no second exchange for a token issued seconds ago");
    }

    @Test
    void anEarlierDraftRealmThatDoesNotContainTheRequestIsRefused() {
        storage.asUriChallenge = true;
        storage.realm = URI.create(storage.base().resolve("/bob/").toString());
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(as.tokenRequests.isEmpty());
    }

    @Test
    void metadataNamingAnotherIssuerIsRejected() {
        as.lwsIssuer = "https://impostor.example";
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(as.tokenRequests.isEmpty(), "no credential is sent to it");
    }

    @Test
    void onlyThePinnedAuthorizationServerIsUsed() {
        LwsAuthProvider pinned = new LwsAuthProvider(HttpClient.newHttpClient(), credential, null,
                Duration.ofSeconds(5), URI.create("https://as.example"));
        LWSException e = assertThrows(LWSException.class, () -> client(pinned).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(as.tokenRequests.isEmpty());
    }

    @Test
    void serversWithoutAnLwsChallengeGetTheCredentialDirectly() {
        storage.authorizationServer = null;   // a bare "WWW-Authenticate: Bearer" (earlier drafts)
        storage.requiredToken = "direct";
        LWSClient client = client(provider(AuthProvider.bearer("direct"), null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertTrue(as.tokenRequests.isEmpty());
    }

    @Test
    void anOriginThatUsesLwsAuthorizationIsNeverGivenTheCredentialDirectly() {
        LwsAuthProvider provider = provider(AuthProvider.bearer("direct"), null);
        assertEquals("secret", new String(client(provider).readAll("/a.txt"), UTF_8));   // through the LWS challenge

        storage.authorizationServer = null;   // now a bare challenge, as if to downgrade the client
        storage.requiredToken = "direct";
        LWSException e = assertThrows(LWSException.class, () -> client(provider).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind(), "the credential is still not presented directly on this origin");
    }

    @Test
    void anOriginThatUsedAnEarlierDraftChallengeIsNeverGivenTheCredentialDirectly() {
        storage.asUriChallenge = true;
        storage.putFile("/alice/sub/b.txt", "b");
        storage.realm = storage.base().resolve("sub/");
        LwsAuthProvider provider = provider(AuthProvider.bearer("direct"), null);
        LWSClient inRealm = new LWSClient(storage.base().resolve("sub/"), provider);
        assertEquals("b", new String(inRealm.readAll("/b.txt"), UTF_8));   // through the LWS challenge

        storage.authorizationServer = null;
        storage.requiredToken = "direct";
        LWSException e = assertThrows(LWSException.class, () -> client(provider).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind(),
                "outside the realm, the credential is still not presented directly on this origin");
    }

    @Test
    void aLaterChallengeIsUsedWhenAnEarlierOneIsNotAcceptable() {
        storage.extraChallenge = "Bearer resource_metadata=\"https://elsewhere.example/.well-known/oauth-protected-resource\"";
        assertEquals("secret", new String(client(provider(null, null)).readAll("/a.txt"), UTF_8));
        assertEquals(1, as.tokenRequests.size());
    }

    @Test
    void aLaterEarlierDraftChallengeIsUsedWhenAnEarlierOneIsNotAcceptable() {
        storage.asUriChallenge = true;
        storage.extraChallenge = "Bearer as_uri=\"https://elsewhere.example\", realm=\"" + storage.base() + "\"";
        LwsAuthProvider pinned = new LwsAuthProvider(HttpClient.newHttpClient(), credential, null,
                Duration.ofSeconds(5), as.issuer());

        assertEquals("secret", new String(client(pinned).readAll("/a.txt"), UTF_8));
        assertEquals(1, as.tokenRequests.size());
    }

    @Test
    void theCredentialIsAddressedToTheAuthorizationServersIssuerIdentifier() {
        storage.authorizationServer = URI.create(as.issuer() + "/");   // the challenge spells it with a '/'
        AtomicReference<URI> addressedTo = new AtomicReference<>();
        CredentialSource recording = server -> {
            addressedTo.set(server);
            return new CredentialSource.Credential("the-credential", CredentialSource.JWT, "https://id.example/agent");
        };
        client(new LwsAuthProvider(HttpClient.newHttpClient(), recording, null, Duration.ofSeconds(5), null))
                .readAll("/a.txt");

        assertEquals(as.issuer(), addressedTo.get(), "the metadata's issuer, which a self-issued JWT puts in aud");
    }

    @Test
    void aCredentialTypeTheServerDoesNotTakeIsNotSent() {
        as.subjectTokenTypes = "[\"urn:ietf:params:oauth:token-type:saml2\"]";
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(as.tokenRequests.isEmpty(), "the credential was not sent");
    }

    @Test
    void theHyphenatedIdTokenTypeIsUnderstood() {
        as.subjectTokenTypes = "[\"urn:ietf:params:oauth:token-type:id-token\"]";   // as in the LWS example
        CredentialSource idToken = server -> new CredentialSource.Credential(
                "an-id-token", CredentialSource.ID_TOKEN, "https://id.example/alice");
        LWSClient client = client(new LwsAuthProvider(HttpClient.newHttpClient(), idToken, null, Duration.ofSeconds(5), null));

        assertEquals("secret", new String(client.readAll("/a.txt"), UTF_8));
        assertEquals(CredentialSource.ID_TOKEN, as.tokenRequests.get(0).form().get("subject_token_type"));
    }

    @Test
    void anAccessTokenOfAnotherTypeIsNotUsed() {
        as.tokenHandler = req -> Reply.ok(tokens("AT-1", null, 3600, "N_A"));
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
    }

    // ------------------------------------------------------------------ credentials per suite

    @Test
    void aSelfIssuedCredentialNamesTheAuthorizationServerAsItsAudience() throws Exception {
        ECKey key = Keys.loadOrGenerateP256(null);
        SelfIssuedJwtAuthProvider cid = SelfIssuedJwtAuthProvider.controlledIdentifier(
                "https://id.example/agent", key, "https://id.example/agent#key-0", "https://storage.example/", Duration.ofMinutes(5));

        CredentialSource.Credential c = cid.credential(URI.create("https://as.example"));
        assertEquals(CredentialSource.JWT, c.tokenType());
        SignedJWT jwt = SignedJWT.parse(c.token());
        JWTClaimsSet claims = jwt.getJWTClaimsSet();
        assertEquals(List.of("https://as.example"), claims.getAudience());
        assertEquals("https://id.example/agent", claims.getSubject());
        assertEquals(claims.getSubject(), claims.getIssuer());
        assertEquals(claims.getSubject(), claims.getStringClaim("client_id"));
        assertTrue(claims.getExpirationTime() != null && claims.getIssueTime() != null);
        assertEquals("https://id.example/agent#key-0", jwt.getHeader().getKeyID());
    }

    @Test
    void eachExchangeGetsAFreshSelfIssuedJwt() throws Exception {
        SelfIssuedJwtAuthProvider cid = SelfIssuedJwtAuthProvider.controlledIdentifier("https://id.example/agent",
                Keys.loadOrGenerateP256(null), "https://id.example/agent#key-0", null, Duration.ofMinutes(5));
        URI server = URI.create("https://as.example");

        String first = cid.credential(server).token();
        String second = cid.credential(server).token();
        assertFalse(SignedJWT.parse(first).getJWTClaimsSet().getJWTID()
                .equals(SignedJWT.parse(second).getJWTClaimsSet().getJWTID()), "no jti is replayed");
    }

    @Test
    void anUnsignedIdTokenIsRefused() {
        String unsigned = new PlainJWT(new JWTClaimsSet.Builder().subject("https://id.example/alice")
                .issuer("https://op.example").claim("azp", "https://app.example/id")
                .expirationTime(Date.from(Instant.now().plusSeconds(600))).build()).serialize();
        as.tokenHandler = req -> Reply.ok("{\"access_token\":\"op-at\",\"token_type\":\"Bearer\",\"expires_in\":600,"
                + "\"id_token\":\"" + unsigned + "\"}");
        OpenIdAuthProvider.Config cfg = new OpenIdAuthProvider.Config();
        cfg.issuer = as.issuer();
        cfg.clientId = "https://app.example/id";
        cfg.grant = OpenIdAuthProvider.Grant.REFRESH_TOKEN;
        cfg.refreshToken = "rt";
        OpenIdAuthProvider openId = new OpenIdAuthProvider(HttpClient.newHttpClient(), cfg, Duration.ofSeconds(5));

        AuthException e = assertThrows(AuthException.class, () -> openId.credential(URI.create("https://as.example")));
        assertTrue(e.getMessage().contains("unsigned"), e.getMessage());
    }

    @Test
    void theOpenIdCredentialIsTheIdToken() throws Exception {
        String idToken = idToken("https://id.example/alice", Instant.now().plusSeconds(600));
        as.tokenHandler = req -> Reply.ok("{\"access_token\":\"op-at\",\"token_type\":\"Bearer\",\"expires_in\":600,"
                + "\"refresh_token\":\"rt\",\"id_token\":\"" + idToken + "\"}");
        OpenIdAuthProvider.Config cfg = new OpenIdAuthProvider.Config();
        cfg.issuer = as.issuer();
        cfg.clientId = "https://app.example/id";
        cfg.grant = OpenIdAuthProvider.Grant.REFRESH_TOKEN;
        cfg.refreshToken = "rt";
        OpenIdAuthProvider openId = new OpenIdAuthProvider(HttpClient.newHttpClient(), cfg, Duration.ofSeconds(5));

        CredentialSource.Credential c = openId.credential(URI.create("https://as.example"));
        assertEquals(idToken, c.token());
        assertEquals(CredentialSource.ID_TOKEN, c.tokenType());
        assertEquals("https://id.example/alice", c.subject());
    }

    @Test
    void clientCredentialsYieldNoLwsCredential() {
        OpenIdAuthProvider.Config cfg = new OpenIdAuthProvider.Config();
        cfg.issuer = as.issuer();
        cfg.clientId = "app";
        OpenIdAuthProvider openId = new OpenIdAuthProvider(HttpClient.newHttpClient(), cfg, Duration.ofSeconds(5));

        AuthException e = assertThrows(AuthException.class, () -> openId.credential(URI.create("https://as.example")));
        assertTrue(e.getMessage().contains("client-credentials"), e.getMessage());
    }

    @Test
    void theSamlCredentialIsTheBase64UrlAssertion() {
        byte[] xml = "<saml:Assertion/>".getBytes(UTF_8);
        CredentialSource.Credential c = new SamlAuthProvider(xml).credential(URI.create("https://as.example"));
        assertEquals(CredentialSource.SAML2, c.tokenType());
        assertEquals(Base64.getUrlEncoder().withoutPadding().encodeToString(xml), c.token());
    }

    // ------------------------------------------------------------------ helpers under test

    @Test
    void realmContainment() {
        URI realm = URI.create("https://storage.example/storage_1");
        assertTrue(LwsAuthProvider.contains(realm, URI.create("https://storage.example/storage_1/a/b")));
        assertTrue(LwsAuthProvider.contains(realm, URI.create("https://storage.example/storage_1")));
        assertFalse(LwsAuthProvider.contains(realm, URI.create("https://storage.example/storage_10/a")));
        assertFalse(LwsAuthProvider.contains(realm, URI.create("http://storage.example/storage_1/a")));
        assertFalse(LwsAuthProvider.contains(realm, URI.create("https://other.example/storage_1/a")));
        assertTrue(LwsAuthProvider.contains(URI.create("https://storage.example"), URI.create("https://storage.example/x")));
    }

    @Test
    void metadataLivesUnderWellKnown() {
        assertEquals(List.of(URI.create("https://as.example/.well-known/lws-configuration")),
                LwsAuthProvider.metadataUrls(URI.create("https://as.example")));
        assertEquals(List.of(URI.create("https://as.example/.well-known/lws-configuration/tenant1"),
                        URI.create("https://as.example/tenant1/.well-known/lws-configuration"),
                        URI.create("https://as.example/.well-known/lws-configuration")),
                LwsAuthProvider.metadataUrls(URI.create("https://as.example/tenant1/")));
    }

    @Test
    void subjectIdentifierTypes() {
        assertEquals("https", LwsAuthProvider.identifierType("https://id.example/agent"));
        assertEquals("did:key", LwsAuthProvider.identifierType("did:key:zDnaerDaTF5BXEavCrfRZEk316dpbLsfPDZ3WJ5hRTPFU2169"));
        assertEquals("did:web", LwsAuthProvider.identifierType("did:web:example.com"));
    }

    @Test
    void challengesAreParsed() {
        List<Challenges.Challenge> cs = Challenges.parse(List.of(
                "Bearer as_uri=\"https://as.example\", realm=\"https://storage.example/s1\", error=\"invalid_token\", "
                        + "DPoP algs=\"ES256 PS256\"",
                "Basic dXNlcjpwYXNz=="));
        assertEquals(3, cs.size());
        assertEquals("https://as.example", cs.get(0).param("as_uri"));
        assertEquals("https://storage.example/s1", cs.get(0).param("realm"));
        assertEquals("invalid_token", cs.get(0).param("error"));
        assertEquals("DPoP", cs.get(1).scheme());
        assertEquals("ES256 PS256", cs.get(1).param("algs"));
        assertEquals("Basic", cs.get(2).scheme());
        assertNull(cs.get(2).param("realm"));
    }

    /** The request is refused, and no credential went to any authorization server. */
    private void assertRefused() {
        LWSException e = assertThrows(LWSException.class, () -> client(provider(null, null)).readAll("/a.txt"));
        assertEquals(LWSException.Kind.FORBIDDEN, e.kind());
        assertTrue(as.tokenRequests.isEmpty(), "no credential was sent");
    }

    /** How many times protected resource metadata was read. */
    private long metadataReads() {
        return storage.requests.stream().filter(r -> r.startsWith("GET /.well-known/oauth-protected-resource/")).count();
    }

    /**
     * The audience an authorization server gives a token for {@code resource}: the storage, which
     * clients of the drafts up to 2026-12-14 name; otherwise the realm the resource belongs to.
     */
    private String audienceOf(String resource) {
        return storage.storageDescription().toString().equals(resource) ? resource : storage.realm().toString();
    }

    /** An RFC 9068 access token from the authorization server; the mock storage accepts it by its {@code jti}. */
    private String accessToken(String jti, String audience) {
        try {
            SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("at+jwt")).build(),
                    new JWTClaimsSet.Builder().issuer(as.issuer().toString()).subject("https://id.example/agent")
                            .claim("client_id", "https://id.example/agent").audience(audience).jwtID(jti)
                            .issueTime(new Date()).expirationTime(Date.from(Instant.now().plusSeconds(3600))).build());
            jwt.sign(new ECDSASigner(Keys.loadOrGenerateP256(null)));
            return jwt.serialize();
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private LwsAuthProvider provider(AuthProvider fallback, URI pinned) {
        return new LwsAuthProvider(HttpClient.newHttpClient(), credential, fallback, Duration.ofSeconds(5), pinned);
    }

    private LWSClient client(AuthProvider auth) {
        return new LWSClient(storage.base(), auth).retryPolicy(1, Duration.ofMillis(10), Duration.ofSeconds(1));
    }

    private static String idToken(String sub, Instant exp) throws Exception {
        ECKey key = Keys.loadOrGenerateP256(null);
        SignedJWT jwt = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).build(),
                new JWTClaimsSet.Builder().subject(sub).issuer("https://op.example").claim("azp", "https://app.example/id")
                        .audience("https://app.example/id").expirationTime(Date.from(exp)).issueTime(new Date()).build());
        jwt.sign(new ECDSASigner(key));
        return jwt.serialize();
    }
}
