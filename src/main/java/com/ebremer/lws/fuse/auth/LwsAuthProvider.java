package com.ebremer.lws.fuse.auth;

import com.ebremer.lws.fuse.LWSException;
import com.ebremer.lws.fuse.Links;
import com.ebremer.lws.fuse.StorageDescription;
import com.ebremer.ns.LWS;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.text.ParseException;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The LWS authorization client (LWS OAuth Profile, Authorization): obtains access tokens for a
 * resource server by exchanging an authentication credential at an authorization server it names.
 * <ol>
 *   <li>A request without a token draws a {@code 401} whose {@code WWW-Authenticate: Bearer}
 *       challenge carries {@code resource_metadata}, the URL of the requested resource's OAuth 2.0
 *       protected resource metadata (RFC 9728), and {@code realm}, the realm URI: the protection
 *       space the resource belongs to, which is the access token's audience.</li>
 *   <li>Before a credential goes anywhere, what the {@code 401} told is checked against the
 *       requested URI (Discovery Validation by a Client): the metadata URL is on the requested
 *       origin, and the metadata's {@code resource} is the requested URI. A challenge that fails a
 *       check is not acted on.</li>
 *   <li>The first acceptable server among the metadata's {@code authorization_servers} is used;
 *       its metadata is read from {@code /.well-known/lws-configuration} (RFC 8414), and its
 *       {@code issuer} must match.</li>
 *   <li>A credential from the {@link CredentialSource} (an OpenID ID token, a self-issued CID JWT,
 *       a SAML assertion), addressed to that issuer, is exchanged at its token endpoint (RFC 8693:
 *       {@code grant_type=urn:ietf:params:oauth:grant-type:token-exchange}, {@code resource=}the
 *       requested URI, which the server maps to its realm). A credential type the server's
 *       {@code subject_token_types_supported} leaves out is not sent.</li>
 *   <li>The access token, a JWT (RFC 9068), is used only if its {@code aud} includes the realm
 *       URI of the {@code 401}.</li>
 *   <li>It is sent as {@code Authorization: Bearer} on the requested origin to URIs within the
 *       realm URI, and to URIs whose {@code 401} named that realm; it is exchanged again shortly
 *       before it expires or when the resource server rejects it.</li>
 * </ol>
 * One token is kept per realm. A token the server rejects within seconds of being issued is not
 * replaced (that means "not permitted", not "expired").
 *
 * <p>Servers of earlier drafts are still followed, each way decided per origin:
 * <ul>
 *   <li>The drafts from 2026-10-23 to 2026-12-14 named the storage instead of a realm: a
 *       {@code resource_metadata} challenge with a {@code Link} to the storage
 *       ({@code rel="https://www.w3.org/ns/lws#storage"}) and no {@code realm}. The storage's
 *       description (read once per storage) must name a {@code StorageRoot} on the requested
 *       origin; the token is exchanged with {@code resource=}the storage, kept per storage, and sent
 *       within the storage's URI or its root. The same goes for a {@code 401} with a realm whose
 *       authorization server refuses the requested URI as the resource ({@code invalid_target}), as
 *       those drafts' servers do, if it links a storage; that origin's later challenges go the same
 *       way.</li>
 *   <li>The challenge of the drafts up to 2026-10-05, {@code Bearer as_uri="…", realm="…"}, is
 *       followed when no challenge has {@code resource_metadata} and the origin has never sent one:
 *       the request must lie within the realm, which is then both the token's audience and its
 *       only scope.</li>
 *   <li>Servers following still earlier drafts send neither; for them, the {@code fallback}
 *       provider (if any) presents its credential directly, never on an origin that has sent an
 *       LWS challenge.</li>
 * </ul>
 *
 * <p>An authorization server is only contacted over {@code https} (or {@code http} on a loopback
 * address); {@code pinnedAuthorizationServer}, when set, is the only one accepted. Metadata and
 * storage descriptions are fetched without credentials, and redirects are not followed.
 *
 * @author Erich Bremer
 */
public final class LwsAuthProvider implements AuthProvider {

    private static final Logger log = LoggerFactory.getLogger(LwsAuthProvider.class);
    private static final String TOKEN_EXCHANGE = "urn:ietf:params:oauth:grant-type:token-exchange";
    private static final Duration EXPIRY_SKEW = Duration.ofSeconds(30);
    private static final Duration MIN_TOKEN_AGE_FOR_RENEWAL = Duration.ofSeconds(10);
    private static final Duration DEFAULT_LIFETIME = Duration.ofMinutes(5);
    /** The ID token type as earlier drafts' metadata example spelled it; RFC 8693 and LWS now use {@code id_token}. */
    private static final String ID_TOKEN_HYPHENATED = "urn:ietf:params:oauth:token-type:id-token";
    /** How many request URIs to remember the storage of, when they lie outside its token's scopes. */
    private static final int MAX_DISCOVERED = 4096;

    /**
     * Where a challenge leads: the authorization server; the {@code resource} to name in the token
     * request; the realm URI the token's {@code aud} must include ({@code null} for earlier drafts,
     * which asked no such check); the key its token is kept under (the realm, or an earlier
     * draft's storage or realm); the origin the token may be sent to, and the URIs it is sent
     * ahead to.
     */
    private record Target(URI authorizationServer, String resource, String realm, String key, String origin, List<URI> scopes) {}

    /** The authorization server refused the requested URI as the {@code resource} ({@code invalid_target}). */
    private static final class ResourceRefused extends AuthException {
        ResourceRefused(String message, Throwable cause) {
            super(message, cause);
        }
    }

    /** An access token for one audience. */
    private record Grant(Target target, String accessToken, Instant expiresAt, Instant obtainedAt) {}

    /** What this client needs from authorization server metadata. */
    record ServerMetadata(URI issuer, URI tokenEndpoint, List<String> subjectTokenTypes, List<String> subjectIdentifierTypes) {}

    /** What this client needs from protected resource metadata (RFC 9728). */
    record ResourceMetadata(String resource, List<String> authorizationServers, boolean dpopBoundTokensRequired) {}

    private final HttpClient http;
    private final CredentialSource source;
    private final AuthProvider fallback;
    private final Duration timeout;
    private final URI pinnedAuthorizationServer;
    private final Map<String, Grant> grants = new ConcurrentHashMap<>();
    private final Map<String, Object> locks = new ConcurrentHashMap<>();
    private final Map<String, ServerMetadata> metadata = new ConcurrentHashMap<>();
    /** Storage URI → its storage root, from its description. */
    private final Map<String, URI> storageRoots = new ConcurrentHashMap<>();
    /** Request URI → the audience whose token its 401 led to (for URIs outside that token's scopes). */
    private final Map<String, String> discovered = Collections.synchronizedMap(
            new LinkedHashMap<>(64, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, String> eldest) {
                    return size() > MAX_DISCOVERED;
                }
            });
    private final Set<String> warnings = ConcurrentHashMap.newKeySet();
    /** Origins that sent a 401 without an LWS challenge (earlier drafts): they get the fallback. */
    private final Set<String> fallbackOrigins = ConcurrentHashMap.newKeySet();
    /** Origins that sent an LWS challenge: never given the fallback credential. */
    private final Set<String> lwsOrigins = ConcurrentHashMap.newKeySet();
    /** Origins that sent a {@code resource_metadata} challenge: their {@code as_uri} challenges are ignored. */
    private final Set<String> resourceMetadataOrigins = ConcurrentHashMap.newKeySet();
    /**
     * Origins whose authorization server refused a requested URI as the {@code resource}
     * ({@code invalid_target}), as those of the drafts up to 2026-12-14 do: their challenges are
     * followed through the storage they link to.
     */
    private final Set<String> storageResourceOrigins = ConcurrentHashMap.newKeySet();
    /** See {@link #MIN_TOKEN_AGE_FOR_RENEWAL}; adjustable for tests. */
    volatile Duration minTokenAgeForRenewal = MIN_TOKEN_AGE_FOR_RENEWAL;

    /**
     * @param http                      for metadata, storage description and token requests; it
     *                                  must not follow redirects
     * @param source                    the authentication credentials to exchange
     * @param fallback                  presents a credential directly to servers that send no LWS
     *                                  challenge (earlier drafts); {@code null} for none
     * @param pinnedAuthorizationServer if non-null, the only authorization server to use
     */
    public LwsAuthProvider(HttpClient http, CredentialSource source, AuthProvider fallback,
                           Duration timeout, URI pinnedAuthorizationServer) {
        this.http = http;
        this.source = source;
        this.fallback = fallback;
        this.timeout = timeout;
        this.pinnedAuthorizationServer = pinnedAuthorizationServer;
    }

    @Override
    public void authorize(HttpRequest.Builder builder, String method, URI uri) {
        Grant g = grantFor(uri);
        if (g != null) {
            if (!isFresh(g)) {
                g = renew(g);
            }
            builder.setHeader("Authorization", "Bearer " + g.accessToken());
            return;
        }
        if (fallback != null && fallbackOrigins.contains(origin(uri))) {
            fallback.authorize(builder, method, uri);
        }
        // Otherwise the request goes out without credentials; a 401 names the authorization server.
    }

    @Override
    public void onResponse(HttpResponse<?> response) {
        if (fallback != null && fallbackOrigins.contains(origin(response.request().uri()))) {
            fallback.onResponse(response);
        }
    }

    @Override
    public boolean onUnauthorized(HttpResponse<?> response) {
        URI requestUri = response.request().uri();
        String origin = origin(requestUri);
        List<Challenges.Challenge> challenges = lwsChallenges(response, origin);
        if (challenges.isEmpty()) {
            if (fallback == null) {
                return false;
            }
            if (lwsOrigins.contains(origin)) {
                warnOnce("nochallenge:" + origin, "{} answered 401 without an LWS challenge, but it uses LWS "
                        + "authorization; not presenting the credential directly", origin);
                return false;
            }
            if (fallbackOrigins.add(origin)) {
                log.info("{} sent no LWS authorization challenge (resource_metadata); presenting the credential "
                        + "directly, as earlier LWS drafts did", requestUri.getHost());
                return true;
            }
            return fallback.onUnauthorized(response);
        }
        lwsOrigins.add(origin);   // this server speaks LWS authorization
        fallbackOrigins.remove(origin);
        Target t = null;
        Challenges.Challenge chosen = null;
        AuthException refused = null;
        for (Challenges.Challenge c : challenges) {
            if ("insufficient_scope".equals(c.param("error"))) {
                return false;   // another token would carry the same permissions
            }
            try {
                t = c.param("resource_metadata") == null ? earlierDraftTarget(c, requestUri)
                        : discover(c, response, c.param("realm") == null
                                || (storageResourceOrigins.contains(origin) && storageLink(response) != null));
                chosen = c;
                break;
            } catch (AuthException e) {
                if (refused == null) {
                    refused = e;
                }
            }
        }
        if (t == null) {
            throw refused;
        }
        try {
            return obtain(t, response);
        } catch (ResourceRefused e) {
            if (storageLink(response) == null) {
                throw e;
            }
            // A server of the drafts up to 2026-12-14, which take only the storage as the resource.
            log.info("{}; asking for a token for the storage the 401 links to, as the drafts up to 2026-12-14 did",
                    e.getMessage());
            storageResourceOrigins.add(origin);
            return obtain(discover(chosen, response, true), response);
        }
    }

    /**
     * Use the token kept for the target's key, or exchange a credential for one: {@code true} if
     * the request should be retried with it.
     */
    private boolean obtain(Target t, HttpResponse<?> response) {
        URI requestUri = response.request().uri();
        String key = t.key();
        String sent = bearer(response.request());
        synchronized (lock(key)) {
            if (!contained(t.scopes(), requestUri)) {
                discovered.put(requestUri.toString(), key);   // so the retry, and later requests, carry this token
            }
            Grant current = grants.get(key);
            if (current != null && !current.accessToken().equals(sent)) {
                return true;   // obtained meanwhile, or the request carried none or another's: retry with it
            }
            if (current != null && Instant.now().isBefore(current.obtainedAt().plus(minTokenAgeForRenewal))) {
                return false;   // a token issued moments ago was refused: not permitted, not expired
            }
            grants.put(key, exchange(t));
            return true;
        }
    }

    // ------------------------------------------------------------------ grants

    /** The token for {@code uri}: on its origin, the one its 401 led to, else the one with the longest scope containing it. */
    private Grant grantFor(URI uri) {
        String origin = origin(uri);
        String key = discovered.get(uri.toString());
        if (key != null) {
            Grant g = grants.get(key);
            if (g != null && g.target().origin().equals(origin)) {
                return g;
            }
        }
        Grant best = null;
        int bestLength = -1;
        for (Grant g : grants.values()) {
            if (!g.target().origin().equals(origin)) {
                continue;
            }
            for (URI scope : g.target().scopes()) {
                int length = scope.getRawPath() == null ? 0 : scope.getRawPath().length();
                if (length > bestLength && contains(scope, uri)) {
                    best = g;
                    bestLength = length;
                }
            }
        }
        return best;
    }

    private static boolean isFresh(Grant g) {
        return g.expiresAt() == null || Instant.now().plus(EXPIRY_SKEW).isBefore(g.expiresAt());
    }

    private Grant renew(Grant stale) {
        String key = stale.target().key();
        synchronized (lock(key)) {
            Grant current = grants.get(key);
            if (current != null && isFresh(current)) {
                return current;
            }
            Grant fresh = exchange(stale.target());
            grants.put(key, fresh);
            return fresh;
        }
    }

    private Object lock(String audience) {
        return locks.computeIfAbsent(audience, a -> new Object());
    }

    /**
     * Exchange a fresh authentication credential for an access token for the target's
     * {@code resource}, whose {@code aud} must then include the target's realm, if it has one.
     */
    private Grant exchange(Target target) {
        URI as = target.authorizationServer();
        String audience = target.key();
        try {
            ServerMetadata md = metadata(as);
            // Addressed to the server's issuer identifier, which a self-issued JWT puts in its aud.
            CredentialSource.Credential cred = source.credential(md.issuer());
            checkTokenType(md, cred.tokenType());
            checkIdentifierType(md, cred);
            Map<String, String> form = new LinkedHashMap<>();
            form.put("grant_type", TOKEN_EXCHANGE);
            form.put("resource", target.resource());
            form.put("subject_token", cred.token());
            form.put("subject_token_type", cred.tokenType());
            AuthorizationCodeFlow.Tokens t = TokenEndpoint.request(http, md.tokenEndpoint(), form, null, null, null, timeout);
            if (t.tokenType() != null && !"Bearer".equalsIgnoreCase(t.tokenType())) {
                // RFC 6749 §7.1: a token of a type the client does not understand must not be used.
                throw new AuthException(as + " issued a " + t.tokenType() + " token for " + audience
                        + "; this client sends Bearer access tokens", null);
            }
            if (target.realm() != null) {
                checkAudience(t.accessToken(), target.realm(), md.issuer());
            }
            Instant now = Instant.now();
            if (warnings.add("obtained:" + audience)) {
                log.info("Obtained an access token for {} from {}", audience, as);
            }
            return new Grant(target, t.accessToken(), expiry(t, now), now);
        } catch (TokenEndpointException e) {
            if (target.realm() != null && "invalid_target".equals(e.error())) {
                throw new ResourceRefused(as + " refused " + target.resource() + " as the resource (invalid_target)", e);
            }
            throw new AuthException("Token exchange at " + as + " for " + audience + " was refused: " + e.getMessage(), e);
        } catch (IOException e) {
            throw new AuthException("Token exchange at " + as + " for " + audience + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AuthException("Interrupted while obtaining an access token", e);
        }
    }

    /** {@code expires_in}, else the access token's own {@code exp} (it is a JWT, RFC 9068), else five minutes. */
    private static Instant expiry(AuthorizationCodeFlow.Tokens t, Instant now) {
        if (t.expiresIn() != null) {
            return now.plusSeconds(t.expiresIn());
        }
        try {
            Date exp = JWTParser.parse(t.accessToken()).getJWTClaimsSet().getExpirationTime();
            if (exp != null) {
                return exp.toInstant();
            }
        } catch (Exception notAJwt) {
            // fall through
        }
        return now.plus(DEFAULT_LIFETIME);
    }

    /**
     * Refuse an access token whose {@code aud} leaves out the realm URI of the {@code 401}: the
     * client must not present it (Discovery Validation by a Client). Without this check, a server
     * could name another server's realm, and replay the token the client sent it. The token is a
     * JWT (RFC 9068), read here without its signature, which only the resource server can verify.
     * Audiences compare as strings (RFC 7519 §2). An {@code iss} other than the authorization
     * server's is only warned about; the profile's flow diagram has the client check it, but its
     * text does not.
     */
    private void checkAudience(String accessToken, String realm, URI issuer) {
        JWTClaimsSet claims;
        try {
            claims = JWTParser.parse(accessToken).getJWTClaimsSet();
        } catch (ParseException | RuntimeException notAJwt) {
            throw new AuthException(issuer + " issued an access token that is not a JWT, so its audience cannot be "
                    + "checked against the realm " + realm + "; not presenting it", notAJwt);
        }
        List<String> aud = claims.getAudience();
        if (aud == null || !aud.contains(realm)) {
            throw new AuthException(issuer + " issued an access token for " + aud + ", which leaves out the realm "
                    + realm + " the server named; not presenting it", null);
        }
        if (claims.getIssuer() != null && !OpenIdDiscovery.sameIssuer(claims.getIssuer(), issuer.toString())) {
            warnOnce("iss:" + issuer, "An access token from {} names {} as its issuer", issuer, claims.getIssuer());
        }
    }

    /**
     * Refuse to send a credential of a type the server says it does not take: it would be
     * refused, and the credential would have gone to a server that has no use for it.
     */
    private static void checkTokenType(ServerMetadata md, String tokenType) {
        if (md.subjectTokenTypes().isEmpty()) {
            return;   // not advertised
        }
        for (String listed : md.subjectTokenTypes()) {
            if (sameTokenType(listed, tokenType)) {
                return;
            }
        }
        throw new AuthException(md.issuer() + " does not accept " + tokenType + " credentials (its "
                + "subject_token_types_supported is " + md.subjectTokenTypes() + "); not sending one", null);
    }

    private static boolean sameTokenType(String listed, String tokenType) {
        return listed.equals(tokenType)
                || (CredentialSource.ID_TOKEN.equals(tokenType) && ID_TOKEN_HYPHENATED.equals(listed));
    }

    /**
     * Warn if the server's {@code subject_identifier_types_supported} leaves out the credential's
     * subject. Its values are scheme names ({@code "https"}) or {@code "did:"} and a method; the
     * drafts up to 2026-11-30 wrote a scheme as {@code "https:"}. A server of the current drafts
     * must take {@code https} subjects and list {@code "https"}, so one that leaves it out follows
     * earlier drafts or none: the warning stays, and the credential is sent anyway.
     */
    private void checkIdentifierType(ServerMetadata md, CredentialSource.Credential cred) {
        if (cred.subject() == null) {
            return;
        }
        String type = identifierType(cred.subject());
        List<String> accepted = new ArrayList<>();
        for (String listed : md.subjectIdentifierTypes()) {
            accepted.add(listed.endsWith(":") ? listed.substring(0, listed.length() - 1) : listed);   // "https:" or "https"
        }
        if (accepted.isEmpty()) {
            accepted.add("https");   // the default
        }
        if (type != null && !accepted.contains(type)) {
            warnOnce("idtype:" + md.issuer(), "{} accepts subject identifiers {}, not {} ({}); trying anyway",
                    md.issuer(), accepted, type, cred.subject());
        }
    }

    /** "https" for an https URI; "did:&lt;method&gt;" for a DID (LWS OAuth Profile, Authorization Server Metadata). */
    static String identifierType(String subject) {
        String s = subject.toLowerCase(Locale.ROOT);
        if (s.startsWith("did:")) {
            int second = s.indexOf(':', 4);
            return second > 0 ? s.substring(0, second) : s;
        }
        int colon = s.indexOf(':');
        return colon > 0 ? s.substring(0, colon) : null;
    }

    // ------------------------------------------------------------------ authorization server metadata

    ServerMetadata metadata(URI as) throws IOException, InterruptedException {
        ServerMetadata cached = metadata.get(as.toString());
        if (cached != null) {
            return cached;
        }
        IOException last = null;
        for (URI url : metadataUrls(as)) {
            HttpResponse<byte[]> r = http.send(HttpRequest.newBuilder(url).timeout(timeout)
                    .header("Accept", "application/json").GET().build(), HttpResponse.BodyHandlers.ofByteArray());
            if (r.statusCode() == 404) {
                last = new IOException("No authorization server metadata at " + url);
                continue;
            }
            if (r.statusCode() / 100 != 2) {
                throw new IOException("Authorization server metadata " + url + ": HTTP " + r.statusCode());
            }
            ServerMetadata md = parseMetadata(r.body(), url);
            if (!OpenIdDiscovery.sameIssuer(md.issuer().toString(), as.toString())) {
                throw new IOException("Authorization server metadata at " + url + " is for issuer " + md.issuer()
                        + ", not " + as + "; refusing to use it");
            }
            if (!BrowserLauncher.isSafeToLaunch(md.tokenEndpoint())) {
                throw new IOException("Token endpoint " + md.tokenEndpoint() + " must be https (or http on loopback)");
            }
            metadata.put(as.toString(), md);
            return md;
        }
        throw last;
    }

    /**
     * {@code /.well-known/lws-configuration} for the server: inserted before the path of an
     * issuer that has one (RFC 8414 §3.1), then appended to it, then at the origin's root (LWS
     * names only the path). Whichever answers, its {@code issuer} must be the server's.
     */
    static List<URI> metadataUrls(URI as) {
        String origin = as.getScheme() + "://" + as.getRawAuthority();
        String path = as.getRawPath() == null ? "" : as.getRawPath();
        if (path.endsWith("/")) {
            path = path.substring(0, path.length() - 1);
        }
        List<URI> urls = new ArrayList<>();
        urls.add(URI.create(origin + "/.well-known/lws-configuration" + path));
        if (!path.isEmpty()) {
            urls.add(URI.create(origin + path + "/.well-known/lws-configuration"));
            urls.add(URI.create(origin + "/.well-known/lws-configuration"));
        }
        return urls;
    }

    private static ServerMetadata parseMetadata(byte[] body, URI url) throws IOException {
        try (JsonReader r = Json.createReader(new ByteArrayInputStream(body))) {
            JsonObject o = r.readObject();
            if (!(o.get("issuer") instanceof JsonString issuer) || !(o.get("token_endpoint") instanceof JsonString te)) {
                throw new IOException("Authorization server metadata at " + url + " lacks issuer or token_endpoint");
            }
            return new ServerMetadata(URI.create(issuer.getString()), URI.create(te.getString()),
                    strings(o.get("subject_token_types_supported")), strings(o.get("subject_identifier_types_supported")));
        } catch (RuntimeException e) {
            throw new IOException("Malformed authorization server metadata at " + url + ": " + e.getMessage(), e);
        }
    }

    private static List<String> strings(JsonValue v) {
        List<String> out = new ArrayList<>();
        if (v instanceof JsonArray a) {
            for (JsonValue x : a) {
                if (x instanceof JsonString s) {
                    out.add(s.getString());
                }
            }
        }
        return out;
    }

    // ------------------------------------------------------------------ discovery (RFC 9728)

    /**
     * Follow a {@code resource_metadata} challenge, checking what it and the {@code 401} told
     * against the requested URI before anything is sent anywhere (LWS OAuth Profile, Discovery
     * Validation by a Client); throws why not. The token is for the challenge's realm; or, with
     * {@code viaStorage} (the drafts from 2026-10-23 to 2026-12-14), for the storage the
     * {@code 401} links to, whose root must then be on the requested origin.
     */
    private Target discover(Challenges.Challenge c, HttpResponse<?> response, boolean viaStorage) {
        URI requestUri = response.request().uri();
        String origin = origin(requestUri);
        URI metadataUrl = parseUri(requestUri, c.param("resource_metadata"), "resource_metadata");
        if (!origin(metadataUrl).equals(origin)) {
            throw new AuthException("The server named protected resource metadata " + metadataUrl + " for "
                    + requestUri + ", which is on another origin; refusing to use it", null);
        }
        String realm = null;
        URI storage = null;
        if (viaStorage) {
            storage = storageLink(response);
            if (storage == null) {
                throw new AuthException("The 401 for " + requestUri + " names neither a realm nor a storage (Link rel=\""
                        + LWS.storage.getURI() + "\"), which the token would be for", null);
            }
        } else {
            realm = c.param("realm");
            try {
                if (!URI.create(realm).isAbsolute()) {
                    throw new IllegalArgumentException("not absolute");
                }
            } catch (IllegalArgumentException e) {
                throw new AuthException("The server sent a realm that is not an absolute URI: " + realm, e);
            }
        }
        try {
            ResourceMetadata prm = resourceMetadata(metadataUrl);
            if (!sameResource(prm.resource(), requestUri)) {
                throw new AuthException("Protected resource metadata " + metadataUrl + " describes " + prm.resource()
                        + ", not " + requestUri + "; refusing to use it", null);
            }
            List<URI> scopes = new ArrayList<>();
            if (viaStorage) {
                URI root = storageRoot(storage);
                if (!origin(root).equals(origin)) {
                    throw new AuthException("The root " + root + " of storage " + storage + " is not on the origin of "
                            + requestUri + "; refusing to obtain a token for that storage", null);
                }
                scopes.add(storage);
                scopes.add(root);
            } else {
                scopes.add(URI.create(realm));
            }
            // a token is only ever sent to the requested origin
            scopes.removeIf(scope -> scope.getHost() == null || !origin(scope).equals(origin));
            String key = viaStorage ? storage.toString() : realm;
            if (prm.dpopBoundTokensRequired()) {
                warnOnce("dpop:" + key, "{} requires DPoP-bound access tokens, which LWS authorization in this "
                        + "client does not obtain; its requests will probably be refused", key);
            }
            AuthException refused = null;
            for (String named : prm.authorizationServers()) {
                try {
                    URI as = parseUri(null, named, "authorization server");
                    checkAuthorizationServer(as);
                    return new Target(as, viaStorage ? storage.toString() : requestUri.toString(), realm, key, origin,
                            scopes.stream().distinct().toList());
                } catch (AuthException e) {
                    if (refused == null) {
                        refused = e;
                    }
                }
            }
            throw refused;
        } catch (IOException e) {
            throw new AuthException("Authorization server discovery for " + requestUri + " failed: " + e.getMessage(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AuthException("Interrupted while discovering the authorization server", e);
        }
    }

    /** The storage a {@code 401} links to ({@code rel="https://www.w3.org/ns/lws#storage"}), or {@code null}. */
    private static URI storageLink(HttpResponse<?> response) {
        return Links.first(response.headers(), response.request().uri(), LWS.storage.getURI());
    }

    /** The protected resource metadata at {@code url} (not cached: it describes one resource). */
    private ResourceMetadata resourceMetadata(URI url) throws IOException, InterruptedException {
        HttpResponse<byte[]> r = http.send(HttpRequest.newBuilder(url).timeout(timeout)
                .header("Accept", "application/json").GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        if (r.statusCode() / 100 != 2) {
            throw new IOException("Protected resource metadata " + url + ": HTTP " + r.statusCode());
        }
        try (JsonReader reader = Json.createReader(new ByteArrayInputStream(r.body()))) {
            JsonObject o = reader.readObject();
            if (!(o.get("resource") instanceof JsonString resource)) {
                throw new IOException("Protected resource metadata at " + url + " has no resource");
            }
            List<String> servers = strings(o.get("authorization_servers"));
            if (servers.isEmpty()) {
                // RFC 9728 makes it optional; LWS requires at least one.
                throw new IOException("Protected resource metadata at " + url + " names no authorization_servers");
            }
            return new ResourceMetadata(resource.getString(), servers,
                    o.get("dpop_bound_access_tokens_required") == JsonValue.TRUE);
        } catch (RuntimeException e) {
            throw new IOException("Malformed protected resource metadata at " + url + ": " + e.getMessage(), e);
        }
    }

    /** The root of a storage, from its description; read once per storage. */
    private URI storageRoot(URI storage) throws IOException, InterruptedException {
        URI cached = storageRoots.get(storage.toString());
        if (cached != null) {
            return cached;
        }
        HttpResponse<byte[]> r = http.send(HttpRequest.newBuilder(storage).timeout(timeout)
                .header("Accept", StorageDescription.ACCEPT).GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        if (r.statusCode() / 100 != 2) {
            throw new IOException("Storage description " + storage + ": HTTP " + r.statusCode());
        }
        StorageDescription sd;
        try {
            sd = StorageDescription.parse(r.body(), storage);
        } catch (LWSException e) {
            throw new IOException(e.getMessage(), e);
        }
        if (sd == null) {
            throw new IOException(storage + " is not a storage description");
        }
        storageRoots.put(storage.toString(), sd.storageRoot());
        return sd.storageRoot();
    }

    // ------------------------------------------------------------------ challenge checks

    /**
     * The LWS challenges of a {@code 401}, in order (it may offer several): the {@code Bearer}
     * ones with {@code resource_metadata}; or, if there are none and the origin has never sent
     * one, those of the drafts up to 2026-10-05, with {@code as_uri} and {@code realm}.
     */
    private List<Challenges.Challenge> lwsChallenges(HttpResponse<?> response, String origin) {
        List<Challenges.Challenge> current = new ArrayList<>();
        List<Challenges.Challenge> earlier = new ArrayList<>();
        for (Challenges.Challenge c : Challenges.parse(response.headers().allValues("WWW-Authenticate"))) {
            if (!"Bearer".equalsIgnoreCase(c.scheme())) {
                continue;
            }
            if (c.param("resource_metadata") != null) {
                current.add(c);
            } else if (c.param("as_uri") != null && c.param("realm") != null) {
                earlier.add(c);
            }
        }
        if (!current.isEmpty()) {
            resourceMetadataOrigins.add(origin);
            return current;
        }
        if (!earlier.isEmpty() && resourceMetadataOrigins.contains(origin)) {
            warnOnce("downgrade:" + origin, "{} sent an as_uri challenge of an earlier draft, but it uses "
                    + "protected resource metadata; ignoring it", origin);
            return List.of();
        }
        return earlier;
    }

    /** Follow an {@code as_uri}/{@code realm} challenge (drafts up to 2026-10-05); throws why not. */
    private Target earlierDraftTarget(Challenges.Challenge c, URI requestUri) {
        URI as = parseUri(null, c.param("as_uri"), "as_uri");
        URI realm = parseUri(null, c.param("realm"), "realm");
        if (!contains(realm, requestUri)) {
            throw new AuthException("The storage named realm " + realm + " for " + requestUri
                    + ", which does not contain it; refusing to obtain a token for it", null);
        }
        checkAuthorizationServer(as);
        return new Target(as, realm.toString(), null, realm.toString(), origin(requestUri), List.of(realm));
    }

    private static String origin(URI uri) {
        String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
        String host = uri.getHost() == null ? "" : uri.getHost().toLowerCase(Locale.ROOT);
        return scheme + "://" + host + ":" + port(uri);
    }

    private void checkAuthorizationServer(URI as) {
        if (pinnedAuthorizationServer != null
                && !OpenIdDiscovery.sameIssuer(as.toString(), pinnedAuthorizationServer.toString())) {
            throw new AuthException("The server named authorization server " + as + ", but only "
                    + pinnedAuthorizationServer + " is accepted (-Dlws.authServer)", null);
        }
        if (!BrowserLauncher.isSafeToLaunch(as)) {
            throw new AuthException("Refusing authorization server " + as
                    + ": it must be an https URL (or http on a loopback address)", null);
        }
    }

    private static boolean contained(List<URI> scopes, URI uri) {
        for (URI scope : scopes) {
            if (contains(scope, uri)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Whether {@code uri} is logically contained in {@code scope} (a storage, its root, or an
     * earlier draft's realm): same origin, and the scope's path is a prefix of the URI's path at a
     * segment boundary.
     */
    static boolean contains(URI scope, URI uri) {
        if (scope.getScheme() == null || uri.getScheme() == null || scope.getHost() == null || uri.getHost() == null
                || !scope.getScheme().equalsIgnoreCase(uri.getScheme())
                || !scope.getHost().equalsIgnoreCase(uri.getHost())
                || port(scope) != port(uri)) {
            return false;
        }
        String rp = scope.getRawPath() == null || scope.getRawPath().isEmpty() ? "/" : scope.getRawPath();
        String up = uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath();
        if (rp.endsWith("/")) {
            return up.startsWith(rp) || up.equals(rp.substring(0, rp.length() - 1));
        }
        return up.equals(rp) || up.startsWith(rp + "/");
    }

    /**
     * Whether a protected resource metadata {@code resource} is identical to the requested URI
     * (RFC 9728 §3.3): scheme and host compared case-insensitively, a default port and an empty
     * path normalized, and nothing else.
     */
    static boolean sameResource(String resource, URI requested) {
        URI r;
        try {
            r = new URI(resource);
        } catch (Exception malformed) {
            return false;
        }
        return r.isAbsolute() && r.getHost() != null && requested.getHost() != null
                && r.getScheme().equalsIgnoreCase(requested.getScheme())
                && r.getHost().equalsIgnoreCase(requested.getHost())
                && port(r) == port(requested)
                && Objects.equals(r.getRawUserInfo(), requested.getRawUserInfo())
                && pathOf(r).equals(pathOf(requested))
                && Objects.equals(r.getRawQuery(), requested.getRawQuery());
    }

    private static String pathOf(URI u) {
        return u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
    }

    private static int port(URI u) {
        return u.getPort() >= 0 ? u.getPort() : ("https".equalsIgnoreCase(u.getScheme()) ? 443 : 80);
    }

    /** An absolute URI from a challenge or metadata value (resolved against {@code base}, if given); throws if invalid. */
    private static URI parseUri(URI base, String value, String name) {
        try {
            URI u = base == null ? URI.create(value) : base.resolve(value);
            if (!u.isAbsolute() || u.getHost() == null) {
                throw new IllegalArgumentException("not absolute");
            }
            return u;
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new AuthException("The server sent an invalid " + name + ": " + value, e);
        }
    }

    private static String bearer(HttpRequest request) {
        String h = request.headers().firstValue("Authorization").orElse("");
        return h.regionMatches(true, 0, "Bearer ", 0, 7) ? h.substring(7) : null;
    }

    private void warnOnce(String key, String format, Object... args) {
        if (warnings.add(key)) {
            log.warn(format, args);
        }
    }
}
