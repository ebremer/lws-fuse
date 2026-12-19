package com.ebremer.lws.fuse;

import com.ebremer.ns.LWS;
import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.json.JsonReader;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import java.io.ByteArrayInputStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.List;

/**
 * An LWS storage description (LWS core, Storage Description Resource): a controlled identifier
 * document typed {@code Storage}, naming the storage's root container ({@code StorageRoot}
 * service) and the capabilities the storage has. Like a container listing, it is read as plain
 * JSON with the LWS property names; the JSON-LD context is not fetched. Services and capabilities
 * of other types are ignored, as the core requires.
 *
 * <p>Since w3c/lws-protocol#317 (the core draft of 18 December 2026), services and capabilities
 * name the versions of the specifications they implement in {@code conformsTo} (LWS core,
 * Specification Versions). URIs this client does not know are no error: they only matter where
 * {@link #SPEC_CORE} is not among them.
 *
 * @param id           the storage's URI ({@code id}; the URL the description was read from if absent)
 * @param storageRoot  the {@code serviceEndpoint} of its {@code StorageRoot} service, exactly as given
 * @param conformsTo   the specification versions its {@code StorageRoot} service names; empty in the
 *                     drafts before 18 December 2026
 * @param move         its {@code MoveResource} capability, or {@code null} if it has none; of several,
 *                     the first that {@linkplain MoveCapability#followsCore() follows} LWS 1.0 core
 * @author Erich Bremer
 */
public record StorageDescription(URI id, URI storageRoot, List<URI> conformsTo, MoveCapability move) {

    /**
     * The URI that names LWS 1.0 core, the version this client implements, in {@code conformsTo}.
     * A later version has another URI, listed next to this one by a storage that implements both.
     */
    public static final URI SPEC_CORE = URI.create("https://www.w3.org/TR/lws10-core/");

    /**
     * The {@code Accept} of a request for a URL that may be a storage description (or a container):
     * a controlled identifier document, {@code application/cid} (w3c/lws-protocol#306), or
     * {@code application/lws+cid} as the drafts before 23 November 2026 named it, then the JSON
     * forms a container is listed in.
     */
    public static final String ACCEPT = "application/cid, application/lws+cid;q=0.9, application/ld+json;q=0.8, "
            + "application/lws+json;q=0.7, application/json;q=0.6";

    /**
     * A {@code MoveResource} capability: clients may change the {@code up} link of a resource, and
     * so move it between containers (LWS core, Moving Resources). Clients must not assume so
     * without it.
     *
     * @param dataResources        data resources may be moved (the default when {@code appliesTo} is absent)
     * @param containers           containers may be moved, with everything in them
     * @param preservesIdentifier  whether a moved resource keeps its URI; {@code null} if not stated,
     *                             in which case only the response to the move tells
     * @param conformsTo           the specification versions to read it by: those it names, or else
     *                             those of the {@code StorageRoot} service
     */
    public record MoveCapability(boolean dataResources, boolean containers, Boolean preservesIdentifier,
                                 List<URI> conformsTo) {

        public boolean appliesTo(boolean container) {
            return container ? containers : dataResources;
        }

        /**
         * Whether it is the capability LWS 1.0 core defines, as far as it says. One that only
         * follows versions this client does not know may mean something else, so is not to be used.
         */
        public boolean followsCore() {
            return namesCore(conformsTo);
        }
    }

    /** Whether the storage implements LWS 1.0 core, as far as it says. */
    public boolean followsCore() {
        return namesCore(conformsTo);
    }

    /** Whether {@code versions} include {@link #SPEC_CORE}; none at all is a server of the earlier drafts. */
    private static boolean namesCore(List<URI> versions) {
        return versions.isEmpty() || versions.contains(SPEC_CORE);
    }

    /**
     * Read a storage description served at {@code url}.
     *
     * @return {@code null} if the document is not one (not a JSON object typed {@code Storage})
     * @throws LWSException {@link LWSException.Kind#INVALID} if it is typed {@code Storage} but
     *                      names no usable {@code StorageRoot}
     */
    public static StorageDescription parse(byte[] body, URI url) {
        JsonObject doc;
        try (JsonReader reader = Json.createReader(new ByteArrayInputStream(body))) {
            JsonValue v = reader.readValue();
            if (v.getValueType() != JsonValue.ValueType.OBJECT) {
                return null;
            }
            doc = v.asJsonObject();
        } catch (RuntimeException notJson) {
            return null;
        }
        if (!hasType(doc.get("type"), "Storage")) {
            return null;
        }
        URI id = url;
        if (doc.get("id") instanceof JsonString s) {
            try {
                id = url.resolve(s.getString());
            } catch (IllegalArgumentException malformed) {
                // keep the URL it was read from
            }
        }
        URI root = null;
        List<URI> versions = List.of();
        for (JsonValue s : setOf(doc.get("service"))) {
            if (s instanceof JsonObject svc && hasType(svc.get("type"), "StorageRoot")
                    && svc.get("serviceEndpoint") instanceof JsonString ep) {
                try {
                    root = url.resolve(ep.getString());
                } catch (IllegalArgumentException e) {
                    throw new LWSException(LWSException.Kind.INVALID, "Storage description " + url
                            + " names an invalid storage root: " + ep.getString(), e);
                }
                versions = conformsTo(svc);
                break;
            }
        }
        if (root == null) {
            throw new LWSException(LWSException.Kind.INVALID, "Storage description " + url + " has no StorageRoot service");
        }
        return new StorageDescription(id, root, versions, moveCapability(doc.get("capability"), versions));
    }

    /**
     * The {@code MoveResource} capability this client can use, or else the first there is. One that
     * names no versions follows the core version of the {@code StorageRoot} service.
     */
    private static MoveCapability moveCapability(JsonValue capabilities, List<URI> coreVersions) {
        MoveCapability unknown = null;
        for (JsonValue c : setOf(capabilities)) {
            if (!(c instanceof JsonObject cap) || !hasType(cap.get("type"), "MoveResource")) {
                continue;
            }
            JsonValue appliesTo = cap.get("appliesTo");
            boolean data = appliesTo == null || hasType(appliesTo, "DataResource") || hasType(appliesTo, "StorageResource");
            boolean containers = appliesTo != null && (hasType(appliesTo, "Container") || hasType(appliesTo, "StorageResource"));
            JsonValue preserves = cap.get("preservesIdentifier");
            Boolean preservesIdentifier = preserves == JsonValue.TRUE ? Boolean.TRUE
                    : preserves == JsonValue.FALSE ? Boolean.FALSE : null;
            List<URI> own = conformsTo(cap);
            MoveCapability move = new MoveCapability(data, containers, preservesIdentifier,
                    own.isEmpty() ? coreVersions : own);
            if (move.followsCore()) {
                return move;
            }
            if (unknown == null) {
                unknown = move;
            }
        }
        return unknown;
    }

    /** The URIs in the {@code conformsTo} of a service or capability, in order; anything else there is skipped. */
    private static List<URI> conformsTo(JsonObject serviceOrCapability) {
        List<URI> uris = new ArrayList<>();
        for (JsonValue v : setOf(serviceOrCapability.get("conformsTo"))) {
            if (v instanceof JsonString s) {
                try {
                    URI uri = URI.create(s.getString());
                    if (uri.isAbsolute()) {
                        uris.add(uri);
                    }
                } catch (IllegalArgumentException notAUri) {
                    // not a valid value
                }
            }
        }
        return List.copyOf(uris);
    }

    /** A set-valued property: an array, or a single value standing for a set of one. */
    private static List<JsonValue> setOf(JsonValue v) {
        return v instanceof JsonArray arr ? arr : v == null || v == JsonValue.NULL ? List.of() : List.of(v);
    }

    /** Whether a {@code type}-like value (a string or a set of them) names {@code wanted}, compact, prefixed or as an IRI. */
    static boolean hasType(JsonValue type, String wanted) {
        for (JsonValue v : setOf(type)) {
            if (v instanceof JsonString s && matchesType(s.getString(), wanted)) {
                return true;
            }
        }
        return false;
    }

    private static boolean matchesType(String t, String wanted) {
        return t.equals(wanted) || t.equals("lws:" + wanted) || t.equals(LWS.NS + wanted);
    }
}
