package com.ebremer.lws.fuse;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * The specification versions a storage description names in {@code conformsTo} (LWS core,
 * Specification Versions; w3c/lws-protocol#317, the core draft of 18 December 2026).
 */
class StorageDescriptionTest {

    private static final URI CORE = URI.create("https://www.w3.org/TR/lws10-core/");
    private static final URI NEXT = URI.create("https://specs.example/lws-core/next/");

    /** A description whose {@code StorageRoot} and only capabilities have these further members (JSON). */
    private static StorageDescription parse(String rootMembers, String capabilities) {
        return parseDocument("\"capability\":[" + capabilities + "],\"service\":[{\"type\":\"StorageRoot\","
                + "\"serviceEndpoint\":\"https://s.example/root/\"" + rootMembers + "}]");
    }

    private static StorageDescription parseDocument(String members) {
        return StorageDescription.parse(("{\"@context\":[\"https://www.w3.org/ns/cid/v1\",\"https://www.w3.org/ns/lws/v1\"],"
                + "\"id\":\"https://s.example/\",\"type\":\"Storage\"," + members + "}").getBytes(UTF_8),
                URI.create("https://s.example/"));
    }

    private static String conformsTo(Object... uris) {
        StringBuilder b = new StringBuilder(",\"conformsTo\":[");
        for (int i = 0; i < uris.length; i++) {
            b.append(i == 0 ? "" : ",").append('"').append(uris[i]).append('"');
        }
        return b.append(']').toString();
    }

    @Test
    void theStorageRootNamesTheVersionsTheStorageImplements() {
        StorageDescription sd = parse(conformsTo(CORE), "");
        assertEquals(List.of(CORE), sd.conformsTo());
        assertTrue(sd.followsCore());

        StorageDescription both = parse(conformsTo(NEXT, CORE), "");
        assertEquals(List.of(NEXT, CORE), both.conformsTo());
        assertTrue(both.followsCore(), "a later version is listed alongside, not instead");
    }

    @Test
    void aStorageOfTheEarlierDraftsNamesNoVersion() {
        StorageDescription sd = parse("", "{\"type\":\"MoveResource\"}");
        assertEquals(List.of(), sd.conformsTo());
        assertTrue(sd.followsCore());
        assertTrue(sd.move().followsCore());
    }

    @Test
    void aVersionThisClientDoesNotKnowIsNoError() {
        StorageDescription sd = parse(conformsTo(NEXT), "");
        assertEquals(URI.create("https://s.example/root/"), sd.storageRoot());
        assertFalse(sd.followsCore());
    }

    @Test
    void valuesThatAreNotUrisAreSkipped() {
        StorageDescription sd = parse(",\"conformsTo\":[42,null,\"not a uri\",\"lws10-core/\",{\"@value\":\"x\"},\"" + CORE + "\"]", "");
        assertEquals(List.of(CORE), sd.conformsTo());
        assertEquals(List.of(CORE), parse(",\"conformsTo\":\"" + CORE + "\"", "").conformsTo(), "a set of one");
        assertEquals(List.of(), parse(",\"conformsTo\":null", "").conformsTo());
    }

    @Test
    void aCapabilityWithoutVersionsFollowsThoseOfTheStorageRoot() {
        assertEquals(List.of(CORE), parse(conformsTo(CORE), "{\"type\":\"MoveResource\"}").move().conformsTo());

        StorageDescription.MoveCapability later = parse(conformsTo(NEXT), "{\"type\":\"MoveResource\"}").move();
        assertEquals(List.of(NEXT), later.conformsTo());
        assertFalse(later.followsCore());
    }

    @Test
    void aCapabilitysOwnVersionsReplaceThoseOfTheStorageRoot() {
        assertFalse(parse(conformsTo(CORE, NEXT), "{\"type\":\"MoveResource\"" + conformsTo(NEXT) + "}").move().followsCore());
        assertTrue(parse(conformsTo(NEXT), "{\"type\":\"MoveResource\"" + conformsTo(NEXT, CORE) + "}").move().followsCore());
    }

    @Test
    void ofTwoMoveCapabilitiesTheOneInAKnownVersionIsTaken() {
        String later = "{\"type\":\"MoveResource\",\"appliesTo\":[\"Container\"]" + conformsTo(NEXT) + "}";
        String core = "{\"type\":\"MoveResource\",\"appliesTo\":[\"DataResource\"]" + conformsTo(CORE) + "}";
        for (String capabilities : List.of(later + "," + core, core + "," + later)) {
            StorageDescription.MoveCapability move = parse(conformsTo(CORE, NEXT), capabilities).move();
            assertTrue(move.followsCore());
            assertTrue(move.appliesTo(false));
            assertFalse(move.appliesTo(true));
        }
    }

    @Test
    void servicesAndCapabilitiesOfUnknownTypesAreIgnored() {
        StorageDescription sd = parseDocument("\"capability\":[\"odd\",{\"type\":\"https://feature.example/Unheard\""
                + conformsTo(NEXT) + ",\"detail\":{\"a\":[1,2]}},{\"type\":42}],"
                + "\"service\":[{\"type\":\"LinkedDomains\",\"serviceEndpoint\":{\"origins\":[\"https://a.example\"]}},"
                + "{\"type\":\"NotificationService\",\"serviceEndpoint\":\"https://n.example/\","
                + "\"subscriptionType\":[\"WebhookSubscription\"]" + conformsTo("https://www.w3.org/TR/lws10-notifications-webhook/")
                + "},{\"type\":\"StorageRoot\",\"serviceEndpoint\":\"https://s.example/root/\"" + conformsTo(CORE) + "}]");
        assertEquals(URI.create("https://s.example/root/"), sd.storageRoot());
        assertEquals(List.of(CORE), sd.conformsTo(), "the StorageRoot's, not another service's");
        assertNull(sd.move());
    }
}
