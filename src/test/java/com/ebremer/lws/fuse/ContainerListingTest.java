package com.ebremer.lws.fuse;

import static java.nio.charset.StandardCharsets.UTF_8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import java.net.URI;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Reading a container listing's members: their format and size come from their first
 * representation since w3c/lws-protocol#277 (the core draft of 23 November 2026), and from the
 * member itself before.
 */
class ContainerListingTest {

    private static final URI PAGE = URI.create("https://s.example/alice/");
    private static final String PROFILE = "application/ld+json; profile=\"https://www.w3.org/ns/lws/v1\"";

    private static List<ContainerListing.Entry> json(String items) {
        String body = "{\"@context\":\"https://www.w3.org/ns/lws/v1\",\"id\":\"/alice/\",\"type\":\"Container\","
                + "\"items\":[" + items + "]}";
        return ContainerListing.parse(body.getBytes(UTF_8), PROFILE, PAGE).entries();
    }

    @Test
    void aDataResourcesFormatAndSizeAreItsFirstRepresentations() {
        ContainerListing.Entry e = json("{\"id\":\"a.txt\",\"type\":\"DataResource\","
                + "\"representations\":[{\"format\":\"text/plain\",\"size\":5},{\"format\":\"text/html\",\"size\":9}]}").get(0);
        assertEquals("text/plain", e.format());
        assertEquals(5, e.size());
        assertEquals(PAGE.resolve("a.txt"), e.uri());
    }

    @Test
    void aSingleRepresentationObjectCountsAndOneWithoutAFormatIsSkipped() {
        assertEquals("text/csv", json("{\"id\":\"b\",\"type\":\"DataResource\","
                + "\"representations\":{\"format\":\"text/csv\",\"size\":3}}").get(0).format());
        ContainerListing.Entry e = json("{\"id\":\"c\",\"type\":\"DataResource\","
                + "\"representations\":[{\"size\":1},{\"format\":\"image/png\"}]}").get(0);
        assertEquals("image/png", e.format());
        assertEquals(-1, e.size(), "no size stated");
    }

    @Test
    void aMemberOfTheEarlierDraftsStatesItsOwn() {
        ContainerListing.Entry e = ContainerListing.parse(("{\"id\":\"/alice/\",\"type\":\"Container\",\"items\":["
                + "{\"id\":\"d.txt\",\"type\":\"DataResource\",\"format\":\"text/plain\",\"size\":7}]}").getBytes(UTF_8),
                "application/lws+json", PAGE).entries().get(0);
        assertEquals("text/plain", e.format());
        assertEquals(7, e.size());
    }

    @Test
    void aContainerHasNoFormat() {
        ContainerListing.Entry e = json("{\"id\":\"sub/\",\"type\":\"Container\"}").get(0);
        assertNull(e.format());
        assertEquals(true, e.container());
    }

    /** The profile's Turtle: the representation is a blank node with the format and size. */
    @Test
    void turtleInTheProfileReadsTheRepresentationNode() {
        String ttl = """
                @prefix lws: <https://www.w3.org/ns/lws#> .
                @prefix schema: <http://schema.org/> .
                @prefix dcterms: <http://purl.org/dc/terms/> .
                </alice/> a lws:Container ; lws:items </alice/e.txt> .
                </alice/e.txt> a lws:DataResource ;
                    lws:representations [ dcterms:format "text/plain" ; schema:size 11 ] .
                """;
        ContainerListing.Entry e = ContainerListing.parse(ttl.getBytes(UTF_8),
                "text/turtle; profile=\"https://www.w3.org/ns/lws/v1\"", PAGE).entries().get(0);
        assertEquals("text/plain", e.format());
        assertEquals(11, e.size());
    }

    /**
     * Properties a storage exposes from a member's auxiliary description (w3c/lws-protocol#323, the
     * core draft of 14 December 2026) are keyed by full IRIs, so a description's own
     * {@code dcterms:modified}, {@code dcterms:format}, size or {@code rdf:type} never stands in for
     * the server's.
     */
    @Test
    void propertiesExposedFromADescriptionDoNotReplaceTheServersOwn() {
        ContainerListing.Entry e = json("""
                {"id": "f.txt",
                 "http://purl.org/dc/terms/title": {"@value": "Notes", "@language": "en"},
                 "http://purl.org/dc/terms/modified": {"@value": "1999-12-31T23:59:59Z",
                                                       "@type": "http://www.w3.org/2001/XMLSchema#dateTime"},
                 "http://purl.org/dc/terms/format": "text/html",
                 "https://schema.org/size": 1,
                 "http://www.w3.org/1999/02/22-rdf-syntax-ns#type": {"@id": "https://www.w3.org/ns/lws#Container"},
                 "type": "DataResource",
                 "representations": [{"format": "text/plain", "size": 5}],
                 "modified": "2025-01-01T00:00:00Z"}""").get(0);
        assertEquals(false, e.container());
        assertEquals("text/plain", e.format());
        assertEquals(5, e.size());
        assertEquals(1735689600L, e.mtimeSeconds());
    }
}
