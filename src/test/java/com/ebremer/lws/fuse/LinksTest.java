package com.ebremer.lws.fuse;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/**
 * Reading the {@code Link} headers about a resource. Since the core draft of 14 December 2026
 * (w3c/lws-protocol#323), a response carries every link in the resource's linkset, user-defined
 * links included, and those may have other anchors (RFC 8288 §3.2).
 */
class LinksTest {

    private static final URI R = URI.create("https://s.example/c/r");
    private static final String CONTAINER = "https://www.w3.org/ns/lws#Container";

    private static HttpHeaders links(String... values) {
        return HttpHeaders.of(Map.of("Link", List.of(values)), (name, value) -> true);
    }

    @Test
    void aLinkWithoutAnAnchorIsAboutTheResource() {
        assertEquals(URI.create("https://s.example/c/"), Links.first(links("</c/>; rel=\"up\""), R, "up"));
    }

    @Test
    void anAnchorNamingTheResourceItselfIsAboutIt() {
        for (String anchor : List.of("/c/r", "r", "", "https://s.example/c/r", "HTTPS://S.EXAMPLE:443/c/r")) {
            assertEquals(URI.create("https://s.example/c/"),
                    Links.first(links("</c/>; rel=\"up\"; anchor=\"" + anchor + "\""), R, "up"), anchor);
            assertTrue(Links.hasType(links("<" + CONTAINER + ">; anchor=\"" + anchor + "\"; rel=\"type\""), R, CONTAINER), anchor);
        }
    }

    @Test
    void anAnchorNamingAnotherResourceOrAFragmentIsNot() {
        for (String anchor : List.of("#it", "https://s.example/c/r#it", "/c/other", "/c/r/", "https://s.example/c/r?v=2",
                "https://other.example/c/r", "http://[malformed")) {
            assertNull(Links.first(links("</c/elsewhere>; rel=\"next\"; anchor=\"" + anchor + "\""), R, "next"), anchor);
            assertFalse(Links.hasType(links("<" + CONTAINER + ">; rel=\"type\"; anchor=\"" + anchor + "\""), R, CONTAINER), anchor);
        }
    }

    @Test
    void theResourcesOwnLinkIsFoundAfterOnesAboutOthers() {
        HttpHeaders h = links("</other>; rel=\"next\"; anchor=\"#about\", </c/r?page=2>; rel=\"next\"",
                "<https://www.w3.org/ns/lws#DataResource>; rel=\"type\"",
                "<" + CONTAINER + ">; rel=\"type\"; anchor=\"/c/sub/\"");
        assertEquals(URI.create("https://s.example/c/r?page=2"), Links.first(h, R, "next"));
        assertFalse(Links.hasType(h, R, CONTAINER), "the Container type is about /c/sub/");
        assertTrue(Links.hasType(h, R, "https://www.w3.org/ns/lws#DataResource"));
    }
}
