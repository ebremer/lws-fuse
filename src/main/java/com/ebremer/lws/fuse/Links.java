package com.ebremer.lws.fuse;

import java.net.URI;
import java.net.http.HttpHeaders;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Parses HTTP {@code Link} headers (RFC 8288), which LWS uses for pagination
 * ({@code rel="next"}), resource types ({@code rel="type"}), containment ({@code rel="up"}) and
 * the storage ({@code rel="https://www.w3.org/ns/lws#storage"}). The client follows {@code next},
 * reads {@code type}, and follows {@code linkset} and the storage link to move resources and to
 * check a {@code 401}'s authorization server discovery.
 *
 * <p>Only links about the resource itself are read. Since the core draft of 14 December 2026
 * (w3c/lws-protocol#323), a response carries every link in the resource's linkset as a
 * {@code Link} header, user-defined links included, and those may have other anchors. A link
 * without an {@code anchor} is about the resource the response is for (RFC 8288 §3.2). A link
 * anchored at another resource, or at a fragment of this one, is not. For example, a
 * {@code rel="next"} anchored elsewhere is not the listing's next page.
 *
 * @author Erich Bremer
 */
public final class Links {

    /**
     * One link: its target and its {@code anchor} (both resolved against the response URI;
     * {@code anchor} is {@code null} when the link has none or it is malformed), relation types and
     * other parameters.
     */
    record Link(URI target, URI anchor, List<String> rels, Map<String, String> params) {
        boolean hasRel(String rel) {
            for (String r : rels) {
                if (r.equalsIgnoreCase(rel)) {
                    return true;
                }
            }
            return false;
        }

        /** Whether the link is about {@code resource}: it has no {@code anchor}, or one naming the resource itself. */
        boolean isAbout(URI resource) {
            return !params.containsKey("anchor") || isResource(anchor, resource);
        }
    }

    private Links() {
    }

    /**
     * Whether {@code uri}, a link's anchor, names {@code resource} itself: the same resource (see
     * {@link LWSClient#sameResource}) and no fragment, since {@code <r#it>} is another resource.
     */
    static boolean isResource(URI uri, URI resource) {
        return uri != null && uri.getRawFragment() == null && LWSClient.sameResource(uri, resource);
    }

    /** Every link in every {@code Link} header of a response to {@code requestUri}. */
    static List<Link> parse(HttpHeaders headers, URI requestUri) {
        List<Link> out = new ArrayList<>();
        for (String value : headers.allValues("Link")) {
            parseValue(value, requestUri, out);
        }
        return out;
    }

    /**
     * The target of the first link about the resource at {@code requestUri} (the response's URI)
     * with relation {@code rel}, or {@code null}.
     */
    public static URI first(HttpHeaders headers, URI requestUri, String rel) {
        for (Link l : parse(headers, requestUri)) {
            if (l.hasRel(rel) && l.isAbout(requestUri)) {
                return l.target();
            }
        }
        return null;
    }

    /** Whether any {@code rel="type"} link about the resource at {@code requestUri} targets {@code typeIri}. */
    static boolean hasType(HttpHeaders headers, URI requestUri, String typeIri) {
        for (Link l : parse(headers, requestUri)) {
            if (l.hasRel("type") && l.isAbout(requestUri) && l.target() != null && l.target().toString().equals(typeIri)) {
                return true;
            }
        }
        return false;
    }

    private static void parseValue(String s, URI base, List<Link> out) {
        int i = 0;
        int n = s.length();
        while (i < n) {
            int lt = s.indexOf('<', i);
            if (lt < 0) {
                return;
            }
            int gt = s.indexOf('>', lt + 1);
            if (gt < 0) {
                return;
            }
            URI target = resolve(base, s.substring(lt + 1, gt).trim());
            Map<String, String> params = new LinkedHashMap<>();
            i = gt + 1;
            // parameters: ; name=value | ; name="quoted value" | ; name — up to the next top-level ','
            while (i < n) {
                char c = s.charAt(i);
                if (c == ',') {
                    i++;
                    break;
                }
                if (c != ';') {
                    i++;
                    continue;
                }
                i++;
                int nameStart = i;
                while (i < n && s.charAt(i) != '=' && s.charAt(i) != ';' && s.charAt(i) != ',') {
                    i++;
                }
                String name = s.substring(nameStart, i).trim().toLowerCase(Locale.ROOT);
                String value = "";
                if (i < n && s.charAt(i) == '=') {
                    i++;
                    while (i < n && s.charAt(i) == ' ') {
                        i++;
                    }
                    if (i < n && s.charAt(i) == '"') {
                        StringBuilder v = new StringBuilder();
                        i++;
                        while (i < n && s.charAt(i) != '"') {
                            if (s.charAt(i) == '\\' && i + 1 < n) {
                                i++;
                            }
                            v.append(s.charAt(i++));
                        }
                        i++;   // closing quote
                        value = v.toString();
                    } else {
                        int vs = i;
                        while (i < n && s.charAt(i) != ';' && s.charAt(i) != ',') {
                            i++;
                        }
                        value = s.substring(vs, i).trim();
                    }
                }
                if (!name.isEmpty()) {
                    params.putIfAbsent(name, value);
                }
            }
            String rel = params.getOrDefault("rel", "");
            String a = params.get("anchor");
            // an empty anchor is the base itself (URI.resolve would drop its last segment)
            URI anchor = a == null ? null : a.isBlank() ? base : resolve(base, a.trim());
            out.add(new Link(target, anchor, rel.isBlank() ? List.of() : Arrays.asList(rel.trim().split("\\s+")), params));
        }
    }

    private static URI resolve(URI base, String ref) {
        try {
            return base == null ? URI.create(ref) : base.resolve(URI.create(ref));
        } catch (IllegalArgumentException malformed) {
            return null;
        }
    }
}
