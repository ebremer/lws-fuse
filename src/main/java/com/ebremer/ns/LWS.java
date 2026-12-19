package com.ebremer.ns;

import org.apache.jena.rdf.model.Property;
import org.apache.jena.rdf.model.Resource;
import org.apache.jena.rdf.model.ResourceFactory;

/**
 * W3C Linked Web Storage vocabulary — {@code https://www.w3.org/ns/lws#}.
 *
 * <p>Project-local vocabulary constants (a drop-in for the terms formerly provided by
 * {@code halcyon-core}), so the LWS client depends only on Jena, not on that artifact. Current as
 * of the LWS 1.0 vocabulary at w3c/lws-protocol {@code e72696c} (2026-12-18); member metadata
 * reuses {@code dcterms:modified}, a representation's {@code dcterms:format} and
 * {@code schema:size}, and the versions a service or capability implements
 * {@code dcterms:conformsTo}.
 *
 * @see <a href="https://w3c.github.io/lws-protocol/lws10-vocab/">LWS vocabulary</a>
 */
public final class LWS {

    private LWS() {
    }

    public static final String NS = "https://www.w3.org/ns/lws#";

    public static String getURI() {
        return NS;
    }

    // Classes
    public static final Resource StorageResource = ResourceFactory.createResource(NS + "StorageResource");
    public static final Resource Container = ResourceFactory.createResource(NS + "Container");
    public static final Resource DataResource = ResourceFactory.createResource(NS + "DataResource");
    public static final Resource Storage = ResourceFactory.createResource(NS + "Storage");
    public static final Resource StorageRoot = ResourceFactory.createResource(NS + "StorageRoot");
    public static final Resource OpenIdProvider = ResourceFactory.createResource(NS + "OpenIdProvider");
    /** A storage capability: clients may change a resource's {@code up} link, moving it between containers. */
    public static final Resource MoveResource = ResourceFactory.createResource(NS + "MoveResource");
    /** A representation of a data resource, described by its format and size (w3c/lws-protocol#277). */
    public static final Resource Representation = ResourceFactory.createResource(NS + "Representation");
    /**
     * A storage capability: container listings expose the {@link #properties} it names from each
     * member's auxiliary description resource (w3c/lws-protocol#323).
     */
    public static final Resource ExposedMetadata = ResourceFactory.createResource(NS + "ExposedMetadata");

    // Properties
    public static final Property items = ResourceFactory.createProperty(NS + "items");
    public static final Property totalItems = ResourceFactory.createProperty(NS + "totalItems");
    /** A contained data resource's {@link #Representation}s (w3c/lws-protocol#277). */
    public static final Property representations = ResourceFactory.createProperty(NS + "representations");
    public static final Property capability = ResourceFactory.createProperty(NS + "capability");
    /** The kinds of resource ({@code DataResource}, {@code Container}) a {@link #MoveResource} capability applies to. */
    public static final Property appliesTo = ResourceFactory.createProperty(NS + "appliesTo");
    /** Whether a storage keeps the URI of a moved resource. */
    public static final Property preservesIdentifier = ResourceFactory.createProperty(NS + "preservesIdentifier");
    /** The IRIs of the properties an {@link #ExposedMetadata} capability exposes in container listings. */
    public static final Property properties = ResourceFactory.createProperty(NS + "properties");
    /** Also the link relation that points from any storage resource to its storage. */
    public static final Property storage = ResourceFactory.createProperty(NS + "storage");

    // Terms of earlier drafts, read only for compatibility with servers that still use them.
    /** Earlier drafts' membership predicate; now {@link #items}. */
    public static final Property contains = ResourceFactory.createProperty(NS + "contains");
    /** Earlier drafts' in-body paging; pages are now linked with {@code Link: rel="first"/"next"} headers. */
    public static final Resource ContainerPage = ResourceFactory.createResource(NS + "ContainerPage");
    public static final Property first = ResourceFactory.createProperty(NS + "first");
    public static final Property last = ResourceFactory.createProperty(NS + "last");
    public static final Property next = ResourceFactory.createProperty(NS + "next");
    public static final Property prev = ResourceFactory.createProperty(NS + "prev");
    /** Earlier drafts' size and media type; now {@code schema:size} and {@code dcterms:format}. */
    public static final Property sizeInBytes = ResourceFactory.createProperty(NS + "sizeInBytes");
    public static final Property mediaType = ResourceFactory.createProperty(NS + "mediaType");
    /** Earlier drafts' metadata resource; the core now has an auxiliary description resource ({@code rel="describedby"}). */
    public static final Resource MetadataResource = ResourceFactory.createResource(NS + "MetadataResource");
    public static final Property tag = ResourceFactory.createProperty(NS + "tag");
    public static final Property partOf = ResourceFactory.createProperty(NS + "partOf");
    public static final Property representation = ResourceFactory.createProperty(NS + "representation");
}
