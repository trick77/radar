-- The version a registry tag gives an image digest: a container running :latest without a version label or variable
-- takes the version of the tag that carries the same digest. Written by the inventory's resolver, read by every
-- report and remap of such an image, so a restart or a second host needs no registry call. A digest never changes
-- its content: a hit is kept, a miss is asked again after a while. Keyed per product: the tags are read under the
-- product's version rule and majors, so one digest can be a hit for one product and a miss for another (an image
-- mapped to jdk-21 on one host and jdk-17 on another). Rows whose digest no host_image of that product holds any
-- more are deleted by the inventory sweep.

-- version = '' = asked, no tag had the digest; checked_at = unix seconds of the last answer; searched = how many of
-- the newest versions a miss asked so far (the search goes on with older ones), 0 with a hit or once it ran out.
CREATE TABLE image_version (
    repository TEXT NOT NULL,                  -- normalised: docker.io/library/wordpress
    digest     TEXT NOT NULL,                  -- repo digest, sha256:...
    product_id TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    version    TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL,
    searched   INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repository, digest, product_id)
) STRICT;

CREATE INDEX image_version_product ON image_version (product_id);
