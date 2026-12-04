-- The version a registry tag gives an image digest: a container running :latest without a version label or variable
-- takes the version of the tag that carries the same digest. Written by the inventory's resolver, read by every
-- report and remap of such an image, so a restart or a second host needs no registry call. A digest never changes
-- its content: a hit is kept for good, a miss is asked again after a while. Rows whose digest no host_image holds any
-- more are deleted by the inventory sweep.

-- version = '' = asked, no tag had the digest; checked_at = unix seconds of the last answer.
CREATE TABLE image_version (
    repository TEXT NOT NULL,                  -- normalised: docker.io/library/wordpress
    digest     TEXT NOT NULL,                  -- repo digest, sha256:...
    version    TEXT NOT NULL DEFAULT '',
    checked_at INTEGER NOT NULL,
    PRIMARY KEY (repository, digest)
) STRICT;
