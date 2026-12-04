-- A container can feed a second watchlist product: a product naming version_env may share an image pattern with the
-- image's own product and reads its version from that variable (the wordpress image carries PHP in PHP_VERSION). The
-- primary assignment stays on host_image; this table holds only the further ones, each with a version, and feeds
-- running_version like a primary.

-- 0007 named host_image's product index host_image_product; tables and indexes share one namespace in SQLite.
DROP INDEX host_image_product;
CREATE INDEX host_image_product_id ON host_image (product_id) WHERE product_id IS NOT NULL;

CREATE TABLE host_image_product (
    host_id        INTEGER NOT NULL,
    socket         TEXT NOT NULL,
    container      TEXT NOT NULL,
    product_id     TEXT NOT NULL REFERENCES product(id) ON DELETE CASCADE,
    version        TEXT NOT NULL,
    version_source TEXT NOT NULL,              -- 'env'
    PRIMARY KEY (host_id, socket, container, product_id),
    FOREIGN KEY (host_id, socket, container) REFERENCES host_image(host_id, socket, container) ON DELETE CASCADE
) STRICT;
CREATE INDEX host_image_product_product ON host_image_product (product_id);
