-- The image variables an agent reports (NGINX_VERSION=1.31.10) are a container's version source; a product's
-- version_env variable wins over tag and label. Stored so a restart's remap can derive the version again without a report; the source is stored so the UI
-- can show where a version came from.

-- version_env = JSON object of the reported variables; '' = none.
ALTER TABLE host_image ADD COLUMN version_env TEXT NOT NULL DEFAULT '';
-- version_source = 'tag', 'label' or 'env'; '' = version unknown.
ALTER TABLE host_image ADD COLUMN version_source TEXT NOT NULL DEFAULT '';
