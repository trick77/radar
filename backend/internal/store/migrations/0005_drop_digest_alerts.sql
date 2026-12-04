-- The weekly digest is gone: a digest still pending from before would otherwise go out once. Sent and given-up
-- digest rows stay as history.
DELETE FROM alert WHERE dedup LIKE 'digest:%' AND sent_at IS NULL AND gave_up_at IS NULL;
