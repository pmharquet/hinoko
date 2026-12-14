-- Activity entries kept the clone URL as typed, credentials included (#151).
-- Strip the user and password of http(s) URLs; a bare SSH user stays.
UPDATE activity
SET details = jsonb_set(
    details,
    '{url}',
    to_jsonb(regexp_replace(details->>'url', '^(https?://)[^/@]*@', '\1', 'i'))
)
WHERE details->>'url' ~* '^https?://[^/@]*@';
