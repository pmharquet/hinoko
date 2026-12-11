ALTER TABLE users ADD COLUMN time_zone TEXT;
ALTER TABLE users ADD COLUMN date_format TEXT CHECK (date_format IN ('dmy', 'mdy', 'ymd'));
ALTER TABLE users ADD COLUMN time_format TEXT CHECK (time_format IN ('h12', 'h24'));
