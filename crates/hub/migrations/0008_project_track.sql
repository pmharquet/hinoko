-- How each project follows its remote: NULL is the checked-out branch,
-- otherwise a JSON ProjectTrack such as {"kind":"release","pattern":"v*","stable_only":true}.
ALTER TABLE projects ADD COLUMN track JSONB;
