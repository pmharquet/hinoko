-- The DNS zones the operator declares for the tunnel (`example.com`): its
-- root vouches only for names under them, and the hub issues certificates and
-- answers DNS questions inside the tunnel for those names alone. None at
-- first: protected domains stay closed inside the tunnel until they are set.
ALTER TABLE settings ADD COLUMN tunnel_zones TEXT[] NOT NULL DEFAULT '{}';

-- The root made before zones vouched for any name: its key goes, with the
-- certificates it signed. The next root is made once zones are declared.
DELETE FROM tunnel_certificates;
DELETE FROM tunnel_ca;

-- The zones a root was made for, and its end: it is made again when the
-- zones change or before it ends.
ALTER TABLE tunnel_ca
    ADD COLUMN zones     TEXT[] NOT NULL,
    ADD COLUMN not_after TIMESTAMPTZ NOT NULL;
