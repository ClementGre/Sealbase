-- Sealbase v0.4 — see doc/SPEC.md. Additive only: every existing row stays valid.

-- 1. Optional display name, chosen by the user and shown to people they share
--    apps with instead of the bare username. Plaintext server metadata, like
--    the username itself.
ALTER TABLE users ADD COLUMN display_name TEXT
    CHECK (display_name IS NULL OR char_length(display_name) BETWEEN 1 AND 64);

-- 2. Invite note: a small blob the owner seals to the recipient's public key
--    (sealed_box), so the recipient can see what they're invited to (e.g. the
--    app's name) before accepting, without the server handing out the DEK.
--    Opaque to the server; cleared once the invite is accepted.
ALTER TABLE apps_access ADD COLUMN invite_note BYTEA
    CHECK (invite_note IS NULL OR octet_length(invite_note) <= 4096);
