-- Sealbase v0.5 — see doc/SPEC.md §2.3 and §11. Additive only: every existing
-- row stays valid at wrap version 1; clients re-seal by rotating the DEK.

-- 1. X-Wing (ML-KEM-768 + X25519) key pair, next to the X25519 one. NULL until
--    the user's client creates it (registration, or the next login/unlock).
ALTER TABLE users ADD COLUMN kem_public_key      BYTEA;  -- plaintext, 1216 bytes
ALTER TABLE users ADD COLUMN wrapped_kem_privkey BYTEA;  -- Enc(UMK, seed), AAD=(username,"kem-privkey")
ALTER TABLE users ADD CONSTRAINT users_kem_key_check
    CHECK ((kem_public_key IS NULL) = (wrapped_kem_privkey IS NULL));

-- 2. How wrapped_dek and invite_note are sealed:
--    1 = X25519 sealed box, 2 = X-Wing around an X25519 sealed box.
ALTER TABLE apps_access ADD COLUMN wrap_version SMALLINT NOT NULL DEFAULT 1;
ALTER TABLE apps_access ADD CONSTRAINT apps_access_wrap_version_check CHECK (wrap_version IN (1, 2));

-- 3. A version 2 note carries about 1.2 kB of overhead: raise the cap so the
--    notes that fitted before still do.
ALTER TABLE apps_access DROP CONSTRAINT IF EXISTS apps_access_invite_note_check;
ALTER TABLE apps_access ADD CONSTRAINT apps_access_invite_note_check
    CHECK (invite_note IS NULL OR octet_length(invite_note) <= 8192);
