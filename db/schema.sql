-- MULTISIG.software — Database Schema (self-hosted Postgres + PostgREST)
-- Single canonical file. Safe to run on fresh or existing DB.

-- ── TABLES ───────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS wallets (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  chain_id      int NOT NULL,
  address       text NOT NULL,
  deployer      text NOT NULL,
  salt          numeric NOT NULL,
  name          text,
  threshold     smallint NOT NULL,
  owner_count   smallint NOT NULL,
  delay         int NOT NULL DEFAULT 0,
  executor      text NOT NULL DEFAULT '0x0000000000000000000000000000000000000000',
  nonce         int NOT NULL DEFAULT 0,
  created_at    timestamptz NOT NULL DEFAULT now(),
  created_block bigint,
  created_tx    text,
  UNIQUE (chain_id, address)
);

-- Add columns if migrating from older schema
ALTER TABLE wallets ADD COLUMN IF NOT EXISTS name text;

-- One vault is one row, however the address is cased.
--
-- The UNIQUE above is on the address as a *string*, and an Ethereum address has
-- no canonical case — EIP-55 checksums are a mixed-case spelling of the same
-- twenty bytes, and clients disagree about whether to store the checksummed or
-- the lowercased form. So the constraint let the same vault be registered twice,
-- once per spelling, each row with its own id, its own queue and its own
-- signatures. Two owners of one vault could then be coordinating in different
-- places, each seeing a queue the other did not.
--
-- Everything that looks a vault up already compares case-insensitively
-- (dbFindWallet's ilike, register_wallet's lower(), is_wallet_owner) precisely
-- because this constraint could not be relied on. This makes the storage agree
-- with the lookups, and the case-sensitive constraint is dropped rather than
-- left alongside: keeping both would enforce the weaker one for no benefit.
CREATE UNIQUE INDEX IF NOT EXISTS idx_wallets_chain_addr_ci ON wallets (chain_id, lower(address));
ALTER TABLE wallets DROP CONSTRAINT IF EXISTS wallets_chain_id_address_key;

CREATE INDEX IF NOT EXISTS idx_wallets_chain ON wallets (chain_id);

CREATE TABLE IF NOT EXISTS owners (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  wallet_id     uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  address       text NOT NULL,
  label         text,
  position      smallint NOT NULL DEFAULT 0,
  is_current    boolean NOT NULL DEFAULT true,
  added_at      timestamptz NOT NULL DEFAULT now(),
  added_block   bigint,
  removed_at    timestamptz,
  removed_block bigint
);

ALTER TABLE owners ADD COLUMN IF NOT EXISTS label text;

CREATE INDEX IF NOT EXISTS idx_owners_wallet ON owners (wallet_id) WHERE is_current = true;
CREATE INDEX IF NOT EXISTS idx_owners_address ON owners (address, is_current) WHERE is_current = true;
CREATE UNIQUE INDEX IF NOT EXISTS idx_owners_unique ON owners (wallet_id, address) WHERE is_current = true;

DO $$ BEGIN
  CREATE TYPE tx_status AS ENUM ('proposed', 'executing', 'queued', 'executed', 'cancelled', 'failed');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

-- 'stale' is a proposal that never happened: its nonce was consumed by
-- something else, or it left the on-chain queue by a route this client did not
-- observe. It used to be recorded as 'executed' with block 0, which put a row
-- that never ran into the history ledger under a green tick. Terminal, and
-- excluded from both the pending queue and the history view.
-- Run as its own statement: a new enum label cannot be USED in the transaction
-- that adds it, so nothing below may reference 'stale' at parse time (see the
-- tx_history view, which is written as a NOT IN for exactly that reason).
ALTER TYPE tx_status ADD VALUE IF NOT EXISTS 'stale';

CREATE TABLE IF NOT EXISTS transactions (
  id              uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  wallet_id       uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  chain_id        int NOT NULL,
  nonce           int NOT NULL,
  target          text NOT NULL,
  value           numeric NOT NULL DEFAULT 0,
  call_data       text NOT NULL DEFAULT '0x',
  tx_hash         text NOT NULL,
  status          tx_status NOT NULL DEFAULT 'proposed',
  threshold       smallint NOT NULL,
  description     text,
  proposed_by     text,
  proposed_at     timestamptz NOT NULL DEFAULT now(),
  eta             bigint,
  queued_at       timestamptz,
  queued_block    bigint,
  queue_tx        text,
  executed_at     timestamptz,
  executed_block  bigint,
  execution_tx    text,
  cancelled_at    timestamptz,
  cancelled_by    text,
  -- Identity is the EIP-712 digest, and ONLY the digest. There is deliberately
  -- no UNIQUE (wallet_id, nonce): a nonce is contested, not owned. Several
  -- proposals can legitimately be built against the same nonce — two owners
  -- racing, and every cancel/reject/accelerate companion, which must be signed
  -- over the LIVE nonce and so lands on top of whatever ordinary proposal is
  -- already sitting there. While that constraint existed, propose_tx returned
  -- NULL for the second of them and the caller's signature was dropped on the
  -- floor: REJECT could never be raised at all (it is always built at the nonce
  -- of the very proposal it skips), and CANCEL failed whenever the queue held
  -- an unqueued proposal — that is, exactly when the brake is needed.
  -- Only one of a contested set can ever execute; the losers are pruned to
  -- 'stale' once the chain moves past them.
  UNIQUE (chain_id, tx_hash)
);

ALTER TABLE transactions ADD COLUMN IF NOT EXISTS queue_tx text;
-- Migration for databases created before the constraint was dropped.
ALTER TABLE transactions DROP CONSTRAINT IF EXISTS transactions_wallet_id_nonce_key;

-- A digest identifies a proposal WITHIN its vault and nonce, not globally.
-- See propose_tx for why the global version was a denial of service: it let one
-- anonymous request take a (chain_id, tx_hash) pair and make a specific
-- proposal — a cancel companion, say — permanently unrecordable by its real
-- owners. Created before the old constraint is dropped so the table is never
-- momentarily unprotected.
CREATE UNIQUE INDEX IF NOT EXISTS idx_tx_identity ON transactions (chain_id, wallet_id, nonce, tx_hash);
ALTER TABLE transactions DROP CONSTRAINT IF EXISTS transactions_chain_id_tx_hash_key;

CREATE INDEX IF NOT EXISTS idx_tx_wallet_status ON transactions (wallet_id, status);
-- Was served by the dropped UNIQUE; the queue and the prune both filter on it.
CREATE INDEX IF NOT EXISTS idx_tx_wallet_nonce ON transactions (wallet_id, nonce);
CREATE INDEX IF NOT EXISTS idx_tx_chain ON transactions (chain_id);
CREATE INDEX IF NOT EXISTS idx_tx_proposed_by ON transactions (proposed_by);

DO $$ BEGIN
  CREATE TYPE sig_type AS ENUM ('ecdsa', 'approval', 'sender');
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS signatures (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  tx_id       uuid NOT NULL REFERENCES transactions ON DELETE CASCADE,
  signer      text NOT NULL,
  sig_type    sig_type NOT NULL DEFAULT 'ecdsa',
  signature   text NOT NULL,
  signed_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tx_id, signer)
);

CREATE INDEX IF NOT EXISTS idx_sigs_tx ON signatures (tx_id);

-- One signer is one signature, however the address is cased.
--
-- The same reasoning as idx_wallets_chain_addr_ci above, and the same defect:
-- the UNIQUE is on the signer as a *string*, while everything that reads it
-- folds case — is_wallet_writer, remove_signature, and tx_summary's join onto
-- owners. So `0xAbCd…` and `0xabcd…` were two rows for one signer, and
-- add_signature's ON CONFLICT (tx_id, signer) could not see the first from the
-- second: the second call inserted beside it instead of replacing it.
--
-- That is not a cosmetic duplicate. tx_summary counts signature rows and folds
-- case on the join, so both rows match the one owner and sig_count reports two.
-- `ready` is derived from that count against the threshold (see the view), so a
-- proposal announces quorum at half the signatures it actually has. This client
-- happens to survive it — verifySigs dedupes on lower(signer) before it packs
-- anything for the chain — but the stored state is wrong and the view's own
-- contract is what other clients read.
--
-- Duplicates are cleared before the index is built rather than after, because a
-- CREATE UNIQUE INDEX that fails here takes the rest of this file down with it.
-- The newest row per (tx_id, lower(signer)) is the one kept: add_signature's
-- update semantics are last-write-wins, so that is the row a caller who signed
-- twice believes is stored.
DELETE FROM signatures s USING signatures dup
 WHERE s.tx_id = dup.tx_id
   AND lower(s.signer) = lower(dup.signer)
   AND (s.signed_at, s.id) < (dup.signed_at, dup.id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_sigs_tx_signer_ci ON signatures (tx_id, lower(signer));
ALTER TABLE signatures DROP CONSTRAINT IF EXISTS signatures_tx_id_signer_key;

CREATE TABLE IF NOT EXISTS approvals (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  wallet_id     uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  chain_id      int NOT NULL,
  owner         text NOT NULL,
  tx_hash       text NOT NULL,
  approved      boolean NOT NULL DEFAULT true,
  block_number  bigint,
  approval_tx   text,
  updated_at    timestamptz NOT NULL DEFAULT now(),
  UNIQUE (wallet_id, owner, tx_hash)
);

-- One owner's stance on one digest is one row, however the address is cased.
--
-- Same defect as idx_sigs_tx_signer_ci, and here it inverts a boolean rather
-- than inflating a count. record_approval upserts on (wallet_id, owner,
-- tx_hash); an owner who approved as `0xAbCd…` and later revoked as `0xabcd…`
-- did not update that row, they inserted a second one beside it. The revocation
-- is stored, the approval survives untouched, and idx_approvals_hash — which is
-- partial on `approved = true` — still indexes the owner as approving. The
-- record says both at once, and the half of it that any reader sees is whichever
-- row they reach first.
DELETE FROM approvals a USING approvals dup
 WHERE a.wallet_id = dup.wallet_id
   AND a.tx_hash = dup.tx_hash
   AND lower(a.owner) = lower(dup.owner)
   AND (a.updated_at, a.id) < (dup.updated_at, dup.id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_approvals_owner_ci ON approvals (wallet_id, lower(owner), tx_hash);
ALTER TABLE approvals DROP CONSTRAINT IF EXISTS approvals_wallet_id_owner_tx_hash_key;

CREATE INDEX IF NOT EXISTS idx_approvals_hash ON approvals (tx_hash) WHERE approved = true;

DO $$ BEGIN
  CREATE TYPE config_event AS ENUM (
    'init', 'threshold_changed', 'delay_changed',
    'executor_changed', 'owner_added', 'owner_removed'
  );
EXCEPTION WHEN duplicate_object THEN NULL;
END $$;

CREATE TABLE IF NOT EXISTS config_log (
  id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  wallet_id     uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  event         config_event NOT NULL,
  block_number  bigint,
  tx_hash       text,
  threshold     smallint,
  delay         int,
  executor      text,
  owner_count   smallint,
  subject       text,
  created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_config_wallet ON config_log (wallet_id, created_at);

-- ── INPUT VALIDATION ─────────────────────────────────────────────
-- Every write below arrives through a SECURITY DEFINER function that any
-- anonymous browser can call, and until these existed the arguments were taken
-- entirely on trust: a 1MB description, a `target` of 'not-an-address-at-all',
-- a negative `value`, calldata that is not hex. None of it can make the vault
-- do anything — the chain is the authority and the client re-derives every
-- digest — but all of it lands in this database and stays there, and on a
-- 256mb instance a loop that writes megabyte descriptions is the whole attack.
--
-- Shapes, not semantics: an address is 20 hex bytes, a digest is 32, a wei
-- amount is a non-negative integer, and free text has a ceiling. Anything that
-- fails these could not have come from this app and could not correspond to
-- anything on chain.
--
-- Added NOT VALID deliberately. That does NOT mean unenforced — it enforces on
-- every INSERT and UPDATE from here on; it only skips the retroactive scan of
-- rows a previous schema already accepted. That matters because this file is
-- applied by hand to a live database which may well be holding junk that
-- predates the constraint, and a migration that fails is a migration that never
-- ran (see the tx_history note above). The consequence, stated so it is not a
-- surprise: a legacy row that violates one of these is frozen — Postgres
-- re-checks every constraint on a row when any column of it is updated — so it
-- can still be read, but not modified, until it is cleaned up by hand.
--
-- Wrapped in DO/EXCEPTION rather than IF NOT EXISTS because ADD CONSTRAINT has
-- no such clause, and this file must apply twice in a row without error.
--
-- Which has a consequence worth stating plainly, because it is the opposite of
-- what re-applying this file looks like it does: the loop swallows
-- duplicate_object, so a constraint that ALREADY EXISTS IS LEFT EXACTLY AS IT
-- WAS. Editing an expression above and re-running this file changes nothing.
-- Any constraint whose expression is revised has to be dropped first, here,
-- where the two other migrations of this kind already sit.
ALTER TABLE transactions DROP CONSTRAINT IF EXISTS tx_calldata_fmt;  -- 16384 -> 65536 chars

DO $$
DECLARE
  ADDR  CONSTANT text := '^0x[0-9a-fA-F]{40}$';
  HASH  CONSTANT text := '^0x[0-9a-fA-F]{64}$';
  c record;
BEGIN
  FOR c IN SELECT * FROM (VALUES
    -- wallets
    ('wallets','wallets_address_fmt',  format('address ~ %L', ADDR)),
    ('wallets','wallets_deployer_fmt', format('deployer ~ %L', ADDR)),
    ('wallets','wallets_executor_fmt', format('executor ~ %L', ADDR)),
    -- created_tx is written as '' by the auto-register path (a vault reached by
    -- address was not deployed by this client, so there is no deploy tx).
    ('wallets','wallets_created_tx_fmt', format('created_tx IS NULL OR created_tx = '''' OR created_tx ~ %L', HASH)),
    ('wallets','wallets_salt_int',     'salt >= 0 AND salt = trunc(salt)'),
    ('wallets','wallets_chain_pos',    'chain_id > 0'),
    ('wallets','wallets_counts_sane',  'threshold >= 0 AND owner_count >= 0 AND delay >= 0 AND nonce >= 0'),
    ('wallets','wallets_name_len',     'name IS NULL OR length(name) <= 128'),
    -- owners
    ('owners','owners_address_fmt',    format('address ~ %L', ADDR)),
    ('owners','owners_label_len',      'label IS NULL OR length(label) <= 64'),
    ('owners','owners_position_sane',  'position >= 0'),
    -- transactions
    ('transactions','tx_chain_pos',    'chain_id > 0'),
    ('transactions','tx_nonce_sane',   'nonce >= 0'),
    ('transactions','tx_target_fmt',   format('target ~ %L', ADDR)),
    ('transactions','tx_value_int',    'value >= 0 AND value = trunc(value)'),
    -- Even-length hex, with a ceiling that stops the column being used as free
    -- storage. The ceiling counts CHARACTERS, because that is what a text column
    -- stores: two per byte, plus the leading 0x. The previous 16384 was written
    -- as "16KB of calldata" and was in fact 8KB of it, and 8KB is not the
    -- comfortable headroom that reasoning assumed — a single self-call batch
    -- registering six tokens, each leg carrying an inline SVG, encodes to 9.9KB
    -- and was refused. 65536 characters is 32KB of calldata, which is the number
    -- the original note meant to leave room for, doubled.
    --
    -- What actually bounds storage is not this: propose_tx caps a vault at
    -- 20,000 rows outright, and the rate limit is keyed on vault AND client_ip.
    -- This is the per-row shape check, and a shape check set below what the app
    -- legitimately builds is a bug rather than a defence.
    ('transactions','tx_calldata_fmt', 'call_data ~ ''^0x([0-9a-fA-F]{2})*$'' AND length(call_data) <= 65536'),
    ('transactions','tx_hash_fmt',     format('tx_hash ~ %L', HASH)),
    ('transactions','tx_threshold_sane','threshold >= 0'),
    ('transactions','tx_desc_len',     'description IS NULL OR length(description) <= 512'),
    ('transactions','tx_proposed_by_fmt', format('proposed_by IS NULL OR proposed_by ~ %L', ADDR)),
    ('transactions','tx_cancelled_by_fmt',format('cancelled_by IS NULL OR cancelled_by ~ %L', ADDR)),
    ('transactions','tx_exec_tx_fmt',  format('execution_tx IS NULL OR execution_tx = '''' OR execution_tx ~ %L', HASH)),
    ('transactions','tx_queue_tx_fmt', format('queue_tx IS NULL OR queue_tx = '''' OR queue_tx ~ %L', HASH)),
    ('transactions','tx_eta_sane',     'eta IS NULL OR eta >= 0'),
    -- signatures: one ECDSA sig is 0x + 130 hex; the sender-slot encoding is the
    -- same width. The ceiling is generous and still finite.
    ('signatures','sigs_signer_fmt',   format('signer ~ %L', ADDR)),
    ('signatures','sigs_sig_fmt',      'signature ~ ''^0x[0-9a-fA-F]*$'' AND length(signature) <= 512'),
    -- approvals
    ('approvals','appr_owner_fmt',     format('owner ~ %L', ADDR)),
    ('approvals','appr_hash_fmt',      format('tx_hash ~ %L', HASH)),
    ('approvals','appr_tx_fmt',        format('approval_tx IS NULL OR approval_tx = '''' OR approval_tx ~ %L', HASH)),
    ('approvals','appr_chain_pos',     'chain_id > 0'),
    -- config_log
    ('config_log','cfg_subject_fmt',   format('subject IS NULL OR subject ~ %L', ADDR)),
    ('config_log','cfg_tx_fmt',        format('tx_hash IS NULL OR tx_hash = '''' OR tx_hash ~ %L', HASH))
  ) AS t(tbl, name, expr)
  LOOP
    BEGIN
      EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s) NOT VALID', c.tbl, c.name, c.expr);
    EXCEPTION WHEN duplicate_object OR duplicate_table THEN NULL;
    END;
  END LOOP;
END $$;

-- ── RATE LIMITING ────────────────────────────────────────────────
-- Shapes and ceilings bound how big one write can be. They do nothing about how
-- MANY, and every write function here is reachable without credentials, so the
-- remaining lever is a counter.
--
-- Not granted to anon in any form: the table has no grant, and rate_gate is
-- called only from inside the SECURITY DEFINER functions, which run as the
-- owner. A caller cannot read its own budget, reset it, or call the gate
-- directly.
CREATE TABLE IF NOT EXISTS write_rate (
  bucket       text PRIMARY KEY,
  window_start timestamptz NOT NULL DEFAULT now(),
  n            int NOT NULL DEFAULT 0
);
ALTER TABLE write_rate ENABLE ROW LEVEL SECURITY; -- no policy: nothing may read it

-- The client address, taken from the RIGHTMOST entry of X-Forwarded-For.
-- Deliberately not the leftmost: a client can send its own XFF header and the
-- proxy appends rather than replaces, so the left of that list is attacker
-- text and only the last hop — the one Render itself wrote — is evidence.
-- Returns 'unknown' when there is no header at all, which buckets every such
-- caller together rather than giving each an unlimited private budget.
CREATE OR REPLACE FUNCTION client_ip() RETURNS text AS $$
  SELECT COALESCE(
    NULLIF(btrim(split_part(
      current_setting('request.headers', true)::json->>'x-forwarded-for',
      ',',
      array_length(string_to_array(
        current_setting('request.headers', true)::json->>'x-forwarded-for', ','), 1)
    )), ''),
    'unknown');
$$ LANGUAGE sql STABLE;

-- Every bucket is keyed on the vault AND the caller, never on the vault alone.
--
-- Keyed on the vault alone, this limiter was a weapon rather than a shield. The
-- write functions are anon-callable and authenticate by a claimed address, and
-- owner addresses are public — so a stranger could POST propose_tx sixty times
-- in a minute for a vault they have nothing to do with, and the vault's real
-- owners got 'Rate limit exceeded' for the rest of that minute. Nothing was
-- forged and nothing had to be: the budget was shared, so spending it was
-- enough.
--
-- It is the one forgery the client cannot absorb. A planted proposal is hidden,
-- a buried one is restored from the chain, a forged approval is not counted —
-- all of that happens on read, where there is something to inspect. A write
-- that was refused left nothing to inspect, and the owners simply could not act.
-- Worst against the cancel path, where the minutes are the point.
--
-- Adding the caller costs nothing a real client will notice — owners are on
-- different connections, and one owner's own burst (loadVaultQueue prunes up to
-- TERMINAL_RECHECK rows in a loop) sits well inside its own budget. An attacker
-- now spends only their own, and buying more means buying addresses.
--
-- The per-vault ceiling this replaces was never what bounded storage: propose_tx
-- caps a vault at 20,000 rows outright, which is the check that actually holds
-- the disk, and it is untouched by any of this.
--
-- client_ip() reads the rightmost X-Forwarded-For entry — the hop Render itself
-- wrote — so it cannot be spoofed by a client appending its own header. Callers
-- arriving with no header at all share the 'unknown' bucket, which is the
-- conservative direction: they are limited together rather than each handed a
-- private, unlimited budget.

-- Raises once the bucket is over budget for the window.
--
-- The RAISE aborts the transaction, which rolls back this call's own increment
-- — so a bucket at its ceiling stops advancing rather than climbing. That is
-- the intended behaviour and not a leak: every call past the ceiling still
-- re-reaches it and still raises, for as long as the window holds.
CREATE OR REPLACE FUNCTION rate_gate(p_bucket text, p_max int, p_window interval)
RETURNS void AS $$
DECLARE cur int;
BEGIN
  INSERT INTO write_rate AS w (bucket, window_start, n)
  VALUES (p_bucket, now(), 1)
  ON CONFLICT (bucket) DO UPDATE SET
    window_start = CASE WHEN w.window_start < now() - p_window THEN now() ELSE w.window_start END,
    n            = CASE WHEN w.window_start < now() - p_window THEN 1    ELSE w.n + 1      END
  RETURNING w.n INTO cur;

  IF cur > p_max THEN
    RAISE EXCEPTION 'Rate limit exceeded for % — slow down', p_bucket
      USING ERRCODE = 'too_many_connections';
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Rows accumulate one per bucket and are only useful inside their window.
-- Swept opportunistically by register_wallet so nothing external has to run.
CREATE OR REPLACE FUNCTION rate_sweep() RETURNS void AS $$
  DELETE FROM write_rate WHERE window_start < now() - interval '1 hour';
$$ LANGUAGE sql SECURITY DEFINER;

-- ── VIEWS ────────────────────────────────────────────────────────

-- Dropped, not replaced. CREATE OR REPLACE VIEW only accepts a new definition
-- whose column list *starts with* the existing one — same names, same order,
-- same types, new columns appended at the end. Anything else is an error.
--
-- tx_history was missing from this block, and its column list had changed:
-- queue_tx was inserted between execution_tx and cancelled_at, and sort_ts added.
-- So on any database that already had the old view, that one statement failed —
-- and because this file is applied as a single transaction, it took the whole
-- migration with it. Everything below this point silently never ran: the RLS
-- policies, and every function. The database went on serving the previous
-- schema's propose_tx (a bare ON CONFLICT DO NOTHING that returns NULL instead
-- of resolving or raising), a four-argument mark_queued the client no longer
-- calls, no prune_tx at all, and a transactions table still carrying the
-- UNIQUE (wallet_id, nonce) the ALTER above exists to remove.
--
-- What that looked like from the app: every proposal raised at a nonce that
-- already held a companion row — which is every REJECT, and every CANCEL or
-- ACCELERATE with an ordinary proposal beside it — came back "NONCE IN USE",
-- because the old propose_tx swallowed the unique violation and returned
-- nothing. The brake could not be pulled at the moment it was needed.
--
-- So: every view is dropped before it is created. A view's shape is not stable
-- across releases and CREATE OR REPLACE is not a migration.
DROP VIEW IF EXISTS pending_txs; -- legacy, removed
DROP VIEW IF EXISTS tx_summary;
DROP VIEW IF EXISTS my_wallets;
DROP VIEW IF EXISTS tx_history;

CREATE OR REPLACE VIEW my_wallets AS
  SELECT
    w.id, w.chain_id, w.address, w.name, w.threshold, w.owner_count,
    w.delay, w.executor, w.nonce,
    o.address AS owner
  FROM wallets w
  JOIN owners o ON o.wallet_id = w.id AND o.is_current = true;

-- Only signatures from CURRENT owners count toward quorum. A signer removed
-- after signing leaves a stale row that would otherwise inflate sig_count and
-- falsely mark a tx "ready" (the on-chain execute would then revert). The
-- LEFT JOIN to owners lets us FILTER those out while still returning txs with
-- zero valid sigs.
CREATE OR REPLACE VIEW tx_summary AS
  SELECT
    t.*,
    count(s.id) FILTER (WHERE o.id IS NOT NULL) AS sig_count,
    t.threshold AS sigs_needed,
    count(s.id) FILTER (WHERE o.id IS NOT NULL) >= t.threshold AS ready,
    CASE
      WHEN t.status = 'queued' AND t.eta IS NOT NULL
        THEN t.eta <= extract(epoch FROM now())
      ELSE false
    END AS queue_ready
  FROM transactions t
  LEFT JOIN signatures s ON s.tx_id = t.id
  LEFT JOIN owners o
    ON o.wallet_id = t.wallet_id
   AND lower(o.address) = lower(s.signer)
   AND o.is_current = true
  GROUP BY t.id;

CREATE OR REPLACE VIEW tx_history AS
  SELECT
    t.id, t.wallet_id, t.nonce, t.target, t.value, t.call_data,
    t.tx_hash, t.status, t.description, t.proposed_by,
    t.proposed_at, t.eta, t.executed_at, t.executed_block,
    t.execution_tx, t.queue_tx, t.cancelled_at, t.cancelled_by,
    -- Single sortable timestamp so clients can order deterministically.
    -- PostgREST does not preserve a view's internal ORDER BY, so callers
    -- must order explicitly on this column (see dbGetHistory).
    COALESCE(t.executed_at, t.cancelled_at) AS sort_ts
  FROM transactions t
  -- Everything terminal, stated as the complement of the live states so this
  -- view carries no literal of the 'stale' label — which cannot be referenced
  -- in the transaction that adds it to the enum above.
  WHERE t.status NOT IN ('proposed', 'executing', 'queued')
  ORDER BY COALESCE(t.executed_at, t.cancelled_at) DESC;

-- ── RLS ──────────────────────────────────────────────────────────

ALTER TABLE wallets ENABLE ROW LEVEL SECURITY;
ALTER TABLE owners ENABLE ROW LEVEL SECURITY;
ALTER TABLE transactions ENABLE ROW LEVEL SECURITY;
ALTER TABLE signatures ENABLE ROW LEVEL SECURITY;
ALTER TABLE approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE config_log ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS wallets_all ON wallets;
DROP POLICY IF EXISTS owners_all ON owners;
DROP POLICY IF EXISTS tx_all ON transactions;
DROP POLICY IF EXISTS sigs_all ON signatures;
DROP POLICY IF EXISTS approvals_all ON approvals;
DROP POLICY IF EXISTS config_all ON config_log;
DROP POLICY IF EXISTS wallets_read ON wallets;
DROP POLICY IF EXISTS owners_read ON owners;
DROP POLICY IF EXISTS tx_read ON transactions;
DROP POLICY IF EXISTS sigs_read ON signatures;
DROP POLICY IF EXISTS approvals_read ON approvals;
DROP POLICY IF EXISTS config_read ON config_log;

-- Read-only for anon role. All writes go through SECURITY DEFINER functions.
CREATE POLICY wallets_read ON wallets FOR SELECT USING (true);
CREATE POLICY owners_read ON owners FOR SELECT USING (true);
CREATE POLICY tx_read ON transactions FOR SELECT USING (true);
-- Rows are visible to everyone; the signature BYTES are not, and that is a
-- column grant in db/roles.sql rather than anything here. What this policy adds
-- is the other half: a caller who HAS proven an address sees only the vaults
-- that address co-signs on. Without it a read session would be a bypass rather
-- than a gate — anyone can sign as themselves, and if any proven address could
-- read every signature the proof would buy the attacker exactly what it was
-- meant to withhold.
--
-- No claim at all is the anonymous case, and it keeps every row: the count and
-- the signer list stay public, which is what tx_summary already reports and what
-- on-chain approvals largely reveal anyway. The bytes are unreachable for that
-- caller because the column is not granted.
-- Written out rather than calling is_wallet_writer, and that is not a style
-- choice: a policy is evaluated as the role running the query, and
-- is_wallet_writer is deliberately not granted to anon so that it cannot be
-- reached as an /rpc/ endpoint. Calling it here turned every anonymous read of
-- this table — and of any view that joins it — into "permission denied for
-- function is_wallet_writer", which is a failure that names nothing a reader
-- could act on. The tables this reads instead are ones anon may already select.
-- nullif before the cast, on both branches. PostgreSQL does not promise to
-- short-circuit OR, so the second operand is evaluated even when the first is
-- already true — and `''::jsonb` raises rather than returning null. An empty
-- claims setting is not hypothetical: it is what a client library or a future
-- PostgREST may leave behind where today there is nothing at all, and the
-- failure it produced was a hard error on every anonymous read of this table.
--
-- A token with claims but no address — one of the writer roles — matches
-- neither branch and sees nothing, which is right: those exist to write.
CREATE POLICY sigs_read ON signatures FOR SELECT USING (
  -- "carries no address", not "carries no claims". PostgREST hands an
  -- unauthenticated request an empty claims object rather than nothing at all,
  -- so testing for absent claims matched no anonymous request and hid every row
  -- from them — the signer list came back empty and tx_summary reported a
  -- signature count of zero on proposals that plainly had signatures. Only a
  -- token that names an address is scoped by one.
  nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'address' IS NULL
  OR EXISTS (
    SELECT 1 FROM transactions t
    JOIN owners o ON o.wallet_id = t.wallet_id
    WHERE t.id = signatures.tx_id
      AND lower(o.address) = lower(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'address')
  )
);
CREATE POLICY approvals_read ON approvals FOR SELECT USING (true);
CREATE POLICY config_read ON config_log FOR SELECT USING (true);

-- ── HELPERS ──────────────────────────────────────────────────────

-- Is this address a CURRENT owner? Used where currency is the question being
-- asked — which row to label, which set to show — and NOT as the write gate.
-- See is_wallet_writer below for why those are two different questions.
CREATE OR REPLACE FUNCTION is_wallet_owner(p_wallet_id uuid, p_address text)
RETURNS boolean AS $$
  SELECT EXISTS (
    SELECT 1 FROM owners
    WHERE wallet_id = p_wallet_id
      AND lower(address) = lower(p_address)
      AND is_current = true
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- The write gate. Deliberately WITHOUT `is_current`, and that is the whole
-- point of it.
--
-- Every function here authenticates by an address the caller supplies, against
-- an owner list that is public on chain and readable here. That is a claim, not
-- a credential, and it cannot be made into one without a signature — so none of
-- these checks stop a determined forger, and the client is written on that
-- assumption: it re-derives every digest and recovers every signature against
-- the chain's own owner set.
--
-- What the gate CAN do is decide whether the damage is recoverable, and while
-- it read `is_current` the answer was no. sync_wallet_state takes the new owner
-- set as an argument and rewrites the table with it, so one anonymous request
-- naming any real owner as its caller retired every one of them and installed
-- the sender instead. The victims then failed this check — they could not
-- propose, sign, or cancel; the vault left their dashboard (my_wallets joins on
-- is_current); and, worst of all, they could not put it back, because the
-- repair path is sync_wallet_state and register_wallet, and both asked the
-- table the attacker had just rewritten. Verified: a locked-out owner could
-- reach the vault by neither route. Recovery meant hand-editing the database.
--
-- Authorising on ever-having-been-an-owner breaks that loop. A retired owner
-- keeps write access, so the next ordinary page load repairs the record all by
-- itself — reloadVault calls dbSyncWalletState with the owner set it just read
-- from the chain, which restores the real owners and retires the impostor. The
-- attack degrades from permanent seizure to a defacement that heals on refresh.
--
-- The cost, stated plainly: an owner legitimately removed from a vault keeps
-- the ability to write to its coordination rows. That is not a new exposure —
-- anyone at all already has it, by naming a current owner — and it buys the
-- property that no anonymous request can ever take a vault away from the people
-- who own it. When these writes are properly authenticated, this should become
-- a check on the authenticated identity and the currency question moves here.
CREATE OR REPLACE FUNCTION is_wallet_writer(p_wallet_id uuid, p_address text)
RETURNS boolean AS $$
  SELECT EXISTS (
    SELECT 1 FROM owners
    WHERE wallet_id = p_wallet_id
      AND lower(address) = lower(p_address)
  );
$$ LANGUAGE sql SECURITY DEFINER STABLE;

-- ── FUNCTIONS ────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION register_wallet(
  p_chain_id int, p_address text, p_deployer text, p_salt numeric,
  p_owners text[], p_threshold smallint, p_delay int, p_executor text,
  p_block bigint, p_tx text,
  p_name text DEFAULT NULL, p_labels text[] DEFAULT NULL,
  p_nonce int DEFAULT 0
) RETURNS uuid AS $$
DECLARE
  w_id uuid;
  i int;
  existed boolean;
BEGIN
  -- Reached only through api/proposals.cjs, which reads the vault's owners,
  -- threshold, delay, executor and nonce from the contract and passes those —
  -- so every field below describes a multisig that exists, and an address with
  -- no code cannot be recorded at all.
  --
  -- The claim is checked as well as the grant. Being off anon's grant list is
  -- the gate; this is the belt, and it is here because a roles.sql that never
  -- got applied is not a hypothetical on this schema — it is how the proposal
  -- verifier sat inert for two months. A database missing the role fails closed
  -- rather than silently accepting anonymous registrations again.
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'registry_writer' THEN
    RAISE EXCEPTION 'A verified vault registration is required' USING ERRCODE = '42501';
  END IF;
  -- Bucketed on the caller rather than the vault: this is the one write that
  -- CREATES vaults, so a per-vault budget would be a fresh budget every time
  -- and no limit at all. Registration is a once-per-vault event (a deploy, or
  -- the first time one is opened by address), so a real client never approaches
  -- this.
  PERFORM rate_gate('reg:' || client_ip(), 60, interval '1 minute');
  PERFORM rate_sweep();

  IF p_owners IS NULL OR array_length(p_owners, 1) IS NULL THEN
    RAISE EXCEPTION 'Owner list must not be empty';
  END IF;
  IF array_length(p_owners, 1) > 100 THEN
    RAISE EXCEPTION 'Owner list too long';
  END IF;

  -- No address twice, however it is cased. idx_owners_unique is on the raw
  -- string, so ['0xAbCd…','0xabcd…'] was not a conflict — it was two current
  -- rows for one owner. tx_summary joins signatures onto owners with lower() on
  -- both sides, so one signature then matched both rows and sig_count counted
  -- it twice: a proposal announcing quorum at half the signatures it holds. An
  -- exact repeat instead raised a bare unique violation from inside the insert
  -- loop below, which is the same malformed input failing in a way that says
  -- nothing about what was wrong with it. No vault has a duplicate owner — the
  -- contract cannot hold one — so this is refused by name on both paths.
  IF (SELECT count(DISTINCT lower(o)) FROM unnest(p_owners) AS o) <> array_length(p_owners, 1) THEN
    RAISE EXCEPTION 'Owner list contains the same address twice';
  END IF;

  -- Deployer must be in the owner list (case-insensitive)
  IF NOT (SELECT lower(p_deployer) = ANY(SELECT lower(unnest(p_owners)))) THEN
    RAISE EXCEPTION 'Deployer must be an owner';
  END IF;

  -- Is this a registration or a re-registration? Asked before the upsert,
  -- because the answer decides whether the owner set below may be rewritten.
  -- Case-insensitive and oldest-first, matching how the client looks a wallet up
  -- (dbFindWallet): the uniqueness constraint is on the address as a *string*, so
  -- a database that collected a differently-cased pair before that was fixed must
  -- still resolve every caller to the same one of them.
  SELECT id INTO w_id FROM wallets
  WHERE chain_id = p_chain_id AND lower(address) = lower(p_address)
  ORDER BY created_at ASC LIMIT 1;
  existed := w_id IS NOT NULL;

  -- A vault that is already registered does not get its owner set replaced by
  -- whoever asks. This function is anon-callable and the owner list is one of
  -- its arguments, so ON CONFLICT DO UPDATE followed by an unconditional
  -- rewrite meant one HTTP request could retire every real owner of any vault
  -- in this database (is_current = false) and install the caller in their
  -- place. That is not a cosmetic edit: is_wallet_owner() is what gates every
  -- write function here, and my_wallets is what lists a vault on its owners'
  -- dashboards — so the real owners lost both their vault and their ability to
  -- propose, sign or cancel anything in it, while the caller gained all three.
  --
  -- Re-registration by someone who is already a current owner is the ordinary
  -- case (a re-deploy, a vault reached by address, a client resyncing) and is
  -- still allowed. For anyone else this degrades to a lookup: they get the
  -- wallet id, which is all a viewer needs, and change nothing.
  -- The owner-set test is skipped for a row that has no owner rows at all,
  -- which is not reachable through this file but would otherwise be a wallet
  -- nobody could ever re-register or write to again.
  -- is_wallet_writer, not is_wallet_owner: a caller the last owner-set rewrite
  -- retired is exactly who needs this path to work, because re-registering is
  -- one of the two ways a defaced vault gets put back.
  IF existed
     AND EXISTS (SELECT 1 FROM owners WHERE wallet_id = w_id)
     AND NOT is_wallet_writer(w_id, p_deployer) THEN
    RETURN w_id;
  END IF;

  INSERT INTO wallets (chain_id, address, deployer, salt, name, threshold, owner_count, delay, executor, nonce, created_block, created_tx)
  VALUES (p_chain_id, p_address, p_deployer, p_salt, p_name, p_threshold, array_length(p_owners, 1), p_delay, p_executor, p_nonce, p_block, p_tx)
  -- Inferred from idx_wallets_chain_addr_ci, matching the case-insensitive
  -- lookup a dozen lines above. Targeting (chain_id, address) instead would
  -- miss whenever the caller's spelling differed from the stored one — the
  -- SELECT would find the row, the upsert would not, and the INSERT would hit
  -- the case-insensitive index as a raw unique violation rather than an update.
  ON CONFLICT (chain_id, lower(address)) DO UPDATE SET
    threshold = EXCLUDED.threshold, delay = EXCLUDED.delay, executor = EXCLUDED.executor,
    owner_count = EXCLUDED.owner_count, nonce = GREATEST(wallets.nonce, EXCLUDED.nonce)
    -- `name` is deliberately absent from this list. A name reaches a vault on
    -- the INSERT above, when the vault is first recorded, and never afterwards.
    --
    -- This previously read COALESCE(wallets.name, EXCLUDED.name), on the theory
    -- that filling an empty name is harmless while overwriting one is not. It
    -- is not harmless: "empty" is a state any vault can be in — the auto-
    -- register path records vaults with no name at all, and a name cleared for
    -- any reason returns to it — so that rule left every unnamed vault writable
    -- by a caller who names a current owner, which the deployer argument does
    -- not prove. Whether a name is set is not a permission.
    --
    -- Renaming has its own RPC, and it verifies a signature.
  RETURNING id INTO w_id;

  -- Reconcile the owner set rather than replacing it wholesale.
  --
  -- This used to retire every current row and insert a fresh one per owner,
  -- which is the opposite of what sync_wallet_state does a few hundred lines
  -- below, and wrong in the same two ways that function's comment describes.
  --
  -- It destroyed labels. update_owner_label writes onto the current row; the
  -- next re-registration retired that row and inserted a replacement whose
  -- label came from p_labels — and p_labels is NULL on the path that matters,
  -- because loadSingleVaultData auto-registers a vault it reached by address
  -- with no labels to hand. So opening a vault by deep link could silently wipe
  -- every co-signer's hand-typed label ("TREASURER", "COLD KEY") for everyone,
  -- permanently, with nothing on screen to say it had happened. Note the
  -- wallets upsert above already takes care not to do this to `name`, via
  -- COALESCE(EXCLUDED.name, wallets.name); labels had no equivalent.
  --
  -- And it accumulated one dead row per owner per call, forever. That is the
  -- fuel for the multi-row revive that idx_owners_unique rejects — see
  -- sync_wallet_state — so a vault re-registered a few times could reach a
  -- state where its owner set could never be repaired again.
  --
  -- So: retire only the owners who are actually gone, revive or update the rest
  -- in place, and treat an absent label as "leave what is stored" rather than
  -- "set it to nothing". An explicitly empty string still clears it.
  UPDATE owners SET is_current = false, removed_at = now()
  WHERE wallet_id = w_id AND is_current = true
    AND NOT (lower(address) = ANY(SELECT lower(unnest(p_owners))));

  FOR i IN 1..array_length(p_owners, 1) LOOP
    -- Position only. Labels on an existing vault are not this call's to write,
    -- for the reason the name upsert above gives: an absent label is a state,
    -- not a permission, and p_labels arrives on a call whose caller is
    -- self-declared. They are set through the signed RPC.
    UPDATE owners SET position = i - 1
    WHERE wallet_id = w_id AND lower(address) = lower(p_owners[i]) AND is_current = true;

    IF NOT FOUND THEN
      -- Not currently an owner. Revive the most recently retired row for this
      -- address if there is one — it carries the label this owner last had —
      -- and only insert when there is genuinely nothing to revive. One row,
      -- chosen by id, for the same reason as in sync_wallet_state.
      -- The revived row keeps the label it was retired with, and takes none
      -- from the caller. Returning as an owner is not an occasion to be
      -- relabelled by whoever made the call.
      UPDATE owners SET
        is_current = true, removed_at = NULL, position = i - 1, added_block = p_block
      WHERE id = (
        SELECT id FROM owners
        WHERE wallet_id = w_id AND lower(address) = lower(p_owners[i]) AND is_current = false
        ORDER BY removed_at DESC NULLS LAST, id DESC LIMIT 1
      );

      IF NOT FOUND THEN
        -- The only path that takes a caller's label, and only while the vault
        -- itself is being recorded for the first time — the deploy flow, which
        -- carries the labels its operator just typed. An owner appearing on a
        -- vault that already exists gets none: that call is reachable by anyone.
        INSERT INTO owners (wallet_id, address, label, position, is_current, added_block)
        VALUES (w_id, p_owners[i],
                CASE WHEN NOT existed AND p_labels IS NOT NULL AND i <= array_length(p_labels, 1)
                     THEN NULLIF(p_labels[i], '') ELSE NULL END,
                i - 1, true, p_block);
      END IF;
    END IF;
  END LOOP;

  -- A vault is initialised once. The ON CONFLICT DO NOTHING that used to stand
  -- here could never fire — config_log's only unique constraint is its own
  -- generated primary key — so it read as de-duplication that did not exist,
  -- and every re-registration appended another 'init' to the journal. The
  -- config history is the one off-chain record of how a vault's policy changed
  -- over time; a vault shown initialising four times is that record disagreeing
  -- with itself. `existed` was already computed above, and it is the actual
  -- answer to the question the clause was reaching for.
  IF NOT existed THEN
    INSERT INTO config_log (wallet_id, event, block_number, tx_hash, threshold, delay, executor, owner_count)
    VALUES (w_id, 'init', p_block, p_tx, p_threshold, p_delay, p_executor, array_length(p_owners, 1));
  END IF;

  RETURN w_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Remove the legacy unsigned endpoint, including its old anonymous grant.
DROP FUNCTION IF EXISTS propose_tx(uuid, int, int, text, numeric, text, text, smallint, text, text);
CREATE OR REPLACE FUNCTION propose_tx(
  p_wallet_id uuid, p_chain_id int, p_nonce int,
  p_target text, p_value numeric, p_call_data text,
  p_tx_hash text, p_threshold smallint, p_proposed_by text,
  p_description text DEFAULT NULL, p_signature text DEFAULT NULL,
  p_sig_type sig_type DEFAULT 'ecdsa'
) RETURNS uuid AS $$
DECLARE
  t_id uuid;
  existing transactions%ROWTYPE;
BEGIN
  -- Only the verifier receives this role's JWT. It verifies the exact payload
  -- and current ownership on chain; the anonymous DB owner list is not proof.
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'proposal_writer' THEN
    RAISE EXCEPTION 'A verified proposer signature is required' USING ERRCODE = '42501';
  END IF;
  IF p_signature IS NULL OR p_signature !~ '^0x[0-9a-fA-F]{130}$'
     OR p_sig_type IS NULL OR p_sig_type NOT IN ('ecdsa', 'approval') THEN
    RAISE EXCEPTION 'A verified proposer signature is required';
  END IF;
  IF p_proposed_by IS NULL OR p_tx_hash IS NULL THEN
    RAISE EXCEPTION 'A proposer and transaction hash are required';
  END IF;
  IF p_chain_id IS DISTINCT FROM (SELECT chain_id FROM wallets WHERE id = p_wallet_id) THEN
    RAISE EXCEPTION 'Chain id does not match this vault';
  END IF;
  -- Normalize representations before the identity constraint is consulted.
  p_target := lower(p_target); p_call_data := lower(p_call_data);
  p_tx_hash := lower(p_tx_hash); p_proposed_by := lower(p_proposed_by);
  PERFORM rate_gate('propose:' || p_wallet_id::text || ':' || p_proposed_by, 60, interval '1 minute');
  IF (SELECT count(*) FROM transactions WHERE wallet_id = p_wallet_id) >= 20000 THEN
    RAISE EXCEPTION 'Too many transactions recorded for this vault';
  END IF;

  -- Old deployments accepted arbitrary tx_hash values. Lock and compare the
  -- full payload, so a pre-existing poisoned digest cannot receive a genuine
  -- signature over different fields. Do not silently treat it as this proposal.
  SELECT * INTO existing FROM transactions
    WHERE chain_id = p_chain_id AND wallet_id = p_wallet_id AND nonce = p_nonce
      AND lower(tx_hash) = p_tx_hash
    ORDER BY proposed_at, id LIMIT 1 FOR UPDATE;
  IF FOUND THEN
    IF lower(existing.target) IS DISTINCT FROM p_target OR existing.value IS DISTINCT FROM p_value
       OR lower(existing.call_data) IS DISTINCT FROM p_call_data THEN
      RAISE EXCEPTION 'Stored proposal conflicts with the signed transaction';
    END IF;
    t_id := existing.id;
  ELSE
    INSERT INTO transactions (wallet_id, chain_id, nonce, target, value, call_data, tx_hash, threshold, proposed_by, description)
    VALUES (p_wallet_id, p_chain_id, p_nonce, p_target, p_value, p_call_data, p_tx_hash, p_threshold, p_proposed_by, p_description)
    ON CONFLICT (chain_id, wallet_id, nonce, tx_hash) DO NOTHING
    RETURNING id INTO t_id;
    IF t_id IS NULL THEN
      SELECT * INTO existing FROM transactions
        WHERE chain_id = p_chain_id AND wallet_id = p_wallet_id AND nonce = p_nonce AND tx_hash = p_tx_hash
        FOR UPDATE;
      IF NOT FOUND OR lower(existing.target) IS DISTINCT FROM p_target OR existing.value IS DISTINCT FROM p_value
         OR lower(existing.call_data) IS DISTINCT FROM p_call_data THEN
        RAISE EXCEPTION 'Stored proposal conflicts with the signed transaction';
      END IF;
      t_id := existing.id;
    END IF;
  END IF;
  IF (SELECT status FROM transactions WHERE id = t_id) NOT IN ('proposed', 'executing', 'queued') THEN
    RAISE EXCEPTION 'That proposal is already executed, cancelled or superseded';
  END IF;

  -- The first proof and proposal commit together, or neither does. This does
  -- not call add_signature: that legacy RPC checks the mutable DB owner list.
  INSERT INTO signatures (tx_id, signer, sig_type, signature)
  VALUES (t_id, p_proposed_by, p_sig_type, lower(p_signature))
  ON CONFLICT (tx_id, lower(signer)) DO UPDATE SET
    signature = EXCLUDED.signature, sig_type = EXCLUDED.sig_type, signed_at = now();
  RETURN t_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- Also secure schema-only migrations. Never expose the new overload between
-- applying schema.sql and roles.sql, even on a fresh database.
REVOKE ALL ON FUNCTION propose_tx(uuid, int, int, text, numeric, text, text, smallint, text, text, text, sig_type) FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON FUNCTION propose_tx(uuid, int, int, text, numeric, text, text, smallint, text, text, text, sig_type) FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proposal_writer') THEN
    GRANT EXECUTE ON FUNCTION propose_tx(uuid, int, int, text, numeric, text, text, smallint, text, text, text, sig_type) TO proposal_writer;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION add_signature(
  p_tx_id uuid, p_signer text, p_signature text,
  p_sig_type sig_type DEFAULT 'ecdsa'
) RETURNS int AS $$
DECLARE
  cnt int;
  w_id uuid;
BEGIN
  SELECT wallet_id INTO w_id FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_signer) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('sig:' || w_id::text || ':' || client_ip(), 120, interval '1 minute');

  -- Terminal proposals do not take new signatures. remove_signature already
  -- restricts itself to these three statuses, on the reasoning that history is
  -- not edited after the fact — but the guard was only on the way out. A
  -- signature added to a cancelled, executed or stale proposal was accepted and
  -- could then never be withdrawn, which is that same hazard reached from the
  -- other side: a row appears against a settled proposal, in the record every
  -- co-signer reads, and the owner it names cannot take it back.
  IF NOT EXISTS (
    SELECT 1 FROM transactions
    WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued')
  ) THEN
    RAISE EXCEPTION 'Proposal is no longer open for signatures';
  END IF;

  -- Conflict target is the expression index, not the dropped constraint: an
  -- address has no canonical case, so `0xAbCd…` arriving after `0xabcd…` has to
  -- replace that signer's row rather than insert a second one beside it. See
  -- idx_sigs_tx_signer_ci.
  INSERT INTO signatures (tx_id, signer, sig_type, signature)
  VALUES (p_tx_id, p_signer, p_sig_type, p_signature)
  ON CONFLICT (tx_id, lower(signer)) DO UPDATE SET
    signer = EXCLUDED.signer,
    signature = EXCLUDED.signature, sig_type = EXCLUDED.sig_type, signed_at = now();

  SELECT count(*) INTO cnt FROM signatures WHERE tx_id = p_tx_id;
  RETURN cnt;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- p_caller is REQUIRED. It used to default to NULL, and the check was written
-- `IF p_caller IS NOT NULL AND NOT is_wallet_owner(...)` — so any caller that
-- simply omitted the argument skipped the check entirely. PostgREST fills
-- omitted named arguments from their defaults, which made this reachable from
-- an anonymous HTTP request: flip any proposal to executed and it leaves every
-- owner's queue while remaining live on chain. The same held for mark_queued.
--
-- Dropped first, because removing that default is exactly what CREATE OR REPLACE
-- will not do: "cannot remove parameter defaults from existing function". The
-- argument types are unchanged, so nothing here hinted that a replace would fail
-- — and on the database this was written for, it did, taking the rest of the
-- file down with it. The rule, for anything added below: a function needs an
-- explicit DROP whenever this release changes its arity, its argument types, its
-- return type, or its defaults. mark_queued has one for the same reason.
DROP FUNCTION IF EXISTS mark_executed(uuid, bigint, text, text);
CREATE OR REPLACE FUNCTION mark_executed(
  p_tx_id uuid, p_block bigint, p_execution_tx text,
  p_caller text
) RETURNS void AS $$
DECLARE
  w_id uuid;
  prev_status tx_status;
  moved int;
BEGIN
  SELECT wallet_id, status INTO w_id, prev_status FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('mark:' || w_id::text || ':' || client_ip(), 240, interval '1 minute');

  -- Only a LIVE proposal can become executed. Without this guard the update was
  -- unconditional, so a terminal row could be flipped back: a cancelled
  -- proposal — one an owner pulled the brake on — reappeared in the history
  -- ledger under a green tick with whatever block number the caller chose.
  -- Terminal is terminal; the chain has already spoken about that nonce.
  UPDATE transactions
  SET status = 'executed', executed_at = now(), executed_block = p_block, execution_tx = p_execution_tx
  WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued');
  GET DIAGNOSTICS moved = ROW_COUNT;
  IF moved = 0 THEN
    RETURN;
  END IF;

  -- Increment nonce for real executions only:
  -- Skip if queued (already incremented at queue time) or if block=0 (stale tx cleanup).
  -- Gated on the row having actually moved, which is what `moved` above buys:
  -- the update used to be unconditional, so calling this twice on the same row
  -- — a retry, or a loop — advanced the recorded nonce once per call for a
  -- single execution, and the record drifted arbitrarily far from the chain.
  IF prev_status != 'queued' AND p_block > 0 THEN
    UPDATE wallets SET nonce = nonce + 1 WHERE id = w_id;
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Retire a proposal that never ran: its nonce was consumed by something else,
-- or it left the on-chain queue by a route this client did not see. Separate
-- from mark_executed, which the queue loader used to call with block 0 for this
-- — that wrote status 'executed' and put a proposal that never happened into
-- the history ledger under a tick, indistinguishable from one that did.
-- cancelled_at doubles as "observed superseded at" for a stale row; cancelled_by
-- stays NULL, because nobody cancelled it.
CREATE OR REPLACE FUNCTION prune_tx(
  p_tx_id uuid, p_caller text
) RETURNS void AS $$
DECLARE
  w_id uuid;
BEGIN
  SELECT wallet_id INTO w_id FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  -- Roomier than the others: loadVaultQueue prunes superseded rows in a loop,
  -- up to TERMINAL_RECHECK of them, and that burst is legitimate.
  PERFORM rate_gate('mark:' || w_id::text || ':' || client_ip(), 240, interval '1 minute');

  UPDATE transactions
  SET status = 'stale', cancelled_at = now()
  WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- Drop the pre-queue_tx signature so no stale overload lingers on existing DBs.
DROP FUNCTION IF EXISTS mark_queued(uuid, bigint, bigint, text);
-- p_caller and p_queue_tx are both REQUIRED — see mark_executed above for why
-- the defaults had to go. (Postgres will not take a mandatory parameter after
-- an optional one, and the client has always passed both.)
CREATE OR REPLACE FUNCTION mark_queued(
  p_tx_id uuid, p_eta bigint, p_block bigint,
  p_queue_tx text,
  p_caller text
) RETURNS void AS $$
DECLARE
  w_id uuid;
  prev_status tx_status;
  moved int;
BEGIN
  SELECT wallet_id, status INTO w_id, prev_status FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('mark:' || w_id::text || ':' || client_ip(), 240, interval '1 minute');

  UPDATE transactions
  SET status = 'queued', eta = p_eta, queued_at = now(), queued_block = p_block, queue_tx = p_queue_tx
  WHERE id = p_tx_id AND status IN ('proposed', 'executing');

  -- On-chain nonce increments at queue time (execute() is called to queue).
  -- Guarded on the row having actually moved: a retried write — this call goes
  -- through the client's retry path — would otherwise advance the recorded
  -- nonce a second time for one on-chain queueing.
  -- ROW_COUNT rather than the status read above, because two concurrent calls
  -- both read 'proposed' before either updates: only one of them changes a row,
  -- and only that one may move the nonce.
  GET DIAGNOSTICS moved = ROW_COUNT;
  IF moved > 0 AND prev_status IN ('proposed', 'executing') THEN
    UPDATE wallets SET nonce = nonce + 1 WHERE id = w_id;
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION cancel_tx(
  p_tx_id uuid, p_cancelled_by text
) RETURNS void AS $$
DECLARE
  w_id uuid;
BEGIN
  SELECT wallet_id INTO w_id FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_cancelled_by) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('mark:' || w_id::text || ':' || client_ip(), 240, interval '1 minute');

  -- Any live proposal, not just a queued one. The old `status = 'queued'` guard
  -- made this a silent no-op for a proposal still collecting signatures — which
  -- is exactly what the reject flow calls it for when it retires the proposal
  -- whose nonce it just skipped. Nothing happened, no error was raised, and the
  -- row sat there until the queue loader swept it up as stale.
  UPDATE transactions
  SET status = 'cancelled', cancelled_at = now(), cancelled_by = p_cancelled_by
  WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION remove_signature(
  p_tx_id uuid, p_signer text
) RETURNS void AS $$
DECLARE
  w_id uuid;
BEGIN
  SELECT wallet_id INTO w_id FROM transactions WHERE id = p_tx_id;
  IF w_id IS NULL THEN
    RAISE EXCEPTION 'Transaction not found';
  END IF;
  IF NOT is_wallet_writer(w_id, p_signer) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('sig:' || w_id::text || ':' || client_ip(), 120, interval '1 minute');

  -- Only from a live proposal. A terminal row's signatures are the record of
  -- what was collected before it went terminal, and nothing legitimate unsigns
  -- an executed or cancelled proposal — so allowing it only let the history be
  -- quietly edited after the fact.
  -- Case-insensitive, like every other address comparison in this file: the
  -- lookup that authorised this call folds case, so a signer whose stored row
  -- is cased differently from the argument passed the check and then deleted
  -- nothing, and the caller was told it worked.
  DELETE FROM signatures s
  USING transactions t
  WHERE s.tx_id = p_tx_id
    AND t.id = s.tx_id
    AND lower(s.signer) = lower(p_signer)
    AND t.status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION update_wallet_name(
  p_wallet_id uuid, p_name text, p_caller text
) RETURNS void AS $$
BEGIN
  IF NOT is_wallet_writer(p_wallet_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('meta:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');
  UPDATE wallets SET name = p_name WHERE id = p_wallet_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION update_owner_label(
  p_wallet_id uuid, p_address text, p_label text, p_caller text
) RETURNS void AS $$
BEGIN
  IF NOT is_wallet_writer(p_wallet_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('meta:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');
  -- Case-insensitive, like every other address comparison in this file. It was
  -- the one that was not, so a label set against an address in a different case
  -- than the stored row updated nothing and reported success.
  UPDATE owners SET label = p_label
  WHERE wallet_id = p_wallet_id AND lower(address) = lower(p_address) AND is_current = true;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ── VERIFIED METADATA WRITES ─────────────────────────────────────
-- The two functions above take the writer's address as an argument and check it
-- against an owner set that is public on chain. That is a claim, not a
-- credential, and a vault name and an owner label are the only columns here
-- that no later read of the chain can put back. The pair below replaces them.
--
-- They carry no caller argument at all. api/proposals.cjs recovers the signer
-- from an EIP-712 signature, confirms isOwner() against the vault itself, and
-- only then calls these with a metadata_writer token — the same shape the
-- proposal path already uses. Whoever holds that role has already been proven
-- to be an owner, so there is nothing left here to check but the write.

CREATE OR REPLACE FUNCTION set_wallet_name(
  p_wallet_id uuid, p_name text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('meta:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');
  UPDATE wallets SET name = NULLIF(p_name, '') WHERE id = p_wallet_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION set_owner_label(
  p_wallet_id uuid, p_address text, p_label text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('meta:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');
  -- Case-insensitive, for the reason update_owner_label's comment gives.
  UPDATE owners SET label = NULLIF(p_label, '')
  WHERE wallet_id = p_wallet_id AND lower(address) = lower(p_address) AND is_current = true;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION set_wallet_name(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION set_owner_label(uuid, text, text) FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON FUNCTION set_wallet_name(uuid, text) FROM anon;
    REVOKE ALL ON FUNCTION set_owner_label(uuid, text, text) FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'metadata_writer') THEN
    GRANT EXECUTE ON FUNCTION set_wallet_name(uuid, text) TO metadata_writer;
    GRANT EXECUTE ON FUNCTION set_owner_label(uuid, text, text) TO metadata_writer;
  END IF;
END $$;

-- ── VERIFIED UNSIGN ──────────────────────────────────────────────
-- remove_signature takes the signer's address as an argument and checks it
-- against the owner list, so anyone willing to name an owner could delete that
-- owner's signature from a live proposal — repeatedly, holding a vault below
-- quorum for as long as they cared to. Nothing is stolen by it and the next
-- signature repairs it, but "the co-signers cannot reach quorum" is the outcome
-- a griefer is usually after, and it was available to anyone.
--
-- This one carries no owner list check at all, because it does not need one:
-- api/proposals.cjs recovers the signer from an EIP-712 Action signature and
-- confirms isOwner() against the vault before calling. It deletes only the
-- signature belonging to the address that signed the request, which is stricter
-- than the function it replaces — that one let any owner remove any other
-- owner's signature, and no part of this app ever wanted to.
CREATE OR REPLACE FUNCTION signed_remove_signature(
  p_tx_id uuid, p_signer text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'action_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('sig:' || p_tx_id::text || ':' || client_ip(), 120, interval '1 minute');
  -- Live proposals only, and case-insensitively, for the reasons
  -- remove_signature's own comment gives.
  DELETE FROM signatures s
  USING transactions t
  WHERE s.tx_id = p_tx_id
    AND t.id = s.tx_id
    AND lower(s.signer) = lower(p_signer)
    AND t.status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- The counterpart. add_signature took the signer's address as an argument and
-- checked it against the owner list, so a row could be filed against any owner's
-- name without that owner having signed anything. The client already refuses to
-- count such a row — verifySigs recovers every signature against the chain's
-- owner set before any of them is displayed or packed — so this was never a way
-- to fake a quorum. What it was is a way to put words in an owner's mouth in the
-- record every co-signer reads.
--
-- This needs no prompt to close, because the signature is the credential and it
-- is already in the request: api/proposals.cjs rebuilds the digest from the
-- stored proposal's own fields, recovers the signer, and confirms isOwner()
-- before calling. A signature that does not recover to the address it claims
-- never arrives here.
CREATE OR REPLACE FUNCTION signed_add_signature(
  p_tx_id uuid, p_signer text, p_signature text,
  p_sig_type sig_type DEFAULT 'ecdsa'
) RETURNS int AS $$
DECLARE
  cnt int;
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'action_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('sig:' || p_tx_id::text || ':' || client_ip(), 120, interval '1 minute');
  -- Terminal proposals do not take new signatures, for the reason
  -- add_signature's own comment gives.
  IF NOT EXISTS (
    SELECT 1 FROM transactions
    WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued')
  ) THEN
    RAISE EXCEPTION 'Proposal is no longer open for signatures';
  END IF;
  INSERT INTO signatures (tx_id, signer, sig_type, signature)
  VALUES (p_tx_id, p_signer, p_sig_type, p_signature)
  ON CONFLICT (tx_id, lower(signer)) DO UPDATE SET
    signer = EXCLUDED.signer,
    signature = EXCLUDED.signature, sig_type = EXCLUDED.sig_type, signed_at = now();
  SELECT count(*) INTO cnt FROM signatures WHERE tx_id = p_tx_id;
  RETURN cnt;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- Retiring a proposal the vault has already moved past.
--
-- cancel_tx and prune_tx took the caller's address and checked it against the
-- owner list, so anyone could retire a live proposal — the plainest griefing
-- available here, since the co-signers lose the row they were collecting
-- signatures on. They could not be made owner-gated in the usual way: both are
-- called from reconciliation, where the client is writing back what it just read
-- from the chain, and a wallet prompt there would fire on ordinary page loads.
--
-- The claim they carry is about the chain rather than about who is asking, so
-- api/proposals.cjs asks the chain: it reads the vault's nonce and only calls
-- this when the proposal's nonce is strictly behind it. Such a proposal can
-- never execute again, so retiring it takes nothing from anyone. A proposal at
-- the current nonce is refused, whoever asks and however they describe it.
CREATE OR REPLACE FUNCTION reconcile_tx(
  p_tx_id uuid, p_state text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'action_writer' THEN
    RAISE EXCEPTION 'A verified reconciliation is required' USING ERRCODE = '42501';
  END IF;
  IF p_state NOT IN ('cancelled', 'stale') THEN
    RAISE EXCEPTION 'Unsupported state';
  END IF;
  PERFORM rate_gate('mark:' || p_tx_id::text || ':' || client_ip(), 240, interval '1 minute');
  UPDATE transactions
  SET status = p_state::tx_status, cancelled_at = now()
  WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- Recording what the chain did with a proposal.
--
-- mark_executed and mark_queued were the last two writes gated on a caller's
-- address. They are not owner actions — the client observes the chain and writes
-- back what it saw — so they could not be signature-gated either, and like
-- reconcile_tx what they claim is simply askable of the chain.
--
-- api/proposals.cjs reads the vault's queue for the queued case, and for the
-- executed case reads the transaction receipt and requires the vault's own
-- ExecutionSuccess log for this exact digest. The eta, the block and the
-- execution hash are read back rather than accepted, so none of them can be
-- written to say something the chain does not.
CREATE OR REPLACE FUNCTION confirm_queued(
  p_tx_id uuid, p_eta bigint, p_block bigint, p_queue_tx text DEFAULT NULL
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'action_writer' THEN
    RAISE EXCEPTION 'A verified confirmation is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('mark:' || p_tx_id::text || ':' || client_ip(), 240, interval '1 minute');
  UPDATE transactions
  SET status = 'queued', eta = p_eta, queued_at = now(), queued_block = p_block, queue_tx = p_queue_tx
  WHERE id = p_tx_id AND status IN ('proposed', 'executing');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION confirm_executed(
  p_tx_id uuid, p_block bigint, p_execution_tx text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'action_writer' THEN
    RAISE EXCEPTION 'A verified confirmation is required' USING ERRCODE = '42501';
  END IF;
  PERFORM rate_gate('mark:' || p_tx_id::text || ':' || client_ip(), 240, interval '1 minute');
  UPDATE transactions
  SET status = 'executed', executed_at = now(), executed_block = p_block, execution_tx = p_execution_tx
  WHERE id = p_tx_id AND status IN ('proposed', 'executing', 'queued');
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION confirm_queued(uuid, bigint, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION confirm_executed(uuid, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION reconcile_tx(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION signed_remove_signature(uuid, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION signed_add_signature(uuid, text, text, sig_type) FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON FUNCTION signed_remove_signature(uuid, text) FROM anon;
    REVOKE ALL ON FUNCTION signed_add_signature(uuid, text, text, sig_type) FROM anon;
    REVOKE ALL ON FUNCTION reconcile_tx(uuid, text) FROM anon;
    REVOKE ALL ON FUNCTION confirm_queued(uuid, bigint, bigint, text) FROM anon;
    REVOKE ALL ON FUNCTION confirm_executed(uuid, bigint, text) FROM anon;
    REVOKE ALL ON FUNCTION register_wallet(int, text, text, numeric, text[], smallint, int, text, bigint, text, text, text[], int) FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'action_writer') THEN
    GRANT EXECUTE ON FUNCTION signed_remove_signature(uuid, text) TO action_writer;
    GRANT EXECUTE ON FUNCTION signed_add_signature(uuid, text, text, sig_type) TO action_writer;
    GRANT EXECUTE ON FUNCTION reconcile_tx(uuid, text) TO action_writer;
    GRANT EXECUTE ON FUNCTION confirm_queued(uuid, bigint, bigint, text) TO action_writer;
    GRANT EXECUTE ON FUNCTION confirm_executed(uuid, bigint, text) TO action_writer;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'registry_writer') THEN
    GRANT EXECUTE ON FUNCTION register_wallet(int, text, text, numeric, text[], smallint, int, text, bigint, text, text, text[], int) TO registry_writer;
  END IF;
END $$;

-- ── DEPLOYMENT STATUS ────────────────────────────────────────────
-- Two files have to be applied by hand, in order, and nothing enforces either.
-- The app checked for drift by reading one column that a recent migration had
-- added, on the assumption that a database new enough to have it was new enough
-- for everything else. That assumption is what a partial apply breaks: a
-- database can carry the newest column in schema.sql and still be missing the
-- functions further down it, and roles.sql is a separate file again, so it can
-- be skipped in full while every column and function is current. Both happened.
-- The column probe reported healthy through all of it.
--
-- So report the invariants themselves rather than a proxy for them, and report
-- schema and grants separately, because "re-apply schema.sql" is the wrong
-- instruction for a database whose schema is fine and whose grants were never
-- applied. Bump SCHEMA_VERSION whenever this file gains something the app
-- requires; the app carries the number it needs and says so when it is behind.
CREATE OR REPLACE FUNCTION deployment_status()
RETURNS jsonb AS $$
DECLARE
  roles_ok boolean := false;
  writes_ok boolean := false;
  conflict_ok boolean := false;
BEGIN
  roles_ok := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proposal_writer')
          AND EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'metadata_writer');
  -- The unique indexes the ON CONFLICT clauses name. A function can be replaced
  -- on its own, and an ON CONFLICT whose target index is absent does not fail
  -- when the function is created — it fails on the first row that reaches it,
  -- as 42P10, which surfaces through the verifier as "storage unavailable"
  -- while storage is up. These are cheap to assert and expensive to diagnose.
  conflict_ok := (SELECT count(*) FROM pg_indexes
    WHERE schemaname = 'public'
      AND indexname IN ('idx_sigs_tx_signer_ci', 'idx_approvals_owner_ci',
                        'idx_owners_unique', 'idx_wallets_chain_addr_ci')) = 4;
  -- Every write that cannot be re-derived from chain must be unreachable as an
  -- anonymous RPC. Guarded: on a database where one of these does not exist,
  -- has_function_privilege raises rather than returning false, and an
  -- unanswerable question is not a passing answer.
  -- By name, over every overload, rather than by written-out signature. The
  -- previous form named five functions and five exact argument lists: it could
  -- not see a sixth being reopened, and a signature that drifted made
  -- has_function_privilege raise rather than answer. This list is every write
  -- that must not be reachable anonymously, and adding one is adding a name.
  --
  -- It exists because re-applying schema.sql did reopen two of these, and this
  -- check — which reported writes_verified true throughout — did not notice.
  BEGIN
    writes_ok := EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') AND NOT EXISTS (
      SELECT 1 FROM pg_proc p
      JOIN pg_namespace n ON n.oid = p.pronamespace
      WHERE n.nspname = 'public'
        AND p.proname IN (
          'propose_tx',
          'set_wallet_name', 'set_owner_label',
          'update_wallet_name', 'update_owner_label',
          'add_signature', 'remove_signature',
          'signed_add_signature', 'signed_remove_signature',
          'cancel_tx', 'prune_tx', 'reconcile_tx',
          'mark_executed', 'mark_queued', 'confirm_queued', 'confirm_executed',
          'register_wallet', 'put_pq_key', 'put_pq_proposal', 'put_pq_signature')
        AND has_function_privilege('anon', p.oid, 'EXECUTE'));
  EXCEPTION WHEN others THEN writes_ok := false;
  END;
  RETURN jsonb_build_object(
    'schema_version', 20261216,
    'roles_applied', roles_ok,
    'writes_verified', writes_ok,
    'conflict_indexes', conflict_ok);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

REVOKE ALL ON FUNCTION deployment_status() FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    GRANT EXECUTE ON FUNCTION deployment_status() TO anon;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION record_approval(
  p_wallet_id uuid, p_chain_id int, p_owner text, p_tx_hash text,
  p_approved boolean, p_block_number bigint DEFAULT NULL,
  p_approval_tx text DEFAULT NULL
) RETURNS void AS $$
BEGIN
  IF NOT is_wallet_writer(p_wallet_id, p_owner) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('appr:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');
  -- The chain id is not the caller's to choose. It is fully determined by the
  -- wallet this approval is against, so a value that disagrees with the stored
  -- one is either a client whose ambient chain moved under it mid-call or a
  -- caller filing a row where it will not be found. See propose_tx.
  IF p_chain_id IS DISTINCT FROM (SELECT chain_id FROM wallets WHERE id = p_wallet_id) THEN
    RAISE EXCEPTION 'Chain id does not match this vault';
  END IF;
  -- Conflict target is the expression index. See idx_approvals_owner_ci: on the
  -- case-sensitive constraint a revocation cased differently from the approval
  -- inserted a second row rather than clearing the first.
  INSERT INTO approvals (wallet_id, chain_id, owner, tx_hash, approved, block_number, approval_tx, updated_at)
  VALUES (p_wallet_id, p_chain_id, p_owner, p_tx_hash, p_approved, p_block_number, p_approval_tx, now())
  ON CONFLICT (wallet_id, lower(owner), tx_hash) DO UPDATE SET
    owner = EXCLUDED.owner,
    approved = EXCLUDED.approved, block_number = EXCLUDED.block_number,
    approval_tx = EXCLUDED.approval_tx, updated_at = now();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

CREATE OR REPLACE FUNCTION sync_wallet_state(
  p_wallet_id uuid, p_caller text,
  p_threshold smallint, p_owner_count smallint, p_delay int,
  p_executor text, p_nonce int,
  p_owners text[]
) RETURNS void AS $$
DECLARE
  i int;
  existing text[];
  old_threshold smallint;
  old_delay int;
  old_executor text;
BEGIN
  IF NOT is_wallet_writer(p_wallet_id, p_caller) THEN
    RAISE EXCEPTION 'Not an owner';
  END IF;
  PERFORM rate_gate('sync:' || p_wallet_id::text || ':' || client_ip(), 60, interval '1 minute');

  -- This function's whole job is to replace the owner set with the one the
  -- caller passes, which makes it the most destructive thing anon can reach.
  -- An empty or absent array is not a legitimate sync — a live vault always has
  -- at least one owner on chain — and honouring it would retire every owner and
  -- leave a vault with no owner rows at all: nothing to display, and, before
  -- the write gate stopped reading is_current, nobody who could ever write to
  -- it again. Refuse rather than interpret.
  IF p_owners IS NULL OR array_length(p_owners, 1) IS NULL THEN
    RAISE EXCEPTION 'Owner list must not be empty';
  END IF;
  IF array_length(p_owners, 1) > 100 THEN
    RAISE EXCEPTION 'Owner list too long';
  END IF;

  -- Same duplicate check as register_wallet, for the same reason: this function
  -- also inserts p_owners directly, and two spellings of one address become two
  -- current rows that tx_summary counts as two owners.
  IF (SELECT count(DISTINCT lower(o)) FROM unnest(p_owners) AS o) <> array_length(p_owners, 1) THEN
    RAISE EXCEPTION 'Owner list contains the same address twice';
  END IF;

  -- Capture prior state so we can journal what actually changed. This is the
  -- only place config drift (threshold/delay/executor/ownership) is observed
  -- off-chain, so we append config_log rows — otherwise config history would
  -- never contain anything but the original 'init' event.
  SELECT threshold, delay, executor INTO old_threshold, old_delay, old_executor
  FROM wallets WHERE id = p_wallet_id;

  UPDATE wallets SET
    threshold = p_threshold, owner_count = p_owner_count,
    delay = p_delay, executor = p_executor, nonce = p_nonce
  WHERE id = p_wallet_id;

  IF old_threshold IS DISTINCT FROM p_threshold THEN
    INSERT INTO config_log (wallet_id, event, threshold, owner_count)
    VALUES (p_wallet_id, 'threshold_changed', p_threshold, p_owner_count);
  END IF;
  IF old_delay IS DISTINCT FROM p_delay THEN
    INSERT INTO config_log (wallet_id, event, delay)
    VALUES (p_wallet_id, 'delay_changed', p_delay);
  END IF;
  IF lower(coalesce(old_executor, '')) IS DISTINCT FROM lower(coalesce(p_executor, '')) THEN
    INSERT INTO config_log (wallet_id, event, executor)
    VALUES (p_wallet_id, 'executor_changed', p_executor);
  END IF;

  -- Mark removed owners (and journal each removal)
  SELECT array_agg(address) INTO existing
  FROM owners WHERE wallet_id = p_wallet_id AND is_current = true;

  IF existing IS NOT NULL THEN
    FOR i IN 1..array_length(existing, 1) LOOP
      IF NOT (SELECT lower(existing[i]) = ANY(SELECT lower(unnest(p_owners)))) THEN
        UPDATE owners SET is_current = false, removed_at = now()
        WHERE wallet_id = p_wallet_id AND address = existing[i] AND is_current = true;
        INSERT INTO config_log (wallet_id, event, subject, owner_count)
        VALUES (p_wallet_id, 'owner_removed', existing[i], p_owner_count);
      END IF;
    END LOOP;
  END IF;

  -- Upsert owners with correct positions (and journal each addition)
  FOR i IN 1..array_length(p_owners, 1) LOOP
    IF EXISTS (
      SELECT 1 FROM owners
      WHERE wallet_id = p_wallet_id AND lower(address) = lower(p_owners[i]) AND is_current = true
    ) THEN
      UPDATE owners SET position = i - 1
      WHERE wallet_id = p_wallet_id AND lower(address) = lower(p_owners[i]) AND is_current = true;
    ELSE
      -- An address that was an owner before and is one again gets its existing
      -- row revived rather than a second one inserted beside it: the partial
      -- unique index only covers current rows, so a re-add would otherwise
      -- accumulate a retired row per cycle. This is also the path that repairs
      -- a vault whose owner set was rewritten by an anonymous caller.
      --
      -- Exactly one row, chosen by id — the unqualified UPDATE flipped EVERY
      -- retired row for the address at once, and an owner can easily have more
      -- than one of those: register_wallet retires and re-inserts, so each
      -- re-registration leaves another behind. Two retired rows revived
      -- together are two current rows for one owner, which idx_owners_unique
      -- rejects. That aborts the whole call — the wallet UPDATE and the config
      -- journal with it — and dbSyncWalletState swallows the error, so the
      -- deterministic result was a vault whose owner set could never be
      -- repaired again, silently. The most recently retired row is the one
      -- revived: it carries the label this owner last had.
      UPDATE owners SET is_current = true, removed_at = NULL, position = i - 1
      WHERE id = (
        SELECT id FROM owners
        WHERE wallet_id = p_wallet_id AND lower(address) = lower(p_owners[i]) AND is_current = false
        ORDER BY removed_at DESC NULLS LAST, id DESC LIMIT 1
      );
      IF NOT FOUND THEN
        INSERT INTO owners (wallet_id, address, position, is_current)
        VALUES (p_wallet_id, p_owners[i], i - 1, true);
      END IF;
      INSERT INTO config_log (wallet_id, event, subject, owner_count)
      VALUES (p_wallet_id, 'owner_added', p_owners[i], p_owner_count);
    END IF;
  END LOOP;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER;

-- ── GRANT SELF-HEAL ──────────────────────────────────────────────
-- DROP FUNCTION takes the function's grants with it, and two functions above
-- are dropped on every run (mark_executed and mark_queued, because CREATE OR
-- REPLACE cannot remove a parameter default). So applying THIS file alone —
-- which is exactly what the client's drift banner tells an operator to do —
-- silently revoked anon's access to both, and the dapp went on calling them
-- with the errors discarded: proposals executed on chain simply stopped being
-- recorded, with nothing on screen to say so.
--
-- Re-granting here means schema.sql is self-sufficient for the surface it
-- drops. roles.sql remains the file that CREATES the roles and grants
-- everything else; this only puts back what this file just took away, and only
-- if the role is already there.
-- The same hazard, one section further down the file and worse, because it is
-- silent in the other direction: the three views above are DROPPED and recreated
-- on every run (see the note at the VIEWS heading — CREATE OR REPLACE VIEW
-- cannot reorder a column list, so replacing them is not an option). DROP VIEW
-- takes their grants with it exactly as DROP FUNCTION does.
--
-- So re-applying this file alone revoked anon's SELECT on my_wallets, tx_summary
-- and tx_history — which is every read the dashboard makes. dbMyWallets returns
-- null and the vault list empties; dbGetPending and dbGetRecentTerminal fail and
-- the queue empties. An operator following the drift banner ("re-apply
-- db/schema.sql") to fix one problem would have created a worse one, and the
-- only way back was to notice that roles.sql had to be run again too.
--
-- Found by running this file against a database that already had roles.sql
-- applied and then reading the views as anon, which is what the deployment
-- actually does and what no earlier check here did.
-- mark_executed and mark_queued are NOT put back here any more, and that is the
-- point of this note. They moved behind the verifier, roles.sql revokes them,
-- and this block re-granted them on every apply — so re-applying schema.sql
-- silently reopened two writes that had been deliberately closed, and only a
-- subsequent roles.sql shut them again. A file that undoes the other file's
-- security decision is worse than one that merely fails to make it: the drift
-- banner tells an operator to re-apply this file, and doing so was the thing
-- that broke the invariant.
--
-- Anything this file drops and does not put back has to be listed in roles.sql
-- instead. Only the views belong here, because only they lose their grants to a
-- DROP that happens above.
-- Every role that reads them, not just anon. `reader` was added later and left
-- out of this block, so each apply of this file dropped the views, restored
-- anon's grant, and left reader without one — and a browser that had proved an
-- address got 403 on my_wallets, which is the dashboard. Anonymous visitors saw
-- a working site while anyone who had connected a wallet saw nothing, which is
-- close to the worst shape a permissions bug can take.
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    EXECUTE 'GRANT SELECT ON my_wallets, tx_summary, tx_history TO anon';
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'reader') THEN
    EXECUTE 'GRANT SELECT ON my_wallets, tx_summary, tx_history TO reader';
    EXECUTE 'GRANT SELECT ON wallets, owners, transactions, signatures TO reader';
  END IF;
END $$;

-- ── THE INTERNAL HELPERS ARE NOT AN API ──────────────────────────
-- A newly created function is EXECUTE-able by PUBLIC. That is PostgreSQL's
-- default and it is the opposite of what every one of these wants.
--
-- roles.sql intends to cover this twice — `REVOKE EXECUTE ON ALL FUNCTIONS IN
-- SCHEMA public FROM PUBLIC` for what exists, and `ALTER DEFAULT PRIVILEGES ...
-- REVOKE ALL ON FUNCTIONS FROM PUBLIC` for what comes later. Neither reaches a
-- function this file creates AFTER roles.sql last ran, which is the normal order
-- of events: roles.sql is a one-time setup step and schema.sql is re-applied
-- whenever the client says the database has drifted. Checked rather than
-- assumed — pg_default_acl came back empty on a database where roles.sql had
-- run, so the second line records nothing and the protection was never there.
--
-- The result was reachable, not theoretical: with schema.sql applied over a
-- roles.sql database, `SET ROLE anon; SELECT rate_gate('...', 1, '1 hour')`
-- succeeded. rate_gate takes the bucket name as an argument, so anyone could
-- name another vault's bucket and spend its budget — turning the limiter into
-- the denial of service it exists to prevent, which is precisely what roles.sql
-- warns about two lines above its own grant list.
--
-- Revoked from PUBLIC rather than from anon: every function the dapp is meant to
-- reach holds an explicit `anon=X` grant from roles.sql, and REVOKE ... FROM
-- PUBLIC does not touch an explicit grant. So this removes the default and
-- leaves the intended surface exactly as it was.
--
-- Every function, not a list of the ones known to be sensitive today. A list is
-- the version of this that fails quietly: it covers what was thought of when it
-- was written, and the next internal helper added to this file is public until
-- somebody remembers to extend it — which is precisely how rate_gate came to be
-- callable in the first place. Deny by default and let roles.sql name the
-- exceptions, which is what it already does.
--
-- A loop over the catalog, and not ALTER DEFAULT PRIVILEGES, because that does
-- not work here and it is worth writing down why rather than leaving the next
-- person to find out. roles.sql ends with
--
--   ALTER DEFAULT PRIVILEGES IN SCHEMA public REVOKE ALL ON FUNCTIONS FROM PUBLIC
--
-- which reads like exactly this protection. Tested directly: after running it,
-- pg_default_acl holds no row for the schema owner, and a function created
-- immediately afterwards is still EXECUTE-able by anon. The same is true in
-- production, where the only default-ACL rows belong to the `postgres` role and
-- came from Render's own provisioning. So nothing has ever been guarding a
-- newly created function, and the comment in roles.sql promising otherwise is
-- the reason nobody looked.
--
-- The loop needs no such guarantee. A function is added to this file and this
-- file is then applied, so the revoke runs in the same pass that creates it —
-- the protection and the thing it protects arrive together, which is the one
-- ordering that cannot be forgotten.
DO $$
DECLARE f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS sig
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
  LOOP
    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC', f.sig);
  END LOOP;
END $$;


-- ── SECURITY DEFINER HARDENING ───────────────────────────────────
-- Every write function in this file is SECURITY DEFINER, which means it runs as
-- the role that owns it — on Render that is the database owner, which holds
-- CREATEDB and CREATEROLE. None of them pinned a search_path, so the schema each
-- unqualified `owners`, `transactions`, `wallets` resolves to was decided by
-- whatever search_path the CALLER happened to have. Anyone able to create an
-- object in a schema earlier in that path could shadow a table — or a function
-- these call, is_wallet_writer among them — and have their version run as the
-- owner.
--
-- Not reachable today, and said plainly rather than left implied: anon and
-- authenticator hold no CREATE on this database or on public, so neither can put
-- an object anywhere to be found first, and PostgREST does not let a request set
-- search_path. This is the second lock on a door that is already bolted — worth
-- fitting because the bolt is a grant, and grants are one ALTER away from
-- changing, while this holds regardless of who is later allowed to create what.
--
-- pg_temp is named LAST on purpose. It is searched first when it is not listed,
-- and every caller can create temporary objects — so leaving it implicit is the
-- one version of this hazard that anon really could reach.
--
-- Written as a loop over the catalog rather than a clause on each definition so
-- that it cannot be forgotten: a function added to this file later is pinned by
-- the next run of it, whether or not whoever wrote it remembered.
DO $$
DECLARE f record;
BEGIN
  FOR f IN
    SELECT p.oid::regprocedure AS sig
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public' AND p.prosecdef
      AND (p.proconfig IS NULL OR NOT (p.proconfig @> ARRAY['search_path=public, pg_temp']))
  LOOP
    EXECUTE format('ALTER FUNCTION %s SET search_path = public, pg_temp', f.sig);
  END LOOP;
END $$;

-- Views run with the privileges of their OWNER unless told otherwise, and the
-- owner here is the database owner, who bypasses row-level security. So each of
-- these three reads its base tables with RLS switched off and hands the result
-- to whoever asked.
--
-- That leaks nothing today: every policy on those tables is `USING (true)` for
-- SELECT, so a caller reading the tables directly sees exactly the same rows.
-- It is the coupling that is wrong — it means the RLS policies are load-bearing
-- for direct reads and decorative through the views, and the day anyone narrows
-- one (per-owner visibility, say, or hiding a vault's queue from non-owners)
-- these three would go on serving everything, silently, because nothing about
-- tightening a policy makes a view stop bypassing it.
--
-- security_invoker makes them honest: the caller's own privileges and the
-- caller's own policies. anon already holds SELECT on every base table these
-- touch, so nothing changes today — which is the point of doing it while
-- nothing changes.
ALTER VIEW my_wallets SET (security_invoker = true);
ALTER VIEW tx_summary SET (security_invoker = true);
ALTER VIEW tx_history SET (security_invoker = true);

-- ── BITCOIN OWNER HANDLES ───────────────────────────────────
-- A Bitcoin key comes from its owner's own wallet signature and cannot be worked out
-- from an address, so each owner publishes a handle once, and any vault they sit on
-- can then have a Bitcoin twin. The address column is what lets a vault find them.
--
-- Unlike most of this file, nothing here is re-derived from chain: it is re-derived
-- from the handle. Each one carries the address's signature over the key, the service
-- checks it before writing, and every client checks it again on reading, so this
-- table can lose a row but cannot forge one.
CREATE TABLE IF NOT EXISTS btc_owner_handles (
  address    text NOT NULL CHECK (address ~ '^0x[0-9a-f]{40}$'),
  network    text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  handle     text NOT NULL CHECK (length(handle) BETWEEN 1 AND 700),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (address, network)
);
ALTER TABLE btc_owner_handles ENABLE ROW LEVEL SECURITY;
-- The key a handle carries, as the service read it. Filled in for older rows by hand.
ALTER TABLE btc_owner_handles ADD COLUMN IF NOT EXISTS key_id text;
-- How much a handle proves. A replacement may not prove less, or anyone could post an
-- owner's older handle back over their newer one.
ALTER TABLE btc_owner_handles ADD COLUMN IF NOT EXISTS rank integer NOT NULL DEFAULT 0;

DROP FUNCTION IF EXISTS put_btc_handle(text, text, text);
DROP FUNCTION IF EXISTS put_btc_handle(text, text, text, text);
CREATE OR REPLACE FUNCTION put_btc_handle(p_address text, p_network text, p_handle text, p_key text, p_rank integer)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  -- Keyed on the owner: only the service calls this, so client_ip() is one bucket for
  -- everyone, and a busy minute would turn honest owners away.
  PERFORM rate_gate('btc_handle:' || p_address, 30, interval '1 minute');
  -- An address keeps its first key: a twin is derived from this table, so a change would
  -- move a funded vault's address, and a proof carries no date to say which is newer. A
  -- new handle for the same key is fine, which is how an older handle gets its new proof.
  INSERT INTO btc_owner_handles (address, network, handle, key_id, rank) VALUES (p_address, p_network, p_handle, p_key, p_rank)
  ON CONFLICT (address, network) DO UPDATE SET handle = EXCLUDED.handle, rank = EXCLUDED.rank, updated_at = now()
  WHERE btc_owner_handles.key_id = EXCLUDED.key_id AND EXCLUDED.rank >= btc_owner_handles.rank;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'This address already holds a different key' USING ERRCODE = '23505';
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE INDEX IF NOT EXISTS btc_owner_handles_key ON btc_owner_handles (network, key_id);
-- Who sits behind the keys of a vault, for the page that shows it. Each answer carries its
-- own proof and is checked by the reader, and a descriptor is needed to ask at all.
CREATE OR REPLACE FUNCTION btc_handles_by_key(p_network text, p_keys text[])
RETURNS TABLE (key_id text, handle text) AS $$
  SELECT h.key_id, h.handle FROM btc_owner_handles h
  WHERE h.network = p_network AND h.key_id = ANY (p_keys) AND coalesce(cardinality(p_keys), 0) <= 64 LIMIT 256;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_handles(p_network text, p_addresses text[])
RETURNS TABLE (address text, handle text) AS $$
BEGIN
  IF coalesce(cardinality(p_addresses), 0) > 64 THEN
    RAISE EXCEPTION 'Too many addresses' USING ERRCODE = '22023';
  END IF;
  RETURN QUERY SELECT h.address, h.handle FROM btc_owner_handles h
    WHERE h.network = p_network AND h.address = ANY (p_addresses);
END;
$$ LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

-- ── BITCOIN PROPOSALS ───────────────────────────────────────
-- The Bitcoin queue. `vault` is a hash of the descriptor, so a proposal can be found
-- only by someone who already holds the vault. Nothing here is believed: the service
-- admits a PSBT only with a valid owner signature for that descriptor, and every
-- client re-reads every PSBT against its own policy, so a row can be missing or stale
-- but cannot change what anyone signs. Spent coins are what close a proposal, and
-- clients work that out from the chain, so there is no status column to go wrong.
CREATE TABLE IF NOT EXISTS btc_proposals (
  vault      text NOT NULL CHECK (vault ~ '^[0-9a-f]{64}$'),
  id         text NOT NULL CHECK (id ~ '^[0-9a-f]{64}$'),
  network    text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  psbt       text NOT NULL CHECK (length(psbt) BETWEEN 1 AND 72000),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault, id)
);
ALTER TABLE btc_proposals ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION put_btc_proposal(p_vault text, p_id text, p_network text, p_psbt text)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  -- Rows are never needed for long: a proposal ends when its coins move.
  DELETE FROM btc_proposals WHERE updated_at < now() - interval '30 days';
  -- Limits fall on new rows only, so a full queue can still gather signatures.
  IF NOT EXISTS (SELECT 1 FROM btc_proposals WHERE vault = p_vault AND id = p_id) THEN
    -- This database also serves Ethereum vaults, so this table has a ceiling of its own.
    IF (SELECT count(*) FROM btc_proposals) >= 20000 THEN
      RAISE EXCEPTION 'The Bitcoin queue is full' USING ERRCODE = '54000';
    END IF;
    -- A full vault refuses new rows rather than pushing real ones out of the window.
    IF (SELECT count(*) FROM btc_proposals WHERE vault = p_vault) >= 50 THEN
      RAISE EXCEPTION 'This vault has too many open proposals' USING ERRCODE = '54000';
    END IF;
  END IF;
  INSERT INTO btc_proposals (vault, id, network, psbt) VALUES (p_vault, p_id, p_network, p_psbt)
  ON CONFLICT (vault, id) DO UPDATE SET psbt = EXCLUDED.psbt, updated_at = now();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_vault_proposals(p_vault text)
RETURNS TABLE (id text, psbt text) AS $$
  SELECT p.id, p.psbt FROM btc_proposals p WHERE p.vault = p_vault
  ORDER BY p.created_at DESC LIMIT 50;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_proposal_row(p_vault text, p_id text)
RETURNS text AS $$
  SELECT p.psbt FROM btc_proposals p WHERE p.vault = p_vault AND p.id = p_id;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

-- ── BITCOIN WALLET LINKS ────────────────────────────────────
ALTER TABLE btc_owner_handles DROP CONSTRAINT IF EXISTS btc_owner_handles_handle_check;
ALTER TABLE btc_owner_handles ADD CONSTRAINT btc_owner_handles_handle_check CHECK (length(handle) BETWEEN 1 AND 700);

-- A bc1… address to the 0x owner it belongs to, so a Bitcoin address can be typed where
-- an owner goes. Written only from a handle that carries that wallet's own signature.
CREATE TABLE IF NOT EXISTS btc_wallet_links (
  wallet  text NOT NULL CHECK (length(wallet) BETWEEN 14 AND 90),
  network text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  address text NOT NULL CHECK (address ~ '^0x[0-9a-f]{40}$'),
  PRIMARY KEY (wallet, network)
);
ALTER TABLE btc_wallet_links ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION put_btc_wallet_link(p_wallet text, p_network text, p_address text)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  INSERT INTO btc_wallet_links (wallet, network, address) VALUES (p_wallet, p_network, p_address)
  ON CONFLICT (wallet, network) DO NOTHING;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_handle_for_wallet(p_network text, p_wallet text)
RETURNS TABLE (address text, handle text) AS $$
  SELECT h.address, h.handle FROM btc_wallet_links l
  JOIN btc_owner_handles h ON h.address = l.address AND h.network = l.network
  WHERE l.wallet = p_wallet AND l.network = p_network;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

-- ── BITCOIN NOTE KEYS ───────────────────────────────────────
-- A vault's sealed note key. The record is signed by an owner and checked against the
-- vault's keys by everyone who reads it, so this table only carries it. The first stays.
CREATE TABLE IF NOT EXISTS btc_note_keys (
  vault      text PRIMARY KEY CHECK (vault ~ '^[0-9a-f]{64}$'),
  network    text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  record     text NOT NULL CHECK (length(record) BETWEEN 1 AND 20000),
  created_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE btc_note_keys ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION put_btc_note_key(p_vault text, p_network text, p_record text)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  IF (SELECT count(*) FROM btc_note_keys) >= 20000 THEN
    RAISE EXCEPTION 'The note key list is full' USING ERRCODE = '54000';
  END IF;
  INSERT INTO btc_note_keys (vault, network, record) VALUES (p_vault, p_network, p_record)
  ON CONFLICT (vault) DO NOTHING;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_note_key(p_vault text)
RETURNS text AS $$
  SELECT record FROM btc_note_keys WHERE vault = p_vault;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

-- A Tacit send waiting for signatures. Every reader rebuilds and checks it from the note
-- key before showing it, so this table only carries it between owners.
CREATE TABLE IF NOT EXISTS btc_tac_proposals (
  vault      text NOT NULL CHECK (vault ~ '^[0-9a-f]{64}$'),
  id         text NOT NULL CHECK (id ~ '^[0-9a-f]{64}$'),
  network    text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  body       text NOT NULL CHECK (length(body) BETWEEN 1 AND 40000),
  updated_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (vault, id)
);
ALTER TABLE btc_tac_proposals ENABLE ROW LEVEL SECURITY;

CREATE OR REPLACE FUNCTION put_btc_tac_proposal(p_vault text, p_id text, p_network text, p_body text)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  DELETE FROM btc_tac_proposals WHERE updated_at < now() - interval '30 days';
  IF NOT EXISTS (SELECT 1 FROM btc_tac_proposals WHERE vault = p_vault AND id = p_id) THEN
    IF (SELECT count(*) FROM btc_tac_proposals) >= 5000 THEN
      RAISE EXCEPTION 'The queue is full' USING ERRCODE = '54000';
    END IF;
    IF (SELECT count(*) FROM btc_tac_proposals WHERE vault = p_vault) >= 20 THEN
      RAISE EXCEPTION 'This vault has too many open sends' USING ERRCODE = '54000';
    END IF;
  END IF;
  INSERT INTO btc_tac_proposals (vault, id, network, body) VALUES (p_vault, p_id, p_network, p_body)
  ON CONFLICT (vault, id) DO UPDATE SET body = EXCLUDED.body, updated_at = now();
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

CREATE OR REPLACE FUNCTION btc_tac_proposals_for(p_vault text)
RETURNS TABLE (id text, body text) AS $$
  SELECT p.id, p.body FROM btc_tac_proposals p WHERE p.vault = p_vault ORDER BY p.updated_at DESC LIMIT 20;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;

-- ── BITCOIN VAULT LIST ──────────────────────────────────────
-- Which vaults an owner sits on, so connecting a wallet on any device finds them. A
-- descriptor spends nothing, and it is re-read against the owner's own key on arrival.
-- `confirmed` is set only by that owner's own signature. Handles are public, so anyone
-- could name someone in a vault; those rows are invitations, and go through the check.
CREATE TABLE IF NOT EXISTS btc_vault_owners (
  address    text NOT NULL CHECK (address ~ '^0x[0-9a-f]{40}$'),
  network    text NOT NULL CHECK (network IN ('mainnet', 'signet')),
  vault      text NOT NULL CHECK (vault ~ '^[0-9a-f]{64}$'),
  descriptor text NOT NULL CHECK (length(descriptor) BETWEEN 1 AND 8000),
  confirmed  boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (address, network, vault)
);
ALTER TABLE btc_vault_owners ENABLE ROW LEVEL SECURITY;
-- The owner's own signature, kept so a client can check `confirmed` for itself.
ALTER TABLE btc_vault_owners ADD COLUMN IF NOT EXISTS at bigint;
ALTER TABLE btc_vault_owners ADD COLUMN IF NOT EXISTS sig text;

DROP FUNCTION IF EXISTS put_btc_vault(text, text, text, text, boolean);
DROP FUNCTION IF EXISTS btc_vaults_for(text, text);
CREATE OR REPLACE FUNCTION put_btc_vault(p_address text, p_network text, p_vault text, p_descriptor text, p_confirmed boolean, p_at bigint, p_sig text)
RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  -- Invitations stop at a limit, so nobody can fill an owner's list. Their own never do.
  IF NOT p_confirmed AND (SELECT count(*) FROM btc_vault_owners WHERE address = p_address AND network = p_network AND NOT confirmed) >= 50 THEN
    RETURN;
  END IF;
  IF p_confirmed AND (SELECT count(*) FROM btc_vault_owners WHERE address = p_address AND network = p_network AND confirmed) >= 200 THEN
    RAISE EXCEPTION 'Too many vaults on this address' USING ERRCODE = '54000';
  END IF;
  -- Unanswered invitations age out, and the table has a ceiling of its own. A vault spends
  -- from its backup, so a full list costs convenience and never coins.
  DELETE FROM btc_vault_owners WHERE NOT confirmed AND created_at < now() - interval '90 days';
  IF (SELECT count(*) FROM btc_vault_owners) >= (CASE WHEN p_confirmed THEN 200000 ELSE 100000 END) THEN
    IF NOT p_confirmed THEN RETURN; END IF;
    RAISE EXCEPTION 'The vault list is full' USING ERRCODE = '54000';
  END IF;
  INSERT INTO btc_vault_owners (address, network, vault, descriptor, confirmed, at, sig)
  VALUES (p_address, p_network, p_vault, p_descriptor, p_confirmed, p_at, p_sig)
  -- The owner's own copy wins: an invitation may carry someone else's origin text.
  ON CONFLICT (address, network, vault) DO UPDATE SET
    confirmed  = btc_vault_owners.confirmed OR EXCLUDED.confirmed,
    descriptor = CASE WHEN EXCLUDED.confirmed THEN EXCLUDED.descriptor ELSE btc_vault_owners.descriptor END,
    at         = CASE WHEN EXCLUDED.confirmed THEN EXCLUDED.at ELSE btc_vault_owners.at END,
    sig        = CASE WHEN EXCLUDED.confirmed THEN EXCLUDED.sig ELSE btc_vault_owners.sig END;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- Not granted to anon: this is read through the service, which checks the owner's
-- signature first. The list of who sits on what stays behind that.
CREATE OR REPLACE FUNCTION btc_vaults_for(p_address text, p_network text)
RETURNS TABLE (descriptor text, confirmed boolean, at bigint, sig text) AS $$
  SELECT v.descriptor, v.confirmed, v.at, v.sig FROM btc_vault_owners v
  WHERE v.address = p_address AND v.network = p_network
  ORDER BY v.confirmed DESC, v.created_at DESC LIMIT 200;
$$ LANGUAGE sql STABLE SECURITY DEFINER SET search_path = public, pg_temp;


-- ── POST-QUANTUM KEYS ───────────────────────────────────────
-- The hash-based public key each owner will use under PQExecutor, published so
-- co-owners can assemble the upgrade that installs it. A key is only as good as
-- the claim that it is the owner's, so every row carries the owner's own EIP-712
-- `PQKey` attestation over the vault's domain: the service admits a row only
-- after recovering the signer and checking isOwner() on chain, and every client
-- re-verifies the attestation before it puts a key into a proposal. Nothing here
-- is believed on the database's word; a row can be stale but cannot substitute
-- an attacker's key for an owner's.
CREATE TABLE IF NOT EXISTS pq_keys (
  wallet_id   uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  owner       text NOT NULL CHECK (owner ~ '^0x[0-9a-f]{40}$'),
  verifier    text NOT NULL CHECK (verifier ~ '^0x[0-9a-f]{40}$'),
  public_key  text NOT NULL CHECK (public_key ~ '^0x([0-9a-f]{2}){1,256}$'),
  issued_at   bigint NOT NULL,
  attestation text NOT NULL CHECK (attestation ~ '^0x[0-9a-f]{130}$'),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (wallet_id, owner)
);
ALTER TABLE pq_keys ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pq_keys_read ON pq_keys;
CREATE POLICY pq_keys_read ON pq_keys FOR SELECT USING (true);

CREATE OR REPLACE FUNCTION put_pq_key(
  p_wallet_id uuid, p_owner text, p_verifier text, p_public_key text,
  p_issued_at bigint, p_attestation text
) RETURNS void AS $$
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'metadata_writer' THEN
    RAISE EXCEPTION 'A verified owner signature is required' USING ERRCODE = '42501';
  END IF;
  -- Keyed on the owner, as put_btc_handle: only the service calls this.
  PERFORM rate_gate('pq_key:' || p_owner, 30, interval '1 minute');
  -- Only a newer attestation replaces an older one, so an owner's earlier key
  -- cannot be posted back over the one they replaced it with.
  INSERT INTO pq_keys (wallet_id, owner, verifier, public_key, issued_at, attestation)
  VALUES (p_wallet_id, p_owner, p_verifier, p_public_key, p_issued_at, p_attestation)
  ON CONFLICT (wallet_id, owner) DO UPDATE SET
    verifier = EXCLUDED.verifier, public_key = EXCLUDED.public_key,
    issued_at = EXCLUDED.issued_at, attestation = EXCLUDED.attestation, updated_at = now()
  WHERE EXCLUDED.issued_at > pq_keys.issued_at;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'A newer key is already registered for this owner' USING ERRCODE = '23505';
  END IF;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;


-- ── POST-QUANTUM PROPOSALS ──────────────────────────────────
-- PQExecutor actions being signed: one row per proposal, identified by its
-- module digest (EIP-712 under PQExecutor/1 at the executor), and the
-- signatures collected on it until a bundle can be submitted. Written only by
-- api/proposals.cjs, which rebuilds the digest from these exact fields, checks
-- epoch, nonce window and deadline against the module on chain, and verifies
-- every signature — a post-quantum one by calling the key's own verifier, an
-- ECDSA one by recovery and isEcdsaSigner(). Readable by anyone: the module
-- re-verifies everything at submission, so a row is coordination, never proof.
--
-- The column shapes per kind:
--   execute       nonce, epoch, deadline, target, value, call_data
--   lock          nonce, epoch
--   cancel,
--   cancelWallet  hashes, epoch
CREATE TABLE IF NOT EXISTS pq_proposals (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  wallet_id   uuid NOT NULL REFERENCES wallets ON DELETE CASCADE,
  chain_id    int NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('execute', 'cancel', 'cancelWallet', 'lock')),
  nonce       int CHECK (nonce >= 0),
  epoch       int NOT NULL CHECK (epoch >= 0),
  deadline    bigint CHECK (deadline > 0),
  -- The signed gas floor of an execute (0 = none); at most the per-transaction cap.
  min_gas     bigint CHECK (min_gas >= 0 AND min_gas <= 16777216),
  target      text CHECK (target ~ '^0x[0-9a-f]{40}$'),
  value       numeric CHECK (value >= 0 AND value = trunc(value)),
  call_data   text CHECK (call_data ~ '^0x([0-9a-f]{2})*$' AND length(call_data) <= 65536),
  -- A CHECK cannot run a subquery, so each element is matched through the
  -- joined string; array_position rules out a NULL element, which
  -- array_to_string would silently skip.
  -- Empty only for a lock (which may cancel no wallet-queue entries); the
  -- kind shape below requires at least one for a cancel.
  hashes      text[] CHECK (cardinality(hashes) <= 64 AND (cardinality(hashes) = 0 OR (
                array_ndims(hashes) = 1
                AND array_position(hashes, NULL) IS NULL
                AND array_to_string(hashes, ',') ~ '^0x[0-9a-f]{64}(,0x[0-9a-f]{64})*$'))),
  digest      text NOT NULL CHECK (digest ~ '^0x[0-9a-f]{64}$'),
  description text CHECK (length(description) <= 256),
  proposed_by text CHECK (proposed_by ~ '^0x([0-9a-f]{40}|[0-9a-f]{64})$'),
  proposed_at timestamptz NOT NULL DEFAULT now(),
  UNIQUE (wallet_id, digest),
  CONSTRAINT pq_proposals_kind_shape CHECK (CASE kind
    WHEN 'execute' THEN nonce IS NOT NULL AND deadline IS NOT NULL AND target IS NOT NULL
                        AND value IS NOT NULL AND call_data IS NOT NULL AND hashes IS NULL
    WHEN 'lock'    THEN nonce IS NULL AND deadline IS NOT NULL AND target IS NULL
                        AND value IS NULL AND call_data IS NULL AND hashes IS NOT NULL
    ELSE                nonce IS NULL AND deadline IS NULL AND target IS NULL
                        AND value IS NULL AND call_data IS NULL AND hashes IS NOT NULL
                        AND cardinality(hashes) >= 1
  END)
);
-- Upgrades a table created before the gas floor and cancel deadlines. The
-- shape allows the old rows (an execute with no min_gas, a cancel with no
-- deadline); put_pq_proposal requires both on every new row.
ALTER TABLE pq_proposals ADD COLUMN IF NOT EXISTS min_gas bigint CHECK (min_gas >= 0 AND min_gas <= 16777216);
ALTER TABLE pq_proposals DROP CONSTRAINT IF EXISTS pq_proposals_kind_shape;
ALTER TABLE pq_proposals ADD CONSTRAINT pq_proposals_kind_shape CHECK (CASE kind
    WHEN 'execute' THEN nonce IS NOT NULL AND deadline IS NOT NULL AND target IS NOT NULL
                        AND value IS NOT NULL AND call_data IS NOT NULL AND hashes IS NULL
    WHEN 'lock'    THEN nonce IS NULL AND deadline IS NOT NULL AND min_gas IS NULL AND target IS NULL
                        AND value IS NULL AND call_data IS NULL AND hashes IS NOT NULL
    ELSE                nonce IS NULL AND min_gas IS NULL AND target IS NULL
                        AND value IS NULL AND call_data IS NULL AND hashes IS NOT NULL
                        AND cardinality(hashes) >= 1
  END);
CREATE INDEX IF NOT EXISTS idx_pq_proposals_wallet ON pq_proposals (wallet_id, proposed_at DESC);
ALTER TABLE pq_proposals ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pq_proposals_read ON pq_proposals;
CREATE POLICY pq_proposals_read ON pq_proposals FOR SELECT USING (true);

-- signer is the key's id (keccak256(abi.encode(verifier, publicKey)), as
-- PQExecutor computes it) for a post-quantum signature and the recovered
-- address for an ECDSA one; both are derived by the service, never supplied.
-- One row per signer: a re-sign replaces.
CREATE TABLE IF NOT EXISTS pq_signatures (
  id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  proposal_id uuid NOT NULL REFERENCES pq_proposals ON DELETE CASCADE,
  kind        text NOT NULL CHECK (kind IN ('pq', 'ecdsa')),
  signer      text NOT NULL,
  key_index   int,
  signature   text NOT NULL,
  signed_at   timestamptz NOT NULL DEFAULT now(),
  UNIQUE (proposal_id, kind, signer),
  CONSTRAINT pq_signatures_kind_shape CHECK (CASE kind
    WHEN 'pq' THEN signer ~ '^0x[0-9a-f]{64}$' AND key_index BETWEEN 0 AND 255
                   AND signature ~ '^0x([0-9a-f]{2})+$' AND length(signature) <= 32770
    ELSE           signer ~ '^0x[0-9a-f]{40}$' AND key_index IS NULL
                   AND signature ~ '^0x[0-9a-f]{130}$'
  END)
);
ALTER TABLE pq_signatures ENABLE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS pq_signatures_read ON pq_signatures;
CREATE POLICY pq_signatures_read ON pq_signatures FOR SELECT USING (true);

-- The proposal, if absent, and its first signature, atomically. Idempotent on
-- (wallet_id, digest): a retry, or a second signer proposing the same action,
-- lands on the existing row and adds a signature to it. proposed_by and
-- description are the first proposer's and are not rewritten.
-- The signature before the gas floor. Dropped rather than left as an
-- overload, so nothing can still write a row without it.
DROP FUNCTION IF EXISTS put_pq_proposal(uuid, int, text, int, int, bigint, text, numeric, text, text[], text, text, text, text, int, text);
CREATE OR REPLACE FUNCTION put_pq_proposal(
  p_wallet_id uuid, p_chain_id int, p_kind text, p_nonce int, p_epoch int, p_deadline bigint, p_min_gas bigint,
  p_target text, p_value numeric, p_call_data text, p_hashes text[], p_digest text,
  p_description text, p_sig_kind text, p_signer text, p_key_index int, p_signature text
) RETURNS uuid AS $$
DECLARE
  p_id uuid;
  existing pq_proposals%ROWTYPE;
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'proposal_writer' THEN
    RAISE EXCEPTION 'A verified signature is required' USING ERRCODE = '42501';
  END IF;
  IF p_chain_id IS DISTINCT FROM (SELECT chain_id FROM wallets WHERE id = p_wallet_id) THEN
    RAISE EXCEPTION 'Chain id does not match this vault';
  END IF;
  p_digest := lower(p_digest); p_signer := lower(p_signer);
  p_target := lower(p_target); p_call_data := lower(p_call_data);
  -- Every bundle is signed with a deadline, and every execute with a floor.
  IF p_deadline IS NULL OR (p_kind = 'execute' AND p_min_gas IS NULL) THEN
    RAISE EXCEPTION 'A deadline (and for an execute, a gas floor) is required';
  END IF;
  PERFORM rate_gate('pq_propose:' || p_wallet_id::text, 60, interval '1 minute');

  SELECT * INTO existing FROM pq_proposals WHERE wallet_id = p_wallet_id AND digest = p_digest FOR UPDATE;
  IF FOUND THEN
    -- The digest commits to every field, so a mismatch means a row nobody
    -- verified; refuse rather than sign it.
    IF existing.kind IS DISTINCT FROM p_kind OR existing.nonce IS DISTINCT FROM p_nonce
       OR existing.epoch IS DISTINCT FROM p_epoch OR existing.deadline IS DISTINCT FROM p_deadline
       OR existing.min_gas IS DISTINCT FROM p_min_gas
       OR existing.target IS DISTINCT FROM p_target OR existing.value IS DISTINCT FROM p_value
       OR existing.call_data IS DISTINCT FROM p_call_data OR existing.hashes IS DISTINCT FROM p_hashes THEN
      RAISE EXCEPTION 'Stored proposal conflicts with the signed one';
    END IF;
    p_id := existing.id;
  ELSE
    IF (SELECT count(*) FROM pq_proposals WHERE wallet_id = p_wallet_id) >= 2000 THEN
      RAISE EXCEPTION 'Too many post-quantum proposals recorded for this vault' USING ERRCODE = '54000';
    END IF;
    INSERT INTO pq_proposals (wallet_id, chain_id, kind, nonce, epoch, deadline, min_gas, target, value,
                              call_data, hashes, digest, description, proposed_by)
    VALUES (p_wallet_id, p_chain_id, p_kind, p_nonce, p_epoch, p_deadline, p_min_gas, p_target, p_value,
            p_call_data, p_hashes, p_digest, p_description, p_signer)
    ON CONFLICT (wallet_id, digest) DO NOTHING
    RETURNING id INTO p_id;
    IF p_id IS NULL THEN
      -- Lost a race to an identical insert; the digest makes it the same row.
      SELECT id INTO p_id FROM pq_proposals WHERE wallet_id = p_wallet_id AND digest = p_digest;
    END IF;
  END IF;

  INSERT INTO pq_signatures (proposal_id, kind, signer, key_index, signature)
  VALUES (p_id, p_sig_kind, p_signer, p_key_index, lower(p_signature))
  ON CONFLICT (proposal_id, kind, signer) DO UPDATE SET
    key_index = EXCLUDED.key_index, signature = EXCLUDED.signature, signed_at = now();
  RETURN p_id;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- One signature on an existing proposal; a re-sign by the same signer
-- replaces. Returns the proposal's signature count.
CREATE OR REPLACE FUNCTION put_pq_signature(
  p_proposal_id uuid, p_kind text, p_signer text, p_key_index int, p_signature text
) RETURNS int AS $$
DECLARE n int;
BEGIN
  IF coalesce(nullif(current_setting('request.jwt.claims', true), '')::jsonb->>'role', '') <> 'proposal_writer' THEN
    RAISE EXCEPTION 'A verified signature is required' USING ERRCODE = '42501';
  END IF;
  PERFORM 1 FROM pq_proposals WHERE id = p_proposal_id FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'Proposal not found';
  END IF;
  PERFORM rate_gate('pq_sig:' || p_proposal_id::text, 120, interval '1 minute');
  -- 32 keys and 32 ECDSA signers per wallet (PQExecutor.MAX_KEYS), and the
  -- service admits only current ones, so this is a backstop.
  IF (SELECT count(*) FROM pq_signatures WHERE proposal_id = p_proposal_id) >= 128
     AND NOT EXISTS (SELECT 1 FROM pq_signatures WHERE proposal_id = p_proposal_id
                       AND kind = p_kind AND signer = lower(p_signer)) THEN
    RAISE EXCEPTION 'Too many signatures on this proposal' USING ERRCODE = '54000';
  END IF;
  INSERT INTO pq_signatures (proposal_id, kind, signer, key_index, signature)
  VALUES (p_proposal_id, p_kind, lower(p_signer), p_key_index, lower(p_signature))
  ON CONFLICT (proposal_id, kind, signer) DO UPDATE SET
    key_index = EXCLUDED.key_index, signature = EXCLUDED.signature, signed_at = now();
  SELECT count(*) INTO n FROM pq_signatures WHERE proposal_id = p_proposal_id;
  RETURN n;
END;
$$ LANGUAGE plpgsql SECURITY DEFINER SET search_path = public, pg_temp;

-- Never reachable between applying this file and roles.sql, even on a fresh
-- database: the catalog revoke loop above runs before these are created.
REVOKE ALL ON FUNCTION put_pq_proposal(uuid, int, text, int, int, bigint, bigint, text, numeric, text, text[], text, text, text, text, int, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION put_pq_signature(uuid, text, text, int, text) FROM PUBLIC;
DO $$ BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
    REVOKE ALL ON FUNCTION put_pq_proposal(uuid, int, text, int, int, bigint, bigint, text, numeric, text, text[], text, text, text, text, int, text) FROM anon;
    REVOKE ALL ON FUNCTION put_pq_signature(uuid, text, text, int, text) FROM anon;
  END IF;
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'proposal_writer') THEN
    GRANT EXECUTE ON FUNCTION put_pq_proposal(uuid, int, text, int, int, bigint, bigint, text, numeric, text, text[], text, text, text, text, int, text) TO proposal_writer;
    GRANT EXECUTE ON FUNCTION put_pq_signature(uuid, text, text, int, text) TO proposal_writer;
  END IF;
END $$;
