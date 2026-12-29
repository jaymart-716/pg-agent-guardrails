-- =============================================================================
-- pg-agent-guardrails · 002_hash_chained_audit_log.sql
-- Tamper-evident, append-only SHA-256 hash-chained audit log for autonomous
-- agent production actions, hardened with dual mutually-guarding DDL event
-- triggers and live ACL inspection.
--
-- Hardening closed three tamper bypasses found during adversarial testing:
--   1. GRANT DELETE/UPDATE/TRUNCATE on audit.change_log (event triggers do not
--      name GRANT target tables) -> closed via live pg_class.relacl inspection
--      in public.audit_acl_ok() after every DDL command.
--   2. CREATE OR REPLACE public.audit_block_ddl() with a no-op -> closed via
--      a second independent watcher (public.audit_guard_watch) so each guard
--      protects the other.
--   3. DROP / ALTER EVENT TRIGGER (PostgreSQL does not fire event triggers on
--      event-trigger DDL) -> detected visibly via audit.lock_status(), which
--      causes audit.verify_chain() to return ok = false if any guard is absent
--      or disabled.
--
-- Safe to re-run: once locked, re-running is a no-op.
-- =============================================================================

do $guard$
begin
  if exists (select 1 from pg_event_trigger where evtname = 'audit_guard_watch') then
    raise notice 'audit.change_log hardened lock already installed; nothing to do';
    return;
  end if;

  execute 'create schema if not exists audit';
  execute 'revoke all on schema audit from public';

  execute $ddl$
    create table if not exists audit.change_log (
      seq        bigint primary key,
      logged_at  timestamptz not null,
      db_user    text not null,
      agent      text not null check (length(trim(agent)) between 1 and 60),
      session_id text check (session_id is null or length(session_id) <= 200),
      target     text not null check (target in ('database', 'edge_function', 'deploy', 'storage', 'auth', 'config', 'other')),
      action     text not null check (length(trim(action)) between 1 and 120),
      summary    text not null check (length(trim(summary)) between 1 and 2000),
      details    jsonb not null default '{}'::jsonb,
      approval   text not null check (approval in ('none', 'explicit')),
      prev_hash  text not null check (prev_hash ~ '^[0-9a-f]{64}$'),
      row_hash   text not null unique check (row_hash ~ '^[0-9a-f]{64}$')
    )
  $ddl$;

  execute 'alter table audit.change_log enable row level security';

  -- Deterministic SHA-256 over canonical ASCII unit-separator (0x1F) delimited fields.
  execute $ddl$
    create or replace function audit.row_hash(
      p_seq bigint, p_logged_at timestamptz, p_db_user text, p_agent text, p_session_id text,
      p_target text, p_action text, p_summary text, p_details jsonb, p_approval text, p_prev_hash text
    )
    returns text
    language sql
    stable
    set search_path = ''
    as $f$
      select encode(sha256(convert_to(concat_ws(chr(31),
        p_seq::text,
        to_char(p_logged_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        p_db_user, p_agent, coalesce(p_session_id, ''), p_target, p_action, p_summary,
        p_details::text, p_approval, p_prev_hash
      ), 'UTF8')), 'hex')
    $f$
  $ddl$;

  -- Server-assigned gap-free seq, clock_timestamp(), session_user, and chained hash.
  execute $ddl$
    create or replace function audit.change_log_before_insert()
    returns trigger
    language plpgsql
    set search_path = ''
    as $f$
    declare
      v_seq  bigint;
      v_prev text;
    begin
      perform pg_advisory_xact_lock(hashtext('audit.change_log'));
      select c.seq, c.row_hash into v_seq, v_prev from audit.change_log c order by c.seq desc limit 1;
      new.seq       := coalesce(v_seq, 0) + 1;
      new.prev_hash := coalesce(v_prev, repeat('0', 64));
      new.logged_at := clock_timestamp();
      new.db_user   := session_user;
      new.details   := coalesce(new.details, '{}'::jsonb);
      new.row_hash  := audit.row_hash(new.seq, new.logged_at, new.db_user, new.agent, new.session_id,
                                      new.target, new.action, new.summary, new.details, new.approval, new.prev_hash);
      return new;
    end;
    $f$
  $ddl$;

  execute $ddl$
    create or replace function audit.change_log_reject()
    returns trigger
    language plpgsql
    set search_path = ''
    as $f$
    begin
      raise exception 'audit.change_log is append-only: % is not allowed', tg_op using errcode = '42501';
    end;
    $f$
  $ddl$;

  execute 'drop trigger if exists change_log_before_insert on audit.change_log';
  execute 'create trigger change_log_before_insert before insert on audit.change_log
             for each row execute function audit.change_log_before_insert()';
  execute 'drop trigger if exists change_log_no_update_delete on audit.change_log';
  execute 'create trigger change_log_no_update_delete before update or delete on audit.change_log
             for each row execute function audit.change_log_reject()';
  execute 'drop trigger if exists change_log_no_truncate on audit.change_log';
  execute 'create trigger change_log_no_truncate before truncate on audit.change_log
             for each statement execute function audit.change_log_reject()';

  execute $ddl$
    create or replace function audit.log_change(
      p_agent      text,
      p_target     text,
      p_action     text,
      p_summary    text,
      p_details    jsonb default '{}'::jsonb,
      p_approval   text  default 'none',
      p_session_id text  default null
    )
    returns bigint
    language plpgsql
    volatile
    security definer
    set search_path = ''
    as $f$
    declare
      v_seq bigint;
    begin
      insert into audit.change_log (seq, logged_at, db_user, agent, session_id, target, action, summary, details, approval, prev_hash, row_hash)
      values (0, now(), '', p_agent, p_session_id, p_target, p_action, p_summary, coalesce(p_details, '{}'::jsonb),
              coalesce(p_approval, 'none'), repeat('0', 64), repeat('0', 64))
      returning seq into v_seq;
      return v_seq;
    end;
    $f$
  $ddl$;

  execute $ddl$
    create or replace function audit.lock_status()
    returns table (guard text, present boolean, enabled boolean)
    language sql
    stable
    set search_path = ''
    as $f$
      select g.name, e.evtname is not null, coalesce(e.evtenabled <> 'D', false)
      from (values ('audit_block_ddl'), ('audit_block_drop'), ('audit_guard_watch')) as g (name)
      left join pg_catalog.pg_event_trigger e on e.evtname = g.name
      union all
      select 'trigger ' || t.name, tg.oid is not null, coalesce(tg.tgenabled <> 'D', false)
      from (values ('change_log_before_insert'), ('change_log_no_update_delete'), ('change_log_no_truncate')) as t (name)
      left join pg_catalog.pg_trigger tg
        on tg.tgname = t.name and tg.tgrelid = 'audit.change_log'::regclass
    $f$
  $ddl$;

  execute $ddl$
    create or replace function audit.verify_chain()
    returns table (ok boolean, rows_checked bigint, bad_seq bigint, detail text)
    language plpgsql
    stable
    set search_path = ''
    as $f$
    declare
      r        record;
      v_prev   text   := repeat('0', 64);
      v_expect bigint := 1;
      v_n      bigint := 0;
      v_off    text;
    begin
      select string_agg(s.guard, ', ') into v_off from audit.lock_status() s where not (s.present and s.enabled);
      if v_off is not null then
        return query select false, 0::bigint, null::bigint, format('LOCK REMOVED OR DISABLED: %s', v_off);
        return;
      end if;
      for r in select * from audit.change_log c order by c.seq loop
        v_n := v_n + 1;
        if r.seq <> v_expect then
          return query select false, v_n, v_expect, format('row(s) missing: expected seq %s, found %s', v_expect, r.seq);
          return;
        end if;
        if r.prev_hash <> v_prev then
          return query select false, v_n, r.seq, 'prev_hash does not match the previous row'::text;
          return;
        end if;
        if r.row_hash <> audit.row_hash(r.seq, r.logged_at, r.db_user, r.agent, r.session_id, r.target,
                                        r.action, r.summary, r.details, r.approval, r.prev_hash) then
          return query select false, v_n, r.seq, 'row contents changed after it was written'::text;
          return;
        end if;
        v_prev   := r.row_hash;
        v_expect := v_expect + 1;
      end loop;
      return query select true, v_n, null::bigint, format('chain intact, lock in place; latest seq %s, hash %s', v_n, v_prev);
    end;
    $f$
  $ddl$;

  execute $ddl$
    create or replace function public.audit_acl_ok()
    returns boolean
    language sql
    stable
    set search_path = ''
    as $f$
      select not exists (
        select 1
        from pg_catalog.pg_class c, lateral pg_catalog.aclexplode(c.relacl) a
        where c.oid = 'audit.change_log'::regclass
          and (a.privilege_type in ('UPDATE', 'DELETE', 'TRUNCATE', 'TRIGGER', 'REFERENCES')
               or a.grantee = 0)
      )
    $f$
  $ddl$;

  execute $ddl$
    create or replace function public.audit_block_ddl()
    returns event_trigger
    language plpgsql
    set search_path = ''
    as $f$
    declare
      r record;
    begin
      for r in select * from pg_event_trigger_ddl_commands() loop
        if r.schema_name = 'audit'
           or r.object_identity = 'audit'
           or r.object_identity like 'audit.%'
           or r.object_identity like '% on audit.%'
           or r.object_identity in ('public.audit_block_ddl()', 'public.audit_block_drop()',
                                    'public.audit_guard_watch()', 'public.audit_acl_ok()')
        then
          raise exception 'The audit schema is locked: % on % is not allowed', r.command_tag, r.object_identity
            using errcode = '42501';
        end if;
      end loop;
      if not public.audit_acl_ok() then
        raise exception 'The audit schema is locked: write privileges on audit.change_log are not allowed'
          using errcode = '42501';
      end if;
    end;
    $f$
  $ddl$;

  execute $ddl$
    create or replace function public.audit_guard_watch()
    returns event_trigger
    language plpgsql
    set search_path = ''
    as $f$
    declare
      r record;
    begin
      for r in select * from pg_event_trigger_ddl_commands() loop
        if r.schema_name = 'audit'
           or r.object_identity in ('public.audit_block_ddl()', 'public.audit_block_drop()',
                                    'public.audit_guard_watch()', 'public.audit_acl_ok()')
        then
          raise exception 'The audit lock is protected: % on % is not allowed', r.command_tag, r.object_identity
            using errcode = '42501';
        end if;
      end loop;
      if not public.audit_acl_ok() then
        raise exception 'The audit lock is protected: write privileges on audit.change_log are not allowed'
          using errcode = '42501';
      end if;
    end;
    $f$
  $ddl$;

  execute $ddl$
    create or replace function public.audit_block_drop()
    returns event_trigger
    language plpgsql
    set search_path = ''
    as $f$
    declare
      r record;
    begin
      for r in select * from pg_event_trigger_dropped_objects() loop
        if r.schema_name = 'audit'
           or (r.object_type = 'schema' and r.object_name = 'audit')
           or (r.object_type = 'function' and r.object_identity in ('public.audit_block_ddl()', 'public.audit_block_drop()',
                                                                    'public.audit_guard_watch()', 'public.audit_acl_ok()'))
        then
          raise exception 'The audit schema is locked: dropping % % is not allowed', r.object_type, r.object_identity
            using errcode = '42501';
        end if;
      end loop;
    end;
    $f$
  $ddl$;

  execute 'revoke all on audit.change_log from public';
  execute 'revoke update, delete, truncate, references, trigger on audit.change_log from current_user';
  execute 'revoke execute on all functions in schema audit from public';
  execute 'revoke execute on function public.audit_acl_ok(), public.audit_guard_watch(), public.audit_block_ddl(), public.audit_block_drop() from public';

  execute 'create event trigger audit_block_drop on sql_drop execute function public.audit_block_drop()';
  execute 'create event trigger audit_block_ddl on ddl_command_end execute function public.audit_block_ddl()';
  execute 'create event trigger audit_guard_watch on ddl_command_end execute function public.audit_guard_watch()';
end
$guard$;
