-- =============================================================================
-- pg-agent-guardrails · 003_idempotent_job_coalescing.sql
-- Prevents duplicate active jobs when webhooks, retries, or agent triggers fire
-- repeatedly for the same logical task.
-- =============================================================================

alter table public.agent_jobs
  add column if not exists idempotency_key text,
  add column if not exists coalesced_count integer not null default 0,
  add column if not exists last_coalesced_at timestamptz;

-- Partial unique index: at most ONE active job per (space_id, idempotency_key).
-- Finished jobs (done / failed / cancelled) never block a subsequent fresh run.
create unique index if not exists agent_jobs_active_idempotency_uq
  on public.agent_jobs (space_id, idempotency_key)
  where idempotency_key is not null
    and status in ('queued', 'claimed', 'running', 'awaiting_approval');

create or replace function public.enqueue_job(
  p_space_id          uuid,
  p_job_type          text,
  p_title             text,
  p_payload           jsonb default '{}'::jsonb,
  p_agent_id          uuid default null,
  p_approval_required boolean default false,
  p_idempotency_key   text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_title     text;
  v_payload   jsonb;
  v_key       text;
  v_job       jsonb;
  v_coalesced boolean;
begin
  v_title := btrim(coalesce(p_title, ''));
  if v_title = '' then
    raise exception 'Job title is required' using errcode = '22023';
  end if;
  if coalesce(btrim(p_job_type), '') = '' then
    raise exception 'Job type is required' using errcode = '22023';
  end if;

  v_payload := coalesce(p_payload, '{}'::jsonb);

  -- jsonb::text is canonical in PostgreSQL (sorted keys, normalized spacing).
  v_key := coalesce(
    nullif(btrim(p_idempotency_key), ''),
    'auto:' || md5(p_job_type || '|' || lower(v_title) || '|' || v_payload::text)
  );

  insert into public.agent_jobs as j (
    space_id, agent_id, job_type, title, payload,
    status, approval_required, idempotency_key
  )
  values (
    p_space_id, p_agent_id, p_job_type, v_title, v_payload,
    case when coalesce(p_approval_required, false) then 'awaiting_approval' else 'queued' end,
    coalesce(p_approval_required, false),
    v_key
  )
  on conflict (space_id, idempotency_key)
    where idempotency_key is not null
      and status in ('queued', 'claimed', 'running', 'awaiting_approval')
  do update
     set coalesced_count   = j.coalesced_count + 1,
         last_coalesced_at = now(),
         updated_at        = now()
  returning to_jsonb(j.*), (j.xmax <> 0) into v_job, v_coalesced;

  return jsonb_build_object('job', v_job, 'coalesced', v_coalesced);
end;
$$;
