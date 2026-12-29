-- =============================================================================
-- pg-agent-guardrails · 005_budget_policies_and_fail_closed.sql
-- Per-space and per-agent monthly budget policies with 80% alerts, 100% hard
-- stops, fail-closed unpriced-model blocking, and atomic SKIP LOCKED claiming
-- combining run-brake + budget gates.
-- =============================================================================

create table if not exists public.budget_policies (
  policy_id       uuid primary key default gen_random_uuid(),
  space_id        uuid not null references public.spaces(space_id) on delete cascade,
  agent_id        uuid references public.agents(agent_id) on delete cascade,
  scope           text generated always as (case when agent_id is null then 'space' else 'agent' end) stored,
  budget_window   text not null default 'month' check (budget_window = 'month'),
  amount_cents    integer not null check (amount_cents > 0),
  warn_percent    integer not null default 80 check (warn_percent between 1 and 100),
  hard_stop       boolean not null default true,
  unpriced_policy text not null default 'block' check (unpriced_policy in ('block', 'allow')),
  enabled         boolean not null default true,
  warned_for      date,
  stopped_for     date,
  created_by      text,
  created_at      timestamptz not null default now(),
  updated_at      timestamptz not null default now()
);

-- PostgreSQL 15+ NULLS NOT DISTINCT guarantees at most one space-level policy
-- (agent_id IS NULL) and one per-agent policy per space.
create unique index if not exists budget_policies_space_agent_uq
  on public.budget_policies (space_id, agent_id) nulls not distinct;

create table if not exists public.budget_events (
  event_id         bigint generated always as identity primary key,
  policy_id        uuid references public.budget_policies(policy_id) on delete set null,
  space_id         uuid not null references public.spaces(space_id) on delete cascade,
  agent_id         uuid,
  event            text not null check (event in ('created', 'updated', 'disabled', 'warned', 'stopped')),
  actor            text,
  old_amount_cents integer,
  new_amount_cents integer,
  detail           jsonb not null default '{}'::jsonb,
  created_at       timestamptz not null default now()
);

create or replace function public.budget_window_start()
returns timestamptz
language sql
stable
set search_path = public
as $$
  select date_trunc('month', now() at time zone 'UTC') at time zone 'UTC';
$$;

create or replace function public.budget_policy_spend(p_space_id uuid, p_agent_id uuid)
returns table (spent_usd numeric, unpriced_count integer)
language sql
stable
security definer
set search_path = public
as $$
  select coalesce(sum(l.usd_cost), 0)::numeric,
         (count(*) filter (where not l.priced))::integer
    from public.usage_ledger l
   where l.space_id = p_space_id
     and (p_agent_id is null or l.agent_id = p_agent_id)
     and l.created_at >= public.budget_window_start();
$$;

create or replace function public.budget_gate(p_space_id uuid, p_agent_id uuid)
returns jsonb
language plpgsql
stable
security definer
set search_path = public
as $$
declare
  p          public.budget_policies;
  v_spent    numeric;
  v_unpriced integer;
begin
  for p in
    select * from public.budget_policies
     where enabled
       and space_id = p_space_id
       and (agent_id is null or agent_id is not distinct from p_agent_id)
     order by agent_id nulls first
  loop
    select s.spent_usd, s.unpriced_count into v_spent, v_unpriced
      from public.budget_policy_spend(p.space_id, p.agent_id) s;

    if p.hard_stop and v_spent * 100 >= p.amount_cents then
      return jsonb_build_object(
        'blocked', true, 'reason', 'limit', 'policy_id', p.policy_id, 'scope', p.scope
      );
    end if;
    if p.unpriced_policy = 'block' and v_unpriced > 0 then
      return jsonb_build_object(
        'blocked', true, 'reason', 'unpriced', 'policy_id', p.policy_id, 'scope', p.scope
      );
    end if;
  end loop;
  return jsonb_build_object('blocked', false);
end;
$$;

-- Unified atomic worker claim gate: approval + run brake + budget + SKIP LOCKED.
create or replace function public.claim_next_job(p_worker_id text default 'agent-worker')
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_row     public.agent_jobs;
  v_worker  text;
  v_gate    jsonb;
  v_attempt integer := 0;
begin
  v_worker := coalesce(nullif(btrim(p_worker_id), ''), 'agent-worker');

  loop
    v_attempt := v_attempt + 1;
    if v_attempt > 25 then
      return null;
    end if;

    select j.*
      into v_row
      from public.agent_jobs j
     where j.status = 'queued'
       and (j.approval_required = false or j.approved_by is not null)
       and not exists (
         select 1
           from public.run_brakes b
          where b.space_id = j.space_id
            and (b.state = 'half_open'
                 or (b.state = 'open' and b.next_probe_at > now()))
       )
     order by j.created_at asc
     for update of j skip locked
     limit 1;

    if not found then
      return null;
    end if;

    v_gate := public.budget_gate(v_row.space_id, v_row.agent_id);
    if not coalesce((v_gate->>'blocked')::boolean, false) then
      exit;
    end if;

    update public.agent_jobs
       set status     = 'blocked_budget',
           error      = case v_gate->>'reason'
                          when 'unpriced' then 'Paused: unpriced model spend detected this month (fail-closed policy)'
                          else 'Paused: monthly ' || coalesce(v_gate->>'scope', 'space') || ' budget reached'
                        end,
           updated_at = now()
     where job_id = v_row.job_id;
  end loop;

  -- If this space had a due open brake, admit exactly this one job as the probe.
  update public.run_brakes
     set state        = 'half_open',
         probe_job_id = v_row.job_id,
         updated_at   = now()
   where space_id = v_row.space_id
     and state = 'open';

  update public.agent_jobs
     set status       = 'running',
         claimed_by   = v_worker,
         heartbeat_at = now(),
         updated_at   = now()
   where job_id = v_row.job_id
   returning * into v_row;

  return to_jsonb(v_row);
end;
$$;

create or replace function public.set_budget_policy(
  p_space_id        uuid,
  p_amount_cents    integer,
  p_agent_id        uuid default null,
  p_warn_percent    integer default 80,
  p_hard_stop       boolean default true,
  p_unpriced_policy text default 'block',
  p_enabled         boolean default true,
  p_actor           text default 'operator'
)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_old      public.budget_policies;
  v_new      public.budget_policies;
  v_released integer;
begin
  select * into v_old from public.budget_policies
   where space_id = p_space_id and agent_id is not distinct from p_agent_id
   for update;

  if v_old.policy_id is null then
    insert into public.budget_policies (
      space_id, agent_id, amount_cents, warn_percent, hard_stop,
      unpriced_policy, enabled, created_by
    )
    values (
      p_space_id, p_agent_id, p_amount_cents, coalesce(p_warn_percent, 80),
      coalesce(p_hard_stop, true), coalesce(p_unpriced_policy, 'block'),
      coalesce(p_enabled, true), p_actor
    )
    returning * into v_new;
  else
    update public.budget_policies
       set amount_cents    = p_amount_cents,
           warn_percent    = coalesce(p_warn_percent, warn_percent),
           hard_stop       = coalesce(p_hard_stop, hard_stop),
           unpriced_policy = coalesce(p_unpriced_policy, unpriced_policy),
           enabled         = coalesce(p_enabled, enabled),
           warned_for      = case when p_amount_cents > amount_cents then null else warned_for end,
           stopped_for     = case when p_amount_cents > amount_cents then null else stopped_for end,
           updated_at      = now()
     where policy_id = v_old.policy_id
     returning * into v_new;
  end if;

  insert into public.budget_events (
    policy_id, space_id, agent_id, event, actor,
    old_amount_cents, new_amount_cents, detail
  )
  values (
    v_new.policy_id, v_new.space_id, v_new.agent_id,
    case when v_old.policy_id is null then 'created'
         when not v_new.enabled then 'disabled'
         else 'updated' end,
    p_actor, v_old.amount_cents, v_new.amount_cents,
    jsonb_build_object(
      'warn_percent', v_new.warn_percent,
      'hard_stop', v_new.hard_stop,
      'unpriced_policy', v_new.unpriced_policy,
      'enabled', v_new.enabled
    )
  );

  -- Re-queue parked jobs so claim_next_job re-evaluates them against the new limit.
  update public.agent_jobs
     set status = 'queued', error = null, updated_at = now()
   where status = 'blocked_budget'
     and space_id = p_space_id
     and (p_agent_id is null or agent_id = p_agent_id);
  get diagnostics v_released = row_count;

  return to_jsonb(v_new) || jsonb_build_object('released_jobs', v_released);
end;
$$;
