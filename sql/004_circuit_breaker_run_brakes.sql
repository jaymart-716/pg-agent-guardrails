-- =============================================================================
-- pg-agent-guardrails · 004_circuit_breaker_run_brakes.sql
-- Database-enforced 3-state circuit breaker (closed -> open -> half_open) that
-- halts autonomous workers in spaces suffering consecutive failures and probes
-- cautiously with exponential cooldown doubling (15 min -> 4 hours).
-- =============================================================================

create table if not exists public.run_brakes (
  space_id         uuid primary key references public.spaces(space_id) on delete cascade,
  state            text not null default 'closed' check (state in ('closed', 'open', 'half_open')),
  failure_streak   integer not null default 0 check (failure_streak >= 0),
  cooldown_seconds integer not null default 900 check (cooldown_seconds between 60 and 14400),
  opened_at        timestamptz,
  next_probe_at    timestamptz,
  probe_job_id     uuid references public.agent_jobs(job_id) on delete set null,
  last_error       text,
  updated_at       timestamptz not null default now()
);

create or replace function public.record_job_outcome(p_job_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_job          public.agent_jobs;
  v_brake        public.run_brakes;
  v_threshold    constant integer := 3;
  v_max_cooldown constant integer := 14400;
begin
  select * into v_job from public.agent_jobs where job_id = p_job_id;
  if not found then
    return jsonb_build_object('action', 'none', 'reason', 'job_not_found');
  end if;

  if v_job.status = 'done' then
    update public.run_brakes
       set state            = 'closed',
           failure_streak   = 0,
           cooldown_seconds = 900,
           opened_at        = null,
           next_probe_at    = null,
           probe_job_id     = null,
           last_error       = null,
           updated_at       = now()
     where space_id = v_job.space_id
       and (state <> 'closed' or failure_streak > 0)
     returning * into v_brake;
    return jsonb_build_object(
      'action', case when v_brake.space_id is null then 'none' else 'closed' end,
      'space_id', v_job.space_id
    );
  end if;

  if v_job.status <> 'failed' then
    return jsonb_build_object('action', 'none', 'reason', 'status_' || v_job.status);
  end if;

  insert into public.run_brakes (space_id) values (v_job.space_id)
  on conflict (space_id) do nothing;

  select * into v_brake from public.run_brakes where space_id = v_job.space_id for update;

  v_brake.failure_streak := v_brake.failure_streak + 1;
  v_brake.last_error     := left(coalesce(v_job.error, 'unknown error'), 500);

  if v_brake.state = 'half_open' then
    v_brake.cooldown_seconds := least(v_brake.cooldown_seconds * 2, v_max_cooldown);
    v_brake.state            := 'open';
    v_brake.opened_at        := now();
    v_brake.next_probe_at    := now() + make_interval(secs => v_brake.cooldown_seconds);
    v_brake.probe_job_id     := null;
  elsif v_brake.state = 'closed' and v_brake.failure_streak >= v_threshold then
    v_brake.state         := 'open';
    v_brake.opened_at     := now();
    v_brake.next_probe_at := now() + make_interval(secs => v_brake.cooldown_seconds);
  else
    update public.run_brakes
       set failure_streak = v_brake.failure_streak,
           last_error     = v_brake.last_error,
           updated_at     = now()
     where space_id = v_job.space_id;
    return jsonb_build_object(
      'action', 'counted',
      'space_id', v_job.space_id,
      'state', v_brake.state,
      'failure_streak', v_brake.failure_streak
    );
  end if;

  update public.run_brakes
     set state            = v_brake.state,
         failure_streak   = v_brake.failure_streak,
         cooldown_seconds = v_brake.cooldown_seconds,
         opened_at        = v_brake.opened_at,
         next_probe_at    = v_brake.next_probe_at,
         probe_job_id     = v_brake.probe_job_id,
         last_error       = v_brake.last_error,
         updated_at       = now()
   where space_id = v_job.space_id;

  return jsonb_build_object(
    'action', 'opened',
    'opened', true,
    'space_id', v_job.space_id,
    'failure_streak', v_brake.failure_streak,
    'cooldown_seconds', v_brake.cooldown_seconds,
    'next_probe_at', v_brake.next_probe_at,
    'last_error', v_brake.last_error
  );
end;
$$;

create or replace function public.reset_run_brake(p_space_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public
as $$
declare
  v_brake public.run_brakes;
begin
  update public.run_brakes
     set state            = 'closed',
         failure_streak   = 0,
         cooldown_seconds = 900,
         opened_at        = null,
         next_probe_at    = null,
         probe_job_id     = null,
         updated_at       = now()
   where space_id = p_space_id
   returning * into v_brake;

  return case when v_brake.space_id is null then null else to_jsonb(v_brake) end;
end;
$$;
