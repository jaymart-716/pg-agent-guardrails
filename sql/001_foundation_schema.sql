-- =============================================================================
-- pg-agent-guardrails · 001_foundation_schema.sql
-- Standalone PostgreSQL 15+ foundation schema for autonomous agent queues,
-- per-workspace isolation, model pricing, and usage ledgering.
-- =============================================================================

create extension if not exists pgcrypto;

-- 1. Workspaces (tenants / isolated environments)
create table if not exists public.spaces (
  space_id   uuid primary key default gen_random_uuid(),
  name       text not null,
  created_at timestamptz not null default now()
);

-- 2. Registered agents
create table if not exists public.agents (
  agent_id     uuid primary key default gen_random_uuid(),
  space_id     uuid not null references public.spaces(space_id) on delete cascade,
  display_name text not null,
  role         text not null default 'worker',
  created_at   timestamptz not null default now()
);

-- 3. Agent job queue (claimed atomically via FOR UPDATE SKIP LOCKED)
create table if not exists public.agent_jobs (
  job_id            uuid primary key default gen_random_uuid(),
  space_id          uuid not null references public.spaces(space_id) on delete cascade,
  agent_id          uuid references public.agents(agent_id) on delete set null,
  job_type          text not null,
  title             text not null,
  payload           jsonb not null default '{}'::jsonb,
  status            text not null default 'queued'
    check (status in (
      'queued', 'claimed', 'running', 'awaiting_approval',
      'blocked_budget', 'done', 'failed', 'cancelled'
    )),
  approval_required boolean not null default false,
  approved_by       text,
  claimed_by        text,
  heartbeat_at      timestamptz,
  error             text,
  created_at        timestamptz not null default now(),
  updated_at        timestamptz not null default now()
);

create index if not exists agent_jobs_queue_idx
  on public.agent_jobs (status, created_at asc)
  where status = 'queued';

-- 4. Model pricing table (fallback when provider does not return exact cost)
create table if not exists public.model_prices (
  provider         text not null,
  model            text not null,
  usd_per_mtok_in  numeric(12,6) not null default 0 check (usd_per_mtok_in >= 0),
  usd_per_mtok_out numeric(12,6) not null default 0 check (usd_per_mtok_out >= 0),
  flat_rate        boolean not null default false,
  updated_at       timestamptz not null default now(),
  primary key (provider, model)
);

-- Flat-rate local / subscription runners do not count against metered API budgets.
insert into public.model_prices (provider, model, flat_rate) values
  ('local', 'local-runner', true),
  ('anthropic-cli', 'claude-code-cli', true),
  ('openai-cli', 'codex-cli', true)
on conflict (provider, model) do nothing;

-- 5. Usage ledger with pricing provenance
create table if not exists public.usage_ledger (
  entry_id    bigint generated always as identity primary key,
  space_id    uuid not null references public.spaces(space_id) on delete cascade,
  agent_id    uuid references public.agents(agent_id) on delete set null,
  job_id      uuid references public.agent_jobs(job_id) on delete set null,
  provider    text not null,
  model       text not null,
  tokens_in   integer not null default 0 check (tokens_in >= 0),
  tokens_out  integer not null default 0 check (tokens_out >= 0),
  usd_cost    numeric(14,6) not null default 0 check (usd_cost >= 0),
  priced      boolean not null default true,
  cost_source text not null default 'provider'
    check (cost_source in ('provider', 'price_table', 'flat_rate', 'unpriced')),
  created_at  timestamptz not null default now()
);

create index if not exists usage_ledger_space_created_idx
  on public.usage_ledger (space_id, created_at desc);
