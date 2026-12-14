-- DACWEB API Platform - initial database setup
-- Run once in the Supabase SQL Editor after creating the DACWEB project.
-- Keep the service-role key exclusively in server-side Vercel environment variables.

create schema if not exists api_private;
revoke all on schema api_private from public, anon, authenticated;
grant usage on schema api_private to service_role;

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  display_name text,
  created_at timestamptz not null default now()
);
create table if not exists public.credit_accounts (
  user_id uuid primary key references auth.users(id) on delete cascade,
  balance bigint not null default 1000 check (balance >= 0),
  updated_at timestamptz not null default now()
);
create table if not exists public.api_keys (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  name text not null default 'Yeni API anahtarı',
  key_prefix text not null,
  key_hash text not null unique,
  created_at timestamptz not null default now(),
  last_used_at timestamptz,
  revoked_at timestamptz
);
create index if not exists api_keys_user_id_idx on public.api_keys(user_id);
create table if not exists public.api_usage (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references auth.users(id) on delete cascade,
  api_key_id uuid references public.api_keys(id) on delete set null,
  tool_name text not null,
  credits_charged bigint not null check (credits_charged >= 0),
  status text not null default 'pending' check (status in ('pending','succeeded','failed')),
  duration_ms integer,
  error_code text,
  created_at timestamptz not null default now()
);
create index if not exists api_usage_user_created_idx on public.api_usage(user_id, created_at desc);
create table if not exists public.credit_ledger (
  id bigint generated always as identity primary key,
  user_id uuid not null references auth.users(id) on delete cascade,
  amount bigint not null check (amount <> 0),
  reason text not null,
  reference_id uuid,
  created_at timestamptz not null default now()
);
create index if not exists credit_ledger_user_created_idx on public.credit_ledger(user_id, created_at desc);
create unique index if not exists credit_ledger_signup_bonus_unique on public.credit_ledger(user_id) where reason = 'signup_bonus';
create table if not exists api_private.rate_limits (
  api_key_id uuid not null references public.api_keys(id) on delete cascade,
  window_start timestamptz not null,
  request_count integer not null default 0,
  primary key (api_key_id, window_start)
);

alter table public.profiles enable row level security;
alter table public.credit_accounts enable row level security;
alter table public.api_keys enable row level security;
alter table public.api_usage enable row level security;
alter table public.credit_ledger enable row level security;

drop policy if exists "profiles_read_own" on public.profiles;
create policy "profiles_read_own" on public.profiles for select to authenticated using ((select auth.uid()) = id);
drop policy if exists "profiles_update_own" on public.profiles;
create policy "profiles_update_own" on public.profiles for update to authenticated using ((select auth.uid()) = id) with check ((select auth.uid()) = id);
drop policy if exists "credit_accounts_read_own" on public.credit_accounts;
create policy "credit_accounts_read_own" on public.credit_accounts for select to authenticated using ((select auth.uid()) = user_id);
drop policy if exists "api_usage_read_own" on public.api_usage;
create policy "api_usage_read_own" on public.api_usage for select to authenticated using ((select auth.uid()) = user_id);
drop policy if exists "credit_ledger_read_own" on public.credit_ledger;
create policy "credit_ledger_read_own" on public.credit_ledger for select to authenticated using ((select auth.uid()) = user_id);

revoke all on public.profiles, public.credit_accounts, public.api_keys, public.api_usage, public.credit_ledger from anon;
revoke all on public.api_keys from authenticated;
grant select on public.profiles, public.credit_accounts, public.api_usage, public.credit_ledger to authenticated;
grant all on public.profiles, public.credit_accounts, public.api_keys, public.api_usage, public.credit_ledger to service_role;
grant usage, select on all sequences in schema public to service_role;

create or replace function api_private.on_user_created()
returns trigger
language plpgsql
security definer
set search_path = ''
as $$
begin
  insert into public.profiles(id, display_name)
  values (new.id, coalesce(new.raw_user_meta_data->>'full_name', new.raw_user_meta_data->>'name'))
  on conflict (id) do nothing;
  insert into public.credit_accounts(user_id, balance)
  values (new.id, 1000)
  on conflict (user_id) do nothing;
  insert into public.credit_ledger(user_id, amount, reason)
  values (new.id, 1000, 'signup_bonus')
  on conflict (user_id) where reason = 'signup_bonus' do nothing;
  return new;
end;
$$;
revoke all on function api_private.on_user_created() from public, anon, authenticated, service_role;
drop trigger if exists on_auth_user_created_dacweb on auth.users;
create trigger on_auth_user_created_dacweb after insert on auth.users
for each row execute function api_private.on_user_created();

-- Backfill accounts for users who already existed before this setup was run.
insert into public.profiles(id, display_name)
select id, coalesce(raw_user_meta_data->>'full_name', raw_user_meta_data->>'name') from auth.users
on conflict (id) do nothing;
insert into public.credit_accounts(user_id, balance)
select id, 1000 from auth.users
on conflict (user_id) do nothing;
insert into public.credit_ledger(user_id, amount, reason)
select u.id, 1000, 'signup_bonus' from auth.users u
where not exists (select 1 from public.credit_ledger l where l.user_id = u.id and l.reason = 'signup_bonus')
on conflict (user_id) where reason = 'signup_bonus' do nothing;

create or replace function public.check_api_rate_limit(p_api_key_id uuid, p_limit integer default 60, p_window_seconds integer default 60)
returns boolean
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_window timestamptz;
  v_count integer;
begin
  if p_limit < 1 or p_window_seconds < 1 then return false; end if;
  v_window := to_timestamp(floor(extract(epoch from now()) / p_window_seconds) * p_window_seconds);
  insert into api_private.rate_limits(api_key_id, window_start, request_count)
  values (p_api_key_id, v_window, 1)
  on conflict (api_key_id, window_start)
  do update set request_count = api_private.rate_limits.request_count + 1
  where api_private.rate_limits.request_count < p_limit
  returning request_count into v_count;
  return v_count is not null;
end;
$$;

create or replace function public.consume_api_credit(p_user_id uuid, p_api_key_id uuid, p_tool_name text, p_cost bigint)
returns table(usage_id uuid, remaining_credits bigint)
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_balance bigint;
  v_usage_id uuid;
begin
  if p_cost < 1 then raise exception 'INVALID_CREDIT_COST'; end if;
  update public.credit_accounts
    set balance = balance - p_cost, updated_at = now()
    where user_id = p_user_id and balance >= p_cost
    returning balance into v_balance;
  if not found then return; end if;
  insert into public.api_usage(user_id, api_key_id, tool_name, credits_charged, status)
    values (p_user_id, p_api_key_id, p_tool_name, p_cost, 'pending')
    returning id into v_usage_id;
  insert into public.credit_ledger(user_id, amount, reason, reference_id)
    values (p_user_id, -p_cost, 'tool_usage:' || p_tool_name, v_usage_id);
  return query select v_usage_id, v_balance;
end;
$$;

create or replace function public.settle_api_usage(p_usage_id uuid, p_status text, p_duration_ms integer, p_error_code text default null)
returns void
language plpgsql
security definer
set search_path = ''
as $$
declare
  v_usage public.api_usage%rowtype;
begin
  if p_status not in ('succeeded','failed') then raise exception 'INVALID_USAGE_STATUS'; end if;
  select * into v_usage from public.api_usage where id = p_usage_id for update;
  if not found or v_usage.status <> 'pending' then return; end if;
  if p_status = 'failed' then
    update public.credit_accounts set balance = balance + v_usage.credits_charged, updated_at = now()
      where user_id = v_usage.user_id;
    insert into public.credit_ledger(user_id, amount, reason, reference_id)
      values (v_usage.user_id, v_usage.credits_charged, 'tool_failure_refund', v_usage.id);
  end if;
  update public.api_usage set status = p_status, duration_ms = greatest(coalesce(p_duration_ms,0),0), error_code = p_error_code
    where id = p_usage_id;
end;
$$;

revoke all on function public.check_api_rate_limit(uuid, integer, integer) from public, anon, authenticated;
revoke all on function public.consume_api_credit(uuid, uuid, text, bigint) from public, anon, authenticated;
revoke all on function public.settle_api_usage(uuid, text, integer, text) from public, anon, authenticated;
grant execute on function public.check_api_rate_limit(uuid, integer, integer) to service_role;
grant execute on function public.consume_api_credit(uuid, uuid, text, bigint) to service_role;
grant execute on function public.settle_api_usage(uuid, text, integer, text) to service_role;

-- These RPCs are in public so PostgREST can route them. EXECUTE is revoked
-- from PUBLIC/anon/authenticated and granted only to service_role.
