create extension if not exists pgcrypto;

create table if not exists public.profiles (
  id uuid primary key default gen_random_uuid(),
  email text not null unique check (email = lower(email) and length(email) <= 254),
  password_hash text not null,
  failed_logins int not null default 0,
  locked_until timestamptz,
  created_at timestamptz not null default now()
);

create table if not exists public.wallets (
  user_id uuid primary key references public.profiles(id) on delete cascade,
  usdt_minor bigint not null default 0 check (usdt_minor >= 0),
  usdc_minor bigint not null default 0 check (usdc_minor >= 0),
  ngn_minor bigint not null default 0 check (ngn_minor >= 0),
  updated_at timestamptz not null default now()
);

create table if not exists public.sessions (
  token_hash text primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null
);
create index if not exists sessions_user_idx on public.sessions(user_id);

create table if not exists public.transactions (
  id uuid primary key default gen_random_uuid(),
  reference text not null unique,
  user_id uuid not null references public.profiles(id) on delete cascade,
  kind text not null check (kind in ('bank','wallet','convert','bill')),
  description text not null,
  debit_currency text not null check (debit_currency in ('USDT','USDC','NGN')),
  debit_minor bigint not null check (debit_minor > 0),
  credit_currency text check (credit_currency in ('USDT','USDC','NGN')),
  credit_minor bigint check (credit_minor is null or credit_minor >= 0),
  fee_currency text not null check (fee_currency in ('USDT','USDC','NGN')),
  fee_minor bigint not null check (fee_minor >= 0),
  debit_usd_minor bigint not null check (debit_usd_minor >= 0),
  status text not null check (status in ('processing','completed','failed')),
  settle_at timestamptz not null,
  created_at timestamptz not null default now()
);
create index if not exists transactions_user_time_idx on public.transactions(user_id, created_at desc);
create index if not exists transactions_settle_idx on public.transactions(status, settle_at);

alter table public.profiles enable row level security;
alter table public.wallets enable row level security;
alter table public.sessions enable row level security;
alter table public.transactions enable row level security;

create or replace function public.create_wallet_for_profile()
returns trigger language plpgsql security invoker set search_path = public as $$
begin
  insert into public.wallets (user_id) values (new.id);
  return new;
end;
$$;

drop trigger if exists profiles_create_wallet on public.profiles;
create trigger profiles_create_wallet after insert on public.profiles
  for each row execute function public.create_wallet_for_profile();

create or replace function public.post_transfer(
  p_user uuid, p_kind text, p_description text,
  p_debit_currency text, p_debit_minor bigint,
  p_credit_currency text, p_credit_minor bigint,
  p_fee_currency text, p_fee_minor bigint,
  p_debit_usd_minor bigint, p_daily_limit_usd_minor bigint,
  p_status text, p_settle_seconds int
) returns table(out_reference text, out_status text)
language plpgsql security invoker set search_path = public as $$
declare
  v_usdt bigint; v_usdc bigint; v_ngn bigint;
  v_bal bigint; v_used bigint; v_ref text; v_settle timestamptz;
begin
  if p_debit_currency not in ('USDT','USDC','NGN') then raise exception 'BAD_CURRENCY'; end if;
  if p_debit_minor <= 0 then raise exception 'BAD_AMOUNT'; end if;

  select w.usdt_minor, w.usdc_minor, w.ngn_minor into v_usdt, v_usdc, v_ngn
    from public.wallets w where w.user_id = p_user for update;
  if not found then raise exception 'NO_WALLET'; end if;

  select coalesce(sum(t.debit_usd_minor), 0) into v_used
    from public.transactions t
    where t.user_id = p_user
      and t.created_at >= (date_trunc('day', now() at time zone 'utc') at time zone 'utc');
  if v_used + p_debit_usd_minor > p_daily_limit_usd_minor then raise exception 'DAILY_LIMIT'; end if;

  v_bal := case p_debit_currency when 'USDT' then v_usdt when 'USDC' then v_usdc else v_ngn end;
  if v_bal < p_debit_minor then raise exception 'INSUFFICIENT_FUNDS'; end if;

  if p_debit_currency = 'USDT' then v_usdt := v_usdt - p_debit_minor;
  elsif p_debit_currency = 'USDC' then v_usdc := v_usdc - p_debit_minor;
  else v_ngn := v_ngn - p_debit_minor;
  end if;

  if p_credit_currency is not null then
    if p_credit_currency not in ('USDT','USDC','NGN') then raise exception 'BAD_CURRENCY'; end if;
    if p_credit_currency = 'USDT' then v_usdt := v_usdt + p_credit_minor;
    elsif p_credit_currency = 'USDC' then v_usdc := v_usdc + p_credit_minor;
    else v_ngn := v_ngn + p_credit_minor;
    end if;
  end if;

  update public.wallets w
     set usdt_minor = v_usdt, usdc_minor = v_usdc, ngn_minor = v_ngn, updated_at = now()
   where w.user_id = p_user;

  v_ref := 'VLT-' || upper(substr(replace(gen_random_uuid()::text, '-', ''), 1, 10));
  v_settle := now() + make_interval(secs => p_settle_seconds);

  insert into public.transactions (reference, user_id, kind, description, debit_currency, debit_minor,
    credit_currency, credit_minor, fee_currency, fee_minor, debit_usd_minor, status, settle_at)
  values (v_ref, p_user, p_kind, p_description, p_debit_currency, p_debit_minor,
    p_credit_currency, p_credit_minor, p_fee_currency, p_fee_minor, p_debit_usd_minor, p_status, v_settle);

  return query select v_ref, p_status;
end;
$$;

create or replace function public.credit_test_funds(p_user uuid, p_usdt bigint, p_usdc bigint, p_ngn bigint)
returns void language sql security invoker set search_path = public as $$
  update public.wallets w
     set usdt_minor = w.usdt_minor + p_usdt,
         usdc_minor = w.usdc_minor + p_usdc,
         ngn_minor = w.ngn_minor + p_ngn,
         updated_at = now()
   where w.user_id = p_user;
$$;

create or replace function public.settle_due_transactions()
returns int language sql security invoker set search_path = public as $$
  with done as (
    update public.transactions t set status = 'completed'
     where t.status = 'processing' and t.settle_at <= now()
    returning 1
  )
  select count(*)::int from done;
$$;

revoke all on function public.post_transfer(uuid,text,text,text,bigint,text,bigint,text,bigint,bigint,bigint,text,int) from public, anon, authenticated;
revoke all on function public.credit_test_funds(uuid,bigint,bigint,bigint) from public, anon, authenticated;
revoke all on function public.settle_due_transactions() from public, anon, authenticated;
revoke all on function public.create_wallet_for_profile() from public, anon, authenticated;
grant execute on function public.post_transfer(uuid,text,text,text,bigint,text,bigint,text,bigint,bigint,bigint,text,int) to service_role;
grant execute on function public.credit_test_funds(uuid,bigint,bigint,bigint) to service_role;
grant execute on function public.settle_due_transactions() to service_role;
