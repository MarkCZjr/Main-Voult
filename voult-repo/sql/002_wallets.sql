-- Non-custodial wallet linking. Voult never stores private keys.
-- A wallet is linked only after its owner signs a one-time challenge.

create table if not exists public.external_wallets (
  id uuid primary key default gen_random_uuid(),
  user_id uuid not null references public.profiles(id) on delete cascade,
  chain text not null check (chain in ('ethereum','polygon','bnb','arbitrum','base','solana','bitcoin')),
  address text not null,
  linked_at timestamptz not null default now(),
  unique (chain, address)
);
create index if not exists external_wallets_user_idx on public.external_wallets(user_id);

create table if not exists public.wallet_challenges (
  nonce text primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  chain text not null,
  address text not null,
  message text not null,
  expires_at timestamptz not null,
  used boolean not null default false
);

alter table public.external_wallets enable row level security;
alter table public.wallet_challenges enable row level security;
