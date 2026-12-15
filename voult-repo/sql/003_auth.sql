-- Email verification, password reset and two-factor sign-in.
-- Tokens are random values; only their SHA-256 hashes are stored.

alter table public.profiles add column if not exists email_verified_at timestamptz;
alter table public.profiles add column if not exists totp_secret text;        -- AES-256-GCM encrypted
alter table public.profiles add column if not exists totp_enabled boolean not null default false;
alter table public.profiles add column if not exists totp_last_step bigint;   -- blocks code replay

create table if not exists public.auth_tokens (
  token_hash text primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  purpose text not null check (purpose in ('verify_email', 'reset_password')),
  expires_at timestamptz not null,
  used boolean not null default false,
  created_at timestamptz not null default now()
);
create index if not exists auth_tokens_user_idx on public.auth_tokens(user_id);

create table if not exists public.mfa_challenges (
  token_hash text primary key,
  user_id uuid not null references public.profiles(id) on delete cascade,
  expires_at timestamptz not null,
  used boolean not null default false,
  attempts int not null default 0
);

alter table public.auth_tokens enable row level security;
alter table public.mfa_challenges enable row level security;
