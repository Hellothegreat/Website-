create extension if not exists "pgcrypto";

create table if not exists public.profiles (
  id uuid primary key references auth.users(id) on delete cascade,
  email text not null unique,
  role text not null default 'visitor' check (role in ('visitor', 'moderator', 'owner')),
  created_at timestamptz not null default now()
);

create table if not exists public.moderators (
  id uuid primary key default gen_random_uuid(),
  email text not null unique,
  added_by uuid references auth.users(id) on delete set null,
  created_at timestamptz not null default now()
);

create table if not exists public.scripts (
  id uuid primary key default gen_random_uuid(),
  title text not null check (char_length(trim(title)) > 0),
  description text,
  script_code text not null check (char_length(trim(script_code)) > 0),
  glow_color text not null default 'Purple' check (
    glow_color in ('Red', 'Blue', 'Purple', 'Green', 'Cyan', 'Gold', 'Rainbow', 'White')
  ),
  glow_intensity integer not null default 65 check (glow_intensity between 10 and 100),
  glow_speed integer not null default 3 check (glow_speed between 1 and 10),
  glow_animated boolean not null default false,
  author_id uuid not null references public.profiles(id) on delete cascade,
  author_email text not null,
  author_role text not null default 'moderator',
  created_at timestamptz not null default now()
);

create or replace function public.is_owner()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select lower(coalesce(auth.jwt() ->> 'email', '')) = 'hellogaming90186@gmail.com'
     or exists (select 1 from public.profiles p where p.id = auth.uid() and p.role = 'owner');
$$;

create or replace function public.is_publisher()
returns boolean
language sql
stable
security definer
set search_path = public
as $$
  select public.is_owner()
     or exists (
       select 1 from public.moderators m
       where lower(m.email) = lower(coalesce(auth.jwt() ->> 'email', ''))
     );
$$;

create or replace function public.handle_new_user()
returns trigger
language plpgsql
security definer
set search_path = public
as $$
declare
  assigned_role text;
begin
  if lower(new.email) = 'hellogaming90186@gmail.com' then
    assigned_role := 'owner';
  elsif exists (select 1 from public.moderators where lower(email) = lower(new.email)) then
    assigned_role := 'moderator';
  else
    assigned_role := 'visitor';
  end if;

  insert into public.profiles (id, email, role)
  values (new.id, lower(new.email), assigned_role)
  on conflict (id) do update set email = excluded.email, role = excluded.role;

  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute procedure public.handle_new_user();

alter table public.profiles enable row level security;
alter table public.moderators enable row level security;
alter table public.scripts enable row level security;

create policy "Anyone can view scripts" on public.scripts
  for select to anon, authenticated using (true);

create policy "Publishers can insert scripts" on public.scripts
  for insert to authenticated
  with check (public.is_publisher() and author_id = auth.uid());

create policy "Author or owner can delete scripts" on public.scripts
  for delete to authenticated
  using (public.is_owner() or author_id = auth.uid());

create policy "Owner manages moderators" on public.moderators
  for all to authenticated
  using (public.is_owner())
  with check (public.is_owner());
