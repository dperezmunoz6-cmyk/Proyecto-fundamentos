-- ============================================================
-- Kárdex · Esquema de Supabase
-- Pégalo completo en: Supabase → SQL Editor → New query → Run
-- ============================================================

-- ---------- Tablas ----------
create table if not exists public.profiles (
  id         uuid primary key references auth.users(id) on delete cascade,
  email      text not null,
  username   text not null,
  role       text not null default 'usuario' check (role in ('admin', 'usuario')),
  created_at timestamptz not null default now()
);

create table if not exists public.items (
  id              uuid primary key default gen_random_uuid(),
  name            text    not null check (char_length(name) between 1 and 100),
  quantity        integer not null default 0 check (quantity >= 0),
  note            text    not null default '' check (char_length(note) <= 500),
  photo_url       text    not null default '',
  created_by      uuid references public.profiles(id) on delete set null,
  created_by_name text    not null default '',
  updated_at      timestamptz not null default now()
);

-- ---------- Funciones ----------
-- ¿El usuario actual es administrador?
create or replace function public.is_admin()
returns boolean
language sql stable security definer set search_path = public
as $$
  select exists (select 1 from public.profiles where id = auth.uid() and role = 'admin');
$$;

-- Al registrarse alguien se crea su perfil. La PRIMERA cuenta queda como admin.
create or replace function public.handle_new_user()
returns trigger
language plpgsql security definer set search_path = public
as $$
begin
  insert into public.profiles (id, email, username, role)
  values (
    new.id,
    new.email,
    coalesce(nullif(new.raw_user_meta_data->>'username', ''), split_part(new.email, '@', 1)),
    case when exists (select 1 from public.profiles) then 'usuario' else 'admin' end
  );
  return new;
end;
$$;

drop trigger if exists on_auth_user_created on auth.users;
create trigger on_auth_user_created
  after insert on auth.users
  for each row execute function public.handle_new_user();

-- Cualquier usuario con sesión puede subir o bajar cantidades (botones + y −),
-- aunque no sea dueño del producto. Es lo único que puede tocar de productos ajenos.
create or replace function public.ajustar_cantidad(item_id uuid, delta integer)
returns public.items
language plpgsql security definer set search_path = public
as $$
declare r public.items;
begin
  if auth.uid() is null then raise exception 'Debes iniciar sesión'; end if;
  update public.items
     set quantity = greatest(0, quantity + delta), updated_at = now()
   where id = item_id
   returning * into r;
  return r;
end;
$$;
revoke all on function public.ajustar_cantidad(uuid, integer) from public, anon;
grant execute on function public.ajustar_cantidad(uuid, integer) to authenticated;

-- ---------- Seguridad por fila (RLS) ----------
alter table public.profiles enable row level security;
alter table public.items    enable row level security;

-- Perfiles: todos los usuarios con sesión los ven; solo el admin cambia roles
-- (y nunca el suyo propio, para no quedarse sin administrador).
drop policy if exists "perfiles: ver"          on public.profiles;
drop policy if exists "perfiles: admin cambia" on public.profiles;
create policy "perfiles: ver" on public.profiles
  for select to authenticated using (true);
create policy "perfiles: admin cambia" on public.profiles
  for update to authenticated
  using (public.is_admin() and id <> auth.uid())
  with check (public.is_admin() and id <> auth.uid());

-- Productos: todos ven y agregan; editan el admin o el dueño; elimina solo el admin.
drop policy if exists "items: ver"      on public.items;
drop policy if exists "items: agregar"  on public.items;
drop policy if exists "items: editar"   on public.items;
drop policy if exists "items: eliminar" on public.items;
create policy "items: ver" on public.items
  for select to authenticated using (true);
create policy "items: agregar" on public.items
  for insert to authenticated with check (created_by = auth.uid());
create policy "items: editar" on public.items
  for update to authenticated
  using (public.is_admin() or created_by = auth.uid())
  with check (public.is_admin() or created_by = auth.uid());
create policy "items: eliminar" on public.items
  for delete to authenticated using (public.is_admin());

-- ---------- Fotos (Storage) ----------
insert into storage.buckets (id, name, public)
values ('productos', 'productos', true)
on conflict (id) do nothing;

drop policy if exists "fotos: ver"      on storage.objects;
drop policy if exists "fotos: subir"    on storage.objects;
drop policy if exists "fotos: eliminar" on storage.objects;
create policy "fotos: ver" on storage.objects
  for select using (bucket_id = 'productos');
create policy "fotos: subir" on storage.objects
  for insert to authenticated with check (bucket_id = 'productos');
create policy "fotos: eliminar" on storage.objects
  for delete to authenticated
  using (bucket_id = 'productos' and (public.is_admin() or owner_id = (select auth.uid())::text));
