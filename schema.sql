-- ============================================================
-- VAPORA store — public backend (Supabase / Postgres)
-- ============================================================
-- Run this file in the Supabase Dashboard → SQL Editor → New query.
-- Project: vapora-store (free tier, no card). Safe to re-run:
-- every object uses IF NOT EXISTS / CREATE OR REPLACE.
--
-- What it creates:
--   products       server catalog (34 products, seeded by seed.sql)
--   reviews        customer reviews, visible to everyone
--   orders         orders saved on the server (owner reads via RPC)
--   settings       WhatsApp number, owner/partner names, fees
--   admin_users    ONE row: bcrypt hash of the owner password
--   admin_sessions login tokens (7-day expiry)
--   vapora_* RPCs  everything the storefront + owner panel call.
--   No login system, no extra service: PostgREST + RLS + RPCs only.
--
-- Security notes (read before going live):
--   * The anon key is PUBLIC by design (it ships in the web page).
--     RLS + security-definer RPCs are what protect the data.
--   * Admin writes need a valid session token from vapora_admin_login.
--   * The owner password is stored as bcrypt (pgcrypto crypt()).
--     NEVER reuse Admin#123 here — that password is published in the
--     old static site's page source. Pick a NEW strong password.
--   * There is no built-in brute-force rate limit on the login RPC.
--     A long, non-dictionary password is the protection.
--   * NEVER paste the service_role key into the website. Anon key only.
-- ============================================================

create extension if not exists pgcrypto;

-- ---------------- tables ----------------

create table if not exists public.products (
  id text primary key,
  name text not null,
  pmin integer,                       -- sale price; NULL = Price on WhatsApp
  pmax integer,                       -- was price; NULL = no sale
  stock text not null default 'in' check (stock in ('in', 'low', 'out')),
  badge text not null default '',
  hidden boolean not null default false,
  cat text[] not null default '{pods}',
  options jsonb not null default '[]'::jsonb,  -- [{name, out}] per colour/flavour
  doc jsonb not null default '{}'::jsonb,      -- flavor, spec, tags, desc, specs, optLabel; img (data URL) for panel-added products
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.reviews (
  id uuid primary key default gen_random_uuid(),
  product_id text not null references public.products(id) on delete cascade,
  name text not null check (char_length(name) between 1 and 40),
  stars integer not null check (stars between 1 and 5),
  body text not null check (char_length(body) between 1 and 400),
  created_at timestamptz not null default now()
);
create index if not exists reviews_product_created_idx on public.reviews (product_id, created_at desc);

create table if not exists public.orders (
  id uuid primary key default gen_random_uuid(),
  code text not null unique,          -- e.g. VAP-949825
  customer_name text not null default '',
  phone text not null,
  address text not null default '',
  city text not null default '',
  payment text not null default 'COD',
  items jsonb not null default '[]'::jsonb,  -- [{id, qty, price, option}]
  subtotal integer not null default 0,
  delivery_fee integer not null default 0,
  total integer not null default 0,
  status text not null default 'new' check (status in ('new', 'confirmed', 'preparing', 'delivered', 'cancelled')),
  confirmed_by text not null default '',
  created_at timestamptz not null default now()
);
create index if not exists orders_phone_created_idx on public.orders (phone, created_at desc);
create index if not exists orders_created_idx on public.orders (created_at desc);

create table if not exists public.settings (
  key text primary key,
  value jsonb not null
);

-- Single-row admin password store (id is always 1).
create table if not exists public.admin_users (
  id integer primary key check (id = 1),
  pw_hash text not null,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now()
);

create table if not exists public.admin_sessions (
  token uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  last_seen timestamptz not null default now()
);

-- ---------------- row level security ----------------
-- RLS ON everywhere. Public reads are narrow; writes go through
-- security-definer RPCs only (they bypass RLS by design).

alter table public.products enable row level security;
alter table public.reviews enable row level security;
alter table public.orders enable row level security;
alter table public.settings enable row level security;
alter table public.admin_users enable row level security;
alter table public.admin_sessions enable row level security;

drop policy if exists "public read visible products" on public.products;
create policy "public read visible products" on public.products
  for select using (not hidden);

drop policy if exists "public read reviews" on public.reviews;
create policy "public read reviews" on public.reviews
  for select using (true);

drop policy if exists "public insert reviews" on public.reviews;
create policy "public insert reviews" on public.reviews
  for insert with check (
    stars between 1 and 5
    and char_length(name) between 1 and 40
    and char_length(body) between 1 and 400
  );

drop policy if exists "public read settings" on public.settings;
create policy "public read settings" on public.settings
  for select using (true);

-- orders / admin_users / admin_sessions: NO public policies at all.
-- Only security-definer RPCs can read or write them.

-- Grants (harmless if Supabase already grants these by default).
grant usage on schema public to anon, authenticated;
grant select on public.products, public.reviews, public.settings to anon, authenticated;
grant insert on public.reviews to anon, authenticated;

-- ---------------- helpers ----------------

create or replace function public.vapora_touch_updated_at()
returns trigger language plpgsql set search_path = public as $$
begin
  new.updated_at = now();
  return new;
end;
$$;

drop trigger if exists products_touch_updated_at on public.products;
create trigger products_touch_updated_at
  before update on public.products
  for each row execute function public.vapora_touch_updated_at();

drop trigger if exists admin_users_touch_updated_at on public.admin_users;
create trigger admin_users_touch_updated_at
  before update on public.admin_users
  for each row execute function public.vapora_touch_updated_at();

-- True when the token exists and has not expired. Touches last_seen.
create or replace function public.vapora_admin_valid(p_token uuid)
returns boolean language plpgsql security definer set search_path = public as $$
declare v_ok boolean;
begin
  update public.admin_sessions
     set last_seen = now()
   where token = p_token and expires_at > now()
  returning true into v_ok;
  return coalesce(v_ok, false);
end;
$$;

create or replace function public.vapora_require_admin(p_token uuid)
returns void language plpgsql security definer set search_path = public as $$
begin
  if not public.vapora_admin_valid(p_token) then
    raise exception 'NOT_AUTHORIZED';
  end if;
end;
$$;

-- ---------------- public reads ----------------

-- Whole storefront in one call: visible products + public settings.
create or replace function public.vapora_get_storefront()
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'products', coalesce(
      (select jsonb_agg(to_jsonb(p) order by p.created_at)
         from public.products p where not p.hidden),
      '[]'::jsonb),
    'settings', coalesce(
      (select jsonb_object_agg(key, value) from public.settings),
      '{}'::jsonb)
  );
$$;

create or replace function public.vapora_get_reviews(p_product_id text)
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(
    jsonb_agg(
      jsonb_build_object('name', name, 'stars', stars, 'text', body, 'created_at', created_at)
      order by created_at desc),
    '[]'::jsonb)
  from public.reviews where product_id = p_product_id;
$$;

create or replace function public.vapora_add_review(p_product_id text, p_name text, p_stars integer, p_text text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id uuid;
begin
  if p_stars < 1 or p_stars > 5 then raise exception 'BAD_STARS'; end if;
  if char_length(coalesce(p_name, '')) < 1 or char_length(coalesce(p_name, '')) > 40 then raise exception 'BAD_NAME'; end if;
  if char_length(coalesce(p_text, '')) < 1 or char_length(coalesce(p_text, '')) > 400 then raise exception 'BAD_TEXT'; end if;
  if not exists (select 1 from public.products where id = p_product_id) then raise exception 'NO_PRODUCT'; end if;
  insert into public.reviews (product_id, name, stars, body)
  values (p_product_id, p_name, p_stars, p_text)
  returning id into v_id;
  return jsonb_build_object('id', v_id);
end;
$$;

-- ---------------- orders (public) ----------------

-- Saves the order on the server BEFORE WhatsApp opens.
-- Prices are re-checked against the server catalog: the subtotal is
-- computed here, never trusted from the browser. Delivery: Rs 250
-- (any city except "Other"), Rs 300 ("Other"), FREE at Rs 5,000+.
-- Items with no server price (Price on WhatsApp) count as Rs 0 here
-- and are priced in the WhatsApp chat, as today.
create or replace function public.vapora_place_order(p_order jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare
  v_items jsonb := coalesce(p_order->'items', '[]'::jsonb);
  v_city text := coalesce(p_order->>'city', '');
  v_subtotal integer := 0;
  v_fee integer := 0;
  v_total integer;
  v_code text;
  v_id uuid;
  v_item jsonb;
  v_pid text;
  v_qty integer;
  v_price integer;
  v_line jsonb := '[]'::jsonb;
  i integer;
begin
  if jsonb_array_length(v_items) = 0 then raise exception 'EMPTY_ORDER'; end if;
  for v_item in select * from jsonb_array_elements(v_items) loop
    v_pid := v_item->>'id';
    v_qty := greatest(1, coalesce((v_item->>'qty')::integer, 1));
    select pmin into v_price from public.products where id = v_pid and not hidden;
    if v_price is null then v_price := 0; end if;
    v_subtotal := v_subtotal + v_price * v_qty;
    v_line := v_line || jsonb_build_object('id', v_pid, 'qty', v_qty, 'price', v_price, 'option', v_item->>'option');
  end loop;
  v_fee := case when v_subtotal >= 5000 then 0 when v_city = 'Other' then 300 else 250 end;
  v_total := v_subtotal + v_fee;
  for i in 1..5 loop
    v_code := 'VAP-' || (100000 + floor(random() * 900000))::integer;
    begin
      insert into public.orders (code, customer_name, phone, address, city, payment, items, subtotal, delivery_fee, total)
      values (v_code, coalesce(p_order->>'name', ''), coalesce(p_order->>'phone', ''),
              coalesce(p_order->>'address', ''), v_city, coalesce(p_order->>'payment', 'COD'),
              v_line, v_subtotal, v_fee, v_total)
      returning id into v_id;
      exit;
    exception when unique_violation then
      if i = 5 then raise; end if;
    end;
  end loop;
  return jsonb_build_object('code', v_code, 'order_id', v_id,
    'subtotal', v_subtotal, 'delivery_fee', v_fee, 'total', v_total);
end;
$$;

-- Track Your Order: a customer's own orders by phone number.
create or replace function public.vapora_track_orders(p_phone text)
returns jsonb language sql stable security definer set search_path = public as $$
  select coalesce(
    jsonb_agg(
      jsonb_build_object('code', code, 'status', status, 'total', total, 'created_at', created_at)
      order by created_at desc),
    '[]'::jsonb)
  from public.orders where phone = p_phone;
$$;

-- VAPORA Rewards: 1 point per Rs 100 spent on server orders.
create or replace function public.vapora_get_rewards(p_phone text)
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object(
    'points', coalesce(floor(sum(total) / 100), 0)::integer,
    'orders', count(*))
  from public.orders where phone = p_phone and status <> 'cancelled';
$$;

-- ---------------- admin: auth ----------------

create or replace function public.vapora_admin_status()
returns jsonb language sql stable security definer set search_path = public as $$
  select jsonb_build_object('password_set', exists (select 1 from public.admin_users where id = 1));
$$;

-- First run only: sets the owner password (bcrypt) and logs in.
-- Run once from the SQL Editor or the panel's first-run screen.
create or replace function public.vapora_admin_set_password(p_password text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_token uuid; v_exp timestamptz;
begin
  if exists (select 1 from public.admin_users where id = 1) then
    raise exception 'PASSWORD_ALREADY_SET';
  end if;
  if char_length(p_password) < 8 then raise exception 'PASSWORD_TOO_SHORT'; end if;
  insert into public.admin_users (id, pw_hash)
  values (1, crypt(p_password, gen_salt('bf', 10)));
  v_token := gen_random_uuid();
  v_exp := now() + interval '7 days';
  insert into public.admin_sessions (token, expires_at) values (v_token, v_exp);
  return jsonb_build_object('token', v_token, 'expires_at', v_exp);
end;
$$;

create or replace function public.vapora_admin_login(p_password text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_hash text; v_token uuid; v_exp timestamptz;
begin
  select pw_hash into v_hash from public.admin_users where id = 1;
  if v_hash is null then raise exception 'NO_PASSWORD_SET'; end if;
  if crypt(p_password, v_hash) <> v_hash then raise exception 'WRONG_PASSWORD'; end if;
  v_token := gen_random_uuid();
  v_exp := now() + interval '7 days';
  insert into public.admin_sessions (token, expires_at) values (v_token, v_exp);
  return jsonb_build_object('token', v_token, 'expires_at', v_exp);
end;
$$;

create or replace function public.vapora_admin_change_password(p_token uuid, p_current text, p_new text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_hash text;
begin
  perform public.vapora_require_admin(p_token);
  select pw_hash into v_hash from public.admin_users where id = 1;
  if crypt(p_current, v_hash) <> v_hash then raise exception 'WRONG_PASSWORD'; end if;
  if char_length(p_new) < 8 then raise exception 'PASSWORD_TOO_SHORT'; end if;
  update public.admin_users set pw_hash = crypt(p_new, gen_salt('bf', 10)) where id = 1;
  delete from public.admin_sessions where token <> p_token;
  return jsonb_build_object('ok', true);
end;
$$;

create or replace function public.vapora_admin_logout(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  delete from public.admin_sessions where token = p_token;
  return jsonb_build_object('ok', true);
end;
$$;

-- ---------------- admin: catalog ----------------

create or replace function public.vapora_admin_get_catalog(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.vapora_require_admin(p_token);
  return (select coalesce(jsonb_agg(to_jsonb(p) order by p.created_at), '[]'::jsonb) from public.products p);
end;
$$;

-- Patch any product: price, sale, stock, badge, hidden, per-option
-- stock, description/specs. Scalar columns + doc stay in sync.
create or replace function public.vapora_admin_update_product(p_token uuid, p_id text, p_patch jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_row jsonb;
begin
  perform public.vapora_require_admin(p_token);
  if p_patch is null or jsonb_typeof(p_patch) <> 'object' then raise exception 'BAD_PATCH'; end if;
  update public.products set
    name   = coalesce(p_patch->>'name', name),
    pmin   = case when p_patch ? 'pmin' then (p_patch->>'pmin')::integer else pmin end,
    pmax   = case when p_patch ? 'pmax' then (p_patch->>'pmax')::integer else pmax end,
    stock  = coalesce(p_patch->>'stock', stock),
    badge  = coalesce(p_patch->>'badge', badge),
    hidden = case when p_patch ? 'hidden' then (p_patch->>'hidden')::boolean else hidden end,
    cat    = case when p_patch ? 'cat'
                  then (select array_agg(x) from jsonb_array_elements_text(p_patch->'cat') x)
                  else cat end,
    options = case when p_patch ? 'options' then p_patch->'options' else options end,
    doc    = doc || (p_patch - 'name' - 'pmin' - 'pmax' - 'stock' - 'badge' - 'hidden' - 'cat' - 'options')
  where id = p_id
  returning to_jsonb(products) into v_row;
  if v_row is null then raise exception 'NO_PRODUCT'; end if;
  return v_row;
end;
$$;

-- Publish a brand-new product from the panel. The panel sends the id
-- (slug from the name). Photo arrives inside doc.img as a data URL
-- (panel resizes it first, so it stays small).
create or replace function public.vapora_admin_add_product(p_token uuid, p_product jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_id text; v_row jsonb;
begin
  perform public.vapora_require_admin(p_token);
  v_id := p_product->>'id';
  if v_id is null or v_id = '' then raise exception 'NO_ID'; end if;
  if (p_product->>'name') is null or (p_product->>'name') = '' then raise exception 'NO_NAME'; end if;
  insert into public.products (id, name, pmin, pmax, stock, badge, hidden, cat, options, doc)
  values (
    v_id,
    p_product->>'name',
    case when p_product ? 'pmin' then (p_product->>'pmin')::integer else null end,
    case when p_product ? 'pmax' then (p_product->>'pmax')::integer else null end,
    coalesce(p_product->>'stock', 'in'),
    coalesce(p_product->>'badge', ''),
    coalesce((p_product->>'hidden')::boolean, false),
    case when p_product ? 'cat'
         then (select array_agg(x) from jsonb_array_elements_text(p_product->'cat') x)
         else '{pods}'::text[] end,
    coalesce(p_product->'options', '[]'::jsonb),
    p_product - 'id' - 'name' - 'pmin' - 'pmax' - 'stock' - 'badge' - 'hidden' - 'cat' - 'options'
  )
  returning to_jsonb(products) into v_row;
  return v_row;
end;
$$;

create or replace function public.vapora_admin_delete_product(p_token uuid, p_id text)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.vapora_require_admin(p_token);
  delete from public.products where id = p_id;
  if not found then raise exception 'NO_PRODUCT'; end if;
  return jsonb_build_object('ok', true);
end;
$$;

-- ---------------- admin: orders + settings ----------------

create or replace function public.vapora_admin_get_orders(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.vapora_require_admin(p_token);
  return (select coalesce(jsonb_agg(to_jsonb(o) order by o.created_at desc), '[]'::jsonb) from public.orders o);
end;
$$;

create or replace function public.vapora_admin_update_order(p_token uuid, p_order_id uuid, p_status text, p_confirmed_by text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare v_row jsonb;
begin
  perform public.vapora_require_admin(p_token);
  update public.orders set
    status = coalesce(p_status, status),
    confirmed_by = coalesce(p_confirmed_by, confirmed_by)
  where id = p_order_id
  returning to_jsonb(orders) into v_row;
  if v_row is null then raise exception 'NO_ORDER'; end if;
  return v_row;
end;
$$;

create or replace function public.vapora_admin_get_settings(p_token uuid)
returns jsonb language plpgsql security definer set search_path = public as $$
begin
  perform public.vapora_require_admin(p_token);
  return (select coalesce(jsonb_object_agg(key, value), '{}'::jsonb) from public.settings);
end;
$$;

create or replace function public.vapora_admin_update_settings(p_token uuid, p_patch jsonb)
returns jsonb language plpgsql security definer set search_path = public as $$
declare k text;
begin
  perform public.vapora_require_admin(p_token);
  if p_patch is null or jsonb_typeof(p_patch) <> 'object' then raise exception 'BAD_PATCH'; end if;
  for k in select jsonb_object_keys(p_patch) loop
    if k not in ('whatsapp', 'owner_name', 'partner_name', 'free_delivery_limit', 'delivery_fee_city', 'delivery_fee_other') then
      raise exception 'BAD_KEY';
    end if;
    insert into public.settings (key, value) values (k, p_patch->k)
    on conflict (key) do update set value = excluded.value;
  end loop;
  return (select coalesce(jsonb_object_agg(key, value), '{}'::jsonb) from public.settings);
end;
$$;

-- Let the anon key call every vapora_* RPC (RLS + token checks inside
-- the functions are the real protection, not the grant).
do $$
declare f record;
begin
  for f in select p.proname
             from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname = 'public' and p.proname like 'vapora\_%' escape '\' loop
    execute format('grant execute on function public.%I to anon, authenticated', f.proname);
  end loop;
end $$;

-- ---------------- sanity check (run after seed.sql) ----------------
-- select count(*) as products from public.products;            -- expect 34
-- select key, value from public.settings order by key;
-- select public.vapora_admin_status();                          -- {"password_set": false} until set
-- select public.vapora_get_storefront() -> 'products' ... ;
