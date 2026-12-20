-- =====================================================================
--  Комментарии для портфолио Алишер.А — настройка Supabase
--  Как применить: Supabase → SQL Editor → New query → вставить всё → Run.
--  Потом в index.html впишите SUPABASE_URL и SUPABASE_KEY
--  (Project Settings → API, только публичный anon/publishable ключ).
--
--  Как это устроено:
--   * пароли хранятся только в виде bcrypt-хэша (никогда открытым текстом);
--   * почта лежит в закрытой таблице, посетителям не отдаётся;
--   * читать комментарии может любой, писать — только вошедший ник;
--   * изменять и удалять комментарии может только админ.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- таблицы ----------
create table if not exists public.site_users (
  id         uuid primary key default gen_random_uuid(),
  nick       text not null,
  email      text,
  pass_hash  text not null,
  is_admin   boolean not null default false,
  created_at timestamptz not null default now()
);
create unique index if not exists site_users_nick_lower on public.site_users (lower(nick));

create table if not exists public.site_sessions (
  token_hash text primary key,
  user_id    uuid not null references public.site_users(id) on delete cascade,
  created_at timestamptz not null default now(),
  expires_at timestamptz not null default now() + interval '30 days'
);

create table if not exists public.site_comments (
  id         bigint generated always as identity primary key,
  user_id    uuid references public.site_users(id) on delete set null,
  nick       text not null,
  body       text not null check (char_length(body) between 1 and 1000),
  created_at timestamptz not null default now(),
  edited_at  timestamptz
);

-- ---------- права доступа (RLS) ----------
alter table public.site_users    enable row level security;
alter table public.site_sessions enable row level security;
alter table public.site_comments enable row level security;

revoke all on public.site_users, public.site_sessions, public.site_comments from anon, authenticated;
grant select on public.site_comments to anon, authenticated;

drop policy if exists "comments are public" on public.site_comments;
create policy "comments are public" on public.site_comments
  for select to anon, authenticated using (true);
-- Для site_users и site_sessions политик нет: напрямую их не прочитать.

-- ---------- служебные функции (снаружи недоступны) ----------
create or replace function public._cm_new_session(p_user uuid)
returns text language plpgsql security definer set search_path = public, extensions as $$
declare v_token text := encode(gen_random_bytes(32), 'hex');
begin
  delete from public.site_sessions where expires_at < now();
  insert into public.site_sessions (token_hash, user_id)
  values (encode(digest(v_token, 'sha256'), 'hex'), p_user);
  return v_token;
end $$;

create or replace function public._cm_auth(p_token text)
returns public.site_users language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users;
begin
  select usr.* into u
  from public.site_users usr
  join public.site_sessions s on s.user_id = usr.id
  where s.token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex')
    and s.expires_at > now();
  if not found then raise exception 'Нужно войти'; end if;
  return u;
end $$;

-- ---------- функции для сайта ----------
create or replace function public.cm_register(p_nick text, p_password text, p_email text default null)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare
  v_nick  text := btrim(coalesce(p_nick, ''));
  v_email text := nullif(btrim(coalesce(p_email, '')), '');
  v_id    uuid;
begin
  if char_length(v_nick) not between 2 and 24 or v_nick !~ '^[A-Za-zА-Яа-яЁё0-9_.-]+$' then
    raise exception 'Ник: 2–24 символа, буквы, цифры и _ . -';
  end if;
  if char_length(coalesce(p_password, '')) < 6 then
    raise exception 'Пароль должен быть не короче 6 символов';
  end if;
  if octet_length(p_password) > 72 then
    raise exception 'Пароль слишком длинный';
  end if;
  if v_email is not null and (char_length(v_email) > 120 or v_email !~ '^[^@\s]+@[^@\s]+\.[^@\s]+$') then
    raise exception 'Почта указана неверно';
  end if;
  if exists (select 1 from public.site_users where lower(nick) = lower(v_nick)) then
    raise exception 'Этот ник уже занят';
  end if;

  insert into public.site_users (nick, email, pass_hash)
  values (v_nick, v_email, crypt(p_password, gen_salt('bf', 10)))
  returning id into v_id;

  return jsonb_build_object('token', public._cm_new_session(v_id), 'nick', v_nick, 'is_admin', false);
end $$;

create or replace function public.cm_login(p_nick text, p_password text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users;
begin
  select * into u from public.site_users where lower(nick) = lower(btrim(coalesce(p_nick, '')));
  if not found or u.pass_hash <> crypt(coalesce(p_password, ''), u.pass_hash) then
    perform pg_sleep(0.5);  -- небольшая задержка против подбора пароля
    raise exception 'Неверный ник или пароль';
  end if;
  return jsonb_build_object('token', public._cm_new_session(u.id), 'nick', u.nick, 'is_admin', u.is_admin);
end $$;

create or replace function public.cm_me(p_token text)
returns jsonb language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users;
begin
  u := public._cm_auth(p_token);
  return jsonb_build_object('nick', u.nick, 'is_admin', u.is_admin);
end $$;

create or replace function public.cm_logout(p_token text)
returns void language plpgsql security definer set search_path = public, extensions as $$
begin
  delete from public.site_sessions where token_hash = encode(digest(coalesce(p_token, ''), 'sha256'), 'hex');
end $$;

create or replace function public.cm_post(p_token text, p_body text)
returns bigint language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users; v_body text := btrim(coalesce(p_body, '')); v_id bigint;
begin
  u := public._cm_auth(p_token);
  if char_length(v_body) not between 1 and 1000 then
    raise exception 'Комментарий: от 1 до 1000 символов';
  end if;
  if exists (select 1 from public.site_comments where user_id = u.id and created_at > now() - interval '10 seconds') then
    raise exception 'Не так быстро: подождите несколько секунд';
  end if;
  insert into public.site_comments (user_id, nick, body) values (u.id, u.nick, v_body) returning id into v_id;
  return v_id;
end $$;

-- изменять и удалять может только админ
create or replace function public.cm_edit(p_token text, p_id bigint, p_body text)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users; v_body text := btrim(coalesce(p_body, ''));
begin
  u := public._cm_auth(p_token);
  if not u.is_admin then raise exception 'Изменять комментарии может только админ'; end if;
  if char_length(v_body) not between 1 and 1000 then raise exception 'Комментарий: от 1 до 1000 символов'; end if;
  update public.site_comments set body = v_body, edited_at = now() where id = p_id;
end $$;

create or replace function public.cm_delete(p_token text, p_id bigint)
returns void language plpgsql security definer set search_path = public, extensions as $$
declare u public.site_users;
begin
  u := public._cm_auth(p_token);
  if not u.is_admin then raise exception 'Удалять комментарии может только админ'; end if;
  delete from public.site_comments where id = p_id;
end $$;

-- ---------- кто что может вызывать ----------
revoke all on function public._cm_new_session(uuid) from public, anon, authenticated;
revoke all on function public._cm_auth(text)        from public, anon, authenticated;
revoke all on function public.cm_register(text, text, text) from public;
revoke all on function public.cm_login(text, text)          from public;
revoke all on function public.cm_me(text)                   from public;
revoke all on function public.cm_logout(text)               from public;
revoke all on function public.cm_post(text, text)           from public;
revoke all on function public.cm_edit(text, bigint, text)   from public;
revoke all on function public.cm_delete(text, bigint)       from public;

grant execute on function public.cm_register(text, text, text) to anon, authenticated;
grant execute on function public.cm_login(text, text)          to anon, authenticated;
grant execute on function public.cm_me(text)                   to anon, authenticated;
grant execute on function public.cm_logout(text)               to anon, authenticated;
grant execute on function public.cm_post(text, text)           to anon, authenticated;
grant execute on function public.cm_edit(text, bigint, text)   to anon, authenticated;
grant execute on function public.cm_delete(text, bigint)       to anon, authenticated;

-- =====================================================================
--  ШАГ ПОСЛЕ ЗАПУСКА: сделать себя админом
--  1) Зарегистрируйтесь на сайте со своим ником.
--  2) Выполните в SQL Editor (замените ВАШ_НИК):
--
--     update public.site_users set is_admin = true where lower(nick) = lower('ВАШ_НИК');
--
--  Затем выйдите и войдите заново: у комментариев появятся кнопки
--  «Изменить» и «Удалить». У остальных пользователей их не будет.
-- =====================================================================
