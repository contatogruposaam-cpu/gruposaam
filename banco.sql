-- =====================================================================
-- PAINEL GRUPO SAAM - banco de usuários (Supabase)
-- Cole este arquivo inteiro em SQL Editor > New query e clique em Run.
-- Pode rodar de novo sem medo: ele não apaga os usuários já cadastrados.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- tabelas (ficam trancadas: ninguém lê direto pelo site) ----------
create table if not exists public.saam_usuarios (
  email      text primary key,
  nome       text not null,
  papel      text not null default 'visitante' check (papel in ('master','administrativo','visitante')),
  senha_hash text,
  criado_em  timestamptz not null default now()
);

create table if not exists public.saam_sessoes (
  token     text primary key,
  email     text not null,
  tipo      text not null default 'normal' check (tipo in ('normal','bio')),
  criado_em timestamptz not null default now()
);

create table if not exists public.saam_tentativas (
  email  text not null,
  quando timestamptz not null default now()
);

alter table public.saam_usuarios add column if not exists cargo text;
alter table public.saam_usuarios add column if not exists matricula text;

alter table public.saam_usuarios   enable row level security;
alter table public.saam_sessoes    enable row level security;
alter table public.saam_tentativas enable row level security;

revoke all on public.saam_usuarios   from anon, authenticated;
revoke all on public.saam_sessoes    from anon, authenticated;
revoke all on public.saam_tentativas from anon, authenticated;

-- ---------- usuário master ----------
insert into public.saam_usuarios (email, nome, papel)
values ('mario@gruposaam.com.br', 'Mário', 'master')
on conflict (email) do nothing;

update public.saam_usuarios set cargo = 'COO'
where email = 'mario@gruposaam.com.br' and cargo is null;

-- ---------- função interna: quem é o dono da sessão ----------
create or replace function public.saam_quem(p_token text)
returns public.saam_usuarios
language sql stable security definer
set search_path = public, extensions
as $$
  select u.*
  from saam_sessoes s
  join saam_usuarios u on u.email = s.email
  where s.token = p_token
    and s.criado_em > now() - (case when s.tipo = 'bio' then interval '90 days' else interval '2 days' end)
  limit 1
$$;

revoke all on function public.saam_quem(text) from public, anon, authenticated;

-- ---------- entrar com e-mail e senha ----------
create or replace function public.saam_login(p_email text, p_senha text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios;
  e text := lower(trim(coalesce(p_email, '')));
  s text := coalesce(p_senha, '');
  t text;
  trocar boolean := false;
begin
  delete from saam_tentativas where quando < now() - interval '1 day';
  delete from saam_sessoes where criado_em < now() - interval '90 days';

  select * into u from saam_usuarios where email = e;
  if not found then
    return jsonb_build_object('ok', false, 'erro', 'nao_cadastrado');
  end if;

  if (select count(*) from saam_tentativas where email = e and quando > now() - interval '15 minutes') >= 10 then
    return jsonb_build_object('ok', false, 'erro', 'bloqueado');
  end if;

  if u.senha_hash is null then
    if s <> '123456' then
      insert into saam_tentativas(email) values (e);
      return jsonb_build_object('ok', false, 'erro', 'senha_incorreta');
    end if;
    trocar := true;
  elsif crypt(s, u.senha_hash) <> u.senha_hash then
    insert into saam_tentativas(email) values (e);
    return jsonb_build_object('ok', false, 'erro', 'senha_incorreta');
  end if;

  delete from saam_tentativas where email = e;
  t := encode(gen_random_bytes(24), 'hex');
  insert into saam_sessoes(token, email, tipo) values (t, e, 'normal');
  return jsonb_build_object('ok', true, 'token', t, 'email', u.email, 'nome', u.nome, 'papel', u.papel, 'cargo', u.cargo, 'matricula', u.matricula, 'trocar', trocar);
end
$$;

-- ---------- criar a nova senha ----------
create or replace function public.saam_trocar_senha(p_token text, p_nova text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios;
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if length(coalesce(p_nova, '')) < 8 or p_nova = '123456' then
    return jsonb_build_object('ok', false, 'erro', 'curta');
  end if;
  update saam_usuarios set senha_hash = crypt(p_nova, gen_salt('bf')) where email = u.email;
  return jsonb_build_object('ok', true);
end
$$;

-- ---------- biometria: guarda uma chave longa neste aparelho ----------
create or replace function public.saam_criar_bio(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; t text;
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  t := encode(gen_random_bytes(24), 'hex');
  insert into saam_sessoes(token, email, tipo) values (t, u.email, 'bio');
  return jsonb_build_object('ok', true, 'token', t);
end
$$;

create or replace function public.saam_entrar_bio(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; t text;
begin
  select u2.* into u
  from saam_sessoes s join saam_usuarios u2 on u2.email = s.email
  where s.token = p_token and s.tipo = 'bio'
    and s.criado_em > now() - interval '90 days'
  limit 1;
  if u.email is null or u.senha_hash is null then
    return jsonb_build_object('ok', false, 'erro', 'sessao');
  end if;
  t := encode(gen_random_bytes(24), 'hex');
  insert into saam_sessoes(token, email, tipo) values (t, u.email, 'normal');
  return jsonb_build_object('ok', true, 'token', t, 'email', u.email, 'nome', u.nome, 'papel', u.papel, 'cargo', u.cargo, 'matricula', u.matricula, 'trocar', false);
end
$$;

-- ---------- sair ----------
create or replace function public.saam_sair(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
begin
  delete from saam_sessoes where token = p_token and tipo = 'normal';
  return jsonb_build_object('ok', true);
end
$$;

-- ---------- área administrativa (só o master) ----------
create or replace function public.saam_listar(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios;
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if u.papel <> 'master' then return jsonb_build_object('ok', false, 'erro', 'sem_permissao'); end if;
  return jsonb_build_object('ok', true, 'usuarios', coalesce((
    select jsonb_agg(jsonb_build_object('email', x.email, 'nome', x.nome, 'papel', x.papel, 'cargo', x.cargo, 'matricula', x.matricula)
                     order by (x.papel = 'master') desc, x.criado_em)
    from saam_usuarios x
  ), '[]'::jsonb));
end
$$;

drop function if exists public.saam_salvar(text, text, text, text, text);

create or replace function public.saam_salvar(
  p_token text, p_antigo text, p_email text, p_nome text, p_papel text,
  p_cargo text default null, p_matricula text default null)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios;
  e text := lower(trim(coalesce(p_email, '')));
  n text := trim(coalesce(p_nome, ''));
  a text := lower(trim(coalesce(p_antigo, '')));
  c text := nullif(left(trim(coalesce(p_cargo, '')), 60), '');
  m text := nullif(left(trim(coalesce(p_matricula, '')), 30), '');
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if u.papel <> 'master' then return jsonb_build_object('ok', false, 'erro', 'sem_permissao'); end if;

  if n = '' then return jsonb_build_object('ok', false, 'erro', 'invalido'); end if;

  if m is not null and exists (select 1 from saam_usuarios where matricula = m and email <> a) then
    return jsonb_build_object('ok', false, 'erro', 'matricula_duplicada');
  end if;

  if a = u.email then
    update saam_usuarios set nome = n, cargo = c, matricula = m where email = a;
    return jsonb_build_object('ok', true, 'senha_resetada', false);
  end if;

  if e !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' or p_papel not in ('visitante', 'administrativo') then
    return jsonb_build_object('ok', false, 'erro', 'invalido');
  end if;

  if a = '' then
    if exists (select 1 from saam_usuarios where email = e) then
      return jsonb_build_object('ok', false, 'erro', 'ja_cadastrado');
    end if;
    insert into saam_usuarios(email, nome, papel, cargo, matricula) values (e, n, p_papel, c, m);
    return jsonb_build_object('ok', true, 'senha_resetada', false);
  end if;

  if not exists (select 1 from saam_usuarios where email = a and papel <> 'master') then
    return jsonb_build_object('ok', false, 'erro', 'nao_encontrado');
  end if;
  if e <> a and exists (select 1 from saam_usuarios where email = e) then
    return jsonb_build_object('ok', false, 'erro', 'ja_cadastrado');
  end if;

  if e <> a then
    update saam_usuarios set email = e, nome = n, papel = p_papel, cargo = c, matricula = m, senha_hash = null where email = a;
    delete from saam_sessoes where email = a;
    return jsonb_build_object('ok', true, 'senha_resetada', true);
  end if;

  update saam_usuarios set nome = n, papel = p_papel, cargo = c, matricula = m where email = a;
  return jsonb_build_object('ok', true, 'senha_resetada', false);
end
$$;

create or replace function public.saam_senha_padrao(p_token text, p_email text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; a text := lower(trim(coalesce(p_email, '')));
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if u.papel <> 'master' then return jsonb_build_object('ok', false, 'erro', 'sem_permissao'); end if;
  update saam_usuarios set senha_hash = null where email = a and papel <> 'master';
  if not found then return jsonb_build_object('ok', false, 'erro', 'nao_encontrado'); end if;
  delete from saam_sessoes where email = a;
  return jsonb_build_object('ok', true);
end
$$;

create or replace function public.saam_remover(p_token text, p_email text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; a text := lower(trim(coalesce(p_email, '')));
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if u.papel <> 'master' then return jsonb_build_object('ok', false, 'erro', 'sem_permissao'); end if;
  delete from saam_usuarios where email = a and papel <> 'master';
  if not found then return jsonb_build_object('ok', false, 'erro', 'nao_encontrado'); end if;
  delete from saam_sessoes where email = a;
  return jsonb_build_object('ok', true);
end
$$;

-- ---------- permissões: o site só pode chamar estas funções ----------
revoke all on function public.saam_login(text, text) from public;
revoke all on function public.saam_trocar_senha(text, text) from public;
revoke all on function public.saam_criar_bio(text) from public;
revoke all on function public.saam_entrar_bio(text) from public;
revoke all on function public.saam_sair(text) from public;
revoke all on function public.saam_listar(text) from public;
revoke all on function public.saam_salvar(text, text, text, text, text, text, text) from public;
revoke all on function public.saam_senha_padrao(text, text) from public;
revoke all on function public.saam_remover(text, text) from public;

grant execute on function public.saam_login(text, text) to anon, authenticated;
grant execute on function public.saam_trocar_senha(text, text) to anon, authenticated;
grant execute on function public.saam_criar_bio(text) to anon, authenticated;
grant execute on function public.saam_entrar_bio(text) to anon, authenticated;
grant execute on function public.saam_sair(text) to anon, authenticated;
grant execute on function public.saam_listar(text) to anon, authenticated;
grant execute on function public.saam_salvar(text, text, text, text, text, text, text) to anon, authenticated;
grant execute on function public.saam_senha_padrao(text, text) to anon, authenticated;
grant execute on function public.saam_remover(text, text) to anon, authenticated;

notify pgrst, 'reload schema';
