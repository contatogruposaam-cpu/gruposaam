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
  senha_hash text,                       -- vazio = ainda usa a senha padrão 123456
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

-- cargo e matrícula (se a tabela já existia, apenas acrescenta as colunas)
alter table public.saam_usuarios add column if not exists cargo     text;
alter table public.saam_usuarios add column if not exists matricula text;
-- último sinal de vida (usado para a bolinha online/offline)
alter table public.saam_usuarios add column if not exists visto_em  timestamptz;
-- categorias que a pessoa pode acessar (o master marca na área Admin)
alter table public.saam_usuarios add column if not exists categorias text[];
-- quando a pessoa entrou pela última vez (não se apaga ao sair, diferente de visto_em)
alter table public.saam_usuarios add column if not exists ultimo_acesso timestamptz;

alter table public.saam_usuarios   enable row level security;
alter table public.saam_sessoes    enable row level security;
alter table public.saam_tentativas enable row level security;

revoke all on public.saam_usuarios   from anon, authenticated;
revoke all on public.saam_sessoes    from anon, authenticated;
revoke all on public.saam_tentativas from anon, authenticated;

-- ---------- usuário master (você) ----------
insert into public.saam_usuarios (email, nome, papel)
values ('mario@gruposaam.com.br', 'Mário', 'master')
on conflict (email) do nothing;

update public.saam_usuarios set cargo = 'COO'
where email = 'mario@gruposaam.com.br' and cargo is null;

-- quem já existia antes desta função continua vendo tudo; usuários novos começam sem categorias
update public.saam_usuarios
set categorias = array['educacoin','financeiro','vendas','clientes','relatorios','whatsapp']
where categorias is null and papel <> 'master';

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

-- função interna: lista de categorias de uma pessoa (o master sempre tem todas)
create or replace function public.saam_cats_de(p_papel text, p_cats text[])
returns jsonb
language sql immutable
as $$
  select to_jsonb(case when p_papel = 'master'
                       then array['educacoin','financeiro','vendas','clientes','envios','relatorios','whatsapp']
                       else coalesce(p_cats, '{}'::text[]) end)
$$;

revoke all on function public.saam_cats_de(text, text[]) from public, anon, authenticated;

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
  delete from saam_sessoes   where criado_em < now() - interval '90 days';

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
  update saam_usuarios set visto_em = now(), ultimo_acesso = now() where email = e;
  return jsonb_build_object('ok', true, 'token', t, 'email', u.email, 'nome', u.nome, 'papel', u.papel, 'cargo', u.cargo, 'matricula', u.matricula, 'categorias', saam_cats_de(u.papel, u.categorias), 'trocar', trocar);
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
  update saam_usuarios set visto_em = now(), ultimo_acesso = now() where email = u.email;
  return jsonb_build_object('ok', true, 'token', t, 'email', u.email, 'nome', u.nome, 'papel', u.papel, 'cargo', u.cargo, 'matricula', u.matricula, 'categorias', saam_cats_de(u.papel, u.categorias), 'trocar', false);
end
$$;

-- ---------- sair ----------
create or replace function public.saam_sair(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
begin
  update saam_usuarios set visto_em = null
   where email in (select email from saam_sessoes where token = p_token and tipo = 'normal');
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
    select jsonb_agg(jsonb_build_object('email', x.email, 'nome', x.nome, 'papel', x.papel, 'cargo', x.cargo, 'matricula', x.matricula,
                       'categorias', saam_cats_de(x.papel, x.categorias),
                       'online', (x.visto_em is not null and x.visto_em > now() - interval '90 seconds'),
                       'ultimo_acesso', x.ultimo_acesso)
                     order by (x.papel = 'master') desc, x.criado_em)
    from saam_usuarios x
  ), '[]'::jsonb));
end
$$;

-- (a versão antiga, sem cargo e matrícula, é removida para não ficar duplicada)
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

  -- o master editando o próprio cadastro: só nome, cargo e matrícula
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
    insert into saam_usuarios(email, nome, papel, cargo, matricula, categorias) values (e, n, p_papel, c, m, '{}');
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

-- ---------- sinal de vida: o site avisa a cada 30 segundos que a pessoa está online ----------
create or replace function public.saam_presenca(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios;
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  update saam_usuarios set visto_em = now() where email = u.email;
  return jsonb_build_object('ok', true, 'categorias', saam_cats_de(u.papel, u.categorias));
end
$$;

-- ---------- permissões: o site só pode chamar estas funções ----------
revoke all on function public.saam_login(text, text)                          from public;
revoke all on function public.saam_trocar_senha(text, text)                   from public;
revoke all on function public.saam_criar_bio(text)                            from public;
revoke all on function public.saam_entrar_bio(text)                           from public;
revoke all on function public.saam_sair(text)                                 from public;
revoke all on function public.saam_listar(text)                               from public;
revoke all on function public.saam_salvar(text, text, text, text, text, text, text) from public;
revoke all on function public.saam_senha_padrao(text, text)                   from public;
revoke all on function public.saam_remover(text, text)                        from public;

grant execute on function public.saam_login(text, text)                       to anon, authenticated;
grant execute on function public.saam_trocar_senha(text, text)                to anon, authenticated;
grant execute on function public.saam_criar_bio(text)                         to anon, authenticated;
grant execute on function public.saam_entrar_bio(text)                        to anon, authenticated;
grant execute on function public.saam_sair(text)                              to anon, authenticated;
grant execute on function public.saam_listar(text)                            to anon, authenticated;
grant execute on function public.saam_salvar(text, text, text, text, text, text, text) to anon, authenticated;
grant execute on function public.saam_senha_padrao(text, text)                to anon, authenticated;
grant execute on function public.saam_remover(text, text)                     to anon, authenticated;

revoke all on function public.saam_presenca(text) from public;
grant execute on function public.saam_presenca(text) to anon, authenticated;

-- ---------- o master escolhe quais categorias cada pessoa pode acessar ----------
create or replace function public.saam_categorias(p_token text, p_email text, p_categorias jsonb)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios;
  a text := lower(trim(coalesce(p_email, '')));
  lista text[];
begin
  u := saam_quem(p_token);
  if u.email is null then return jsonb_build_object('ok', false, 'erro', 'sessao'); end if;
  if u.papel <> 'master' then return jsonb_build_object('ok', false, 'erro', 'sem_permissao'); end if;
  if p_categorias is null or jsonb_typeof(p_categorias) <> 'array' then
    return jsonb_build_object('ok', false, 'erro', 'invalido');
  end if;
  select coalesce(array_agg(distinct c order by c), '{}'::text[]) into lista
  from jsonb_array_elements_text(p_categorias) c
  where c in ('educacoin','financeiro','vendas','clientes','envios','relatorios','whatsapp');
  update saam_usuarios set categorias = lista where email = a and papel <> 'master';
  if not found then return jsonb_build_object('ok', false, 'erro', 'nao_encontrado'); end if;
  return jsonb_build_object('ok', true, 'categorias', to_jsonb(lista));
end
$$;

revoke all on function public.saam_categorias(text, text, jsonb) from public;
grant execute on function public.saam_categorias(text, text, jsonb) to anon, authenticated;

-- =====================================================================
-- CLIENTES (categoria Clientes)
-- =====================================================================
create table if not exists public.saam_clientes (
  id         bigint generated always as identity primary key,
  nome       text not null,
  email      text,
  telefone   text,
  criado_em  timestamptz not null default now(),
  criado_por text
);
create unique index if not exists saam_clientes_email_unico
  on public.saam_clientes (lower(email)) where email is not null;
alter table public.saam_clientes enable row level security;
revoke all on public.saam_clientes from anon, authenticated;

-- função interna: devolve o motivo da recusa (ou vazio se a pessoa pode usar a categoria)
create or replace function public.saam_checa(u public.saam_usuarios, p_cat text)
returns text
language sql immutable
as $$
  select case when u.email is null then 'sessao'
              when u.papel = 'master' or p_cat = any(coalesce(u.categorias, '{}'::text[])) then null
              else 'sem_permissao' end
$$;
revoke all on function public.saam_checa(public.saam_usuarios, text) from public, anon, authenticated;

create or replace function public.saam_clientes_listar(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; e text;
begin
  u := saam_quem(p_token);
  e := saam_checa(u, 'clientes');
  if e is not null then return jsonb_build_object('ok', false, 'erro', e); end if;
  return jsonb_build_object('ok', true, 'clientes', coalesce((
    select jsonb_agg(jsonb_build_object('id', c.id, 'nome', c.nome, 'email', c.email, 'telefone', c.telefone)
                     order by lower(c.nome), c.id)
    from saam_clientes c), '[]'::jsonb));
end
$$;

create or replace function public.saam_cliente_salvar(
  p_token text, p_id bigint, p_nome text, p_email text, p_telefone text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios; er text;
  n  text := left(trim(coalesce(p_nome, '')), 120);
  em text := nullif(lower(left(trim(coalesce(p_email, '')), 120)), '');
  t  text := nullif(left(trim(coalesce(p_telefone, '')), 30), '');
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'clientes');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if n = '' then return jsonb_build_object('ok', false, 'erro', 'invalido'); end if;
  if em is not null and em !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$' then
    return jsonb_build_object('ok', false, 'erro', 'email_invalido');
  end if;

  if p_id is null then
    if em is not null and exists (select 1 from saam_clientes where lower(email) = em) then
      return jsonb_build_object('ok', false, 'erro', 'email_duplicado');
    end if;
    if em is null and exists (select 1 from saam_clientes
                              where email is null and lower(nome) = lower(n) and coalesce(telefone, '') = coalesce(t, '')) then
      return jsonb_build_object('ok', false, 'erro', 'cliente_duplicado');
    end if;
    insert into saam_clientes(nome, email, telefone, criado_por) values (n, em, t, u.email);
    return jsonb_build_object('ok', true);
  end if;

  if not exists (select 1 from saam_clientes where id = p_id) then
    return jsonb_build_object('ok', false, 'erro', 'nao_encontrado');
  end if;
  if em is not null and exists (select 1 from saam_clientes where lower(email) = em and id <> p_id) then
    return jsonb_build_object('ok', false, 'erro', 'email_duplicado');
  end if;
  update saam_clientes set nome = n, email = em, telefone = t where id = p_id;
  return jsonb_build_object('ok', true);
end
$$;

create or replace function public.saam_cliente_remover(p_token text, p_id bigint)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'clientes');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  delete from saam_clientes where id = p_id;
  if not found then return jsonb_build_object('ok', false, 'erro', 'nao_encontrado'); end if;
  return jsonb_build_object('ok', true);
end
$$;

-- importação em lote (planilha): ignora e-mails que já existem e linhas inválidas
create or replace function public.saam_clientes_importar(p_token text, p_linhas jsonb)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios; er text; r jsonb;
  n text; em text; t text;
  novos int := 0; dup int := 0; inv int := 0;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'clientes');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if p_linhas is null or jsonb_typeof(p_linhas) <> 'array' or jsonb_array_length(p_linhas) > 2000 then
    return jsonb_build_object('ok', false, 'erro', 'invalido');
  end if;

  for r in select value from jsonb_array_elements(p_linhas) loop
    n  := left(trim(coalesce(r->>'nome', '')), 120);
    em := nullif(lower(left(trim(coalesce(r->>'email', '')), 120)), '');
    t  := nullif(left(trim(coalesce(r->>'telefone', '')), 30), '');
    if n = '' or (em is not null and em !~ '^[^\s@]+@[^\s@]+\.[^\s@]+$') then
      inv := inv + 1; continue;
    end if;
    if em is not null and exists (select 1 from saam_clientes where lower(email) = em) then
      dup := dup + 1; continue;
    end if;
    if em is null and exists (select 1 from saam_clientes
                              where email is null and lower(nome) = lower(n) and coalesce(telefone, '') = coalesce(t, '')) then
      dup := dup + 1; continue;
    end if;
    insert into saam_clientes(nome, email, telefone, criado_por) values (n, em, t, u.email);
    novos := novos + 1;
  end loop;

  return jsonb_build_object('ok', true, 'novos', novos, 'duplicados', dup, 'invalidos', inv);
end
$$;

revoke all on function public.saam_clientes_listar(text)                              from public;
revoke all on function public.saam_cliente_salvar(text, bigint, text, text, text)     from public;
revoke all on function public.saam_cliente_remover(text, bigint)                      from public;
revoke all on function public.saam_clientes_importar(text, jsonb)                     from public;
grant execute on function public.saam_clientes_listar(text)                           to anon, authenticated;
grant execute on function public.saam_cliente_salvar(text, bigint, text, text, text)  to anon, authenticated;
grant execute on function public.saam_cliente_remover(text, bigint)                   to anon, authenticated;
grant execute on function public.saam_clientes_importar(text, jsonb)                  to anon, authenticated;

-- =====================================================================
-- WHATSAPP (categoria WhatsApp) - clientes com telefone + marcação "conferido"
-- =====================================================================
create table if not exists public.saam_wpp_conferidos (
  cliente_id   bigint primary key references public.saam_clientes(id) on delete cascade,
  conferido_em timestamptz not null default now(),
  conferido_por text
);
alter table public.saam_wpp_conferidos enable row level security;
revoke all on public.saam_wpp_conferidos from anon, authenticated;

create or replace function public.saam_wpp_clientes(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'whatsapp');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  return jsonb_build_object('ok', true, 'clientes', coalesce((
    select jsonb_agg(jsonb_build_object('id', c.id, 'nome', c.nome, 'telefone', c.telefone, 'conferido_em', w.conferido_em)
                     order by lower(c.nome), c.id)
    from saam_clientes c
    left join saam_wpp_conferidos w on w.cliente_id = c.id
    where nullif(trim(coalesce(c.telefone, '')), '') is not null), '[]'::jsonb));
end
$$;
revoke all on function public.saam_wpp_clientes(text) from public;
grant execute on function public.saam_wpp_clientes(text) to anon, authenticated;

create or replace function public.saam_wpp_conferir(p_token text, p_cliente_id bigint)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text; v_em timestamptz;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'whatsapp');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if not exists (select 1 from saam_clientes where id = p_cliente_id) then
    return jsonb_build_object('ok', false, 'erro', 'nao_encontrado');
  end if;
  insert into saam_wpp_conferidos(cliente_id, conferido_por) values (p_cliente_id, u.email)
  on conflict (cliente_id) do update set conferido_em = saam_wpp_conferidos.conferido_em
  returning conferido_em into v_em;
  return jsonb_build_object('ok', true, 'conferido_em', v_em);
end
$$;
revoke all on function public.saam_wpp_conferir(text, bigint) from public;
grant execute on function public.saam_wpp_conferir(text, bigint) to anon, authenticated;

-- ---------- versão do banco (o site confere e avisa se estiver desatualizado) ----------
create or replace function public.saam_versao()
returns int
language sql immutable
as $$ select 17 $$;
revoke all on function public.saam_versao() from public;
grant execute on function public.saam_versao() to anon, authenticated;

-- =====================================================================
-- ENVIOS (categoria Envios) - modelos de e-mail e rastreio de cliques
-- =====================================================================
create table if not exists public.saam_modelos (
  etapa        int primary key check (etapa in (1,2,3)),
  assunto      text not null default '',
  corpo        text not null default '',
  imagem_url   text,
  link_destino text,
  atualizado_em timestamptz not null default now()
);
alter table public.saam_modelos enable row level security;
revoke all on public.saam_modelos from anon, authenticated;

insert into public.saam_modelos (etapa, assunto, corpo, link_destino) values
  (1, 'Dê o primeiro passo com a gente', 'Olá! Preparamos uma novidade para você. Toque na imagem abaixo para conferir.', 'https://walletedctk.com/infinity/convite/INF-6FDA5094B7164F129AD7EAEDEFF33A03'),
  (2, '', '', null),
  (3, '', '', null)
on conflict (etapa) do nothing;

create table if not exists public.saam_envios (
  id          bigint generated always as identity primary key,
  cliente_id  bigint not null references public.saam_clientes(id) on delete cascade,
  etapa       int not null check (etapa in (1,2,3)),
  codigo      text not null unique,
  enviado_em  timestamptz,
  clicado_em  timestamptz,
  confirmado_em timestamptz,
  criado_em   timestamptz not null default now(),
  unique (cliente_id, etapa)
);
alter table public.saam_envios add column if not exists confirmado_em timestamptz;
alter table public.saam_envios enable row level security;
revoke all on public.saam_envios from anon, authenticated;

create or replace function public.saam_modelos_listar(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  return jsonb_build_object('ok', true, 'modelos', coalesce((
    select jsonb_agg(jsonb_build_object('etapa', m.etapa, 'assunto', m.assunto, 'corpo', m.corpo,
                                         'imagem_url', m.imagem_url, 'link_destino', m.link_destino) order by m.etapa)
    from saam_modelos m), '[]'::jsonb));
end
$$;

create or replace function public.saam_modelo_salvar(
  p_token text, p_etapa int, p_assunto text, p_corpo text, p_imagem_url text, p_link_destino text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if p_etapa not in (1,2,3) then return jsonb_build_object('ok', false, 'erro', 'invalido'); end if;
  update saam_modelos set
    assunto = left(trim(coalesce(p_assunto, '')), 200),
    corpo = left(coalesce(p_corpo, ''), 4000),
    imagem_url = nullif(left(trim(coalesce(p_imagem_url, '')), 600), ''),
    link_destino = nullif(left(trim(coalesce(p_link_destino, '')), 600), ''),
    atualizado_em = now()
  where etapa = p_etapa;
  return jsonb_build_object('ok', true);
end
$$;

create or replace function public.saam_envios_listar(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  return jsonb_build_object('ok', true, 'clientes', coalesce((
    select jsonb_agg(jsonb_build_object('id', c.id, 'nome', c.nome, 'email', c.email,
      'etapas', (select jsonb_object_agg(e.etapa, jsonb_build_object('enviado_em', e.enviado_em, 'clicado_em', e.clicado_em, 'confirmado_em', e.confirmado_em))
                 from saam_envios e where e.cliente_id = c.id))
      order by lower(c.nome), c.id)
    from saam_clientes c), '[]'::jsonb));
end
$$;

create or replace function public.saam_envio_marcar(p_token text, p_cliente_id bigint, p_etapa int)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text; cod text; v_novo boolean;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if p_etapa not in (1,2,3) then return jsonb_build_object('ok', false, 'erro', 'invalido'); end if;
  if not exists (select 1 from saam_clientes where id = p_cliente_id) then
    return jsonb_build_object('ok', false, 'erro', 'nao_encontrado');
  end if;

  -- só conta pra cota diária quando é a primeira vez que essa etapa é enviada pra esse cliente (reenvio não conta de novo)
  select not exists(
    select 1 from saam_envios where cliente_id = p_cliente_id and etapa = p_etapa and enviado_em is not null
  ) into v_novo;

  insert into saam_envios(cliente_id, etapa, codigo, enviado_em)
  values (p_cliente_id, p_etapa, encode(gen_random_bytes(20), 'hex'), now())
  on conflict (cliente_id, etapa) do update set enviado_em = now()
  returning codigo into cod;

  if p_etapa = 1 and v_novo then
    insert into saam_envio_cota1(dia, enviados) values (saam_hoje_sp(), 1)
    on conflict (dia) do update set enviados = saam_envio_cota1.enviados + 1;
  end if;

  return jsonb_build_object('ok', true, 'codigo', cod);
end
$$;

-- ---------- limite diário de 500 envios automáticos/manuais da Etapa 1 ----------
create table if not exists public.saam_envio_cota1 (
  dia      date primary key,
  enviados int  not null default 0
);
alter table public.saam_envio_cota1 enable row level security;
revoke all on public.saam_envio_cota1 from anon, authenticated;

create or replace function public.saam_hoje_sp()
returns date
language sql stable
as $$ select (now() at time zone 'America/Sao_Paulo')::date $$;
revoke all on function public.saam_hoje_sp() from public, anon, authenticated;

create or replace function public.saam_envio_cota_status(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text; v_usados int;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  select coalesce(enviados,0) into v_usados from saam_envio_cota1 where dia = saam_hoje_sp();
  v_usados := coalesce(v_usados, 0);
  return jsonb_build_object('ok', true, 'usados', v_usados, 'limite', 500, 'restante', greatest(0, 500 - v_usados));
end
$$;
revoke all on function public.saam_envio_cota_status(text) from public;
grant execute on function public.saam_envio_cota_status(text) to anon, authenticated;

-- ---------- envio automático diário da Etapa 1 (roda sozinho às 6h de Brasília, mesmo com o painel fechado) ----------
create table if not exists public.saam_config_sistema (
  chave text primary key,
  valor text
);
alter table public.saam_config_sistema enable row level security;
revoke all on public.saam_config_sistema from anon, authenticated;

-- gera (ou reaproveita) um token de sessão de longa duração para o envio automático poder chamar a function de e-mail sozinho
create or replace function public.saam_token_sistema()
returns text
language plpgsql security definer
set search_path = public, extensions
as $$
declare v_email text; v_token text;
begin
  select email into v_email from saam_usuarios where papel = 'master' order by criado_em asc limit 1;
  if v_email is null then raise exception 'sem_usuario_master'; end if;

  select token into v_token from saam_sessoes
  where email = v_email and tipo = 'bio' and criado_em > now() - interval '60 days'
  order by criado_em desc limit 1;

  if v_token is null then
    v_token := encode(gen_random_bytes(24), 'hex');
    insert into saam_sessoes(token, email, tipo) values (v_token, v_email, 'bio');
  end if;
  return v_token;
end
$$;
revoke all on function public.saam_token_sistema() from public, anon, authenticated;

-- dispara (via pg_net) o envio do e-mail da Etapa 1 para até 500 clientes/dia (o que sobrar fica na fila pro dia seguinte)
create or replace function public.saam_envio_automatico_etapa1()
returns void
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  v_base text; v_key text; v_fn text; v_token text;
  v_usados int; v_restante int; r record;
begin
  select valor into v_base from saam_config_sistema where chave = 'base_url';
  select valor into v_key  from saam_config_sistema where chave = 'anon_key';
  select coalesce(valor, 'enviar-email') into v_fn from saam_config_sistema where chave = 'funcao_envio';
  if v_base is null or v_key is null then
    raise notice 'saam_envio_automatico_etapa1: saam_config_sistema sem base_url/anon_key, nada foi enviado';
    return;
  end if;

  select coalesce(enviados, 0) into v_usados from saam_envio_cota1 where dia = saam_hoje_sp();
  v_restante := greatest(0, 500 - coalesce(v_usados, 0));
  if v_restante <= 0 then return; end if;
  if not exists(select 1 from saam_modelos where etapa = 1 and coalesce(assunto,'') <> '') then return; end if;

  v_token := saam_token_sistema();

  for r in
    select c.id
    from saam_clientes c
    where c.email is not null
      and not exists(select 1 from saam_envios e where e.cliente_id = c.id and e.etapa = 1 and e.enviado_em is not null)
    order by c.id asc
    limit v_restante
  loop
    begin
      perform net.http_post(
        url     := rtrim(v_base, '/') || '/functions/v1/' || v_fn,
        headers := jsonb_build_object('Content-Type','application/json','apikey',v_key,'Authorization','Bearer '||v_key),
        body    := jsonb_build_object('token', v_token, 'cliente_id', r.id, 'etapa', 1, 'origem', v_base)
      );
    exception when others then
      raise notice 'saam_envio_automatico_etapa1: falha ao chamar a function pro cliente %: %', r.id, sqlerrm;
    end;
  end loop;
end
$$;
revoke all on function public.saam_envio_automatico_etapa1() from public, anon, authenticated;

-- agenda o envio automático todo dia às 06:00 de Brasília (09:00 UTC; o Brasil não tem mais horário de verão)
do $$
begin
  if exists(select 1 from pg_extension where extname = 'pg_cron') then
    perform cron.unschedule(jobid) from cron.job where jobname = 'saam-envio-etapa1-diario';
    perform cron.schedule('saam-envio-etapa1-diario', '0 9 * * *', $cron$select public.saam_envio_automatico_etapa1();$cron$);
  else
    raise notice 'saam: extensão pg_cron não está ativa neste projeto — ative em Database > Extensions no Supabase e rode este arquivo de novo para agendar o envio automático da Etapa 1.';
  end if;
end
$$;

-- a pessoa que recebeu o e-mail clica no link; ninguém precisa estar logado para isso
create or replace function public.saam_clique(p_codigo text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare et int; destino text;
begin
  update saam_envios set clicado_em = coalesce(clicado_em, now()), confirmado_em = coalesce(confirmado_em, now())
  where codigo = trim(coalesce(p_codigo, ''))
  returning etapa into et;
  if et is null then return jsonb_build_object('ok', false, 'erro', 'nao_encontrado'); end if;
  select link_destino into destino from saam_modelos where etapa = et;
  if destino is null then return jsonb_build_object('ok', false, 'erro', 'sem_destino'); end if;
  return jsonb_build_object('ok', true, 'destino', destino);
end
$$;

revoke all on function public.saam_modelos_listar(text)                                        from public;
revoke all on function public.saam_modelo_salvar(text, int, text, text, text, text)             from public;
revoke all on function public.saam_envios_listar(text)                                          from public;
revoke all on function public.saam_envio_marcar(text, bigint, int)                               from public;
revoke all on function public.saam_clique(text)                                                 from public;
grant execute on function public.saam_modelos_listar(text)                                       to anon, authenticated;
grant execute on function public.saam_modelo_salvar(text, int, text, text, text, text)            to anon, authenticated;
grant execute on function public.saam_envios_listar(text)                                         to anon, authenticated;
grant execute on function public.saam_envio_marcar(text, bigint, int)                              to anon, authenticated;
grant execute on function public.saam_clique(text)                                                to anon, authenticated;

-- o master (ou quem tem a categoria Envios) confirma a etapa na mão, mesmo sem o cliente ter clicado
create or replace function public.saam_envio_confirmar(p_token text, p_cliente_id bigint, p_etapa int)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'envios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  if p_etapa not in (1,2,3) then return jsonb_build_object('ok', false, 'erro', 'invalido'); end if;
  update saam_envios set confirmado_em = coalesce(confirmado_em, now())
  where cliente_id = p_cliente_id and etapa = p_etapa and enviado_em is not null;
  if not found then return jsonb_build_object('ok', false, 'erro', 'nao_enviado'); end if;
  return jsonb_build_object('ok', true);
end
$$;

revoke all on function public.saam_envio_confirmar(text, bigint, int) from public;
grant execute on function public.saam_envio_confirmar(text, bigint, int) to anon, authenticated;

-- =====================================================================
-- RELATÓRIOS (categoria Relatórios) - resumo das etapas de Envios
-- =====================================================================
create or replace function public.saam_relatorio_envios(p_token text, p_periodo text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare
  u saam_usuarios; er text;
  v_desde timestamptz;
  v_etapas jsonb;
  v_novos int;
  v_finalizados int;
  v_taxa numeric;
  v_cadastros int;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'relatorios');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;

  if p_periodo = 'hoje' then
    v_desde := date_trunc('day', now() at time zone 'America/Sao_Paulo') at time zone 'America/Sao_Paulo';
  elsif p_periodo = 'semana' then
    v_desde := date_trunc('week', now() at time zone 'America/Sao_Paulo') at time zone 'America/Sao_Paulo';
  elsif p_periodo = 'mes' then
    v_desde := date_trunc('month', now() at time zone 'America/Sao_Paulo') at time zone 'America/Sao_Paulo';
  else
    return jsonb_build_object('ok', false, 'erro', 'invalido');
  end if;

  select jsonb_agg(jsonb_build_object(
      'etapa', s.etapa,
      'enviados', coalesce(x.enviados, 0),
      'confirmados', coalesce(x.confirmados, 0),
      'clicados', coalesce(x.clicados, 0)
    ) order by s.etapa)
  into v_etapas
  from generate_series(1,3) as s(etapa)
  left join (
    select etapa,
      count(*) filter (where enviado_em >= v_desde) as enviados,
      count(*) filter (where confirmado_em >= v_desde) as confirmados,
      count(*) filter (where clicado_em >= v_desde) as clicados
    from saam_envios
    group by etapa
  ) x on x.etapa = s.etapa;

  select coalesce((v_etapas->0->>'enviados')::int, 0) into v_novos;

  select count(*) into v_finalizados
  from saam_envios
  where etapa = 1 and confirmado_em >= v_desde;

  v_taxa := case when v_novos > 0 then round(v_finalizados::numeric / v_novos * 100, 1) else 0 end;

  select count(*) into v_cadastros
  from saam_clientes
  where criado_em >= v_desde;

  return jsonb_build_object('ok', true, 'periodo', p_periodo, 'desde', v_desde,
    'etapas', coalesce(v_etapas, '[]'::jsonb), 'novos', v_novos,
    'finalizados', v_finalizados, 'taxa', v_taxa, 'cadastros', v_cadastros);
end
$$;

revoke all on function public.saam_relatorio_envios(text, text) from public;
grant execute on function public.saam_relatorio_envios(text, text) to anon, authenticated;

-- =====================================================================
-- EDUCACOIN (categoria EducaCoin) - resumo de clientes que concluíram a Etapa 1 de Envios
-- =====================================================================
create or replace function public.saam_educacoin_resumo(p_token text)
returns jsonb
language plpgsql security definer
set search_path = public, extensions
as $$
declare u saam_usuarios; er text; v_n int;
begin
  u := saam_quem(p_token);
  er := saam_checa(u, 'educacoin');
  if er is not null then return jsonb_build_object('ok', false, 'erro', er); end if;
  select count(*) into v_n from saam_envios where etapa = 1 and confirmado_em is not null;
  return jsonb_build_object('ok', true, 'concluidos_etapa1', v_n);
end
$$;

revoke all on function public.saam_educacoin_resumo(text) from public;
grant execute on function public.saam_educacoin_resumo(text) to anon, authenticated;

-- ---------- avisa a API do Supabase que as funções novas existem ----------
notify pgrst, 'reload schema';
