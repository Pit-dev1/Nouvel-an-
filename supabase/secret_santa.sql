-- Secret Santa du Nouvel An 2027.
-- Les données vivent dans un schéma non exposé par l'API : la page ne passe que par
-- les deux fonctions publiques en bas de fichier.

create schema secret_santa;
revoke all on schema secret_santa from public;

create table secret_santa.participants (
  prenom       text primary key,
  offre_a      text unique references secret_santa.participants (prenom) on update cascade,
  code_hash    text,
  personnel    boolean not null default false,  -- faux tant que le code reçu n'a pas été remplacé
  essais       int not null default 0,
  bloque_fin   timestamptz,
  check (offre_a <> prenom)
);
alter table secret_santa.participants enable row level security;

insert into secret_santa.participants (prenom) values
  ('Pit'''), ('Hélène'), ('Thomas'), ('Alexis'), ('Beben'), ('Élise'), ('Seb'),
  ('Mido'), ('Solène'), ('Nicolas'), ('Maë'), ('Rémy'), ('Belén'), ('Siriane');

-- Paires qui ne doivent pas s'offrir de cadeau, dans un sens comme dans l'autre.
-- À remplir directement dans la base : ce dépôt est public.
create table secret_santa.exclusions (
  a text not null references secret_santa.participants (prenom) on update cascade,
  b text not null references secret_santa.participants (prenom) on update cascade,
  primary key (a, b),
  check (a <> b)
);
alter table secret_santa.exclusions enable row level security;

-- Tirage : on mélange tout le monde et chacun offre au suivant (le dernier au premier).
-- On recommence tant qu'une paire exclue se suit.
-- Ne renvoie rien, pour que personne ne voie le résultat en le lançant.
-- À lancer une seule fois : select secret_santa.tirer();
create function secret_santa.tirer() returns void
language plpgsql set search_path = '' as $$
declare
  noms text[];
  n int;
begin
  lock table secret_santa.participants in exclusive mode;
  if exists (select 1 from secret_santa.participants where offre_a is not null) then
    raise exception 'Le tirage a déjà été fait';
  end if;
  for essai in 1..1000 loop
    select array_agg(prenom order by gen_random_uuid()), count(*) into noms, n
    from secret_santa.participants;
    if not exists (
      select 1 from generate_series(1, n) i
      join secret_santa.exclusions e
        on (e.a, e.b) in ((noms[i], noms[i % n + 1]), (noms[i % n + 1], noms[i]))
    ) then
      update secret_santa.participants p
      set offre_a = noms[i % n + 1]
      from generate_series(1, n) i
      where p.prenom = noms[i];
      return;
    end if;
  end loop;
  raise exception 'Aucun tirage ne respecte les exclusions';
end $$;
revoke all on function secret_santa.tirer() from public;

-- Donne un nouveau code provisoire à 6 chiffres, à envoyer en privé à la personne.
-- Sert à la préparation (select prenom, secret_santa.nouveau_code(prenom) from
-- secret_santa.participants) et en cas de code oublié. Seule l'empreinte est conservée.
create function secret_santa.nouveau_code(p_prenom text) returns text
language plpgsql set search_path = '' as $$
declare
  c text := lpad((('x' || encode(extensions.gen_random_bytes(4), 'hex'))::bit(32)::bigint % 1000000)::text, 6, '0');
begin
  update secret_santa.participants
    set code_hash = extensions.crypt(c, extensions.gen_salt('bf')),
        personnel = false, essais = 0, bloque_fin = null
    where prenom = p_prenom;
  if not found then
    raise exception 'Participant inconnu : %', p_prenom;
  end if;
  return c;
end $$;
revoke all on function secret_santa.nouveau_code(text) from public;

-- Liste des participants, sans rien révéler du tirage.
create function public.secret_santa_etat()
returns table (prenom text, tire boolean)
language sql stable security definer set search_path = '' as $$
  select p.prenom, p.offre_a is not null
  from secret_santa.participants p order by p.prenom;
$$;

-- Ouvre le résultat avec le bon code. À la première visite, le code reçu doit être remplacé
-- par un code personnel (p_nouveau) avant que le résultat s'affiche.
-- Les erreurs sont renvoyées (pas levées) pour que le compteur d'essais soit conservé.
create function public.secret_santa_decouvrir(p_prenom text, p_code text, p_nouveau text default null)
returns json
language plpgsql security definer set search_path = '' as $$
declare
  p secret_santa.participants;
begin
  if p_code is null or p_code !~ '^[0-9]{6}$' then
    return json_build_object('statut', 'code_invalide');
  end if;
  select * into p from secret_santa.participants where prenom = p_prenom for update;
  if not found then
    return json_build_object('statut', 'inconnu');
  end if;
  if p.offre_a is null then
    return json_build_object('statut', 'pas_tire');
  end if;
  if p.bloque_fin > now() then
    return json_build_object('statut', 'bloque');
  end if;
  if p.code_hash is null then
    return json_build_object('statut', 'mauvais_code');
  end if;

  if p.code_hash <> extensions.crypt(p_code, p.code_hash) then
    -- 5 erreurs : 15 minutes d'attente
    update secret_santa.participants
      set essais = case when p.essais >= 4 then 0 else p.essais + 1 end,
          bloque_fin = case when p.essais >= 4 then now() + interval '15 minutes' end
      where prenom = p.prenom;
    return json_build_object('statut', case when p.essais >= 4 then 'bloque' else 'mauvais_code' end);
  end if;

  if not p.personnel then
    if p_nouveau is null then
      return json_build_object('statut', 'a_changer');
    end if;
    if p_nouveau !~ '^[0-9]{6}$' or p_nouveau = p_code then
      return json_build_object('statut', 'nouveau_invalide');
    end if;
    update secret_santa.participants
      set code_hash = extensions.crypt(p_nouveau, extensions.gen_salt('bf')), personnel = true
      where prenom = p.prenom;
  end if;
  update secret_santa.participants set essais = 0, bloque_fin = null where prenom = p.prenom;
  return json_build_object('statut', 'ok', 'offre_a', p.offre_a);
end $$;

revoke all on function public.secret_santa_etat() from public;
revoke all on function public.secret_santa_decouvrir(text, text, text) from public;
grant execute on function public.secret_santa_etat() to anon, authenticated;
grant execute on function public.secret_santa_decouvrir(text, text, text) to anon, authenticated;
