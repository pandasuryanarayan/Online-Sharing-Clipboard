-- SecureShare Pro — Argon2id key wrapping, AAD binding, client-generated ids.
--
-- Two format generations now exist, and the client tells them apart by the
-- `kdf` column:
--
--   kdf = {"alg":"pbkdf2-sha256","iter":600000}   legacy (v2)
--       Payload encrypted directly under PBKDF2(password, salt); password clips
--       store no wrapped key; PIN-wrapped keys carry no AAD. Read-only from here.
--
--   kdf = {"alg":"argon2id","m":19456,"t":2,"p":1}  password clips (v3)
--       Payload encrypted under a random content key; that key is wrapped under
--       an Argon2id KEK. key_wrapped + key_salt are set, salt is null.
--
--   kdf = {"alg":"none"}                            passwordless clips (v3)
--       Payload encrypted under a random content key that travels in the URL
--       fragment. No wrapped key; the PIN wraps that same content key.
--
-- Every v3 blob is bound to its clip id with AES-GCM additional authenticated
-- data, so ciphertext moved between rows fails to authenticate.

-- ---------------------------------------------------------------------------
-- 1. Columns
-- ---------------------------------------------------------------------------

alter table public.clips
    add column if not exists kdf         jsonb not null
        default '{"alg":"pbkdf2-sha256","iter":600000}'::jsonb,
    add column if not exists key_wrapped text,
    add column if not exists key_salt    text;

comment on column public.clips.kdf is
    'Key-derivation parameters needed before decryption. Also identifies the payload format: pbkdf2-sha256 = legacy, argon2id / none = v3 with AAD.';
comment on column public.clips.key_wrapped is
    'Content key wrapped under the password-derived KEK (password clips, v3 only).';
comment on column public.clips.key_salt is
    'Salt for the password KEK (password clips, v3 only).';

-- ---------------------------------------------------------------------------
-- 2. Constraints
-- ---------------------------------------------------------------------------

-- A wrapped content key belongs to password mode and nowhere else, and it must
-- arrive with its salt. Legacy password rows carry neither, which stays legal.
alter table public.clips drop constraint if exists clips_key_wrap_matches_mode;
alter table public.clips add constraint clips_key_wrap_matches_mode check (
    (key_wrapped is null and key_salt is null)
    or (mode = 'p'
        and key_wrapped is not null
        and key_salt is not null
        and length(key_wrapped) between 1 and 512
        and length(key_salt) between 8 and 128)
);

-- Keep the KDF descriptor a small, well-shaped object. Without this the column
-- would be an arbitrary 200 KB of JSON that every reader has to trust.
alter table public.clips drop constraint if exists clips_kdf_shape;
alter table public.clips add constraint clips_kdf_shape check (
    jsonb_typeof(kdf) = 'object'
    and kdf ? 'alg'
    and (kdf ->> 'alg') in ('none', 'pbkdf2-sha256', 'argon2id')
    and length(kdf::text) <= 300
);

-- ---------------------------------------------------------------------------
-- 3. create_clip — accepts a client-chosen id, the KDF descriptor, and the
--    wrapped content key. The id must come from the client because it is part
--    of the AAD, which is fixed before the ciphertext is produced.
-- ---------------------------------------------------------------------------

drop function if exists public.create_clip(text, text, text, text, timestamptz, integer, text, text, text);

create or replace function public.create_clip(
    p_ciphertext    text,
    p_iv            text,
    p_salt          text,
    p_mode          text,
    p_expires_at    timestamptz,
    p_max_views     integer,
    p_pin           text default null,
    p_pin_wrapped   text default null,
    p_pin_salt      text default null,
    p_id            uuid default null,
    p_kdf           jsonb default null,
    p_key_wrapped   text default null,
    p_key_salt      text default null
)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, private, pg_temp
as $$
declare
    v_ip        text;
    v_recent    integer;
    v_live      integer;
    v_id        uuid;
    v_expires   timestamptz;
    v_max_views integer;
    v_lookup    text;
    v_kdf       jsonb;
    v_asc       boolean;
    v_desc      boolean;
    i           integer;
    v_rate_limit constant integer := 30;
    v_max_hours  constant integer := 168;
    v_max_live   constant integer := 5000;
begin
    if p_mode not in ('k', 'p') then
        raise exception 'invalid_mode';
    end if;

    -- No p_kdf means an older client: those clips are legacy format, and must be
    -- labelled that way or a current client would try to authenticate them with
    -- AAD that was never applied.
    v_kdf := coalesce(p_kdf, '{"alg":"pbkdf2-sha256","iter":600000}'::jsonb);
    if jsonb_typeof(v_kdf) <> 'object'
       or not (v_kdf ? 'alg')
       or (v_kdf ->> 'alg') not in ('none', 'pbkdf2-sha256', 'argon2id')
       or length(v_kdf::text) > 300 then
        raise exception 'invalid_kdf';
    end if;

    -- Password clips either carry a wrapped content key (v3) or the legacy
    -- PBKDF2 salt the payload was encrypted under (v2).
    if p_mode = 'p' then
        if p_key_wrapped is not null then
            if p_key_salt is null or length(p_key_salt) < 8 then
                raise exception 'missing_salt';
            end if;
            if length(p_key_wrapped) > 512 then
                raise exception 'invalid_key_wrapped';
            end if;
        elsif p_salt is null or length(p_salt) < 8 then
            raise exception 'missing_salt';
        end if;
    elsif p_key_wrapped is not null or p_key_salt is not null then
        raise exception 'invalid_key_wrap';
    end if;

    if p_ciphertext is null or length(p_ciphertext) < 8 then
        raise exception 'invalid_payload';
    end if;
    if length(p_ciphertext) > 200000 then
        raise exception 'invalid_payload';
    end if;
    if p_iv is null or length(p_iv) < 8 then
        raise exception 'invalid_iv';
    end if;

    if p_pin is not null then
        if p_pin !~ '^[0-9]{5}$' then
            raise exception 'invalid_pin';
        end if;

        if p_pin ~ '^([0-9])\1{4}$' then
            raise exception 'weak_pin';
        end if;
        v_asc := true;
        v_desc := true;
        for i in 2..5 loop
            if substr(p_pin, i, 1)::int <> substr(p_pin, i - 1, 1)::int + 1 then
                v_asc := false;
            end if;
            if substr(p_pin, i, 1)::int <> substr(p_pin, i - 1, 1)::int - 1 then
                v_desc := false;
            end if;
        end loop;
        if v_asc or v_desc then
            raise exception 'weak_pin';
        end if;
        if p_pin in ('13579', '24680', '97531', '08642', '10101', '12121', '20202', '11223', '33221') then
            raise exception 'weak_pin';
        end if;

        if p_mode = 'k' then
            if p_pin_wrapped is null or length(p_pin_wrapped) < 8 then
                raise exception 'invalid_pin_wrapped';
            end if;
            if p_pin_salt is null or length(p_pin_salt) < 8 then
                raise exception 'invalid_pin_salt';
            end if;
        else
            if p_pin_wrapped is not null or p_pin_salt is not null then
                raise exception 'pin_wrap_not_allowed';
            end if;
        end if;

        v_lookup := private.pin_lookup(p_pin);

        -- Taken if a live clip holds it, or a clip that held it died recently.
        if exists (select 1 from public.clips where pin_lookup = v_lookup)
           or exists (select 1 from private.pin_history where pin_lookup = v_lookup) then
            raise exception 'pin_taken';
        end if;
    end if;

    v_expires := p_expires_at;
    if v_expires is not null then
        if v_expires <= now() then
            raise exception 'invalid_expiry';
        end if;
        if v_expires > now() + make_interval(hours => v_max_hours) then
            raise exception 'invalid_expiry';
        end if;
    end if;

    v_max_views := p_max_views;
    if v_max_views is not null and (v_max_views < 1 or v_max_views > 1000) then
        raise exception 'invalid_max_views';
    end if;

    select count(*) into v_live from public.clips;
    if v_live >= v_max_live then
        raise exception 'at_capacity';
    end if;

    v_ip := public.secure_ip_hash();

    select count(*) into v_recent
      from public.clips
     where creator_ip = v_ip
       and created_at > now() - interval '1 hour';

    if v_recent >= v_rate_limit then
        raise exception 'rate_limited';
    end if;

    delete from public.clips
     where id in (
        select id from public.clips
         where expires_at is not null and expires_at <= now()
         limit 100
     );

    v_id := coalesce(p_id, gen_random_uuid());

    insert into public.clips (
        id, ciphertext, iv, salt, mode, expires_at, max_views, creator_ip,
        pin_lookup, pin_wrapped, pin_salt, kdf, key_wrapped, key_salt
    )
    values (
        v_id, p_ciphertext, p_iv, p_salt, p_mode, v_expires, v_max_views, v_ip,
        v_lookup, p_pin_wrapped, p_pin_salt, v_kdf, p_key_wrapped, p_key_salt
    )
    returning id into v_id;

    return jsonb_build_object(
        'id', v_id,
        'expires_at', v_expires,
        'max_views', v_max_views,
        'has_pin', v_lookup is not null
    );
end;
$$;

-- ---------------------------------------------------------------------------
-- 4. read_clip — hands back everything the browser needs before decryption,
--    including the KDF descriptor and the wrapped content key.
-- ---------------------------------------------------------------------------

create or replace function public.read_clip(p_id uuid)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, pg_temp
as $$
declare
    v_row   public.clips%rowtype;
    v_left  integer;
begin
    update public.clips
       set views = views + 1
     where id = p_id
       and (expires_at is null or expires_at > now())
       and (max_views is null or views < max_views)
    returning * into v_row;

    if v_row.id is null then
        if exists (select 1 from public.clips where id = p_id) then
            raise exception 'clip_gone';
        end if;
        raise exception 'clip_not_found';
    end if;

    if v_row.max_views is not null and v_row.views >= v_row.max_views then
        delete from public.clips where id = v_row.id;
        v_left := 0;
    else
        v_left := case when v_row.max_views is null then null else v_row.max_views - v_row.views end;
    end if;

    return jsonb_build_object(
        'id', v_row.id,
        'ciphertext', v_row.ciphertext,
        'iv', v_row.iv,
        'salt', v_row.salt,
        'mode', v_row.mode,
        'kdf', v_row.kdf,
        'key_wrapped', v_row.key_wrapped,
        'key_salt', v_row.key_salt,
        'expires_at', v_row.expires_at,
        'views', v_row.views,
        'views_left', v_left
    );
end;
$$;

-- ---------------------------------------------------------------------------
-- 5. redeem_pin — same additions, plus the id, which the browser needs for the
--    AAD when the clip was reached by PIN rather than by link.
-- ---------------------------------------------------------------------------

create or replace function public.redeem_pin(p_pin text)
returns jsonb
language plpgsql
security definer
set search_path = public, extensions, private, pg_temp
as $$
declare
    v_ip         text;
    v_recent_ip  integer;
    v_recent_all integer;
    v_row        public.clips%rowtype;
    v_left       integer;
    v_lookup     text;
    v_ip_limit     constant integer := 10;
    v_global_limit constant integer := 300;
begin
    v_ip := public.secure_ip_hash();

    select count(*) into v_recent_ip
      from private.pin_attempts
     where ip_hash = v_ip
       and attempted_at > now() - interval '1 hour';
    if v_recent_ip >= v_ip_limit then
        raise exception 'rate_limited';
    end if;

    select count(*) into v_recent_all
      from private.pin_attempts
     where attempted_at > now() - interval '1 hour';
    if v_recent_all >= v_global_limit then
        raise exception 'rate_limited';
    end if;

    insert into private.pin_attempts (ip_hash) values (v_ip);
    delete from private.pin_attempts where attempted_at < now() - interval '2 hours';

    -- 4 digits stays accepted so any PIN issued before the change still works.
    if p_pin is null or p_pin !~ '^[0-9]{4,5}$' then
        return jsonb_build_object('ok', false, 'error', 'invalid_pin');
    end if;

    v_lookup := private.pin_lookup(p_pin);

    update public.clips
       set views = views + 1
     where pin_lookup = v_lookup
       and (expires_at is null or expires_at > now())
       and (max_views is null or views < max_views)
    returning * into v_row;

    if v_row.id is null then
        return jsonb_build_object('ok', false, 'error', 'invalid_pin');
    end if;

    if v_row.max_views is not null and v_row.views >= v_row.max_views then
        delete from public.clips where id = v_row.id;
        v_left := 0;
    else
        v_left := case when v_row.max_views is null then null else v_row.max_views - v_row.views end;
    end if;

    -- Password clips hand back no wrapped key for the PIN: the PIN found the
    -- row, the password still derives the key that unwraps the content key.
    return jsonb_build_object(
        'ok', true,
        'id', v_row.id,
        'mode', v_row.mode,
        'ciphertext', v_row.ciphertext,
        'iv', v_row.iv,
        'salt', v_row.salt,
        'kdf', v_row.kdf,
        'key_wrapped', v_row.key_wrapped,
        'key_salt', v_row.key_salt,
        'pin_wrapped', v_row.pin_wrapped,
        'pin_salt', v_row.pin_salt,
        'expires_at', v_row.expires_at,
        'views_left', v_left
    );
end;
$$;

-- ---------------------------------------------------------------------------
-- 6. Privileges
--
-- A newly created function is granted EXECUTE to PUBLIC, and anon inherits from
-- PUBLIC. Revoking from anon alone therefore changes nothing; the grant has to
-- come off PUBLIC, with anon named back explicitly.
--
-- anon keeps EXECUTE on all three: they are the public API. authenticated gets
-- nothing back — this app has no accounts, and a signed-in user is still a
-- stranger to every clip. If accounts are ever added, grant it deliberately.
-- ---------------------------------------------------------------------------

revoke execute on function public.create_clip(text, text, text, text, timestamptz, integer, text, text, text, uuid, jsonb, text, text) from public;
revoke execute on function public.read_clip(uuid) from public;
revoke execute on function public.redeem_pin(text) from public;

grant execute on function public.create_clip(text, text, text, text, timestamptz, integer, text, text, text, uuid, jsonb, text, text) to anon, service_role;
grant execute on function public.read_clip(uuid) to anon, service_role;
grant execute on function public.redeem_pin(text) to anon, service_role;

-- Make PostgREST pick up the new function signature without waiting for a restart.
notify pgrst, 'reload schema';
