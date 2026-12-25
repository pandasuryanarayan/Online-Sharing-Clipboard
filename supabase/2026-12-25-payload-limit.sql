-- SecureShare Pro — 50 KB payload ceiling and a global hourly cap.
--
-- 1. The per-clip ceiling drops from 200 KB to 50 KB of ciphertext. Base64 adds
--    about a third, so 50,000 characters is roughly 37,000 characters of text —
--    about ten pages. With the 5,000 live-clip ceiling that bounds the table at
--    ~250 MB instead of ~954 MB.
-- 2. create_clip gains a global hourly cap of 300 clips across all IPs, the same
--    pattern redeem_pin already uses (10 per IP, 300 globally). The per-IP limit
--    of 30/hour cannot stop a script with many addresses; this can.
-- 3. An over-long payload now raises 'payload_too_large' rather than the generic
--    'invalid_payload', so the page can say what happened.

alter table public.clips drop constraint if exists clips_payload_size;
alter table public.clips add constraint clips_payload_size
    check (length(ciphertext) >= 1 and length(ciphertext) <= 50000);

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
    v_recent_all integer;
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
    v_global_limit constant integer := 300;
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
    if length(p_ciphertext) > 50000 then
        raise exception 'payload_too_large';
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

    -- A global hourly ceiling, across every IP, so a script with many addresses
    -- cannot fill the 5,000 live slots in one hour.
    select count(*) into v_recent_all
      from public.clips
     where created_at > now() - interval '1 hour';

    if v_recent_all >= v_global_limit then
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

notify pgrst, 'reload schema';
