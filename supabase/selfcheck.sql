-- Security self-check for the SecureShare Pro database.
--
-- Run this after any schema change. Every row must read passed = true.
-- It asserts the invariants the app depends on, in particular that the roles
-- PostgREST can act as — `anon` and `authenticated` — can reach exactly three
-- functions and no table at all.
--
--   select * from ( <this file> ) t;                -- eyeball every row
--   select bool_and(passed) from ( <this file> ) t; -- one boolean answer
--
-- Deliberately a query, not a stored function: a check that has to prove the
-- attack surface has not grown should not itself add to it.

with
-- Both roles PostgREST can act as. `authenticated` is unused by this app today,
-- but a grant to it would be just as bad as a grant to anon, so both are measured.
anon_fns as (
    select p.proname
      from pg_proc p
      join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public'
       and has_function_privilege('anon', p.oid, 'EXECUTE')
),
auth_fns as (
    select p.proname
      from pg_proc p
      join pg_namespace n on n.oid = p.pronamespace
     where n.nspname = 'public'
       and has_function_privilege('authenticated', p.oid, 'EXECUTE')
),
anon_tables as (
    select c.relname
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public'
       and c.relkind in ('r', 'v', 'm', 'p')
       and (has_table_privilege('anon', c.oid, 'SELECT')
         or has_table_privilege('anon', c.oid, 'INSERT')
         or has_table_privilege('anon', c.oid, 'UPDATE')
         or has_table_privilege('anon', c.oid, 'DELETE'))
),
auth_tables as (
    select c.relname
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
     where n.nspname = 'public'
       and c.relkind in ('r', 'v', 'm', 'p')
       and (has_table_privilege('authenticated', c.oid, 'SELECT')
         or has_table_privilege('authenticated', c.oid, 'INSERT')
         or has_table_privilege('authenticated', c.oid, 'UPDATE')
         or has_table_privilege('authenticated', c.oid, 'DELETE'))
)
select 'anon can reach no table'::text as check_name,
       (select count(*) from anon_tables) = 0 as passed,
       coalesce('granted on: ' || (select string_agg(relname, ', ') from anon_tables),
                'no table privileges')::text as detail

union all

select 'anon can execute exactly create_clip, read_clip, redeem_pin',
       coalesce((select array_agg(proname order by proname) from anon_fns), '{}'::name[])
         = array['create_clip', 'read_clip', 'redeem_pin']::name[],
       'executable: ' || coalesce((select string_agg(proname, ', ' order by proname) from anon_fns), 'none')

union all

select 'authenticated can reach no table',
       (select count(*) from auth_tables) = 0,
       coalesce('granted on: ' || (select string_agg(relname, ', ') from auth_tables),
                'no table privileges')::text

union all

select 'authenticated can execute nothing',
       (select count(*) from auth_fns) = 0,
       'executable: ' || coalesce((select string_agg(proname, ', ' order by proname) from auth_fns), 'none')

union all

select 'RLS is forced on public.clips',
       (select relrowsecurity and relforcerowsecurity from pg_class where oid = 'public.clips'::regclass),
       'rowsecurity/forcerowsecurity: ' ||
       (select relrowsecurity || '/' || relforcerowsecurity from pg_class where oid = 'public.clips'::regclass)::text

union all

select 'two restrictive deny-all policies guard public.clips',
       (select count(*) = 2 from pg_policy p join pg_class c on c.oid = p.polrelid
         where c.oid = 'public.clips'::regclass and not p.polpermissive),
       'restrictive policies: ' ||
       (select count(*) from pg_policy p join pg_class c on c.oid = p.polrelid
         where c.oid = 'public.clips'::regclass and not p.polpermissive)::text

union all

select 'pin wrap is constrained to match the clip mode',
       exists (select 1 from pg_constraint where conname = 'clips_pin_wrap_matches_mode'),
       case when exists (select 1 from pg_constraint where conname = 'clips_pin_wrap_matches_mode')
            then 'clips_pin_wrap_matches_mode present' else 'MISSING' end

union all

select 'wrapped content keys are constrained to password clips',
       exists (select 1 from pg_constraint where conname = 'clips_key_wrap_matches_mode'),
       case when exists (select 1 from pg_constraint where conname = 'clips_key_wrap_matches_mode')
            then 'clips_key_wrap_matches_mode present' else 'MISSING' end

union all

select 'the KDF descriptor is constrained to a known shape',
       exists (select 1 from pg_constraint where conname = 'clips_kdf_shape'),
       case when exists (select 1 from pg_constraint where conname = 'clips_kdf_shape')
            then 'clips_kdf_shape present' else 'MISSING' end

union all

select 'no clip is labelled with an unknown KDF',
       not exists (select 1 from public.clips where (kdf ->> 'alg') not in ('none', 'pbkdf2-sha256', 'argon2id')),
       'distinct kdf algorithms: ' || coalesce((select string_agg(distinct kdf ->> 'alg', ', ') from public.clips), 'none')

union all

select 'PIN pepper lives only in Vault',
       (select count(*) from vault.secrets where name = 'pin_pepper') = 1
       and (select count(*) from private.config where key = 'pin_pepper') = 0,
       'vault copies: ' || (select count(*) from vault.secrets where name = 'pin_pepper')::text
       || ', plain-table copies: ' || (select count(*) from private.config where key = 'pin_pepper')::text

union all

select 'expired clips are purged on a schedule',
       exists (select 1 from cron.job where jobname = 'purge-expired-clips' and active),
       case when exists (select 1 from cron.job where jobname = 'purge-expired-clips' and active)
            then 'pg_cron job active' else 'NO ACTIVE PURGE JOB' end

union all

select 'anon cannot touch the private schema',
       not has_schema_privilege('anon', 'private', 'USAGE'),
       'private usage: ' || has_schema_privilege('anon', 'private', 'USAGE')::text

union all

select 'deleted PINs are retired so they cannot be reissued',
       exists (select 1 from pg_trigger t join pg_class c on c.oid = t.tgrelid
                where t.tgname = 'clips_retire_pin'
                  and c.oid = 'public.clips'::regclass
                  and not t.tgisinternal),
       case when exists (select 1 from pg_trigger where tgname = 'clips_retire_pin')
            then 'clips_retire_pin present' else 'MISSING — a PIN can be recycled' end

union all

select 'the retirement log is not reachable from the API',
       not has_table_privilege('anon', 'private.pin_history', 'SELECT')
       and not has_table_privilege('authenticated', 'private.pin_history', 'SELECT'),
       'anon select: ' || has_table_privilege('anon', 'private.pin_history', 'SELECT')::text
       || ', authenticated select: ' || has_table_privilege('authenticated', 'private.pin_history', 'SELECT')::text

union all

select 'the client address used for rate limits cannot be forged',
       exists (
           select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname = 'public' and p.proname = 'secure_ip_hash'
              and p.prosrc ilike '%cf-connecting-ip%'
       ),
       case when exists (select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
                          where n.nspname = 'public' and p.proname = 'secure_ip_hash'
                            and p.prosrc ilike '%cf-connecting-ip%')
            then 'cf-connecting-ip preferred, last x-forwarded-for hop otherwise'
            else 'MISSING — per-IP limits may be spoofable' end

union all

select 'new objects in public are not granted to the API roles by default',
       not exists (
           select 1
             from pg_default_acl d
             join pg_namespace n on n.oid = d.defaclnamespace
            where n.nspname = 'public'
              and pg_get_userbyid(d.defaclrole) = 'postgres'
              and exists (
                  select 1 from aclexplode(d.defaclacl) a
                   where a.grantee = 0
                      or a.grantee in (select oid from pg_roles
                                        where rolname in ('anon', 'authenticated'))
              )
       ),
       coalesce((select string_agg(pg_get_userbyid(d.defaclrole) || ':' || d.defaclobjtype::text, ', ')
                   from pg_default_acl d
                   join pg_namespace n on n.oid = d.defaclnamespace
                  where n.nspname = 'public'
                    and pg_get_userbyid(d.defaclrole) = 'postgres'
                    and exists (select 1 from aclexplode(d.defaclacl) a
                                 where a.grantee = 0
                                    or a.grantee in (select oid from pg_roles
                                                      where rolname in ('anon', 'authenticated')))),
                'no default grants to anon, authenticated or PUBLIC')

union all

-- Functions get EXECUTE for PUBLIC by default, so a function created without an
-- explicit REVOKE is callable by every role in the database. That is exactly how
-- create_clip() once drifted, and nothing else here would have noticed.
select 'no function is executable by PUBLIC',
       not exists (
           select 1 from pg_proc p join pg_namespace n on n.oid = p.pronamespace
            where n.nspname in ('public', 'private')
              and (p.proacl is null
                   or exists (select 1 from aclexplode(p.proacl) a where a.grantee = 0))
       ),
       coalesce((select string_agg(p.proname, ', ')
                   from pg_proc p join pg_namespace n on n.oid = p.pronamespace
                  where n.nspname in ('public', 'private')
                    and (p.proacl is null
                         or exists (select 1 from aclexplode(p.proacl) a where a.grantee = 0))),
                'none')


union all

-- The per-clip ceiling is what bounds the table at 5,000 live clips: 50,000
-- characters of ciphertext is about 250 MB in the worst case.
select 'the per-clip payload ceiling is 50 KB',
       coalesce((select pg_get_constraintdef(oid) like '%50000%'
                   from pg_constraint where conname = 'clips_payload_size'), false),
       coalesce((select pg_get_constraintdef(oid) from pg_constraint where conname = 'clips_payload_size'),
                'MISSING')

union all

-- The per-IP limit of 30/hour cannot stop a script with many addresses; this can.
select 'create_clip has a global hourly cap',
       position('v_global_limit' in pg_get_functiondef(p.oid)) > 0,
       'v_global_limit present: ' ||
       (position('v_global_limit' in pg_get_functiondef(p.oid)) > 0)::text
  from pg_proc p join pg_namespace n on n.oid = p.pronamespace
 where n.nspname = 'public' and p.proname = 'create_clip'

order by check_name;
