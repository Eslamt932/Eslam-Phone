-- Islam Phone: comprehensive Supabase security audit (READ ONLY)
-- Run the whole script in Supabase Dashboard > SQL Editor.
-- No policies, data, grants, or settings are changed by this script.
-- Review every result set before writing any hardening migration.

-- A. RLS status for every application table.
select n.nspname as schema_name, c.relname as table_name,
       c.relrowsecurity as rls_enabled, c.relforcerowsecurity as rls_forced
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public' and c.relkind in ('r','p')
order by c.relname;

-- B. Every policy on application tables (permissive policies OR together).
select schemaname, tablename, policyname, permissive, roles, cmd,
       qual as using_expression, with_check
from pg_policies
where schemaname in ('public','storage')
order by schemaname, tablename, policyname;

-- C. Effective table/sequence ACL entries, including PUBLIC and inherited defaults.
-- grantee_name = PUBLIC means every database role receives that grant.
select n.nspname as schema_name, c.relname as object_name,
       case when a.grantee = 0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end as grantee_name,
       a.privilege_type, a.is_grantable, c.relkind as object_kind
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
cross join lateral aclexplode(coalesce(
  c.relacl,
  case when c.relkind in ('S') then acldefault('S', c.relowner)
       else acldefault('r', c.relowner) end
)) a
where n.nspname in ('public','storage')
  and c.relkind in ('r','p','S','v','m','f')
order by schema_name, object_name, grantee_name, a.privilege_type;

-- D. Schema-level privileges (USAGE/CREATE).
select n.nspname as schema_name,
       case when a.grantee = 0 then 'PUBLIC' else pg_get_userbyid(a.grantee) end as grantee_name,
       a.privilege_type, a.is_grantable
from pg_namespace n
cross join lateral aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a
where n.nspname in ('public','storage')
order by schema_name, grantee_name, a.privilege_type;

-- E. Storage buckets: public/private status, limits and accepted MIME types.
select id, name, public, file_size_limit, allowed_mime_types
from storage.buckets
order by id;

-- F. SECURITY DEFINER functions in public/storage. Inspect function body,
-- fixed search_path, EXECUTE grants and whether untrusted roles can invoke them.
select n.nspname as schema_name, p.proname as function_name,
       pg_get_function_identity_arguments(p.oid) as arguments,
       p.prosecdef as security_definer,
       p.proconfig as function_settings,
       pg_get_userbyid(p.proowner) as function_owner,
       has_function_privilege('anon', p.oid, 'EXECUTE') as anon_can_execute,
       has_function_privilege('authenticated', p.oid, 'EXECUTE') as authenticated_can_execute,
       pg_get_functiondef(p.oid) as function_definition
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname in ('public','storage') and p.prosecdef
order by n.nspname, p.proname;

-- G. Views and whether they are security invoker (where supported).
select schemaname, viewname, viewowner, definition
from pg_views
where schemaname in ('public','storage')
order by schemaname, viewname;

-- H. Trigger/event-trigger inventory in public (useful for reviewing hidden write paths).
select n.nspname as schema_name, c.relname as table_name,
       t.tgname as trigger_name, pg_get_triggerdef(t.oid, true) as trigger_definition
from pg_trigger t
join pg_class c on c.oid = t.tgrelid
join pg_namespace n on n.oid = c.relnamespace
where not t.tgisinternal and n.nspname = 'public'
order by c.relname, t.tgname;

-- I. Authenticated user metadata is intentionally NOT queried here.
-- Verify in Supabase Auth dashboard that only the intended admin account exists,
-- MFA TOTP is enrolled/verified, and recovery options are controlled.
-- Never paste passwords, service_role keys, database credentials, QR codes or OTPs.
