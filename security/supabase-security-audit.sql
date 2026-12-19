-- Islam Phone / Supabase security audit (READ ONLY)
-- Run this in Supabase Dashboard > SQL Editor.
-- This script only inspects configuration; it does not change data or policies.

-- 1) Confirm RLS is enabled on application tables.
select
  n.nspname as schema_name,
  c.relname as table_name,
  c.relrowsecurity as rls_enabled,
  c.relforcerowsecurity as rls_forced
from pg_class c
join pg_namespace n on n.oid = c.relnamespace
where n.nspname = 'public'
  and c.relkind in ('r','p')
  and c.relname in (
    'brands','models','covers','banners',
    'site_settings','orders','site_analytics'
  )
order by c.relname;

-- 2) List every policy on those tables. Multiple permissive policies can
-- combine with OR, so review ALL rows, not just the newest policy.
select
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual as using_expression,
  with_check
from pg_policies
where schemaname = 'public'
  and tablename in (
    'brands','models','covers','banners',
    'site_settings','orders','site_analytics'
  )
order by tablename, policyname;

-- 3) Inspect grants to anon/authenticated on the application tables.
select
  table_schema,
  table_name,
  grantee,
  privilege_type
from information_schema.role_table_grants
where table_schema = 'public'
  and grantee in ('anon','authenticated')
  and table_name in (
    'brands','models','covers','banners',
    'site_settings','orders','site_analytics'
  )
order by table_name, grantee, privilege_type;

-- 4) Inspect Storage bucket visibility and object policies.
select id, name, public, file_size_limit, allowed_mime_types
from storage.buckets
where id in ('covers','banners')
order by id;

select
  schemaname,
  tablename,
  policyname,
  permissive,
  roles,
  cmd,
  qual as using_expression,
  with_check
from pg_policies
where schemaname = 'storage'
  and tablename = 'objects'
order by policyname;

-- 5) List public-schema SECURITY DEFINER functions for manual review.
select
  n.nspname as schema_name,
  p.proname as function_name,
  pg_get_function_identity_arguments(p.oid) as arguments,
  p.prosecdef as security_definer,
  p.proconfig as function_settings
from pg_proc p
join pg_namespace n on n.oid = p.pronamespace
where n.nspname = 'public'
  and p.prosecdef = true
order by p.proname;

-- IMPORTANT:
-- Do not share service_role keys, database passwords, access tokens,
-- authenticator QR codes, or one-time MFA codes.
