-- ACMV shared workspace. Run once in a dedicated Supabase project SQL Editor.
-- No operational data, passwords or user identities are seeded.
begin;
create table if not exists public.acmv_members (
  user_id uuid primary key references auth.users(id) on delete cascade,
  added_at timestamptz not null default now()
);
create sequence if not exists public.acmv_revision_seq;
create table if not exists public.acmv_records (
  kind text not null check (kind in ('temperature','ventilation','observation','settings')),
  key text not null check (length(key) between 1 and 250),
  payload jsonb not null check (jsonb_typeof(payload) = 'object'),
  revision bigint not null default nextval('public.acmv_revision_seq'),
  updated_at timestamptz not null default now(),
  updated_by uuid references auth.users(id) on delete set null,
  primary key (kind,key)
);
alter table public.acmv_members enable row level security;
alter table public.acmv_records enable row level security;
revoke all on public.acmv_members, public.acmv_records from public, anon, authenticated;
revoke all on sequence public.acmv_revision_seq from public, anon, authenticated;
grant select on public.acmv_members, public.acmv_records to authenticated;
drop policy if exists acmv_own_membership on public.acmv_members;
create policy acmv_own_membership on public.acmv_members for select to authenticated using (user_id = (select auth.uid()));
drop policy if exists acmv_team_read on public.acmv_records;
create policy acmv_team_read on public.acmv_records for select to authenticated using (
  exists (select 1 from public.acmv_members where user_id = (select auth.uid()))
);
-- Transactional record-level compare-and-swap. A stale edit fails instead of overwriting newer data.
-- Membership is independently verified because this function runs with owner privileges.
create or replace function public.acmv_apply_changes(changes jsonb)
returns jsonb language plpgsql security definer set search_path = '' as $$
declare
  item jsonb; k text; id text; expected bigint; rev bigint; removing boolean;
  result jsonb := '[]'::jsonb;
begin
  if auth.uid() is null or not exists (select 1 from public.acmv_members m where m.user_id = auth.uid()) then
    raise exception 'Not authorised for ACMV workspace' using errcode = '42501';
  end if;
  if jsonb_typeof(changes) is distinct from 'array' or jsonb_array_length(changes) > 10000 then
    raise exception 'Invalid batch or more than 10,000 changes';
  end if;
  -- Deterministic lock order reduces deadlocks when team members submit overlapping batches.
  for item in select value from jsonb_array_elements(changes) order by value->>'kind',value->>'key' loop
    k := item->>'kind'; id := item->>'key'; expected := (item->>'expected')::bigint;
    removing := coalesce((item->>'remove')::boolean,false); rev := null;
    if k is null or k not in ('temperature','ventilation','observation','settings') or id is null or length(id) not between 1 and 250 or expected is null or expected < 0 then
      raise exception 'Invalid record key or revision';
    end if;
    if removing then
      if expected = 0 then raise exception 'Invalid delete revision'; end if;
      delete from public.acmv_records r where r.kind=k and r.key=id and r.revision=expected returning r.revision into rev;
    elsif expected=0 then
      insert into public.acmv_records(kind,key,payload,updated_by) values(k,id,item->'payload',auth.uid())
        on conflict(kind,key) do nothing returning revision into rev;
    else
      update public.acmv_records r set payload=item->'payload', revision=nextval('public.acmv_revision_seq'), updated_at=now(), updated_by=auth.uid()
      where r.kind=k and r.key=id and r.revision=expected returning r.revision into rev;
    end if;
    if rev is null then raise exception 'Record changed by another member: % / %. Refresh and retry.',k,id using errcode='40001'; end if;
    result := result || jsonb_build_array(jsonb_build_object('kind',k,'key',id,'revision',rev,'removed',removing));
  end loop;
  return result;
end;
$$;
revoke all on function public.acmv_apply_changes(jsonb) from public, anon, authenticated;
grant execute on function public.acmv_apply_changes(jsonb) to authenticated;
commit;

-- AFTER creating a user in Authentication > Users, run separately in SQL Editor:
-- insert into public.acmv_members(user_id)
-- select id from auth.users where email = 'approved-member@example.com'
-- on conflict do nothing;
-- To revoke their workspace access, remove their acmv_members row.
