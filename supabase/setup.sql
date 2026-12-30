-- MORAKEM V4. Run in the Supabase SQL editor. Additive objects only.
-- No changes to Auth settings, existing app tables, grants or triggers.
begin;
create schema if not exists morakem;
revoke all on schema morakem from public, anon;
grant usage on schema morakem to authenticated,service_role;

create table if not exists morakem.profiles (
  owner uuid primary key references auth.users(id) on delete cascade,
  handle text not null unique check (length(handle) between 3 and 20),
  created timestamptz not null default now()
);
create table if not exists morakem.rooms (
  id uuid primary key default gen_random_uuid(),
  host uuid not null references morakem.profiles(owner) on delete cascade,
  code text not null unique default upper(left(replace(gen_random_uuid()::text,'-',''),12)||left(gen_random_uuid()::text,4)),
  challenge text not null default '' check (length(challenge)<=80),
  scene text not null default '' check (length(scene)<=24),
  seconds numeric not null check(seconds>=0 and seconds<=43200),
  duration integer not null check(duration between 60 and 43200),
  focus_seconds integer not null check(focus_seconds between 60 and 43200),
  phase text not null default 'focus' check(phase in ('focus','short','long')),
  revision integer not null default 1,
  round_id uuid not null default gen_random_uuid(),
  started timestamptz,
  expires timestamptz not null default now()+interval '24 hours'
);
create index if not exists morakem_rooms_host on morakem.rooms(host);
create index if not exists morakem_rooms_expiry on morakem.rooms(expires);
create table if not exists morakem.members (
  room_id uuid not null references morakem.rooms(id) on delete cascade,
  student uuid not null references morakem.profiles(owner) on delete cascade,
  icon smallint not null default 0 check(icon between 0 and 7),
  task text not null default '' check(length(task)<=120),
  status text not null default 'idle' check(status in ('idle','prayer','pause','study','rest','away')),
  seen timestamptz not null default now(),
  primary key(room_id,student)
);
create index if not exists morakem_members_student on morakem.members(student);
create table if not exists morakem.backups (
  student uuid primary key references morakem.profiles(owner) on delete cascade,
  payload jsonb not null,
  modified timestamptz not null default now()
);
create table if not exists morakem.signup_windows (
  bucket text primary key, since timestamptz not null, attempts int not null
);
alter table morakem.profiles enable row level security;
alter table morakem.rooms enable row level security;
alter table morakem.members enable row level security;
alter table morakem.backups enable row level security;
alter table morakem.signup_windows enable row level security;
revoke all on all tables in schema morakem from public,anon,authenticated;
-- No direct room writes or user enumeration. Only guarded routines below operate on these tables.
create or replace function morakem.actor() returns uuid
language plpgsql security definer set search_path='' as $$
declare
  who uuid:=auth.uid();
  handle4 text;
begin
  if who is null then raise exception 'account_required' using errcode='42501';end if;
  select raw_app_meta_data->>'morakem_name' into handle4 from auth.users
   where id=who and not coalesce(is_anonymous,false) and deleted_at is null
   and email_confirmed_at is not null and (banned_until is null or banned_until < now())
   and raw_app_meta_data->>'morakem'='v4';
  if handle4 is null or length(handle4) not between 3 and 20 then
    raise exception 'account_required' using errcode='42501';
  end if;
  if not exists (select 1 from morakem.profiles where owner=who and handle=handle4) then
    insert into morakem.profiles(owner,handle) values(who,handle4) on conflict(owner) do nothing;
    if not exists (select 1 from morakem.profiles where owner=who and handle=handle4)
      then raise exception 'invalid_profile' using errcode='42501';end if;
  end if;
  return who;
end $$;
create or replace function morakem.is_member(room uuid) returns boolean
language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and exists (
  select 1 from morakem.members m join morakem.rooms r on r.id=m.room_id
  where m.room_id=room and m.student=auth.uid() and r.expires>now()
 )
$$;
create or replace function morakem.can_listen(chan text) returns boolean
language sql stable security definer set search_path='' as $$
 select auth.uid() is not null and exists (
  select 1 from morakem.members m join morakem.rooms r on r.id=m.room_id
  where m.student=auth.uid() and r.expires>now() and chan='morakem:'||r.id::text
 )
$$;
-- Fail closed by default. Grant the authenticated user access to their own backup via RLS.
drop policy if exists own_profile on morakem.profiles;
create policy own_profile on morakem.profiles for select to authenticated using(owner=(select auth.uid()));
drop policy if exists member_view on morakem.rooms;
create policy member_view on morakem.rooms for select to authenticated using(morakem.is_member(id));
drop policy if exists peer_view on morakem.members;
create policy peer_view on morakem.members for select to authenticated using(morakem.is_member(room_id));
drop policy if exists own_backup on morakem.backups;
create policy own_backup on morakem.backups for all to authenticated using(student=(select auth.uid())) with check(student=(select auth.uid()));
drop policy if exists only_server on morakem.signup_windows;
create policy only_server on morakem.signup_windows for all to service_role using(true) with check(true);
grant select,insert,update on morakem.backups to authenticated;

create or replace function public.morakem_backup(snapshot jsonb default null) returns jsonb
language plpgsql security invoker set search_path='' as $$
declare who uuid:=morakem.actor(); res jsonb;
begin
 if snapshot is not null then
  if jsonb_typeof(snapshot)<>'object' or octet_length(snapshot::text)>8388608 then raise exception 'invalid_backup';end if;
  insert into morakem.backups(student,payload) values(who,snapshot)
   on conflict(student) do update set payload=excluded.payload,modified=now();
  return jsonb_build_object('ok',true);
 end if;
 select jsonb_build_object('payload',payload,'modified',modified) into res from morakem.backups where student=who;
 return res;
end $$;

-- This RPC is callable only by the signup Edge Function using server credentials.
create or replace function public.morakem_signup_gate(bucket_id text) returns boolean
language plpgsql security invoker set search_path='' as $$
declare tries int;
begin
 if bucket_id is null or bucket_id !~ '^[a-f0-9]{64}$' then return false;end if;
 delete from morakem.signup_windows where since < now()-interval '1 day';
 insert into morakem.signup_windows as w(bucket,since,attempts) values(bucket_id,now(),1)
 on conflict(bucket) do update set
   since=case when w.since<now()-interval '15 minutes' then now() else w.since end,
   attempts=case when w.since<now()-interval '15 minutes' then 1 else w.attempts+1 end
 returning attempts into tries;
 return tries<=8;
end $$;
grant select,insert,update,delete on morakem.signup_windows to service_role;

create or replace function morakem.room_command(op text,rid uuid,args jsonb) returns jsonb
language plpgsql security definer set search_path='' as $$
declare
 who uuid:=morakem.actor();
 room morakem.rooms%rowtype;
 now4 timestamptz:=clock_timestamp();
 dur int; ico int; people jsonb; remaining numeric;
begin
 if op='account' then return jsonb_build_object('ok',true);end if;
 if op is null or op not in ('create','join','read','state','run','stop','reset','break','focus','leave') then raise exception 'invalid_operation';end if;
 if args is null or jsonb_typeof(args)<>'object' or octet_length(args::text)>4096 then raise exception 'invalid_request';end if;
 if op in ('create','join') then
  ico:=coalesce((args->>'icon')::int,0);
  if ico not between 0 and 7 then raise exception 'invalid_avatar';end if;
 end if;
 if op='create' then
  delete from morakem.rooms where expires<=now4;
  if (select count(*) from morakem.rooms where host=who)>=10 then raise exception 'room_limit';end if;
  dur:=(args->>'seconds')::int;
  if dur is null or dur not between 60 and 43200 then raise exception 'invalid_duration';end if;
  insert into morakem.rooms(host,challenge,scene,seconds,duration,focus_seconds)
   values(who,left(coalesce(args->>'challenge',''),80),left(coalesce(args->>'scene',''),24),dur,dur,dur) returning * into room;
 elsif op='join' then
  select * into room from morakem.rooms where code=upper(trim(args->>'code')) and expires>now4 for update;
  if room.id is null then raise exception 'room_unavailable' using errcode='P0002';end if;
  if (select count(*) from morakem.members where room_id=room.id)>=40
   and not exists(select 1 from morakem.members where room_id=room.id and student=who) then raise exception 'room_full';end if;
 else
  select r.* into room from morakem.rooms r join morakem.members m on m.room_id=r.id
   where r.id=rid and m.student=who and r.expires>now4 for update of r;
  if room.id is null then raise exception 'room_unavailable' using errcode='P0002';end if;
 end if;
 now4:=clock_timestamp();
 if op in ('create','join') then
  insert into morakem.members(room_id,student,icon,seen) values(room.id,who,ico,now4)
   on conflict(room_id,student) do update set icon=excluded.icon,seen=now4,task='',status='idle';
 elsif op='leave' then
  if who=room.host then delete from morakem.rooms where id=room.id;
  else delete from morakem.members where room_id=room.id and student=who;end if;
  return jsonb_build_object('left',true);
 elsif op='state' then
  update morakem.members set task=left(coalesce(args->>'task',''),120),seen=now4,status=coalesce(args->>'status','idle')
   where room_id=room.id and student=who;
 end if;
 if op in ('run','stop','reset','break','focus') then
  if who<>room.host then raise exception 'host_only' using errcode='42501';end if;
  if (args->>'revision')::int is distinct from room.revision then raise exception 'stale_revision';end if;
 end if;
 remaining:=greatest(0,room.seconds-coalesce(extract(epoch from now4-room.started),0));
 if room.started is not null and remaining<=0 then
  room.started:=null;room.seconds:=0;room.revision:=room.revision+1;
 end if;
 if op='run' and room.started is null then
  if room.seconds<=0 then room.seconds:=room.duration;room.round_id:=gen_random_uuid();end if;
  room.started:=now4;room.revision:=room.revision+1;
 elsif op='stop' and room.started is not null then
  room.seconds:=remaining;room.started:=null;room.revision:=room.revision+1;
 elsif op in ('reset','break','focus') then
  dur:=case when op='focus' then room.focus_seconds else (args->>'seconds')::int end;
  if dur is null or dur not between 60 and 43200 then raise exception 'invalid_duration';end if;
  room.phase:=case when op='break' then (case when dur>=900 then 'long' else 'short' end) else 'focus' end;
  if room.phase='focus' then room.focus_seconds:=dur;end if;
  room.seconds:=dur;room.duration:=dur;room.round_id:=gen_random_uuid();
  room.started:=case when op='reset' then null else now4 end;
  room.revision:=room.revision+1;
 end if;
 update morakem.rooms set duration=room.duration,seconds=room.seconds,focus_seconds=room.focus_seconds,
  phase=room.phase,started=room.started,revision=room.revision,round_id=room.round_id
  where id=room.id and revision<>room.revision;
 select coalesce(jsonb_agg(jsonb_build_object('nickname',p.handle,'icon',m.icon,'task',m.task,
  'status',m.status,'seen',m.seen,'self',m.student=who,'host',m.student=room.host)
  order by (m.student=room.host) desc,p.handle),'[]'::jsonb)
 into people from morakem.members m join morakem.profiles p on p.owner=m.student where m.room_id=room.id;
 return jsonb_build_object('room',to_jsonb(room)-'code'-'host','host',who=room.host,
  'members',people,'server',now4,'code',case when room.host=who then room.code end);
end $$;
create or replace function public.madar_room(op text, rid uuid default null, args jsonb default '{}'::jsonb)
returns jsonb language sql security invoker set search_path='' as $$
 select morakem.room_command(op,rid,args)
$$;
revoke all on all functions in schema morakem from public,anon,authenticated,service_role;
grant execute on function morakem.actor(),morakem.room_command(text,uuid,jsonb),morakem.is_member(uuid),morakem.can_listen(text) to authenticated;
revoke all on function public.madar_room(text,uuid,jsonb),public.morakem_backup(jsonb),public.morakem_signup_gate(text) from public,anon,authenticated,service_role;
grant execute on function public.madar_room(text,uuid,jsonb),public.morakem_backup(jsonb) to authenticated;
grant execute on function public.morakem_signup_gate(text) to service_role;
-- Private, namespaced membership checks. No change to public Realtime settings.
drop policy if exists morakem_receive_v4 on realtime.messages;
create policy morakem_receive_v4 on realtime.messages for select to authenticated
 using (extension in ('presence','broadcast') and (select morakem.can_listen((select realtime.topic()))));
drop policy if exists morakem_send_v4 on realtime.messages;
create policy morakem_send_v4 on realtime.messages for insert to authenticated
 with check (extension in ('presence','broadcast') and (select morakem.can_listen((select realtime.topic()))));
notify pgrst,'reload schema';
commit;
