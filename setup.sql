begin;
create table public.roll_cards(uid text primary key check(uid ~ '^[A-F0-9]{14}$'), last_counter int not null default -1, enabled boolean not null default true);
create table public.roll_people(email text primary key check(email=lower(trim(email))), full_name text not null);
create table public.roll_classes(id bigint generated always as identity primary key, starts timestamptz not null, ends timestamptz not null, check(ends>starts and ends-starts<=interval '2 hours'), exclude using gist(tstzrange(starts,ends,'[)') with &&));
create table public.roll_tickets(ticket text primary key, lesson bigint references public.roll_classes, expires timestamptz not null);
create table public.roll_log(lesson bigint references public.roll_classes, email text references public.roll_people, full_name text not null, checked_in timestamptz not null default now(), primary key(lesson,email));
alter table public.roll_cards enable row level security;
alter table public.roll_people enable row level security;
alter table public.roll_classes enable row level security;
alter table public.roll_tickets enable row level security;
alter table public.roll_log enable row level security;
revoke all on public.roll_cards,public.roll_people,public.roll_classes,public.roll_tickets,public.roll_log from public,anon,authenticated;
create function public.roll_start(card text,reading int,claim text) returns text language plpgsql security definer set search_path='' as $$
declare session_id bigint;
begin
 update public.roll_cards set last_counter=reading where uid=card and enabled and last_counter<reading;
 if not found then return 'invalid'; end if;
 select id into session_id from public.roll_classes where now()>=starts and now()<ends;
 if not found then return 'closed'; end if;
 delete from public.roll_tickets where expires<=now();
 insert into public.roll_tickets values(claim,session_id,now()+interval '90 seconds');
 return 'ready';
end $$;
create function public.roll_finish(claim text,student text) returns text language plpgsql security definer set search_path='' as $$
declare session_id bigint; person text;
begin
 delete from public.roll_tickets where ticket=claim and expires>now() returning lesson into session_id;
 if not exists(select from public.roll_classes where id=session_id and now()>=starts and now()<ends) then return 'expired'; end if;
 select full_name into person from public.roll_people where email=student;
 if not found then return 'denied'; end if;
 insert into public.roll_log(lesson,email,full_name) values(session_id,student,person) on conflict do nothing;
 if not found then return 'already'; end if;
 return 'saved';
end $$;
revoke all on function public.roll_start(text,int,text),public.roll_finish(text,text) from public,anon,authenticated;
grant execute on function public.roll_start(text,int,text),public.roll_finish(text,text) to service_role;
commit;
