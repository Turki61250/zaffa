-- update-5: short invite codes (tashreefinvites.com/d/XXXXX)
alter table public.guests add column if not exists short text;
create unique index if not exists guests_short_uidx on public.guests(short);

create or replace function public._gen_short()
returns text language plpgsql volatile set search_path = public, extensions as $$
declare a text := 'ABCDEFGHJKMNPQRSTUVWXYZ23456789'; c text; i int;
begin
  loop
    c := '';
    for i in 1..5 loop c := c || substr(a, 1 + floor(random()*length(a))::int, 1); end loop;
    exit when not exists (select 1 from guests where short = c);
  end loop;
  return c;
end $$;

update public.guests set short = public._gen_short() where short is null;

create or replace function public._guests_set_short()
returns trigger language plpgsql set search_path = public, extensions as $$
begin if new.short is null then new.short := public._gen_short(); end if; return new; end $$;
drop trigger if exists guests_set_short on public.guests;
create trigger guests_set_short before insert on public.guests for each row execute function public._guests_set_short();

create or replace function public._guest_json(g public.guests)
returns jsonb language sql stable as $$
  select jsonb_build_object(
    'id', g.id, 'name', g.name, 'phone', g.phone, 'max', g.max_companions,
    'token', g.token, 'short', g.short, 'status', g.status, 'companions', g.companions,
    'responded_at', g.responded_at, 'sent_at', g.sent_at, 'checked_in_at', g.checked_in_at,
    'locked', g.device_id is not null, 'side', g.side)
$$;
revoke all on function public._guest_json(public.guests) from public, anon, authenticated;

create or replace function public.resolve_short(p_code text)
returns text language sql stable security definer set search_path = public as $$
  select token from guests where short = upper(trim(p_code)) limit 1
$$;
grant execute on function public.resolve_short(text) to anon;

select count(*) filter (where short is not null) as with_short, count(*) as total from public.guests;
