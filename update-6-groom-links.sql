-- update-6: groom-side invites become links; guest types their own name on first open
alter table public.guests add column if not exists needs_name boolean not null default false;

update public.guests
   set static = false, status = 'pending', responded_at = null, sent_at = null,
       checked_in_at = null, companions = 0, needs_name = true
 where static;

create or replace function public.invite_set_name(p_token text, p_name text)
returns jsonb language plpgsql security definer set search_path = public as $$
declare n text := trim(coalesce(p_name,'')); c int;
begin
  if length(n) < 2 or length(n) > 60 then return jsonb_build_object('ok', false); end if;
  update guests set name = n, needs_name = false where token = p_token and needs_name;
  get diagnostics c = row_count;
  return jsonb_build_object('ok', c > 0, 'name', n);
end $$;
grant execute on function public.invite_set_name(text, text) to anon;

select short, name from public.guests where needs_name order by name;
