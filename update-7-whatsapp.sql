-- update-7: WhatsApp Cloud API message log (sent + received)
create table if not exists public.wa_messages (
  id          bigserial primary key,
  event_id    uuid references public.events(id) on delete cascade,
  guest_id    uuid references public.guests(id) on delete set null,
  wa_id       text not null,              -- phone in international form, e.g. 9665xxxxxxxx
  contact     text,                       -- WhatsApp profile name (incoming)
  direction   text not null check (direction in ('in','out')),
  kind        text not null default 'text',
  body        text,
  msg_id      text unique,
  status      text,                       -- sent / delivered / read / failed / received
  error       text,
  read_by_admin boolean not null default false,
  created_at  timestamptz not null default now()
);
create index if not exists wa_messages_wa_id_idx on public.wa_messages(wa_id, created_at);
alter table public.wa_messages enable row level security;  -- only service role (edge function) touches it
