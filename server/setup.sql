-- One aggregate row. No identifiers, searches or reports.
create schema if not exists classroom;
create table if not exists classroom.usage (
    id smallint primary key check (id=1),
    date_utc date not null,
    calls integer not null default 0,
    last_call timestamptz not null default '-infinity'
);
insert into classroom.usage(id,date_utc) values (1,(now() at time zone 'UTC')::date)
on conflict do nothing;
revoke all on classroom.usage from public;
