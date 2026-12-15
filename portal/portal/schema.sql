create table if not exists users(
 id serial primary key, name text not null, email text unique not null, password_hash text not null,
 role text not null check(role in('admin','researcher','ops')), is_active boolean default true,
 failed int default 0, locked_until timestamptz, created_at timestamptz default now());
create table if not exists sessions(jti uuid primary key, user_id int references users(id), expires timestamptz not null);
create table if not exists clients(
 id serial primary key, company text not null, contact text, email text,
 status text default 'lead', notes text, created_by int references users(id),
 is_deleted boolean default false, updated_at timestamptz default now());
create table if not exists audit_logs(
 id serial primary key, user_id int, email text, role text, action text not null,
 status text default 'success', ip text, ua text, ts timestamptz default now());
create table if not exists contacts(id serial primary key,name text,email text,message text,created_at timestamptz default now());