create schema if not exists board_private;
revoke all on schema board_private from public, anon, authenticated;
grant usage on schema board_private to authenticated;
create table board_private.bootstrap (id boolean primary key default true check(id));
create table public.profiles (
 id uuid primary key references auth.users(id) on delete cascade,
 display_name text not null check(char_length(display_name) between 1 and 50),
 handle text not null unique,
 role text not null default 'student' check(role in ('admin','student')),
 approved boolean not null default false,
 created_at timestamptz not null default now()
);
create function board_private.new_profile() returns trigger language plpgsql security definer set search_path='' as $$
declare first_user boolean; n text;
begin
 insert into board_private.bootstrap(id) values(true) on conflict do nothing;
 first_user := found;
 n := left(trim(coalesce(new.raw_user_meta_data->>'display_name','Classmate')),50);
 if n = '' then n := 'Classmate'; end if;
 insert into public.profiles(id,display_name,handle,role,approved)
 values(new.id,n,coalesce(nullif(left(regexp_replace(lower(n),'[^a-z0-9]','','g'),20),''),'student') || '_' || replace(new.id::text,'-',''),case when first_user then 'admin' else 'student' end,first_user);
 return new;
end $$;
revoke all on function board_private.new_profile() from public, anon, authenticated;
create trigger classroom_profile after insert on auth.users for each row execute function board_private.new_profile();
create function board_private.is_member() returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from public.profiles where id=(select auth.uid()) and approved) $$;
create function board_private.is_admin() returns boolean language sql stable security definer set search_path='' as $$ select exists(select 1 from public.profiles where id=(select auth.uid()) and approved and role='admin') $$;
revoke all on function board_private.is_member(), board_private.is_admin() from public, anon, authenticated;
grant execute on function board_private.is_member(), board_private.is_admin() to authenticated;
create table public.posts (
 id uuid primary key default gen_random_uuid(), author_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
 body text not null check(char_length(trim(body)) between 1 and 2000),
 category text not null default 'Thoughts' check(category in ('Thoughts','Shoutouts','Questions','Fun')),
 created_at timestamptz not null default now()
);
create table public.comments (
 id uuid primary key default gen_random_uuid(), post_id uuid not null references public.posts(id) on delete cascade,
 author_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
 body text not null check(char_length(trim(body)) between 1 and 1000), created_at timestamptz not null default now()
);
create table public.post_reactions (
 post_id uuid not null references public.posts(id) on delete cascade,
 user_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
 emoji text not null check(emoji in ('❤️','😂','🔥','👏','🎉','👍')), primary key(post_id,user_id,emoji)
);
create table public.comment_reactions (
 comment_id uuid not null references public.comments(id) on delete cascade,
 user_id uuid not null references public.profiles(id) on delete cascade default auth.uid(),
 emoji text not null check(emoji in ('❤️','😂','🔥','👏','🎉','👍')), primary key(comment_id,user_id,emoji)
);
create index posts_created_at_idx on public.posts(created_at desc);
create index posts_author_idx on public.posts(author_id);
create index comments_post_idx on public.comments(post_id,created_at);
create index comments_author_idx on public.comments(author_id);
create index post_reactions_user_idx on public.post_reactions(user_id);
create index comment_reactions_user_idx on public.comment_reactions(user_id);
alter table public.profiles enable row level security;
alter table public.posts enable row level security;
alter table public.comments enable row level security;
alter table public.post_reactions enable row level security;
alter table public.comment_reactions enable row level security;
revoke all on public.profiles,public.posts,public.comments,public.post_reactions,public.comment_reactions from anon,authenticated;
grant select on public.profiles to authenticated;
grant update(approved) on public.profiles to authenticated;
create policy profiles_read on public.profiles for select to authenticated using (id=(select auth.uid()) or (approved and (select board_private.is_member())) or (select board_private.is_admin()));
create policy profiles_approve on public.profiles for update to authenticated using ((select board_private.is_admin()) and role='student') with check ((select board_private.is_admin()) and role='student');
grant select,insert,delete on public.posts,public.comments,public.post_reactions,public.comment_reactions to authenticated;
create policy posts_read on public.posts for select to authenticated using ((select board_private.is_member()));
create policy posts_write on public.posts for insert to authenticated with check ((select board_private.is_member()) and author_id=(select auth.uid()));
create policy posts_delete on public.posts for delete to authenticated using ((select board_private.is_member()) and (author_id=(select auth.uid()) or (select board_private.is_admin())));
create policy comments_read on public.comments for select to authenticated using ((select board_private.is_member()));
create policy comments_write on public.comments for insert to authenticated with check ((select board_private.is_member()) and author_id=(select auth.uid()));
create policy comments_delete on public.comments for delete to authenticated using ((select board_private.is_member()) and (author_id=(select auth.uid()) or (select board_private.is_admin())));
create policy post_reactions_read on public.post_reactions for select to authenticated using ((select board_private.is_member()));
create policy post_reactions_write on public.post_reactions for insert to authenticated with check ((select board_private.is_member()) and user_id=(select auth.uid()));
create policy post_reactions_delete on public.post_reactions for delete to authenticated using ((select board_private.is_member()) and user_id=(select auth.uid()));
create policy comment_reactions_read on public.comment_reactions for select to authenticated using ((select board_private.is_member()));
create policy comment_reactions_write on public.comment_reactions for insert to authenticated with check ((select board_private.is_member()) and user_id=(select auth.uid()));
create policy comment_reactions_delete on public.comment_reactions for delete to authenticated using ((select board_private.is_member()) and user_id=(select auth.uid()));
