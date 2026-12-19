-- Least-privilege PostgreSQL role for bridgerr's Invidious adapter.
--
-- Run as a superuser or as the role that owns Invidious's tables (usually
-- "kemal"), connected to Invidious's database:
--   psql -d invidious -v pw="'a long random password'" -f grants.sql
-- Drop the PASSWORD clause when bridgerr connects over the Unix socket with
-- peer authentication (role name = system user, see pg_hba.conf).
--
-- Every privilege below is used by invidious.js; nothing else is granted.
-- In particular the role cannot read users.token (private RSS feed secret)
-- or users.preferences/notifications, cannot touch the shared caches
-- (videos, channels, channel_videos, annotations, nonces), cannot create
-- objects and cannot refresh or drop the per-user feed views.

CREATE ROLE bridgerr_invidious LOGIN PASSWORD :pw;

GRANT CONNECT ON DATABASE invidious TO bridgerr_invidious;
GRANT USAGE ON SCHEMA public TO bridgerr_invidious;

-- users: register (INSERT), rename/suspend/resume/password (UPDATE), delete.
-- SELECT on password is needed only to tell suspended accounts apart (status).
GRANT SELECT (email, password, subscriptions, watched) ON public.users TO bridgerr_invidious;
GRANT INSERT ON public.users TO bridgerr_invidious;
GRANT UPDATE (email, password, token, feed_needs_update) ON public.users TO bridgerr_invidious;
GRANT DELETE ON public.users TO bridgerr_invidious;

-- session_ids: API session/token issue and revoke, sign-out, rename.
GRANT SELECT (id, email) ON public.session_ids TO bridgerr_invidious;
GRANT INSERT (id, email, issued) ON public.session_ids TO bridgerr_invidious;
GRANT UPDATE (email) ON public.session_ids TO bridgerr_invidious;
GRANT DELETE ON public.session_ids TO bridgerr_invidious;

-- playlists / playlist_videos: rename (author) and account deletion.
GRANT SELECT (id, author) ON public.playlists TO bridgerr_invidious;
GRANT UPDATE (author) ON public.playlists TO bridgerr_invidious;
GRANT DELETE ON public.playlists TO bridgerr_invidious;
GRANT SELECT (plid) ON public.playlist_videos TO bridgerr_invidious;
GRANT DELETE ON public.playlist_videos TO bridgerr_invidious;
