-- A platform admin operates Humi Cloud itself: they can list and delete any
-- user, and (through appliance-registry, which asks this service) any
-- appliance. This is unrelated to groupUsers.admin, which only grants
-- powers within one Group. Nothing in the API grants it; it is set by hand
-- in the database - see the README's "Platform admins".
ALTER TABLE users ADD COLUMN platformAdmin BOOLEAN NOT NULL DEFAULT FALSE;
