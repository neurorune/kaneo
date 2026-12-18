-- Mirror upstream 0054_backfill_instance_admin for existing data: if no
-- non-anonymous user currently has an admin global role, promote the earliest
-- non-anonymous user and default NULL roles to "user". Safe to run once.
UPDATE "user"
SET "role" = 'admin'
WHERE "id" = (
  SELECT "id" FROM "user"
  WHERE coalesce("is_anonymous", 0) = 0
  ORDER BY "created_at", "id"
  LIMIT 1
)
AND NOT EXISTS (
  SELECT 1 FROM "user"
  WHERE coalesce("is_anonymous", 0) = 0
    AND (',' || coalesce("role", '') || ',') LIKE '%,admin,%'
);
--> statement-breakpoint
UPDATE "user" SET "role" = 'user' WHERE "role" IS NULL;
