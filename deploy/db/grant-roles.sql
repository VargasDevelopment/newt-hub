-- Run as hub_owner after each migration. Default privileges would add
-- catalog objects that the Hub's schema verifier rejects.
REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, hub_app, hub_backup;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO hub_app;
GRANT SELECT ON ALL TABLES IN SCHEMA public TO hub_backup;
