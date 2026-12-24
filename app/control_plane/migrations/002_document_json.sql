-- Key order is content (typed edits re-render the document; exports emit the
-- fragments from it). jsonb sorts keys; json keeps them. A row converted here
-- keeps jsonb's order, which is safe: its `rendered` text is canonical (rollback copies it).
ALTER TABLE control_plane.config_versions ALTER COLUMN document TYPE json USING document::text::json;
