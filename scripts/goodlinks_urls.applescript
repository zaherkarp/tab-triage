-- Print the URL of every saved GoodLinks link, one comma-separated line.
-- Read-only: GoodLinks' scripting dictionary exposes no write commands.
-- GoodLinks stores the URL after redirects, so a saved link can differ from
-- the tab that was routed; the caller decides how to match.
tell application "GoodLinks" to get url of every link
