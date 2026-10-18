# OWASP: Path Traversal (A01:2021 Broken Access Control)
Source: https://owasp.org/www-community/attacks/Path_Traversal

## Description
Path traversal (directory traversal) manipulates file path parameters with ../ sequences so
the application reads files outside the intended directory. Targets include /etc/passwd,
application config files containing secrets, and on Windows, win.ini or web.config.

## Indicators in web logs
- ../ or ..\ sequences in a path or parameter.
- URL-encoded forms such as %2e%2e%2f, ..%2F or double encoding (%252e).
- Parameters named file, path, download, template or page that point at system files.

## Assessment
High severity if any traversal request returns 200 with a non-trivial body, because that
suggests the file was read. 400/403 usually means the attempt was blocked.

## Prevention
- Never build file paths from user input. Map user-facing ids to server-side paths.
- Canonicalise the path and verify it stays inside the allowed base directory.
- Run the application with minimal file system permissions.
