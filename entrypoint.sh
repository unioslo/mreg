#!/bin/sh
set -e
cd /app
uv run ./manage.py create_citext_extension
uv run ./manage.py migrate
uv run ./manage.py check_policy_server --if-enforcing

# The Prometheus registry is process-local. Scale by adding scrape targets.
exec uv run gunicorn --workers=1 --threads=3 --bind=0.0.0.0 mregsite.wsgi --pid /var/run/gunicorn.pid
