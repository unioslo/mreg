#!/bin/sh
set -e
cd /app
uv run ./manage.py create_citext_extension
uv run ./manage.py migrate
uv run ./manage.py collectstatic --noinput
exec gunicorn --pid /var/run/gunicorn.pid --config python:mregsite.gunicorn --workers=3 --bind=0.0.0.0:8000 mregsite.wsgi
