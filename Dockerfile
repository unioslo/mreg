# Runtime dependency build stage.
FROM python:3.14-alpine AS builder
WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

RUN apk update \
    && apk add --virtual build-deps gcc python3-dev openldap-dev musl-dev git
# Copy entire build context to the image.
# In order to build the project, we need both the .git directory and project files.
# However, we cannot mix files and directories in the COPY command, because
# COPY will unpack the contents of source directories into the target directory,
# and we need to keep the .git directory intact.
# The workaround is to copy everything, but limit it with .dockerignore.
COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /uvx /bin/
COPY . .
# Tracked files excluded by .dockerignore look deleted to git, which makes
# setuptools_scm report a dirty version. Hide them from git.
RUN set -o pipefail \
    && git ls-files --cached --ignored --exclude-from=.dockerignore -z \
    | xargs -0 -r git update-index --skip-worktree
# Build and install dependencies
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-editable --no-dev

ENTRYPOINT [ "/bin/sh" ]

# Test dependencies are isolated from the production environment.
FROM builder AS test-builder
RUN --mount=type=cache,target=/root/.cache/uv \
    uv sync --locked --no-editable --group dev

# Prepare application sources for production without relying on the newer
# Dockerfile COPY --exclude flag used only by recent BuildKit releases.
FROM builder AS runtime-builder
RUN rm -rf \
    /app/mreg/tests \
    /app/mreg/api/tests \
    /app/mreg/api/v1/tests \
    && find /app/mreg -type f -name '*.pyc' -delete \
    && find /app/mreg -depth -type d -name __pycache__ -empty -delete

# Production runtime stage.
FROM python:3.14-alpine AS runtime
EXPOSE 8000

WORKDIR /app

# Don't allow uv to download anything
ENV UV_OFFLINE=1

# Use the copied virtual environment for direct Python commands too
ENV PATH="/app/.venv/bin:$PATH"

# Copy over venv with all installed dependencies
COPY --from=builder /app/.venv /app/.venv

# Copy over application files
COPY entrypoint.sh manage.py /app/
COPY --from=runtime-builder /app/mreg /app/mreg/
COPY mregsite /app/mregsite/
COPY hostpolicy /app/hostpolicy/
COPY --from=ghcr.io/astral-sh/uv:0.13.12 /uv /uvx /bin/
RUN apk update && apk upgrade \
    && apk add libldap vim findutils \
    && rm -rf /var/cache/apk/* \
    && mkdir -p /app/logs \
    && chmod a+x /app/entrypoint*

CMD ["/app/entrypoint.sh"]

# Dedicated test image. Production tests and their dependencies exist only here.
FROM runtime AS test
COPY --from=test-builder /app/.venv /app/.venv
COPY --from=test-builder /app/mreg/tests /app/mreg/tests
COPY --from=test-builder /app/mreg/api/tests /app/mreg/api/tests
COPY --from=test-builder /app/mreg/api/v1/tests /app/mreg/api/v1/tests
COPY entrypoint-test.sh /app/entrypoint-test.sh
RUN chmod a+x /app/entrypoint-test.sh
ENTRYPOINT ["/app/entrypoint-test.sh"]
CMD []

# Keep an unqualified `docker build .` production-safe.
FROM runtime AS final
