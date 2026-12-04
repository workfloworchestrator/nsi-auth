# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Build stage
FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:8d426e70ae19a7def674e86256c2eab0771f079b613932431667b1552fb284f9 AS build
ARG VERSION
ENV SETUPTOOLS_SCM_PRETEND_VERSION_FOR_NSI_AUTH=${VERSION}
WORKDIR /app
COPY pyproject.toml LICENSE README.md nsi_auth.py rfc4514_cmp.py ./
RUN uv build --no-cache --wheel --out-dir dist

# Final stage
FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:8d426e70ae19a7def674e86256c2eab0771f079b613932431667b1552fb284f9
COPY --from=build /app/dist/*.whl /tmp/
RUN uv pip install --system --no-cache /tmp/*.whl && rm /tmp/*.whl
RUN addgroup -g 1000 nsi_auth && adduser -D -u 1000 -G nsi_auth nsi_auth
USER nsi_auth
WORKDIR /home/nsi_auth
EXPOSE 8000/tcp
CMD ["uvicorn", "--host", "0.0.0.0", "--port", "8000", "--interface", "wsgi", "nsi_auth:app"]
