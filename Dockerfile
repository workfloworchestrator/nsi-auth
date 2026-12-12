# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
#
# Build stage
FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:d345e98c59fd42fe68130a5672fb6ecbc05aa81ef9ba64ba26297e4fed9b0360 AS build
ARG VERSION
ENV SETUPTOOLS_SCM_PRETEND_VERSION_FOR_NSI_AUTH=${VERSION}
WORKDIR /app
COPY pyproject.toml LICENSE README.md nsi_auth.py rfc4514_cmp.py ./
RUN uv build --no-cache --wheel --out-dir dist

# Final stage
FROM ghcr.io/astral-sh/uv:python3.13-alpine@sha256:d345e98c59fd42fe68130a5672fb6ecbc05aa81ef9ba64ba26297e4fed9b0360
COPY --from=build /app/dist/*.whl /tmp/
RUN uv pip install --system --no-cache /tmp/*.whl && rm /tmp/*.whl
RUN addgroup -g 1000 nsi_auth && adduser -D -u 1000 -G nsi_auth nsi_auth
USER nsi_auth
WORKDIR /home/nsi_auth
EXPOSE 8000/tcp
CMD ["uvicorn", "--host", "0.0.0.0", "--port", "8000", "--interface", "wsgi", "nsi_auth:app"]
