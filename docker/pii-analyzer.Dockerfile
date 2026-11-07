# syntax=docker/dockerfile:1.7

# Presidio analyzer sidecar for the harness PII pipeline (detection only).
#
# Construction happens in the harness plugin: this container only returns
# character spans + entity types from POST /analyze. It must never log request
# text, entity text, or decision traces.
#
# Default: the upstream image at the pinned Presidio release
# (ghcr.io/data-privacy-stack/presidio-analyzer:2.2.366). The tag already bakes
# spaCy `en_core_web_lg` (presidio-analyzer/conf/default.yaml), so the container
# starts without a model download and works with no outbound network.
ARG PRESIDIO_REF=2.2.366
FROM ghcr.io/data-privacy-stack/presidio-analyzer:${PRESIDIO_REF}

# ---------------------------------------------------------------------------
# Pinned-source alternative (kept as documentation, not used by default)
#
# Build the same analyzer from the pinned Presidio source instead of the
# registry image. This is the path to take when reproducing the image from
# source or applying a local patch. PRESIDIO_REF is the same 2.2.366 pin.
#
#   FROM python:3.12-slim AS presidio-analyzer
#   ARG PRESIDIO_REF=2.2.366
#   RUN apt-get update && apt-get install -y --no-install-recommends git \
#    && rm -rf /var/lib/apt/lists/*
#   RUN pip install --no-cache-dir \
#         "presidio-analyzer[server] @ git+https://github.com/data-privacy-stack/presidio@${PRESIDIO_REF}#subdirectory=presidio-analyzer"
#   RUN python -m spacy download en_core_web_lg
#   COPY docker/pii-recognizers.yaml /app/presidio_analyzer/conf/harness_recognizers.yaml
#   ENV NLP_CONF_FILE=/app/presidio_analyzer/conf/default.yaml \
#       RECOGNIZER_REGISTRY_CONF_FILE=/app/presidio_analyzer/conf/harness_recognizers.yaml \
#       PORT=3000 WORKERS=1 LOG_LEVEL=WARNING
#   WORKDIR /app
#   EXPOSE 3000
#   CMD ["gunicorn", "-w", "1", "-b", "0.0.0.0:3000", "app:create_app()"]
#
# The registry image is preferred because it pins the whole uv.lock graph and
# the model layer; the source build is the fallback when the registry is
# unavailable or a patch is required.
# ---------------------------------------------------------------------------

# Custom recognizer registry: enabled predefined pattern recognizers (email,
# phone, credit card, IBAN, IP) plus type:custom internal-ID recognizers
# (EMP/OP/SKU/ORDER/BIN). Kept outside the image source tree so tuning is a
# one-line change + rebuild, and can be overridden again per request with
# `ad_hoc_recognizers` in POST /analyze.
COPY docker/pii-recognizers.yaml /app/presidio_analyzer/conf/harness_recognizers.yaml

# NLP configuration: start from Presidio's baked en_core_web_lg conf, but drop
# ORGANIZATION from labels_to_ignore so spaCy ORG spans reach the plugin (the
# plan tokenises PERSON/LOCATION/ORG). Everything else (model, mapping, score
# defaults) stays upstream. A missing lg model fails the build instead of
# downloading at runtime.
RUN python - <<'PY'
import pathlib

import yaml

conf_dir = pathlib.Path("/app/presidio_analyzer/conf")
source = conf_dir / "default.yaml"
target = conf_dir / "harness_nlp.yaml"

conf = yaml.safe_load(source.read_text())
models = conf.get("models") or []
if not any(model.get("model_name") == "en_core_web_lg" for model in models):
    raise SystemExit(f"{source} does not pin en_core_web_lg: {models!r}")

ner = conf.setdefault("ner_model_configuration", {})
ner["labels_to_ignore"] = [
    label for label in ner.get("labels_to_ignore", []) if label != "ORGANIZATION"
]

target.write_text(yaml.safe_dump(conf, sort_keys=False))
PY

# Prove the lg model is already installed in the base image layer. No runtime
# model download is allowed (the sidecar may run without egress).
RUN python - <<'PY'
import spacy

if not spacy.util.is_package("en_core_web_lg"):
    raise SystemExit("en_core_web_lg is not installed in the base image")
PY

# File-based config (read by app.py at runtime). ANALYZER_CONF_FILE stays on the
# upstream default; it only sets supported_languages/default_score_threshold.
ENV NLP_CONF_FILE=/app/presidio_analyzer/conf/harness_nlp.yaml \
    RECOGNIZER_REGISTRY_CONF_FILE=/app/presidio_analyzer/conf/harness_recognizers.yaml \
    ANALYZER_CONF_FILE=/app/presidio_analyzer/conf/default_analyzer.yaml \
    PORT=3000 \
    WORKERS=1 \
    LOG_LEVEL=WARNING

# No debug/app_tracer logging: WARNING keeps per-request metadata out of the
# logs, and gunicorn access logs stay off. The service never logs text at any
# level. Never set LOG_LEVEL=DEBUG or enable Flask debug mode in this image.

WORKDIR /app
USER 1001
EXPOSE 3000
