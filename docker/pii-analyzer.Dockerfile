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
ARG BUILD_PRESIDIO_REF=2.2.366
FROM ghcr.io/data-privacy-stack/presidio-analyzer:${BUILD_PRESIDIO_REF}

# ---------------------------------------------------------------------------
# Pinned-source alternative (kept as documentation, not used by default)
#
# Build the same analyzer from the pinned Presidio source instead of the
# registry image. This is the path to take when reproducing the image from
# source or applying a local patch. BUILD_PRESIDIO_REF is the same 2.2.366 pin.
#
#   FROM python:3.12-slim AS presidio-analyzer
#   ARG BUILD_PRESIDIO_REF=2.2.366
#   RUN apt-get update && apt-get install -y --no-install-recommends git \
#    && rm -rf /var/lib/apt/lists/*
#   RUN pip install --no-cache-dir \
#         "presidio-analyzer[server] @ git+https://github.com/data-privacy-stack/presidio@${BUILD_PRESIDIO_REF}#subdirectory=presidio-analyzer"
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

# NLP configuration (derived from Presidio's baked default.yaml):
#   - spaCy en_core_web_lg stays the primary model. The syntactic components
#     ("parser", "senter") are excluded at load time: Presidio's engine
#     (`SpacyNlpEngine.load` → plain `spacy.load`) never reads dependency
#     parses or sentence segmentation (no `.sents` usage anywhere in the
#     analyzer), so exclusion only removes load and per-request cost. The
#     patch is a sitecustomize module on PYTHONPATH (docker/pii-analyzer-patch/),
#     imported before the app, not a source patch. NER, tagger, attribute_ruler
#     and lemmatizer stay — the context enhancer consumes lemmas.
#   - ORGANIZATION stays in upstream labels_to_ignore ("Has many many false
#     positives"): spaCy ORG spans never leave the analyzer. Re-enabling it
#     requires editing this file plus a HARNESS_PII_ENTITIES request change.
#   - MISC joins labels_to_ignore because xx_ent_wiki_sm emits MISC labels the
#     Presidio mapping does not name.
#   - Multi-language complement: xx_ent_wiki_sm becomes the model for language
#     code "xx"; the analyzer languages grow to [en, xx]. The plugin sends a
#     second /analyze pass with language=xx only for texts with non-Latin
#     scripts (Korean/CJK/Cyrillic/...) and merges those NER hits into the
#     primary pass. Both language lists (harness_analyzer.yaml and the registry
#     yaml) must agree, or AnalyzerEngine construction fails its consistency
#     check.
RUN python - <<'PY'
import pathlib

import yaml

conf_dir = pathlib.Path("/app/presidio_analyzer/conf")
source = conf_dir / "default.yaml"
target = conf_dir / "harness_nlp.yaml"

conf = yaml.safe_load(source.read_text())
models = conf.setdefault("models", [])
if not any(model.get("model_name") == "en_core_web_lg" for model in models):
    raise SystemExit(f"{source} does not pin en_core_web_lg: {models!r}")
if not any(model.get("lang_code") == "xx" for model in models):
    models.append({"lang_code": "xx", "model_name": "xx_ent_wiki_sm"})

# Upstream labels_to_ignore already carries ORGANIZATION and the numeric/misc
# labels; xx-only MISC joins the list. ORGANIZATION is deliberately kept.
ner = conf.setdefault("ner_model_configuration", {})
ignored = set(ner.get("labels_to_ignore") or [])
ignored.add("MISC")
ner["labels_to_ignore"] = sorted(ignored)

target.write_text(yaml.safe_dump(conf, sort_keys=False))

# The analyzer conf gates supported_languages for the whole engine; the
# registry yaml is kept in sync in this repo (supported_languages [en, xx]).
analyzer_source = conf_dir / "default_analyzer.yaml"
analyzer_conf = yaml.safe_load(analyzer_source.read_text())
languages = set(analyzer_conf.get("supported_languages") or ["en"])
languages.update(["en", "xx"])
analyzer_conf["supported_languages"] = sorted(languages)
(conf_dir / "harness_analyzer.yaml").write_text(
    yaml.safe_dump(analyzer_conf, sort_keys=False)
)
PY

# The multilingual complement model is installed into the SYSTEM site-packages
# (as root). Presidio's engine resolves models through the interpreter's normal
# package path; a HOME/user-site install under /home/presidio is fragile — it
# is invisible to any $HOME shadowing (our gunicorn tmpfs) and only works
# while $HOME happened to match. The wheel is pinned to 3.8.0 in lockstep with
# the pipeline spaCy (the base image resolves exactly that version).
# No runtime model downloads are allowed (the sidecar may run offline).
USER root
RUN python -m pip install --no-cache-dir \
      "https://github.com/explosion/spacy-models/releases/download/xx_ent_wiki_sm-3.8.0/xx_ent_wiki_sm-3.8.0-py3-none-any.whl"
RUN python - <<'PY'
import spacy

for model in ("en_core_web_lg", "xx_ent_wiki_sm"):
    if not spacy.util.is_package(model):
        raise SystemExit(f"{model} is not installed in the image")

# Load with the same exclusions the sitecustomize patch applies at runtime:
# this proves the wheel is ABI-compatible with the image's spaCy and that the
# NER component survives the reduced pipeline.
nlp = spacy.load("xx_ent_wiki_sm", exclude=("parser", "senter"))
if "ner" not in nlp.pipe_names:
    raise SystemExit(f"xx pipeline lost the NER component: {nlp.pipe_names}")
PY
# Runtime user pinned to the base image's non-root user (1001, "presidio")
USER 1001

# Exclude syntactic pipeline components at model load ("parser", "senter").
# The module imports at interpreter startup via PYTHONPATH; it wraps spacy.load
# only (never the app) and passes every other argument through.
COPY docker/pii-analyzer-patch/sitecustomize.py /presidio_patch/sitecustomize.py
ENV PYTHONPATH=/presidio_patch

# File-based config (read by app.py at runtime). ANALYZER_CONF_FILE points at
# the derived file; it sets supported_languages [en, xx] for the engine and the
# consistency-checked registry.
ENV NLP_CONF_FILE=/app/presidio_analyzer/conf/harness_nlp.yaml \
    RECOGNIZER_REGISTRY_CONF_FILE=/app/presidio_analyzer/conf/harness_recognizers.yaml \
    ANALYZER_CONF_FILE=/app/presidio_analyzer/conf/harness_analyzer.yaml \
    PORT=3000 \
    WORKERS=1 \
    LOG_LEVEL=WARNING

# No debug/app_tracer logging: WARNING keeps per-request metadata out of the
# logs, and gunicorn access logs stay off. The service never logs text at any
# level. Never set LOG_LEVEL=DEBUG or enable Flask debug mode in this image.

WORKDIR /app
USER 1001
EXPOSE 3000
