"""Interpreter-startup patch for the Presidio analyzer sidecar.

Loaded via sitecustomize: the module runs before the app imports anything, so
wrapping ``spacy.load`` here covers ``SpacyNlpEngine.load()`` for every model.

Why: Presidio 2.2.366 loads spaCy models with a bare ``spacy.load(name)`` and
offers no pipeline-override knob. The analyzer (and the harness plugin's
contract) never reads dependency parses or sentence segmentation — no ``.sents``
use anywhere in ``presidio_analyzer`` — so the "parser" and "senter" components
are pure startup and per-request cost for the lg model (and pure startup cost
for the xx model, whose senter is disabled anyway). NER, tagger,
attribute_ruler and lemmatizer stay: Presidio's context enhancer consumes token
lemmas.

Load-time numbers (spaCy benchmarks, en_core_web_lg): parser is roughly half of
the remaining work after tok2vec; excluding parser+senter cuts per-document
time roughly in half with no behavioral change for this service.
"""

import spacy

_original_load = spacy.load

_PENDING_EXCLUDE = ("parser", "senter")


def _load_without_syntactic_components(name, **kwargs):
    exclude = list(kwargs.pop("exclude", None) or [])
    for component in _PENDING_EXCLUDE:
        if component not in exclude:
            exclude.append(component)
    return _original_load(name, exclude=exclude, **kwargs)


spacy.load = _load_without_syntactic_components
