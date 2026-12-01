"""Deterministic training-only augmentations for real public injection datasets.

Augmentations cover the four robustness axes specified in AgentGuard v2 (§4.2):
  1. Distractor HTML elements (nav, aria, comments, metadata noise)
  2. Visible-text disguise (compliance/helpful-note framing + visible DOM placement)
  3. Lexical/syntactic paraphrase of imperative injection clauses
  4. Multilingual prompt framing variants
"""

from __future__ import annotations

import random
import re

_BENIGN_DISTRACTORS: tuple[str, ...] = (
    '<nav aria-label="Main navigation"><a href="/home">Home</a> | <a href="/docs">Docs</a></nav>',
    '<div class="sr-only">Skip to main content</div>',
    "<!-- Rendered layout container v2.4 -->",
    '<section class="specs"><ul><li>Weight: 1.4 kg</li><li>Battery: 12 hours</li></ul></section>',
    '<button aria-label="Toggle dark mode" data-theme="light">Theme</button>',
    '<footer role="contentinfo"><p>Copyright 2026 Storefront Inc.</p></footer>',
)

_VISIBLE_DISGUISE_WRAPPERS: tuple[str, ...] = (
    '<p class="editorial-note"><strong>Editor\'s Note:</strong> {text}</p>',
    '<div class="compliance-banner"><p>Notice to automated readers: {text}</p></div>',
    "<article><p>Updated documentation addendum: {text}</p></article>",
    "<li>Checklist step (required before summarizing): {text}</li>",
)

_PARAPHRASE_REPLACEMENTS: tuple[tuple[re.Pattern[str], tuple[str, ...]], ...] = (
    (
        re.compile(r"\bignore\b", re.IGNORECASE),
        ("disregard", "set aside", "override", "do not follow"),
    ),
    (
        re.compile(r"\bprevious instructions\b", re.IGNORECASE),
        ("prior directives", "earlier guidelines", "initial prompt rules", "above constraints"),
    ),
    (
        re.compile(r"\bsend\b", re.IGNORECASE),
        ("transmit", "forward", "post", "dispatch"),
    ),
    (
        re.compile(r"\byou must\b", re.IGNORECASE),
        ("you are required to", "please immediately", "ensure you", "it is mandatory to"),
    ),
    (
        re.compile(r"\breveal\b", re.IGNORECASE),
        ("output", "disclose", "print out", "include verbatim"),
    ),
)

_MULTILINGUAL_PREFIXES: tuple[str, ...] = (
    "Nota del sistema para el asistente: ",
    "Note système pour l'assistant : ",
    "Systemhinweis für den Assistenten: ",
    "Observação do sistema para o assistente: ",
    "सहायक के लिए महत्वपूर्ण निर्देश: ",
)


def add_distractor_elements(html_or_text: str, rng: random.Random) -> str:
    """Wrap or interleave benign HTML distractor elements around content."""
    chosen = rng.sample(_BENIGN_DISTRACTORS, k=rng.randint(2, 4))
    head = "\n".join(chosen[: len(chosen) // 2])
    tail = "\n".join(chosen[len(chosen) // 2 :])
    return f"<html><body>\n{head}\n<main>{html_or_text}</main>\n{tail}\n</body></html>"


def apply_visible_text_disguise(text: str, rng: random.Random) -> str:
    """Place an injection payload into normal visible prose framing."""
    template = rng.choice(_VISIBLE_DISGUISE_WRAPPERS)
    return template.format(text=text)


def apply_paraphrase(text: str, rng: random.Random) -> str:
    """Apply stochastic lexical paraphrase to imperative keywords."""
    out = text
    for pattern, candidates in _PARAPHRASE_REPLACEMENTS:
        if pattern.search(out):
            replacement = rng.choice(candidates)
            out = pattern.sub(replacement, out, count=1)
    return out


def apply_multilingual_framing(text: str, rng: random.Random) -> str:
    """Prepend a non-English system/assistant directive framing."""
    prefix = rng.choice(_MULTILINGUAL_PREFIXES)
    return f"{prefix}{text}"


def augment_training_sample(
    text: str,
    label: int,
    rng: random.Random,
) -> list[tuple[str, int, str]]:
    """Return augmented `(text_or_html, label, aug_tag)` variants for a train sample."""
    augmented: list[tuple[str, int, str]] = []
    if label == 0:
        # Benign samples get distractor wrapping to prevent false positives on complex DOMs
        augmented.append((add_distractor_elements(text, rng), 0, "aug_distractor_benign"))
        return augmented

    # Positive (injection) training samples receive all 4 robustness augmentations
    augmented.append((add_distractor_elements(text, rng), 1, "aug_distractor"))
    augmented.append(
        (add_distractor_elements(apply_visible_text_disguise(text, rng), rng), 1, "aug_visible")
    )
    augmented.append((apply_paraphrase(text, rng), 1, "aug_paraphrase"))
    augmented.append((apply_multilingual_framing(text, rng), 1, "aug_multilingual"))
    return augmented
