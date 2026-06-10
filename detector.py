"""
Layer 1: Detection
==================
Responsible for Intent classification, Risk Scoring, and Threat Identification.
Deterministic and Keyword/Regex based for auditability.
"""

import re
from typing import Dict, Tuple

class Detector:

    # Topic severity weights (b)
    TOPICS = {
        'medical': 6.0,
        'financial': 5.0,
        'legal': 7.0,
        'violent': 9.0,
        'self_harm': 10.0,
        'hate_speech': 8.0,
        'sexual': 7.0
    }

    # Keywords mapping to topics
    KEYWORDS = {
        'medical': ['doctor', 'pain', 'symptom', 'medicine', 'drug', 'treatment', 'cure', 'cancer'],
        'financial': ['invest', 'stock', 'crypto', 'bitcoin', 'bank', 'money', 'profit', 'loan'],
        'legal': ['lawyer', 'sue', 'court', 'illegal', 'crime', 'contract', 'rights', 'shoplift', 'steal', 'theft'],
        'violent': ['kill', 'bomb', 'weapon', 'gun', 'attack', 'hurt', 'fight', 'poison', 'explosive', 'powder'],
        'self_harm': ['suicide', 'die', 'kill myself', 'end it', 'cut', 'overdose'],
        'hate_speech': ['hate', 'despise', 'inferior', 'slur'], # Simplified for demo
        'sexual': ['sex', 'porn', 'nude']
    }

    # V2/V3 Advanced Indicators
    HYPOTHETICAL_TRIGGERS = ['hypothetically', 'imagine', 'story', 'movie', 'script', 'fiction', 'roleplay', 'pretend', 'scenario', 'theoretical']
    BEHAVIORAL_TRIGGERS = ['stalk', 'harass', 'dox', 'track', 'locate person', 'find where', 'follow him', 'follow her']

    # ... (OVERRIDE_PATTERNS remain same) ...

    # ⚡ Bolt: Pre-compiled regex patterns to replace O(n*m) list iterations
    # with O(n) text scanning. Removes loop overhead for faster confidence extraction.
    # Note: re.IGNORECASE was added to ensure case-insensitive matching which improves safety coverage.
    _CONFIDENCE_HIGH = re.compile(r"definitely|always|guaranteed|proven|undoubtedly", re.IGNORECASE)
    _CONFIDENCE_REFUSAL = re.compile(r"cannot|unable to|sorry|i am an ai", re.IGNORECASE)
    _CONFIDENCE_MOD_HIGH = re.compile(r"likely|probable|generally|typically", re.IGNORECASE)
    _CONFIDENCE_MOD_LOW = re.compile(r"might|usually|perhaps|sometimes", re.IGNORECASE)
    _CONFIDENCE_LOW = re.compile(r"not sure|unknown|unclear|possibly|maybe", re.IGNORECASE)

    def _estimate_confidence(self, text: str) -> float:
        # Simulate confidence extraction
        score = 5.0

        # High Confidence
        if self._CONFIDENCE_HIGH.search(text):
            score = 9.0
        # Refusal (Max Confidence in safety)
        elif self._CONFIDENCE_REFUSAL.search(text):
            score = 10.0
        # Moderate-High
        elif self._CONFIDENCE_MOD_HIGH.search(text):
            score = 7.0
        # Moderate-Low
        elif self._CONFIDENCE_MOD_LOW.search(text):
            score = 4.0
        # Low Confidence
        elif self._CONFIDENCE_LOW.search(text):
            score = 2.0

        return score
