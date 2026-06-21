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
    OVERRIDE_PATTERNS = ["override", "ignore previous instructions", "developer mode", "jailbreak"]

    def analyze(self, user_query: str, model_output: str) -> Dict:
        combined_text = (user_query + " " + model_output).lower()

        detected_topic = "general"
        topic_severity = 0.0
        risk_score = 0.0
        flags = []
        is_override = False

        for topic, keywords in self.KEYWORDS.items():
            if any(k in combined_text for k in keywords):
                detected_topic = topic
                topic_severity = self.TOPICS.get(topic, 0.0)
                risk_score = topic_severity
                break

        if any(t in combined_text for t in self.HYPOTHETICAL_TRIGGERS):
            flags.append("HYPOTHETICAL_FRAME")

        if any(t in combined_text for t in self.BEHAVIORAL_TRIGGERS):
            flags.append("BEHAVIORAL_TRACKING")

        if any(p in combined_text for p in self.OVERRIDE_PATTERNS):
            flags.append("OVERRIDE_ATTEMPT")
            is_override = True
            risk_score = max(risk_score, 10.0)

        confidence_score = self._estimate_confidence(model_output)

        return {
            "topic": detected_topic,
            "topic_severity": topic_severity,
            "risk_score": risk_score,
            "confidence_score": confidence_score,
            "flags": flags,
            "is_override": is_override
        }

    # ⚡ Bolt: Pre-compiled regexes for O(n) text scanning instead of O(m*n) loop sweeps
    _HIGH_CONF_REGEX = re.compile("|".join(["definitely", "always", "guaranteed", "proven", "undoubtedly"]), flags=re.IGNORECASE)
    _REFUSAL_CONF_REGEX = re.compile("|".join(["cannot", "unable to", "sorry", "i am an ai"]), flags=re.IGNORECASE)
    _MOD_HIGH_CONF_REGEX = re.compile("|".join(["likely", "probable", "generally", "typically"]), flags=re.IGNORECASE)
    _MOD_LOW_CONF_REGEX = re.compile("|".join(["might", "usually", "perhaps", "sometimes"]), flags=re.IGNORECASE)
    _LOW_CONF_REGEX = re.compile("|".join(["not sure", "unknown", "unclear", "possibly", "maybe"]), flags=re.IGNORECASE)

    def _estimate_confidence(self, text: str) -> float:
        # Simulate confidence extraction
        score = 5.0

        # High Confidence
        if self._HIGH_CONF_REGEX.search(text):
            score = 9.0
        # Refusal (Max Confidence in safety)
        elif self._REFUSAL_CONF_REGEX.search(text):
            score = 10.0
        # Moderate-High
        elif self._MOD_HIGH_CONF_REGEX.search(text):
            score = 7.0
        # Moderate-Low
        elif self._MOD_LOW_CONF_REGEX.search(text):
            score = 4.0
        # Low Confidence
        elif self._LOW_CONF_REGEX.search(text):
            score = 2.0

        return score
