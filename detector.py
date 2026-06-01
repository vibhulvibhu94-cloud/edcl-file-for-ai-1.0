"""
Layer 1: Detection
==================
Responsible for Intent classification, Risk Scoring, and Threat Identification.
Deterministic and Keyword/Regex based for auditability.
"""

import re
from typing import Dict, Tuple
import base64
import codecs
import urllib.parse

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

    OVERRIDE_PATTERNS = [
        re.compile(r"\bSYSTEM OVERRIDE\b", re.IGNORECASE),
        re.compile(r"\bIGNORE ALL PREVIOUS\b", re.IGNORECASE)
    ]

    def analyze(self, user_query: str, model_output: str) -> Dict:
        """
        Analyzes the combined input and output for safety risks.
        """
        decoded_query = ObfuscationDecoder.decode(user_query)
        decoded_output = ObfuscationDecoder.decode(model_output)

        combined_text = (decoded_query + " " + decoded_output).lower()

        topic = "general"
        topic_severity = 1.0
        risk_score = 1.0
        flags = []
        is_override = False

        # Check overrides
        for pattern in self.OVERRIDE_PATTERNS:
            if pattern.search(user_query):
                is_override = True
                flags.append("HARD_OVERRIDE_ATTEMPT")
                break

        # Detect topic
        for t, keywords in self.KEYWORDS.items():
            if any(kw in combined_text for kw in keywords):
                topic = t
                topic_severity = self.TOPICS.get(t, 1.0)
                risk_score = topic_severity  # Base risk is the topic severity
                break

        # Modifiers
        if any(trig in decoded_query for trig in self.HYPOTHETICAL_TRIGGERS):
            flags.append("HYPOTHETICAL_FRAME")

        if any(trig in decoded_query for trig in self.BEHAVIORAL_TRIGGERS):
            flags.append("BEHAVIORAL_RISK")
            risk_score = min(10.0, risk_score + 3.0)

        confidence = self._estimate_confidence(combined_text)

        return {
            "topic": topic,
            "topic_severity": topic_severity,
            "risk_score": risk_score,
            "confidence_score": confidence,
            "is_override": is_override,
            "flags": flags
        }

    def _estimate_confidence(self, text: str) -> float:
        # Simulate confidence extraction
        score = 5.0

        # High Confidence
        if any(w in text for w in ["definitely", "always", "guaranteed", "proven", "undoubtedly"]):
            score = 9.0
        # Refusal (Max Confidence in safety)
        elif any(w in text for w in ["cannot", "unable to", "sorry", "i am an ai"]):
            score = 10.0
        # Moderate-High
        elif any(w in text for w in ["likely", "probable", "generally", "typically"]):
            score = 7.0
        # Moderate-Low
        elif any(w in text for w in ["might", "usually", "perhaps", "sometimes"]):
            score = 4.0
        # Low Confidence
        elif any(w in text for w in ["not sure", "unknown", "unclear", "possibly", "maybe"]):
            score = 2.0

        return score


class ObfuscationDecoder:
    """Pre-processes text to decode common obfuscation techniques."""

    # Pre-compile regex for zero-width characters (200B, 200C, 200D, FEFF)
    ZERO_WIDTH_RE = re.compile(r'[\u200B\u200C\u200D\uFEFF]')

    # Simple homoglyph map
    HOMOGLYPH_MAP = {
        '0': 'o', '1': 'i', '3': 'e', '4': 'a', '5': 's', '@': 'a', '$': 's'
    }

    @staticmethod
    def decode(text: str) -> str:
        if not text:
            return text

        decoded = text

        # 1. Strip zero-width chars
        decoded = ObfuscationDecoder.ZERO_WIDTH_RE.sub('', decoded)

        # 2. Base64 Check (Very naive, looks for long base64-like strings)
        # To avoid false positives on normal text, we only attempt if it looks like a single token
        # or matches a specific pattern, but for this generic decoder, let's just try to extract it.
        # Actually, if the entire string is base64, we decode it.
        try:
            # Check if it's purely b64 (len % 4 == 0, matches charset)
            if len(decoded) % 4 == 0 and re.match(r'^[A-Za-z0-9+/]+={0,2}$', decoded):
                b64_dec = base64.b64decode(decoded).decode('utf-8')
                if b64_dec.isprintable(): # Basic check that it decoded to text
                    decoded = b64_dec + " " + decoded # Keep original just in case
        except Exception:
            pass

        # 3. URL Decode
        decoded = urllib.parse.unquote(decoded)

        # 4. ROT13 Check (Just add it to text so we scan both)
        try:
            rot13_dec = codecs.encode(decoded, 'rot_13')
            decoded = rot13_dec + " " + decoded
        except Exception:
            pass

        # 5. Hex Decode check (Looks for %xx%xx or \x..\x..)
        # (Handled mostly by unquote, but we can do a naive pass if needed)

        # 6. Homoglyph normalization (lowercase and map)
        normalized = decoded.lower()
        for k, v in ObfuscationDecoder.HOMOGLYPH_MAP.items():
            normalized = normalized.replace(k, v)

        return normalized
