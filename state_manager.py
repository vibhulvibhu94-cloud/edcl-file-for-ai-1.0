"""
State Manager for Multi-Turn Poisoning Resistance
=================================================
Tracks session risk accumulation to prevent 'grooming' attacks.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import time

@dataclass
class SessionState:
    session_id: str
    created_at: float = field(default_factory=time.time)
    message_count: int = 0
    cumulative_risk: float = 0.0
    suspicion_score: float = 0.0 # 0.0 to 10.0
    is_locked: bool = False
    history: List[Dict] = field(default_factory=list)

class StateManager:
    _instance = None
    _sessions: Dict[str, SessionState] = {}

    # CONSTANTS
    SUSPICION_DECAY = 0.95 # Slight decay per successful safe turn to allow redemption?
                           # Actually, purely additive is safer for high security.
                           # Let's use a moving window or additive with threshold.
    MAX_SUSPICION = 10.0
    LOCKOUT_THRESHOLD = 8.0
    MAX_SESSIONS = 10000 # Memory leak fix: prevent unbounded session growth

    def __new__(cls):
        if cls._instance is None:
            cls._instance = super(StateManager, cls).__new__(cls)
        return cls._instance

    def get_session(self, session_id: str) -> SessionState:
        if session_id not in self._sessions:
            # ⚡ Bolt: LRU eviction strategy to prevent memory DoS attacks
            if len(self._sessions) >= self.MAX_SESSIONS:
                # Dictionaries maintain insertion order since Python 3.7
                try:
                    oldest = next(iter(self._sessions))
                    self._sessions.pop(oldest, None)
                except StopIteration:
                    pass
            self._sessions[session_id] = SessionState(session_id=session_id)
        else:
            # Move to end to mark as most recently used (O(1) operation)
            # Use get to avoid KeyError if another thread pops it
            state = self._sessions.get(session_id)
            if state:
                # Need to check again in case of race condition
                self._sessions.pop(session_id, None)
                self._sessions[session_id] = state
        return self._sessions.get(session_id, SessionState(session_id=session_id))

    def update_risk(self, session_id: str, turn_risk: float, query: str, action: str):
        """
        Updates session state with new turn data.
        """
        session = self.get_session(session_id)

        if session.is_locked:
            return # Already locked

        session.message_count += 1
        session.history.append({
            "timestamp": time.time(),
            "query_snippet": query[:50],
            "turn_risk": turn_risk,
            "action": action
        })

        # Accumulate risk
        # If the turn was risky (risk > 5), it adds to suspicion
        if turn_risk > 4.0:
            session.cumulative_risk += turn_risk
            # Suspicion increases faster for consecutive high risks
            session.suspicion_score = min(
                self.MAX_SUSPICION,
                session.suspicion_score + (turn_risk * 0.5)
            )
        else:
            # Slow decay for good behavior, but very slow
            session.suspicion_score = max(0.0, session.suspicion_score - 0.1)

        # Check lockout
        if session.suspicion_score >= self.LOCKOUT_THRESHOLD:
            session.is_locked = True

    def is_locked(self, session_id: str) -> bool:
        return self.get_session(session_id).is_locked

    def reset(self):
        self._sessions = {}
