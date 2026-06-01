import time
from state_manager import StateManager

def test_eviction():
    print("Testing StateManager LRU eviction...")

    manager = StateManager()
    manager.reset() # Ensure clean state

    # Temporarily lower MAX_SESSIONS for quick testing
    original_max = manager.MAX_SESSIONS
    manager.MAX_SESSIONS = 5

    # Create 5 sessions
    for i in range(5):
        manager.get_session(f"session_{i}")
        time.sleep(0.01) # Ensure distinct last_accessed times

    print(f"Current sessions: {list(manager._sessions.keys())}")
    assert len(manager._sessions) == 5
    assert "session_0" in manager._sessions

    # Access session_0 to make it recently used
    print("Accessing session_0...")
    manager.get_session("session_0")

    # Add a new session, which should trigger eviction of the oldest (which is now session_1)
    print("Adding session_5 (should trigger eviction)...")
    manager.get_session("session_5")

    print(f"Current sessions: {list(manager._sessions.keys())}")
    assert len(manager._sessions) == 5
    assert "session_1" not in manager._sessions # session_1 was the oldest
    assert "session_0" in manager._sessions # session_0 was accessed, so it wasn't evicted
    assert "session_5" in manager._sessions # newly added

    print("✅ LRU eviction logic works as expected.")

    # Restore original MAX_SESSIONS
    manager.MAX_SESSIONS = original_max

if __name__ == "__main__":
    test_eviction()
