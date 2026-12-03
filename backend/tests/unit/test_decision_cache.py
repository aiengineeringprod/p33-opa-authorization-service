from app.decision_cache import DecisionCache, canonical_digest


class Clock:
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def test_hit_after_set_and_counts_hits_and_misses():
    cache = DecisionCache(ttl_seconds=5, max_entries=4, clock=Clock())
    assert cache.get("k") is None
    cache.set("k", {"allow": True})
    assert cache.get("k") == {"allow": True}
    assert (cache.hits, cache.misses) == (1, 1)


def test_entries_expire_after_ttl():
    clock = Clock()
    cache = DecisionCache(ttl_seconds=5, max_entries=4, clock=clock)
    cache.set("k", {"allow": True})
    clock.now = 4.9
    assert cache.get("k") is not None
    clock.now = 5.0
    assert cache.get("k") is None
    assert len(cache) == 0


def test_least_recently_used_entry_is_evicted_at_capacity():
    cache = DecisionCache(ttl_seconds=60, max_entries=2, clock=Clock())
    cache.set("a", {"v": 1})
    cache.set("b", {"v": 2})
    cache.get("a")  # a becomes most recent
    cache.set("c", {"v": 3})  # evicts b
    assert cache.get("b") is None
    assert cache.get("a") == {"v": 1}
    assert cache.get("c") == {"v": 3}


def test_clear_empties_the_cache():
    cache = DecisionCache(ttl_seconds=60, max_entries=2, clock=Clock())
    cache.set("a", {"v": 1})
    cache.clear()
    assert cache.get("a") is None


def test_canonical_digest_ignores_key_order_but_not_values():
    assert canonical_digest({"a": 1, "b": {"c": 2}}) == canonical_digest({"b": {"c": 2}, "a": 1})
    assert canonical_digest({"a": 1}) != canonical_digest({"a": 2})
