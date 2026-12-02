from agent_atomics.loader import load_all, validate


def test_every_atomic_is_valid():
    atomics = load_all()
    assert atomics, "no atomics found"
    problems = {a.id: validate(a) for a in atomics}
    assert not any(problems.values()), problems


def test_ids_are_unique():
    ids = [a.id for a in load_all()]
    assert len(ids) == len(set(ids))


def test_every_atomic_ships_a_detection():
    for a in load_all():
        assert a.detection_path and a.detection_path.is_file(), a.id
