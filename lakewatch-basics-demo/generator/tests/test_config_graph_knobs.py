import config


def test_graph_enablement_knobs_present_and_sane():
    # Background host->host auth probability is a small fraction.
    assert 0.0 < config.BACKGROUND_HOST_TO_HOST_PROB <= 0.2
    # Departments used to give communities structure.
    assert isinstance(config.DEPARTMENTS, (list, tuple))
    assert len(config.DEPARTMENTS) >= 3
    # Lateral path role order (after the entry endpoint).
    assert config.LATERAL_PATH_ROLES == ("fileshare", "sql", "dc")
    # Infra cluster fan-in size (how many internal hosts touch the infra).
    assert config.INFRA_FANIN_HOSTS >= 5
