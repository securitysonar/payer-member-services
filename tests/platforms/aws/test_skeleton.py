import member_services


def test_package_imports() -> None:
    assert member_services.__version__ == "0.0.1"
