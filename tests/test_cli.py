import json
import xml.etree.ElementTree as ET

from pymap import cli


def run(tmp_path, port, extra=()):
    paths = {k: tmp_path / f"out.{k}" for k in ("N", "X", "J", "G")}
    args = ["127.0.0.1", "-Pn", "-n", "-p", str(port), *extra]
    for key, path in paths.items():
        args += [f"-o{key}", str(path)]
    return cli.main(args), paths


def test_writes_all_formats(tmp_path, servers):
    code, paths = run(tmp_path, servers["binary"], ["-sV", "--script", "banner"])
    assert code == 0
    ET.parse(paths["X"])
    json.loads(paths["J"].read_text(encoding="utf-8"))
    assert "open" in paths["N"].read_text(encoding="utf-8")
    assert "open" in paths["G"].read_text(encoding="utf-8")


def test_one_failing_format_keeps_the_rest(tmp_path, servers, monkeypatch, capsys):
    def boom(*args):
        raise RuntimeError("boom")

    monkeypatch.setattr(cli, "format_xml", boom)
    code, paths = run(tmp_path, servers["http"])
    assert code == 1
    assert not paths["X"].exists()
    assert paths["J"].exists() and paths["G"].exists() and paths["N"].exists()
    assert "boom" in capsys.readouterr().err


def test_bad_target(capsys):
    assert cli.main(["no-such-host.invalid"]) == 2
    err = capsys.readouterr().err
    assert "pymap: error" in err and "Traceback" not in err


def test_raw_scan_without_privilege(monkeypatch, capsys):
    monkeypatch.setattr("pymap.scanner.is_privileged", lambda: False)
    assert cli.main(["127.0.0.1", "-sF", "-p", "80"]) == 2
    assert "requires root" in capsys.readouterr().err
