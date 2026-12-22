import json

from tollgate.audit import AuditLog, verify


def test_log_survives_restarts_and_detects_edits(tmp_path):
    path = tmp_path / "log.jsonl"
    AuditLog(path).write("call", tool="a")
    log = AuditLog(path)  # a new process picks up the chain
    log.write("call", tool="b")
    log.write("call", tool="c")
    assert verify(path) == (3, None)

    lines = path.read_text().splitlines()
    path.write_text("\n".join([lines[0], lines[1].replace('"b"', '"x"'), lines[2]]))
    assert verify(path)[1] == 2
    path.write_text("\n".join([lines[0], lines[2]]))  # one line removed
    assert verify(path)[1] == 2


def test_credentials_are_not_logged_and_file_is_private(tmp_path):
    path = tmp_path / "log.jsonl"
    AuditLog(path).write("call", args={"key": "AKIA" + "IOSFODNN7EXAMPLE"})
    assert "[redacted aws-access-key]" in json.loads(path.read_text())["args"]["key"]
    assert path.stat().st_mode & 0o077 == 0
    assert verify(path) == (1, None)
