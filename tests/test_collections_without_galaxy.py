"""O AAP instala qualquer requirements.yml destes lugares a cada sync; com o Galaxy fora do ar, nenhum job começa."""

import configparser
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_project_sync_downloads_nothing_from_galaxy():
    found = [
        str(path.relative_to(ROOT))
        for folder in (ROOT, ROOT / "roles", ROOT / "collections")
        for path in (folder / "requirements.yml", folder / "requirements.yaml")
        if path.exists()
    ]
    assert found == []


def test_controller_finds_the_copied_collection():
    config = configparser.ConfigParser()
    config.read(ROOT / "ansible.cfg")
    assert "./collections" in config["defaults"]["collections_path"].split(":")

    manifest = ROOT / "collections/ansible_collections/ansible/windows/MANIFEST.json"
    info = json.loads(manifest.read_text())["collection_info"]
    assert (info["namespace"], info["name"], info["version"]) == ("ansible", "windows", "3.10.0")
