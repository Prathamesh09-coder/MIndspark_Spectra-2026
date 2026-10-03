"""Unit tests for ecosystem manifest modifiers."""

from pathlib import Path
from app.manifest.npm import NpmManifestModifier
from app.manifest.python import PythonManifestModifier
from app.manifest.maven import MavenManifestModifier
from app.manifest.golang import GoManifestModifier
from app.manifest.cargo import CargoManifestModifier


def test_npm_manifest_modifier():
    npm_mod = NpmManifestModifier()
    assert npm_mod.can_handle(Path("package.json"))

    content = '{\n  "dependencies": {\n    "lodash": "^4.17.15"\n  }\n}'
    res = npm_mod.apply_fix(content, "lodash", "4.17.21")
    assert res.modified is True
    assert "4.17.21" in res.updated_content


def test_npm_transitive_override():
    npm_mod = NpmManifestModifier()
    content = '{\n  "dependencies": {\n    "express": "^4.16.0"\n  }\n}'
    res = npm_mod.apply_fix(content, "qs", "6.9.7", is_transitive=True)
    assert res.modified is True
    assert "overrides" in res.updated_content
    assert "6.9.7" in res.updated_content


def test_python_manifest_modifier():
    py_mod = PythonManifestModifier()
    assert py_mod.can_handle(Path("requirements.txt"))

    content = "requests==2.25.0\nurllib3==1.26.4\n# comments\n"
    res = py_mod.apply_fix(content, "requests", "2.31.0")
    assert res.modified is True
    assert "requests>=2.31.0" in res.updated_content
    assert "# comments" in res.updated_content


def test_maven_manifest_modifier():
    mvn_mod = MavenManifestModifier()
    assert mvn_mod.can_handle(Path("pom.xml"))

    content = """<project>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.0</version>
    </dependency>
  </dependencies>
</project>"""
    res = mvn_mod.apply_fix(content, "org.apache.logging.log4j:log4j-core", "2.17.1")
    assert res.modified is True
    assert "<version>2.17.1</version>" in res.updated_content


def test_go_manifest_modifier():
    go_mod = GoManifestModifier()
    assert go_mod.can_handle(Path("go.mod"))

    content = "module example.com/app\n\ngo 1.20\n\nrequire github.com/gin-gonic/gin v1.6.0\n"
    res = go_mod.apply_fix(content, "github.com/gin-gonic/gin", "1.9.1")
    assert res.modified is True
    assert "v1.9.1" in res.updated_content


def test_cargo_manifest_modifier():
    cargo_mod = CargoManifestModifier()
    assert cargo_mod.can_handle(Path("Cargo.toml"))

    content = '[package]\nname = "test"\n\n[dependencies]\nserde = "1.0.100"\n'
    res = cargo_mod.apply_fix(content, "serde", "1.0.180")
    assert res.modified is True
    assert '"1.0.180"' in res.updated_content
