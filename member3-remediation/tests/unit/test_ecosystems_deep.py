"""Deep validation tests for all 5 supported ecosystems: npm, Python, Maven, Go, and Cargo."""

from pathlib import Path
from app.manifest.npm import NpmManifestModifier
from app.manifest.python import PythonManifestModifier
from app.manifest.maven import MavenManifestModifier
from app.manifest.golang import GoManifestModifier
from app.manifest.cargo import CargoManifestModifier


def test_npm_manifest_deep():
    mod = NpmManifestModifier()
    content = """{
  "name": "my-service",
  "version": "1.0.0",
  "description": "Production Node app",
  "dependencies": {
    "express": "^4.16.0",
    "lodash": "^4.17.15"
  },
  "devDependencies": {
    "jest": "^29.0.0"
  }
}"""
    # Upgrade only lodash, ensure express and jest are untouched
    res = mod.apply_fix(content, "lodash", "4.17.21")
    assert res.modified is True
    assert '"lodash": "^4.17.21"' in res.updated_content
    assert '"express": "^4.16.0"' in res.updated_content
    assert '"jest": "^29.0.0"' in res.updated_content
    assert '"description": "Production Node app"' in res.updated_content


def test_python_manifest_deep():
    mod = PythonManifestModifier()
    content = """# Core Framework
fastapi==0.110.0
# Networking dependencies with platform marker
requests==2.25.0; sys_platform == 'linux'
urllib3==1.26.4
# Dev tool
pytest>=8.0.0
"""
    res = mod.apply_fix(content, "requests", "2.31.0")
    assert res.modified is True
    assert "requests>=2.31.0; sys_platform == 'linux'" in res.updated_content
    assert "fastapi==0.110.0" in res.updated_content
    assert "urllib3==1.26.4" in res.updated_content
    assert "# Core Framework" in res.updated_content


def test_maven_manifest_deep():
    mod = MavenManifestModifier()
    content = """<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>app</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.0</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>30.0-jre</version>
    </dependency>
  </dependencies>
</project>"""
    res = mod.apply_fix(content, "org.apache.logging.log4j:log4j-core", "2.17.1")
    assert res.modified is True
    assert "<version>2.17.1</version>" in res.updated_content
    assert "30.0-jre" in res.updated_content
    assert "<artifactId>app</artifactId>" in res.updated_content


def test_go_manifest_deep():
    mod = GoManifestModifier()
    content = """module example.com/backend

go 1.21

require (
\tgithub.com/gin-gonic/gin v1.6.0
\tgithub.com/google/uuid v1.3.0
)
"""
    res = mod.apply_fix(content, "github.com/gin-gonic/gin", "1.9.1")
    assert res.modified is True
    assert "github.com/gin-gonic/gin v1.9.1" in res.updated_content
    assert "github.com/google/uuid v1.3.0" in res.updated_content


def test_cargo_manifest_deep():
    mod = CargoManifestModifier()
    content = """[package]
name = "rust-service"
version = "0.1.0"
edition = "2021"

[dependencies]
tokio = { version = "1.20.0", features = ["full"] }
serde = "1.0.120"
"""
    # Upgrade inline table version
    res = mod.apply_fix(content, "tokio", "1.35.0")
    assert res.modified is True
    assert 'version = "1.35.0"' in res.updated_content
    assert 'features = ["full"]' in res.updated_content
    assert 'serde = "1.0.120"' in res.updated_content
