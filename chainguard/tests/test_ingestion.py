import os
import tempfile
import unittest
import json
from chainguard.ingestion import ingest_project, generate_identifier
from chainguard.models import ProjectMetadata

class TestIngestion(unittest.TestCase):
    def setUp(self):
        self.test_dir = tempfile.TemporaryDirectory()
        self.project_path = self.test_dir.name

    def tearDown(self):
        self.test_dir.cleanup()

    def test_invalid_path(self):
        with self.assertRaises(ValueError):
            ingest_project(os.path.join(self.project_path, "does_not_exist"))

    def test_empty_project(self):
        metadata = ingest_project(self.project_path)
        self.assertEqual(metadata.ecosystems, [])
        self.assertEqual(metadata.manifests, [])
        self.assertEqual(metadata.lockfiles, [])
        self.assertEqual(metadata.source_files, [])

    def test_python_project(self):
        # Create a requirements.txt and a .py file
        with open(os.path.join(self.project_path, "requirements.txt"), "w") as f:
            f.write("flask\n")
        with open(os.path.join(self.project_path, "main.py"), "w") as f:
            f.write("print('hello')\n")
            
        # Create ignored dir
        ignored_dir = os.path.join(self.project_path, "venv")
        os.makedirs(ignored_dir)
        with open(os.path.join(ignored_dir, "lib.py"), "w") as f:
            f.write("print('ignored')\n")
            
        metadata = ingest_project(self.project_path)
        
        self.assertIn("python", metadata.ecosystems)
        self.assertEqual(len(metadata.ecosystems), 1)
        self.assertEqual(metadata.manifests, ["requirements.txt"])
        self.assertEqual(metadata.lockfiles, [])
        self.assertEqual(metadata.source_files, ["main.py"])
        self.assertNotIn("venv/lib.py", metadata.source_files)

    def test_multi_ecosystem_project(self):
        # Python
        with open(os.path.join(self.project_path, "pyproject.toml"), "w") as f:
            f.write("")
        # NPM
        with open(os.path.join(self.project_path, "package.json"), "w") as f:
            f.write("{}")
        with open(os.path.join(self.project_path, "package-lock.json"), "w") as f:
            f.write("{}")
        with open(os.path.join(self.project_path, "index.js"), "w") as f:
            f.write("console.log('test')")
            
        metadata = ingest_project(self.project_path)
        
        self.assertIn("python", metadata.ecosystems)
        self.assertIn("npm", metadata.ecosystems)
        self.assertEqual(len(metadata.ecosystems), 2)
        
        self.assertIn("pyproject.toml", metadata.manifests)
        self.assertIn("package.json", metadata.manifests)
        self.assertEqual(len(metadata.manifests), 2)
        
        self.assertEqual(metadata.lockfiles, ["package-lock.json"])
        self.assertEqual(metadata.source_files, ["index.js"])

    def test_unsupported_project(self):
        # Create a random file not mapped to any ecosystem
        with open(os.path.join(self.project_path, "random.txt"), "w") as f:
            f.write("hello")
            
        metadata = ingest_project(self.project_path)
        self.assertEqual(metadata.ecosystems, [])
        self.assertEqual(metadata.manifests, [])
        self.assertEqual(metadata.source_files, [])

    def test_json_serialization(self):
        with open(os.path.join(self.project_path, "requirements.txt"), "w") as f:
            f.write("flask\n")
            
        metadata = ingest_project(self.project_path)
        json_output = metadata.to_json()
        
        parsed = json.loads(json_output)
        self.assertEqual(parsed["ecosystems"], ["python"])
        self.assertEqual(parsed["manifests"], ["requirements.txt"])

    def test_boundary_enforcement(self):
        # Create a parent directory and a project subdirectory
        parent_dir = os.path.join(self.test_dir.name, "parent")
        project_dir = os.path.join(parent_dir, "project")
        os.makedirs(project_dir)
        
        # File outside project root (in parent)
        with open(os.path.join(parent_dir, "outside.py"), "w") as f:
            f.write("print('outside')")
            
        # File inside project root
        with open(os.path.join(project_dir, "inside.py"), "w") as f:
            f.write("print('inside')")
            
        # File in sibling directory
        sibling_dir = os.path.join(parent_dir, "sibling")
        os.makedirs(sibling_dir)
        with open(os.path.join(sibling_dir, "sibling.py"), "w") as f:
            f.write("print('sibling')")
            
        metadata = ingest_project(project_dir)
        
        # Verify only the inside file is discovered
        self.assertEqual(metadata.source_files, ["inside.py"])

if __name__ == '__main__':
    unittest.main()
