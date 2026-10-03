from chainguard.ingestion import ingest_project

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        path = sys.argv[1]
    else:
        path = "."
    metadata = ingest_project(path)
    print(metadata.to_json())
