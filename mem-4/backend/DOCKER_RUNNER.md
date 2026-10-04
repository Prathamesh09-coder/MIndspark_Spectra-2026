# Docker verification runner

`DockerIsolatedRunner` executes commands in disposable containers and never falls back to host execution. Install the backend dependencies and build the trusted runner image before using real build/test commands:

```bash
cd apps/backend
python -m pip install -r requirements.txt
docker build -f Dockerfile.runner -t chainguard-verification:py311 .
```

The default image is `chainguard-verification:py311`. Override it with `CHAINGUARD_RUNNER_IMAGE`. The default image is based on Python 3.11 and includes `pytest` for the repository's fixture project. The runner does not build or execute Dockerfiles from submitted projects and does not automatically pull images.

The container process runs as a non-root UID/GID. On POSIX hosts the default matches the current user when that user is non-root; otherwise it is `1000:1000`. On Windows the default is `1000:1000`. Set `CHAINGUARD_DOCKER_USER` to a writable non-root numeric `UID:GID` when the host bind-mount ownership requires it.

Each command mounts only its active ChainGuard temporary workspace at `/workspace` as read/write. The container root filesystem is read-only except for a temporary `/tmp` filesystem. Networking defaults to `none`, all Linux capabilities are dropped, `no-new-privileges` is enabled, and the runner applies configured CPU/memory limits plus a 100-process limit. No host environment variables or Docker socket are passed; only values explicitly supplied through the runner's `env` argument are added.

Set `CHAINGUARD_SANDBOX_NETWORK=bridge` to allow outbound network access for dependency installation in a local/SIH prototype. Supported values are `none` and `bridge`; unsupported values are rejected. `none` remains the secure default. Bridge networking allows unrestricted outbound access in typical Docker setups, so production deployments should restrict egress to approved package registries using infrastructure-level network controls.

The Docker SDK client is created with `docker.from_env()`. If the SDK, daemon, or configured image is unavailable, the runner returns a structured `UNAVAILABLE` result and does not execute the command elsewhere. Containers are force-removed after success, command failure, timeout, and startup errors.

## Runtime limitations

- Docker Engine or a compatible daemon must be running and reachable by the backend process. Daemon access is privileged infrastructure access; do not expose its socket to the runner container.
- The configured runner image must already exist locally. The runner deliberately does not pull it automatically.
- Bind-mount ownership varies across rootless Docker, user namespaces, Docker Desktop, and Windows. If the configured UID/GID cannot write to the temporary workspace, execution fails with an error; do not solve this by running the container as root or widening host permissions.
- CPU, memory, PID, network, and security-option enforcement depends on Docker Engine and host-kernel support. A daemon that rejects these settings causes a structured execution failure.
- The writable workspace has no portable disk quota in this implementation. Docker's read-only root filesystem and `/tmp` size do not cap writes to the host-mounted workspace.
