# Disposable test server for the agent installer

`Dockerfile` builds the throwaway Linux server that the desktop's end-to-end tests install the agent on:
Ubuntu 24.04 with systemd as PID 1, OpenSSH and sudo. **Use it for tests only:** its accounts are created for testing,
and their passwords are set at random by each test run.

| Account  | sudo                                     | Used for                                           |
|----------|------------------------------------------|----------------------------------------------------|
| `deploy` | with a password (member of `sudo`)       | sudo-password installs, wrong passwords            |
| `nopw`   | passwordless (`/etc/sudoers.d/nopw`)     | passwordless installs, update, cleanup, purge      |
| `plain`  | none                                     | "isn't allowed to use sudo"                        |

`root` is locked and can't log in over SSH. Password logins are on, so the tests can use the desktop's password flow.

## Build the image (once)

In WSL (or any Linux with Docker), from the repository root:

```sh
docker build -t tidywipe-agent-testvm:latest server-agent/test/vm
```

The tests also need the agent packages in `server-agent/dist/`:

- `tidywipe-agent-1.1.0-linux.tar.gz`: the package the desktop bundles. Build it with
  `packaging/build-release.sh 1.1.0`, then run `./gradlew :app:bundleAgentPackage`.
- `tidywipe-agent-1.0.0-linux.tar.gz`: the previous release, for the update tests.

## Run the tests

The tests are opt-in. Without `TIDYWIPE_AGENT_VM=1` they are skipped.

```powershell
$env:TIDYWIPE_AGENT_VM = "1"
.\gradlew.bat :app:test --tests "dev.tidywipe.tools.AgentVmEndToEndTest" --tests "dev.tidywipe.tools.AgentInstallUiVmTest"
```

- `AgentVmEndToEndTest` drives the desktop's view model, SSH connector, installer and agent client. It covers
  SSH refusals, install, pairing, connection, repair, troubleshoot, uninstall, purge, update from 1.0.0, interrupted
  connections, cancel, Advanced Manual Cleanup (including direct calls that bypass the desktop) and the systemd sandbox.
- `AgentInstallUiVmTest` uses the desktop's real UI: the Servers screen and its dialogs, clicked and typed into.
  Passwords go into the masked fields as real keyboard (AWT) events.

### Where the server runs: `TIDYWIPE_AGENT_VM_TARGET`

- `docker` (the default): a container started for each scenario and removed afterwards (`tw-agent-e2e`, SSH on
  127.0.0.1:2223). It is fast, but a container can't apply every systemd sandboxing option (`PrivateNetwork` is skipped
  with "kernel does not support …"), and AppArmor is unconfined.
- `wsl`: a separate WSL2 distribution, `TidyWipeAgentTestVM`, imported from the same image for each scenario and
  unregistered afterwards. SSH is on 127.0.0.1:2224.
  - It runs its own systemd on the WSL2 Linux kernel, so namespaces, cgroup BPF (the IP address filter) and seccomp
    are enforced as on a server.
  - It is cut off from Windows: no drive mounts and no interop.
  - The image's filesystem is exported once to `%TEMP%\tidywipe-agent-testvm\rootfs.tar`.
  - The test deletes a distribution with that name only if it carries the test's marker file,
    `/etc/tidywipe-disposable-test-server`.
  - The WSL kernel has no AppArmor, so AppArmor confinement can't be tested there.

Neither target is a full virtual machine. Before a release, also install on a disposable Ubuntu VM or test server
with the packaged desktop app.

## Safety

- Every server is created for one scenario and deleted after it. The tests never connect to any other machine.
- Files are deleted only by the cleanup scenarios. They delete only test files that the test itself creates in
  `/var/log/twtest` on the disposable server. A canary file outside that directory is checked to survive.
- Passwords are random for each run, passed on standard input (never on a command line), and never printed. After
  each scenario the test searches the server's whole filesystem and its journal for them.
- The test sshd accepts password logins, so it must not be reachable from the network. Docker publishes it on
  `127.0.0.1` only. The WSL target relies on WSL's default NAT networking, which only this computer reaches. The
  harness refuses the WSL target when `.wslconfig` sets `networkingMode=mirrored`.
- Docker can't apply every systemd restriction: there `PrivateNetwork` and the IP address filter aren't in effect,
  and the agent's mount namespace can't be inspected. The sandbox scenario reports this as "NOT CHECKED". It asserts
  these restrictions strictly only on the WSL target, which runs on a real kernel.
