<!--
sbom-tools GitHub 이슈용 영어 요약 초안. 아래 제목과 본문을 그대로 붙여 이슈로 올리면 된다.
근거·전문은 한국어 원본 bomlens-windows-ui-cdxgen-sibling-mount-issue.md 참조.
-->

# Title

[Windows] UI source scan silently falls back to syft — cdxgen sibling container mount fails on Windows drive-letter paths

# Body

## Summary

On Windows, source scans through the web UI / desktop UI (both `docker/web/server.py`, `MODE=UI`) fail to launch the cdxgen language image as a sibling container and silently fall back to syft (direct dependencies only). UI users therefore receive a shallow SBOM missing transitive dependencies. The CLI path (`scan-sbom.sh` via the host Git bash) runs cdxgen correctly on the same machine, so this is specific to the UI/entrypoint path.

## Environment

- sbom-tools: `main` @ `e69e39a` (`v1.6.0-41`), image `ghcr.io/sktelecom/bomlens:latest`
- Host: Windows 11, Rancher Desktop / Docker Desktop (WSL2 backend)

## Symptom (UI scan log, `/scan-stream` SSE)

```
[1/2] cdxgen: source dir /host-output/.uploads/<token>/extracted (transitive resolution)
[INFO] Language: python -> ghcr.io/cyclonedx/cdxgen-python312:v12
docker: Error response from daemon: invalid mode: /app.
[WARN] cdxgen sibling container failed (rc=125).
[WARN] cdxgen path failed; falling back to syft (direct deps only).
```

## Minimal reproduction

The failure reproduces with the Linux docker CLI *inside* the UI container (the same condition as the sibling launch):

```sh
# -v with a Windows drive path: the drive-letter colon is parsed as a mode separator
$ docker run --rm -v C:/Users/<user>/sbom-output:/app alpine ls /app
docker: Error response from daemon: invalid mode: /app

# --mount avoids the colon split, but the daemon still rejects the drive path
$ docker run --rm --mount type=bind,source=C:/Users/<user>/sbom-output,target=/app alpine ls /app
docker: Error response from daemon: invalid mount config for type "bind":
        invalid mount path: 'C:/Users/<user>/sbom-output' mount path must be absolute
```

So switching `-v` to `--mount` does not fix it. The problem is not separator parsing — the Linux docker CLI inside the container cannot accept a Windows drive path as a bind source.

## Root cause

The sibling container is launched by the Linux docker CLI inside the UI container, which binds the source tree by host path (a sibling is started by the host daemon, so only host paths can be mounted):

```sh
# docker/entrypoint.sh:84  (generate_sbom_cdxgen)
docker run --rm -u 0:0 \
    -v "$src_host":/app \        # $src_host = SOURCE_ROOT_HOST = C:/…/extracted  ← breaks here
    ...
    --entrypoint sh "$img" -c "$prep" _ /app "/app/$out" 1.6
```

`$src_host` is `SOURCE_ROOT_HOST`, built by server.py's `host_path_of()` from `SBOM_UI_HOST_DIR` (a cygpath `C:/…` path on Windows). The host-side `scan-sbom.sh` (CLI path) uses the host **Windows** docker CLI, which translates `C:/…` into the daemon namespace, so its cdxgen works. The difference is *who calls docker*: the host Windows CLI (CLI path) vs the Linux CLI inside the container (UI path).

The same `-v <winpath>:<container>` pattern also exists for the firmware/aibom siblings (`docker/web/server.py:1127`, `run_sibling_scan`), so the same failure is expected there on Windows (not measured this round). `_HOSTPATH_RE` only validates the drive colon; it does not rewrite the path for the daemon.

## Impact

- Every Windows UI source scan (web UI, desktop/Electron, `sbom-ui.bat`, `scan-sbom.sh --ui`) yields a syft-fallback SBOM missing transitive dependencies.
- The CLI path (`scan-sbom.sh` via host Git bash) is unaffected.

## Suggested direction (not a prescription)

- When launching a sibling from inside the UI container, translate the bind source into a daemon-namespace path (e.g. the WSL2 `/mnt/…` view of `C:\Users\…`) before using it as the `-v`/`--mount` source.
- Or pass the scan tree between the UI container and the sibling through a shared named volume, avoiding drive paths entirely.
- At minimum, detect a Windows drive path and surface a clear diagnostic (currently it shows only `invalid mode` followed by `rc=125`).

## Reference

Full analysis, the entrypoint-parity comparison (web UI ≡ Windows UI; CLI cdxgen vs UI syft), and raw data are in the OpenChain Korea Work Group SCA benchmark repository: `docs/bomlens-windows-ui-cdxgen-sibling-mount-issue.md` and `docs/bomlens-windows-entrypoint-parity-results.md`.
