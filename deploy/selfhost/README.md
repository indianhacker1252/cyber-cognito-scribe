# CyberScope self-hosted repair package

This source update repairs an existing CyberScope full-stack installation on your VPS; it is not a fresh-install bundle. It does not use Lovable Cloud credits in self-hosted mode. Your Gemini provider may have its own charges and quotas.

## What changed

- Both database service passwords are initialized explicitly; reused installations verify them before starting sign-in.
- The installer stops on credential, health, or container-state failures instead of reporting a successful install. It never deletes a database volume.
- The functions router mounts outside the read-only function directory.
- Dashboard compilation uses a larger Node heap; a 1 GB VPS still needs adequate swap and disk space.
- IDOR sweeps, browser proofs, and attack-graph tools are registered with the operator. Sweeps are read-only and produce candidates, not confirmed findings.
- Active browser and graph proofs require a matching human-reviewed request in the approval queue. Reflected scripts and HTTP success alone are not proof.
- One failed network status check no longer kills a running scan. Five consecutive failures stop it safely; an actual Abort still stops work.
- Runner browser dependencies match its Docker image.

## Update an existing installation

Back up the VPS/database volume first. Keep the original `.env`; do not regenerate its credentials or run `docker compose down -v`.

Copy this archive to your home directory using SCP from your Windows PowerShell session. Replace the key path and VPS address with your own:

```powershell
scp -i "C:\path\to\your-key.key" cyberscope-selfhost-update-v2.tar.gz ubuntu@YOUR_VPS_IP:~/
```

Then run these commands in the SSH terminal:

```bash
cd ~/cyberscope
cp -p .env ../cyberscope.env.backup
chmod 600 ../cyberscope.env.backup
cd ~
tar -xzf cyberscope-selfhost-update-v2.tar.gz
cd ~/cyberscope
bash setup.sh
sudo docker compose ps
sudo docker compose logs --tail 40 auth rest agent
```

Extraction preserves the existing `.env` because no `.env` is included in this archive. The installer rebuilds the runner and dashboard; the database volume is reused. Allow sufficient time on a small VPS.

If administrator authentication fails, the installer stops without deleting data. Restore the original database password in the original configuration or recover the administrator credentials; changing service-role passwords cannot bypass an unknown administrator password. Do not share your `.env` or passwords in chat.

## Open the dashboard

Open the dashboard from a browser on your Windows computer, not inside the SSH terminal. Keep the public URL originally configured in your installation. Use HTTPS before transmitting real account credentials over the public network. After signing up, use the administrator command printed by the installer. Test scanning only against an application you own or are authorized to test, using dedicated test accounts.

## Verification status

Runner tests, installer failure checks, real password initialization in an isolated PostgreSQL test cluster, a controlled two-account HTTP sweep, and graph persistence/readback passed locally. The exact Docker stack, public sign-up, active browser proofs, and a live start/abort/restart scan have not been exercised on your VPS. The existing VPS does not update until you install this package.


# Parallel watcher update v3

`watcher` is the seventh Compose service. Its backend dispatcher runs independently from AI review and the agent. It processes one queued job per request, avoiding overlapping long batches on small VPS hosts. AI reviews one target per minute, at most once per changed snapshot. Idle queues do not call AI. Gemini model/key failures are logged, never silently replaced; the backend dispatcher keeps running. Existing valid `GEMINI_MODEL` is preserved.

The watcher reserves each review in `scan_logs` before inference, stores decisions there, and delivers `watcher_guidance` in `agent_events`. The operator rereads this feedback every three steps. Review notes are advisory, never permission to change scope or perform an active proof. No untrusted AI shell commands, installation commands or credentials are executed. Missing proof is flagged for review, not automatically labelled false-positive or confirmed. Retries are limited to three attempts and explicit pre-execution 429/503 rejections; ambiguous timeouts are terminal pending review. Stale running sessions receive cancellation, not an overlapping replacement.

## Install this version

1. Download `cyberscope-selfhost-watcher-v3.tar.gz` to your Windows Downloads folder.
2. From Windows PowerShell (not inside SSH), upload it:

```powershell
scp -i "C:\path\to\your-key.key" "$HOME\Downloads\cyberscope-selfhost-watcher-v3.tar.gz" ubuntu@137.23.48.35:~/
```

3. In the existing VPS SSH session:

```bash
cd ~
test -s cyberscope-selfhost-watcher-v3.tar.gz || { echo "Upload the archive first"; exit 1; }
tar -tzf cyberscope-selfhost-watcher-v3.tar.gz | head -20
tar -xzf cyberscope-selfhost-watcher-v3.tar.gz
cd ~/cyberscope
bash update.sh
sudo docker compose ps
sudo docker compose logs --tail 60 watcher agent
```

`update.sh` preserves `.env`, creates a private database backup, stops the old systemd dispatcher if present, builds sequentially and recreates only the functions/dashboard/agent/watcher services. It does not replay migrations, delete volumes, reinstall the database or reset accounts. Do not run `docker compose down -v`.

4. In the dashboard, open System Health and start one authorized scan. Watch for watcher review decisions, agent claims and `watcher_guidance` events in the Neural Log. Use Abort and confirm the session acknowledges cleanup before a replacement scan.

If AI reports a retired/missing Gemini model, discover available models from your own provider account before editing `GEMINI_MODEL`. Do not reuse the old `gemini-2.0-flash` suggestion blindly. An AI error does not indicate the dispatcher failed. This release does not auto-install arbitrary external tools; it uses the installed runner tools and browser image.

## Verification

Policy and integration tests exercise bounded retry, unknown outcomes, stale cancellation, durable inference deduplication and agent feedback. The actual VPS deployment, Gemini inference and end-to-end scan/Abort must still be checked after installation. Your configured Gemini provider may have its own charges/quotas; self-hosted review does not use Lovable Cloud AI credits.
