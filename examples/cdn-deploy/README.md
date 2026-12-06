# CDN deploy demo (bunny.net)

`run.sh [SITE_DIR]` starts the engine, the approvals service and a signed audit log, then an agent (scripted,
no LLM) works through a website deploy on bunny.net with the [bunny connector](../../connectors/bunny/):

- deploy the site to the `sampsn` storage zone: allowed
- purge the `sampsn` pull zone: allowed; purge the main site's pull zone: denied
- deploy to the main site's storage zone: denied
- deploy a folder that contains a `.env`: denied
- point `sampsn.ladonnee.com` at the CDN: waits for the domain owner, who approves; reusing the approval
  for another target is refused
- change the nameservers, delete the storage zone, reveal the storage password: denied

The connector talks HTTP, with its real client, to a local stand-in for bunny.net's API. At the end the
demo lists what reached "bunny.net" (only the allowed and approved writes) and verifies the audit log.
