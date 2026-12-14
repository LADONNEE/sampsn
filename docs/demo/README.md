# Demo video

`sampsn-demo.mp4` (58 s, 1280x720, captioned) shows the SAP order-to-cash demo: five decisions, the
approval in the inbox with the four-eyes refusal, the retry, and the verified audit trail.
`sampsn-demo-poster.png` is its poster frame. The landing page (repository `LADONNEE/sampsn-site`) uses copies of both; `record.sh` copies them there when it is checked out next to this one.

Nothing on screen is typed by hand. `record.sh` rebuilds everything from a fresh run:

1. `examples/o2c-demo/run.sh --capture docs/demo/capture` starts the engine and approvals service and runs
   `capture.py`: the five steps, a self-approval attempt (refused), the credit manager approving in the real
   inbox in a browser (`approve-in-inbox.cjs`, screenshots saved), the retry, the SAP change log, every
   audit record and the `pdp audit-verify` result, all saved to `capture/transcript.json`.
2. `record.cjs` plays `player.html` with that transcript in Chromium and records it. Only the captions
   and the opening and closing cards are written in `player.html`.
3. ffmpeg converts it to H.264 MP4 (LinkedIn, browsers, slides) and takes the poster frame.

```
docs/demo/record.sh     # needs what run.sh needs, plus ffmpeg and Playwright for Node
```

Request ids, approval ids and hashes change on every run; amounts, rules and change numbers don't.
