# 007 — Live SSE events include the redacted payload

Date: 2026-12-24
Status: accepted
Supports: browser end-to-end test finding.

## Context

The Live Monitor page updates through `/api/stream` (Server-Sent Events). A live browser
test posted a tool call while the page was open and checked for the payload marker. The
new row arrived, but its payload cell was empty until the next 15-second refresh.

## Cause

`ShieldService._finalize` published an SSE event without `payload_redacted` (and without
`payload_hash`, `source_uri`, `latency_ms`). The dashboard's EventsTable renders
`e.payload_redacted`, so SSE rows had no payload text.

## Choice

Add `payload_hash`, `payload_redacted` (first 1000 characters of the redacted stored
text), `source_uri` and `latency_ms` to the published SSE event. Add a regression test
that captures `bus.publish` output and checks the payload text is present.

## Consequences

- Live Monitor rows show the redacted payload immediately over SSE.
- The SSE event shape now matches the fields the dashboard already used from `/api/events`.
- Browser E2E verifies the marker appears within 3 seconds (shorter than the 15-second
  polling interval), so the test exercises SSE delivery, not polling.
