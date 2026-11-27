# Control API invalidations

`GET /v1/events` on the daemon control socket streams server-sent events (SSE).
It is read-only and uses the same access policy as other control API reads.
Responses have `Content-Type: text/event-stream` and `Cache-Control: no-cache`.

Each frame has this shape:

```text
event: invalidate
data: {"revision":1}

```

The JSON object contains only `revision`, an unsigned 64-bit integer. It does
not contain profile or peer identifiers, addresses, preferences, authentication
material, or backend notification objects.

On **every connection**, including reconnections, the first event tells the
consumer to fetch fresh snapshots from whichever read endpoints it uses.
Keep the stream subscribed while fetching. Subsequent events invalidate those
snapshots: refresh again if an event arrives during a fetch. Serializing or
coalescing refresh work avoids publishing an older response over a newer one.

Revisions increase within a daemon process when observed profile, status,
configuration, or topology changes. This includes profile lifecycle operations,
route/DNS/search/exit-node policy, preferences, peer online state, and advertised
SSH host keys. Backend topology notifications invalidate even if the aggregate
status projection is unchanged: other read endpoints may expose more fields.
No-op configuration observations and ordinary reads do not advance the
revision. Backend watches drive observations; there are no periodic status
requests. A failed engine watch is retried, and its new initial notification
refreshes state missed during disconnection.

The initial revision and subscription are captured atomically. Intermediate
revisions may be coalesced, especially while a consumer is slow. This is an
invalidation signal, not a transaction log or a count of mutations. Revisions
reset on daemon restart, are not comparable across connections, and are not
replay cursors; `Last-Event-ID` is not used. Reconnect after EOF or failure and
always refresh from the new initial event. Idle streams need no heartbeat.

The server retains no per-consumer event queue, bounds each network write to
five seconds, and disconnects stalled readers. Canceling the request or closing
its connection releases the subscription. Engine notification coverage follows
the installed backend; transport byte counters are not a periodic event source.
