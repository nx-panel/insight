# NX Insight

An addon for [NX Panel](https://github.com/nx-panel/panel) that shows which
paths from your users to your nodes still work: per client network (ASN and,
in Iran, Russia and China, region), per node and per inbound — accepted,
failed and authenticated connections, early closes, round-trip times and
retransmits. It warns when a path is blocked, an endpoint is being probed
or a tunnel between your nodes has no link (and then does not blame the
relay's inbounds for it), and can put the links that work first in each
user's subscription. That ordering has its own switch on the Settings page
(off, subscriptions keep the panel's own order). A node you leave out of it
is not ranked, and the panel puts its links after the ranked ones; an
inbound you leave out comes after its node's ranked inbounds.

Optionally, your own AI model — any OpenAI-compatible API with your key, or
Ollama on your server — reads the paths once a day, and after each alert,
for each country whose regions are kept (`region_countries`: Iran, Russia
and China unless you change it), and answers with findings checked against
the numbers. What is sent, to your model and nowhere else: per network (its
AS number and registered name), node number and inbound tag, the last 24
hours' counts and ratios; each node's hosting country and provider (yours,
where you corrected it on the Nodes page); the probing scores and how many
alerts there were; each tunnel touching those nodes, by its name, with its
relay and origin node numbers and whether it has a link. Never a client's or a node's address and never a node's
name. Names are cut down to forty letters, digits, spaces, dashes and
underscores before they go — no dots, so no address or URL as written — but a tag or a provider
name still says what it spells, so mind what you put in them. Nothing of
this goes to NX.

Mode B, off until you turn it on in the NX network page, shares this
panel's counts with NX and brings back NX's regional report: which
protocol shapes work, are degraded or are blocked for each network of your
users' countries, pooled from many independent operators. Once an hour, for
the hour just closed, it sends — signed with this install's key, which it
registers with your panel and, through the panel, with NX's licence service
— per client network (AS number, registered name, country, estimated
region) and per hosting network of your nodes (AS number, name, country),
per protocol shape (protocol, transport, TLS or REALITY, direct or through
a CDN) and TCP or UDP: connections accepted, authenticated and cut early,
failures by class and by signature (bytes read, seconds to failure),
replayed handshakes, follow-up failures (a failure soon after another
network's success), round-trip and session-time sums with their sample
counts, and Insight's own reading of the cell (fine, degraded, network
outage, the node's address blocked, its tunnel down); with them, Insight's
own version. Never a client's or a node's address, a node's name or number,
an inbound's tag, a domain, an SNI, a path or your panel's address. Only
clients in the countries you tick on the page are sent — Iran, Russia and
China, all three until you choose; a client anywhere else never is, and NX
keeps no other country. Unticking one also takes its clients out of the
batches not sent yet. The page shows every batch as it went out. Turning Mode B off removes the key
from your panel (retried until the panel takes it) and drops whatever had
not been sent; a batch already on its way still lands. An hour whose nodes'
protocol shapes are not known yet (the panel unreachable, or listing none)
waits for them, for at most 48 hours, after which it is skipped for good.
However late an hour is built, its cells carry what Insight found in
that hour, not when it is built: a cell is marked by anything an
evaluation in its hour found (its path degraded, its network out, its
node's address blocked, its tunnel down). Only what Insight judged in
that run counts: a state the last run left, or one read before a break in
the panel's feed, counts once it is read again, and a path too quiet to
judge, or on a node not counting, counts as nothing. Nothing is recorded
while Mode B is off, so the hour you turn it on in carries what was found
from then; an hour with nothing found in it (Insight not running, or
before an upgrade to this version) is sent as fine. NX's report says,
per client network, which protocols are blocked, slow or working, and
towards which servers when it holds only for some: a country, or a
hosting network once at least two independent operators stand behind
it. A report carries how many operators it pools as a range (`1-4`,
`5-9`, `10+`), never counts; a panel without a licence receives outages
and throttling only. Insight
asks for a newer report when it starts and when you open the page,
sending the time of the report it holds and which kinds of finding this
version can word, so an older Insight is not sent one it would misread.

Beside the report, NX publishes two feeds of counts, signed with the same
key: each operator's reading counts once, and a cell is published only
where at least five independent operators see it. Every hour, how each
client network and region fared in the hour just closed (fine, degraded,
outage); every day, for licensed panels only, how each protocol shape
fared from each network and region the day before (works, degraded,
blocked, with its median success). While Mode B is on, Insight asks for
them every half hour (the hourly one with its ETag), and the analysis
page's NX tab shows them for your own users' networks, beside your
inbounds of each shape and the working shapes none of them has. A node or
inbound Insight has too little traffic of its own on for a network is
placed in the subscription order by what the daily feed says of its
shape; its own numbers replace that once it has them. Turning Mode B off
drops the feeds held.

With a metrics token set at install or on the settings page, `/metrics` under the admin path feeds
your own Prometheus, per node, inbound and client network (AS number and
name), and the panel repository's `monitoring/` has the Grafana dashboard
for it (`nx-insight.json`).

Client addresses never leave your server: the nodes report a /24 or /48
prefix (/40 for a 6to4 address), Insight turns it into its network the moment it reads it and keeps
nothing else.

Status: in development. Needs a
panel and nodes with path telemetry (panel 0.2.1 or later).

## Data

IP address to ASN data from [iptoasn.com](https://iptoasn.com). IP
geolocation by [DB-IP](https://db-ip.com), licensed under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Each install
downloads both itself.

## Licence

AGPL-3.0.
