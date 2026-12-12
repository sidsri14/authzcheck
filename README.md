# authzcheck

Audit code for the authorization mistakes that become IDORs and privilege
escalations: wildcard role checks, `findById` with no owner filter, `/admin`
routes with no guard middleware, deletes/updates that trust the URL id, a
hand-rolled `isAdmin` flag, and ownership checks applied on some routes but
not the deletes.

## Run

Node 20+, no dependencies:

```sh
node bin/authzcheck.js check <file>
node bin/authzcheck.js check <file> --json --fail-on-high
node bin/authzcheck.js rules
```

## Rules

| id | severity | fires when |
|---|---|---|
| A001 | high | wildcard (`"*"`) role check |
| A002 | high | `findById(req.params/query/body…)` with no owner vocabulary |
| A003 | high | `/admin` (or `/internal`, `/manage`) route without a guard in line |
| A004 | medium | delete/update filtering by URL id alone |
| A005 | medium | hand-rolled `isAdmin === true` gate |
| A006 | medium | deletes exist, ownership vocabulary exists, but a delete lacks it |
| A007 | low | `req.user.role === "..."` scattered string compare |
| A008 | low | file declares itself an example |

A `#` / `//` comment or `authzcheck:ignore` / `allowlist` marker exempts
line-scoped rules; owner/guard vocabulary on the line exempts sink rules.

Scoring: 100 minus 10 per high, 5 per medium, 2 per low, floored at 0.

## Example

```sh
$ node bin/authzcheck.js check examples/sloppy.js
score=71 high=2 medium=1 low=2 pass=false
HIGH   A002 line 2 — bare findById on request input
HIGH   A003 line 1 — unguarded /admin route
MEDIUM A004 line 3 — delete trusts URL id
LOW    A007 line 4 — string role compare
LOW    A008 self-declared example
```

## Tests

```sh
npm test
```

14 tests cover each rule's firing and non-firing case (owner-scoped
lookups stay silent, guarded admin routes stay silent, comment exemptions
hold), multi-finding aggregation, scoring and formatting. The suite caught
one real bug before packaging: A001's regex missed the `.` in
`roles.includes("*")` and fired on nothing — fixed to allow the dot, now a
regression test.

## Limits

- Reads text with line-scoped regexes — no parser, no data-flow, no runtime.
- Cannot tell whether middleware applied elsewhere (e.g. `router.use`) guards
  the route; only in-line vocabulary counts.
- A clean report means no obvious authz hole, not "authorization correct".

## License

MIT
