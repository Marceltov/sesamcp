---
hide:
  - toc
---

# Where Sesamcp is going

Sesamcp grew out of mcp-login-oauth and mcp-login-proxy, the sign-in and the proxy that four MCP servers each carried a copy of. It is becoming the one way any app, with a spec or an MCP server of its own, gets a real sign-in in which every person calls as themselves. This page says what is planned and why, inside the [values](values.md), and what has shipped. Planned steps carry no dates, only now, next or later; shipped steps carry the day they shipped; a dropped step leaves the timeline, with the reason in its issue.

## The idea behind all of it

Every call reaches the app as the person who signed in ([V1](values.md#v1-every-call-carries-the-credential-of-the-person-who-signed-in)), and getting there takes a config, not code ([V7](values.md#v7-an-app-is-a-config)): each step makes one more kind of app reachable that way, or keeps a person signed in as themselves for longer, without a shared key and without a code path for one app.

<!-- roadmap -->

## Parked

Nothing yet.

## Decided against

- **A sign-in in which the app only says who signed in and a service key does the calls.** The app would see one user for everyone ([V1](values.md#v1-every-call-carries-the-credential-of-the-person-who-signed-in), ADR 0007).
- **Helper tools defined in the config** (one GET, a filter and a projection, like bambuddy-mcp's `find_printer`): a small query language in YAML, kept the same in two languages, for little gain; a guide names the list operation and the field instead ([V7](values.md#v7-an-app-is-a-config), ADR 0008).
- **One `execute_tool` for every operation:** a client would ask before every read or never before a delete ([V9](values.md#v9-tool-hints-a-client-can-trust), ADR 0008).

## Keep it true

The timeline is rendered from [`docs/roadmap.yml`](https://github.com/Marceltov/sesamcp/blob/main/docs/roadmap.yml); on GitHub, read that file. Every step has an issue and names the value point it serves. Finish a step in the pull request that finishes it: set `status: done`, replace `when` with a `date`, add the link to its pull request, and move it to the top of the shipped entries. Change the file in the pull request that changes the plan.
