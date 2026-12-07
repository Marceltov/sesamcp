# 6. AGPL and a commercial licence

Date: 2026-11-30. Status: accepted. The licence was decided by the owner; written down on 2026-12-01.

SesaMCP stays under the AGPL-3.0, with a commercial licence beside it ([licensing](../licensing.md)), the way Bitwarden does it:

- Features only companies need may come later, in a folder of their own under the commercial licence. There is none today.
- Signing in stays free.
- What is sold besides is setup and support.

**No Teamscale code is copied into SesaMCP** (a ruling of the build, 2026-11-29): it would put another company's code into an AGPL product. teamscale-mcp and teamscale-docs-mcp may use SesaMCP; nothing goes the other way. Code that moves on from them must not take the AGPL dependency along unnoticed.

The cost: whatever depends on SesaMCP as a library takes on the AGPL or needs the commercial licence.
