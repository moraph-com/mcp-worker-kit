# Handoff

Notes for whoever picks this up next.

## Fault hunt, second pass

Each fix below has its own commit and a test that fails without it.

1. **`POST /oauth/revoke` blamed the client for a bad body.** A body that wasn't valid JSON, wasn't a JSON object, or
   was over 16 KB got `401 invalid_client` "Unknown client.", so a developer went looking for a registration problem
   that wasn't there. It now gets `400 invalid_request` saying what to send, as `/oauth/token` already did (RFC 7009
   §2.2.1, RFC 6749 §5.2). Test: `test/oauth.test.ts`, "says the request is malformed, not that the client is
   unknown, when the body is unreadable".
