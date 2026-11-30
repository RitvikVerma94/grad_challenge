# ZAP MCP 0.4.0 response-length fix

This is a locally built patch for **MCP Integration 0.4.0**, not an official
ZAP release. It fixes truncated JSON when responses contain non-ASCII text.
Apply it only to version 0.4.0. If your installed version already contains the
upstream fix, use that version instead.

## Included files

- `mcp-alpha-0.4.0-fixed.zap`: the tested add-on archive.
- `McpHttpMessageHandler.java`: the patched source, retaining its upstream license.
- `fix.diff`: the one-line change from the official 0.4.0 source.
- `CheckResponseLength.java`: the local verification harness.

Only `org/zaproxy/addon/mcp/McpHttpMessageHandler.class` differs from the
original add-on archive. All other archive entries are unchanged.

The fix computes Content-Length using the encoded HTTP body length rather
than Java string length. It is documented in the
[upstream changelog](https://github.com/zaproxy/zap-extensions/blob/main/addOns/mcp/CHANGELOG.md)
and implemented in the
[upstream handler](https://github.com/zaproxy/zap-extensions/blob/main/addOns/mcp/src/main/java/org/zaproxy/addon/mcp/McpHttpMessageHandler.java).

## Install on Windows

Save any ZAP session you want to keep, then close ZAP completely. These commands
assume its user add-on folder is `%USERPROFILE%\ZAP\plugin`, as on the tested
laptop. If your ZAP home differs, adjust the destination. Confirm that the
existing add-on is `mcp-alpha-0.4.0.zap` before proceeding.

From the project checkout in CMD:

```cmd
if not exist "%USERPROFILE%\ZAP\plugin\mcp-alpha-0.4.0.zap.bak" copy "%USERPROFILE%\ZAP\plugin\mcp-alpha-0.4.0.zap" "%USERPROFILE%\ZAP\plugin\mcp-alpha-0.4.0.zap.bak"
copy /Y "data\zap_mcp_fix\mcp-alpha-0.4.0-fixed.zap" "%USERPROFILE%\ZAP\plugin\mcp-alpha-0.4.0.zap"
```

The destination deliberately uses the original filename, without `-fixed`.
Reopen ZAP after copying. The app's deterministic and OCI-assisted workflows
both completed against the local demo using this patched add-on.

To restore the original, close ZAP and copy the `.zap.bak` backup over the
installed `.zap`, then reopen ZAP.

## Verification

SHA-256 of the patched archive:

```text
8240ba3c70dfcf2af9db5a084fbe6b02cfc3aef7bc65687c6148a07477235ceb
```

SHA-256 of the original 0.4.0 archive used for this build:

```text
4aef855074cdc1e19bc40d281fa52d72d8f73a249d4cada73c0aab808f4d12c0
```

The verification harness tested a non-ASCII response against ZAP's HTTP
message classes: the declared and actual body lengths both measured 23 bytes.

Build intermediates, dependency JARs, the local backup, credentials, assessment
results, and the SQLite database are excluded from Git.
