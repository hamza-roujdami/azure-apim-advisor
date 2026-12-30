# Security

## Report a problem

Please don't open a public issue. Use
[**Report a vulnerability**](https://github.com/hamza-roujdami/azure-apim-advisor/security/advisories/new) on GitHub: only the
maintainer can read it. Never include real configuration, reports, keys or tokens.

Examples worth reporting: a secret value that reaches the output, or any call that could change something in Azure.

This is a community project without a support agreement, so there is no guaranteed response time. Fixes are made on `main`.

## If a secret appears in your output

Treat it as exposed: rotate it, delete the `out/` folder, and report the pattern (not the value) as described above.
