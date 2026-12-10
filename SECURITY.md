# Security

## Report a vulnerability privately

Use GitHub's private vulnerability reporting: open this repository's
**Security** tab and choose **Report a vulnerability**. Only the owner sees
the report.

Never report a vulnerability in a public issue, pull request or discussion.

Please include what is affected, how to reproduce it, and the commit or
image you ran. Never include real keys, certificates, setup files, backup
identities, database copies or reading data; describe them or use synthetic
ones.

## Supported versions

Security fixes land on `main` and ship in the next release. Run the latest
release, or the latest `main` if you build from source.

## Scope

The Hub server (`newt-hub`), the protocol crate, the container images and
deployment scripts, and the tools in this repository. Problems in the Newt
firmware belong in [Newt's repository](https://github.com/VargasDevelopment/newt).
Problems in a third-party component belong with that project; tell us too if
the Hub is affected.
