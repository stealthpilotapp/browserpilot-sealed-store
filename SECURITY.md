# Reporting a problem

Report a security problem privately through this repository's **Security** tab (**Report a vulnerability**), or write to [hello@stealthpilot.app](mailto:hello@stealthpilot.app) with "security" in the subject. Not in a public issue.

What helps:

- the file and the function, or the command that shows it;
- what you expected and what happened;
- a folder or a file that reproduces it, with anything personal taken out.

## What is in scope

The sealed store: the format, the layer that reads and writes it, the server's part of the protocol in `server/sealproto`, and the key code in `key/`.

Out of scope: the app's interface and anyone's own Mac. Reports about our service (deletion, backups, the server's rules) are welcome at the same address. A report about a profile you can read on your own Mac with your own key is not a finding: the person holding the key can always read their own data.

## Supported versions

The latest tag of this repository.

## What happens next

We acknowledge every report within 3 working days and answer it. A real problem is fixed in the next release. The fix goes into this repository with the release that carries it. We do not run a bounty, and we do not ask anyone to sign anything before telling us what is wrong.

## Please do not

Do not test against accounts, servers or profiles that are not yours, and do not open an issue with a working exploit against a released build before writing to us.
