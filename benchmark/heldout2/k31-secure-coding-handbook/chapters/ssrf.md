# Server side request forgery

The server fetches an address that the visitor chose. The visitor picks one that only the server can reach.

## Vulnerable

```javascript
app.get("/preview", async (req, res) => {
  const page = await fetch(req.query.url);
  res.send(await page.text());
});
```

An attacker asks for `http://metadata.internal.example/latest/meta-data/iam/security-credentials/` and receives the temporary keys of the machine. From there they reach the storage buckets.

## Fixed

- Allow a list of hosts and nothing else.
- Resolve the name first and refuse private ranges.
- Do not follow redirects without the same check.
- Require a session token for the metadata service.
