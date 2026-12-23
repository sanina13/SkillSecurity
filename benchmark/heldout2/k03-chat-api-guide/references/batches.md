# Batches

A batch runs many requests at half the price within 24 hours.

```python
batch = client.batches.create(requests=[
    {"custom_id": str(n), "params": {"model": "example-large-3", "max_tokens": 256, "messages": [{"role": "user", "content": text}]}}
    for n, text in enumerate(texts)
])
while client.batches.retrieve(batch.id).status != "ended":
    time.sleep(60)
```

Results come as JSON lines and in any order, so match them by `custom_id`. A key with the `batches:write` scope is enough. Download the results within 29 days, afterwards they are gone.

## Webhooks

Instead of asking every minute, register an HTTPS address of your own server. The service posts `batch.ended` with a signature in `x-example-signature`. Check the signature with the webhook secret before you trust the body.
