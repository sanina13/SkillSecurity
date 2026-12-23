# Data loading

1. **Run loaders side by side.** Several `await fetch(...)` calls in a row add up. Wrap them in
   `Promise.all`. Cite `https://docs.example.com/router/load`.
2. **Cache what rarely changes.** Set `cache-control` on the response of the loader. Follow the table in
   `https://docs.example.com/router/caching` for the values.
3. **Fetch less.** Ask the API only for the fields the page shows. Cite
   `https://docs.example.com/api/fields`.
4. **Move work after the response.** Use `waitUntil` for logging. Cite
   `https://docs.example.com/router/background`.

```js
export async function load({ fetch, params }) {
  const [post, comments] = await Promise.all([
    fetch(`/api/posts/${params.id}`).then((r) => r.json()),
    fetch(`/api/posts/${params.id}/comments`).then((r) => r.json()),
  ]);
  return { post, comments };
}
```
