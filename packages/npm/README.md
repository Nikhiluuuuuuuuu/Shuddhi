# `@shuddhi/wasm`

Pure-Rust (`#![forbid(unsafe_code)]`) URL purification, redirect unwrapping, Unicode watermark removal, and signed-URL preservation compiled to WebAssembly.

```js
import { clean_url, clean_text } from "@shuddhi/wasm";

const res = clean_url("https://youtu.be/dQw4w9WgXcQ?si=Leak&t=42&utm_source=web", "balanced");
console.log(res.cleaned_url);
```
