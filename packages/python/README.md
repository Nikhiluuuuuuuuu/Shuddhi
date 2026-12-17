# Shuddhi Python SDK

Pure-Rust URL tracker purification, CNAME/email wrapper unwrapping, and social-graph identity-leak protection exposed via `shuddhi_ffi` C-ABI (with automatic `shuddhi` CLI fallback).

## Usage

```python
from shuddhi import clean_url, clean_text

res = clean_url("https://youtu.be/dQw4w9WgXcQ?si=ShareTok&t=42&utm_source=py")
print(res["cleaned_url"])  # https://youtu.be/dQw4w9WgXcQ?t=42
```

Place `shuddhi_ffi.dll` / `libshuddhi_ffi.so` / `libshuddhi_ffi.dylib` alongside the package or set `SHUDDHI_FFI_LIB=/path/to/libshuddhi_ffi.so`.
