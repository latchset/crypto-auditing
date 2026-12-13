# crau

`crau` is a header-only library to help define
[crypto-auditing][crypto-auditing] probes in C applications.

## Getting started

1. Define `ENABLE_CRYPTO_AUDITING` to 1, e.g., through
   `<config.h>`. Also check if `<sys/sdt.h>` is installed and
   `DTRACE_PROBE*` macros are defined there.

1. Instrument the code as follows. See `<crau/macros.h>` for the
   documentation:

```c
/* Public key signing operation starts (but the algorithm is not known yet) */
CRAU_NEW_CONTEXT_WITH_DATAV(
  context, parent,
  { "name", CRAU_STRING, "pk::sign" })
...
/* Signing algorithm and bits are known at this point */
CRAU_DATAV(
  context,
  { "pk::algorithm", CRAU_STRING, "mldsa" },
  { "pk::bits", CRAU_WORD, 1952 * 8 })

/* Do the operation */
sig = mldsa_sign(...);

/* Untrack CONTEXT (optional) */
CRAU_RELEASE_CONTEXT(context);
```

## License

MIT OR Unlicense

[crypto-auditing]: https://github.com/latchset/crypto-auditing
