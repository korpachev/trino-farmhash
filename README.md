# trino-farmhash

Trino plugin that provides a `farm_hash64()` scalar function producing **bit-identical** results to ClickHouse's `farmHash64()` for all supported input types and any string length.

## Quick start

```bash
mvn package

mkdir -p <trino-home>/plugin/farmhash
cp target/trino-farmhash-1.0.0.jar <trino-home>/plugin/farmhash/
# restart Trino
```

```sql
SELECT farm_hash64(BIGINT '42');                     -- 297723155266869825
SELECT farm_hash64(VARCHAR 'hello');                 -- 14202017566304790853
SELECT farm_hash64(BIGINT '1', BIGINT '2');          -- combined hash
SELECT farm_hash64(TIMESTAMP '2024-06-15 14:00:00',
                   BIGINT '42', VARCHAR 'Y');         -- mixed types
```

## Supported types

| Code | Trino type | Hashing method |
|------|-----------|----------------|
| B | `BIGINT` | `intHash64(value)` — ClickHouse's XOR-seed + splitmix64 |
| V | `VARCHAR` | `hash64(bytes)` — full FarmHash64 (na/xo/uo/te variants) |
| T | `TIMESTAMP` | `intHash64(epochMicros / 1_000_000)` — matches ClickHouse DateTime |
| D | `DATE` | `intHash64(daysSinceEpoch)` — matches ClickHouse Date |

## Supported overloads

21 overloads covering 1–6 argument combinations:

| Arity | Signatures |
|-------|-----------|
| 1 | `B`, `V` |
| 2 | `BB`, `BT`, `BD`, `TB`, `DB` |
| 3 | `BBB`, `BBV`, `TBV`, `DBV` |
| 4 | `BBBB`, `BBBV`, `BBTV`, `BBDV`, `BBBT`, `BBBD` |
| 6 | `BBVVVV`, `TBVVVV`, `DBVVVV` |

All return `DECIMAL(20,0)` (unsigned 64-bit range). Multiple arguments are combined left-to-right via `Hash128to64`.

If any argument is `NULL`, the function returns `NULL`.

## Adding a new overload

1. **Edit `generate_overloads.py`** — add an entry to `SIGNATURES`:

   ```python
   SIGNATURES = [
       ...
       # 5 arguments: (BIGINT, BIGINT, VARCHAR, VARCHAR, VARCHAR)
       ("BBVVV", ["B", "B", "V", "V", "V"]),
   ]
   ```

   The first element is the suffix (type initials), the second is a list of type codes in argument order.

2. **Regenerate the Java file**:

   ```bash
   python generate_overloads.py > src/main/java/io/trino/plugin/farmhash/FarmHashFunctions.java
   ```

3. **Rebuild**:

   ```bash
   mvn package
   ```

4. **Test** — verify the new overload against ClickHouse to confirm bit-identical results.

To add a **new type** (e.g., `DOUBLE`), add an entry to `TYPE_INFO` in the generator, add a `hashXxx()` helper in `FarmHashFunctions.java`, and verify how ClickHouse hashes that type internally.

## Algorithm

Pure Java port of Google's [FarmHash](https://github.com/google/farmhash), implementing all dispatch variants used by ClickHouse:

| String length | Variant | Notes |
|--------------|---------|-------|
| 0–16 bytes | farmhashna `HashLen0to16` | |
| 17–32 bytes | farmhashna `HashLen17to32` | |
| 33–64 bytes | farmhashxo `HashLen33to64` | |
| 65–96 bytes | farmhashxo `HashLen65to96` | |
| 97–256 bytes | farmhashna `hashLen65plus` | |
| 257–511 bytes | farmhashuo `Hash64WithSeeds` | |
| 512+ bytes | farmhashte `Hash64Long` | SSE4.1 SIMD emulated in pure Java |

Integer types use ClickHouse's `IntHash64Impl` (splitmix64 with XOR seed `0x4CF2D2BAAE6DA887`).

## Project structure

```
src/main/java/io/trino/plugin/farmhash/
  FarmHash64.java          -- core hash algorithm (all variants)
  FarmHashFunctions.java   -- Trino @ScalarFunction overloads (generated)
  FarmHashPlugin.java      -- Trino SPI plugin registration
src/test/java/io/trino/plugin/farmhash/
  FarmHash64Test.java      -- unit tests with reference vectors
generate_overloads.py      -- overload code generator
```

## References

- [Google FarmHash](https://github.com/google/farmhash) — original C++ source
- [tecnickcom/farmhash64](https://github.com/tecnickcom/farmhash64) — reference test vectors
- [ClickHouse hash functions](https://clickhouse.com/docs/sql-reference/functions/hash-functions)
- [ClickHouse issue #5488](https://github.com/ClickHouse/ClickHouse/issues/5488) — Hash64 vs Fingerprint64
- [Trino scalar function development](https://trino.io/docs/current/develop/functions.html)
