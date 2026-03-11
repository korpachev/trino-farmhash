# Trino FarmHash64 Plugin — Technical Documentation

## Goal

A Trino plugin providing `farm_hash64()` that returns **bit-identical** values to ClickHouse's `farmHash64()` for **all** input types and **any** string length.

---

## Architecture

### Files

| File | Purpose |
|------|---------|
| `FarmHash64.java` | Core: all hash algorithm variants (na, xo, uo, te) |
| `FarmHashFunctions.java` | 21 Trino scalar function overloads for `farm_hash64()` |
| `FarmHash64Test.java` | Unit tests with reference vectors |
| `generate_overloads.py` | Overload generator for `FarmHashFunctions.java` |

### Return type: `DECIMAL(20,0)`

FarmHash64 returns an **unsigned** 64-bit number (range `0..2^64-1`). Trino has no unsigned types, and `BIGINT` only covers `-2^63..2^63-1`. Therefore:

- Return type is `@SqlType("decimal(20,0)")`, internally `Int128`
- Conversion: if `long h < 0`, add `2^64` via `BigInteger`:
  ```java
  BigInteger val = h >= 0 ? BigInteger.valueOf(h) : BigInteger.valueOf(h).add(UINT64_OFFSET);
  return Int128.valueOf(val);
  ```
- `UINT64_OFFSET = BigInteger.ONE.shiftLeft(64)`
- This guarantees Trino returns the same value as ClickHouse's `SELECT farmHash64('...')`

---

## Dispatch chain

ClickHouse calls `farmhashte::Hash64` -> `farmhashxo::Hash64` -> then by string length. In Java this is implemented as a single `hash64(byte[], int, int)` method:

```
Length         Variant                         Java method
─────────────  ──────────────────────────────  ────────────────────────
0-16 bytes     farmhashna::HashLen0to16        hashLen0to16()
17-32 bytes    farmhashna::HashLen17to32       hashLen17to32()
33-64 bytes    farmhashxo::HashLen33to64       hashLen33to64()
65-96 bytes    farmhashxo::HashLen65to96       hashLen65to96()
97-256 bytes   farmhashna::Hash64              hashLen65plus()
257-511 bytes  farmhashuo::Hash64WithSeeds     uoHash64WithSeeds()
512+ bytes     farmhashte::Hash64Long (SIMD)   teHash64Long()
```

### Why these exact boundaries

- `farmhashxo::Hash64` (called from `farmhashte`) uses its own HashLen33to64/HashLen65to96 for strings `<= 64`
- For strings `<= 256` it delegates to `farmhashna::Hash64`
- For strings `> 256` it delegates to `farmhashuo::Hash64WithSeeds(s, len, 81, 0)`
- `farmhashte::Hash64` only handles `>= 512` bytes itself; for the remainder it calls `farmhashxo::Hash64`
- The 512 boundary is the minimum for one iteration of the 256-byte SIMD loop

---

## Algorithm variants

### 1. farmhashna (0-256 bytes)

**HashLen0to16**: three branches by length (>=8, >=4, >0, =0). Uses `fetch64`, `fetch32`, constants K0/K1/K2.

**HashLen17to32**: four `fetch64` reads (start + end of string), multiplications by K1/K2, `hashLen16()` finalization.

**hashLen65plus** (97-256 bytes): Loop processing 64 bytes per iteration. 8 state variables (x, y, z, v0, v1, w0, w1). Uses `WeakHashLen32WithSeeds` for 32-byte blocks.

**Critical details of hashLen65plus (post-loop):**
```java
x ^= w1 * 9;
y += v0 * 9 + fetch64(s, pos + 40);  // <-- v0 * 9 (NOT just v0!)
```
This differs from farmhashuo, where `y += v0 + fetch64(...)` (without `* 9`).

### 2. farmhashxo (33-96 bytes)

**xoH32**: helper function, hashes 32 bytes with seeds. Used as a building block.

**HashLen33to64**:
```java
long h0 = xoH32(s, off, mul0, 0, 0);
long h1 = xoH32(s, off + len - 32, mul1, 0, 0);
return ((h1 * mul1) + h0) * mul1;
```

**HashLen65to96**: three xoH32 calls, one depends on results of the first two:
```java
long h2 = xoH32(s, off + len - 32, mul1, h0, h1);
return (h2 * 9 + (h0 >>> 17) + (h1 >>> 21)) * mul1;
```

### 3. farmhashuo (257-511 bytes)

Scalar 64-byte loop with 8 state variables (x, y, z, v0, v1, w0, w1, u).

**Key differences from farmhashna:**

| Aspect | farmhashna | farmhashuo |
|--------|-----------|-----------|
| `mul` initialization | `K1 + ((z & 0xFF) << 1)` (after loop) | `K2 + (u & 0x82)` (before loop) |
| Post-loop: `y +=` | `v0 * 9 + fetch64(...)` | `v0 + fetch64(...)` (no `* 9`) |
| Post-loop: `x =` | `rotateRight(x + y + v0 + fetch64(...), 37)` | `rotateRight(y - x + v0 + fetch64(...), 37)` |
| Post-loop: `y =` | `rotateRight(y + v1 + fetch64(...), 42)` | `rotateRight(y ^ v1 ^ fetch64(...), 42)` |
| Finalization | `hashLen16(hashLen16(...) + shiftMix(y)*K0 + z, ...)` | `uoH(hashLen16(...) + z - u, uoH(...) ^ x, K2, 31)` |
| Extra variables | no `u` | `u` with swaps `(u,y)` and `(u,z)` |
| Loop mixing | rotateRight(37), rotateRight(42), `^= w1`, `z = rot(z+w0, 33)` | rotateRight(26), `*9`, rot(29), `*mul`, rot(33), rot(30), `w0 ^= x; w0 *= 9`, rot(32), rot(34) |

**uoH()** — finalizer used only in farmhashuo:
```java
static long uoH(long x, long y, long mul, int r) {
    long a = (x ^ y) * mul;
    a ^= (a >>> 47);
    long b = (y ^ a) * mul;
    return Long.rotateRight(b, r) * mul;
}
```

### 4. farmhashte (512+ bytes) — SIMD emulation

The most complex variant. In C++ it uses SSE4.1 intrinsics (`__m128i`). In Java each `__m128i` is represented as a **pair of `long`** values (lo, hi) — 24 variables total for 12 registers.

#### Emulated SIMD operations

| SSE4.1 intrinsic | Java method | Description |
|-------------------|------------|-------------|
| `_mm_add_epi64` | `lo += zL; hi += zH` | Add two 64-bit lanes |
| `_mm_xor_si128` | `lo ^= zL; hi ^= zH` | XOR |
| `_mm_shuffle_epi8` with kShuf | `teShufLo()` / `teShufHi()` | Byte permutation by mask |
| `_mm_mullo_epi32` with kMult | `teMul32()` | 32-bit lane multiplication |
| `_mm_shuffle_epi32(x, 0x39)` | inline code | 32-bit lane rotation |
| `_mm_cvtsi64_si128(n)` | `+ (long) len` / `+ residualHash` | Load scalar into lo half |
| `_mm_set1_epi32(x)` | `x & 0xFFFFFFFFL \| ((x & 0xFFFFFFFFL) << 32)` | Broadcast 32-bit to both lanes |
| swap(a, b) | inline swap via tmp | Exchange two __m128i values |

#### kShuf — mask for `_mm_shuffle_epi8`

Indices: `{1, 3, 7, 0, 13, 14, 2, 12, 9, 6, 15, 8, 5, 10, 11, 4}`

`teShufLo()` and `teShufHi()` implement this permutation byte-by-byte, manually extracting each byte from `srcLo`/`srcHi` and assembling the result.

#### kMult — constant for `_mm_mullo_epi32`

```java
final long KML = 0x343E33EDCC9E2D51L;  // lo: two 32-bit multipliers
final long KMH = 0xBDD633394554FA03L;  // hi: two 32-bit multipliers
```

#### Loop structure

- **256 bytes per iteration** (16 x `Fetch128` = 16 x 16 bytes)
- 12 state variables (d0-d11), each = 2 longs
- Each 16-byte block performs: add, shuffle, xor, mul, swap — different for each of the 16 blocks
- `_mm_mullo_epi32` is applied 3 times per iteration (to d8, d5, d7 — at different points)

#### Residual handling

If `len % 256 != 0`, the remainder is hashed by a recursive `hash64(s, endPos, remaining)` call, and the result is mixed into d8.

#### Finalization

1. `Mul(kMult, Shuf(kShuf, Mul(kMult, d_i)))` for d0, d3, d9, d1
2. Combining: d0+=d11, d3^=d7, d9+=d8, d1+=d10, d4+=d3, d5+=d9, d6^=d1, d2+=d0
3. Serialize 8 __m128i values (d0,d3,d9,d1,d4,d5,d6,d2) into a 128-byte array
4. Final `hash64(t, 0, 128)` — falls into the hashLen65plus path (97-256 bytes)

---

## intHash64 — hashing numeric types

ClickHouse uses `IntHash64Impl::apply` for integers, dates and timestamps:

```java
public static long intHash64(long x) {
    x ^= 0x4CF2D2BAAE6DA887L;  // XOR seed — DO NOT DELETE!
    x ^= (x >>> 33);
    x *= 0xff51afd7ed558ccdL;
    x ^= (x >>> 33);
    x *= 0xc4ceb9fe1a85ec53L;
    x ^= (x >>> 33);
    return x;
}
```

**XOR seed `0x4CF2D2BAAE6DA887L`** — critical detail for ClickHouse compatibility. Without it `intHash64(0)` returns `0`, with it — `4761183170873013810L`. This is **not** standard splitmix64 — it's a ClickHouse modification.

---

## Hashing different data types

| Type | How it's hashed | Example |
|------|----------------|---------|
| BIGINT | `intHash64(value)` | `farmHash64(42)` |
| VARCHAR | `hash64(bytes)` | `farmHash64('hello')` |
| TIMESTAMP | `intHash64(epochMicros / 1_000_000)` | Converted to seconds (ClickHouse DateTime = UInt32 epoch seconds) |
| DATE | `intHash64(daysSinceEpoch)` | Direct hashing of days (ClickHouse Date = UInt16) |

### Multi-argument hashing

For N arguments: sequential combining via `hash128to64(h, next)`:

```java
long h = hashArg(a);
h = combine(h, hashArg(b));  // combine = hash128to64
h = combine(h, hashArg(c));
...
return toResult(h);
```

`hash128to64` — CityHash's Hash128to64:
```java
static long hash128to64(long lo, long hi) {
    final long kMul = 0x9ddfea08eb382d69L;
    long a = (lo ^ hi) * kMul;
    a ^= (a >>> 47);
    long b = (hi ^ a) * kMul;
    b ^= (b >>> 47);
    b *= kMul;
    return b;
}
```

---

## 21 function signatures and `generate_overloads.py`

### Current signatures

Generated by `generate_overloads.py`. Legend: B=BIGINT, V=VARCHAR, T=TIMESTAMP, D=DATE.

| Arity | Signatures |
|-------|-----------|
| 1 | B, V |
| 2 | BB, BT, BD, TB, DB |
| 3 | BBB, BBV, TBV, DBV |
| 4 | BBBB, BBBV, BBTV, BBDV, BBBT, BBBD |
| 6 | BBVVVV, TBVVVV, DBVVVV |

All return `@SqlType("decimal(20,0)")` and are registered as `@ScalarFunction("farm_hash64")`.

### Not all overloads are covered

The current 21 signatures do **not** cover every possible combination of types. If you need `farmHash64(...)` with argument type combinations not listed above, a new overload must be added.

### How to add a new overload

1. **Edit `generate_overloads.py`** — add a new entry to the `SIGNATURES` list:
   ```python
   SIGNATURES = [
       ...
       # Example: 5 arguments (BIGINT, BIGINT, VARCHAR, VARCHAR, VARCHAR)
       ("BBVVV", ["B", "B", "V", "V", "V"]),
   ]
   ```
   - The first element is the **suffix** (type initials concatenated): B=BIGINT, V=VARCHAR, T=TIMESTAMP, D=DATE
   - The second element is a **list of type codes** in argument order

2. **Regenerate the Java file**:
   ```bash
   python generate_overloads.py > src/main/java/io/trino/plugin/farmhash/FarmHashFunctions.java
   ```

3. **Rebuild**: `mvn package`

4. **Test** — verify new overloads against ClickHouse.

### Supported types

| Code | Trino type | Java type | Hashing method |
|------|-----------|-----------|---------------|
| B | BIGINT | `long` | `intHash64(value)` |
| V | VARCHAR | `Slice` | `hash64(bytes)` |
| T | TIMESTAMP | `long` | `intHash64(epochMicros / 1_000_000)` |
| D | DATE | `long` | `intHash64(daysSinceEpoch)` |

To add a **new type** (e.g., FLOAT, DOUBLE), you need to:
1. Add a new entry to `TYPE_INFO` in `generate_overloads.py` with the correct `sql`, `java`, `word`, and `hash` fields
2. Add a corresponding `hashXxx()` helper method in `FarmHashFunctions.java` (in the static helpers section at the top)
3. Verify ClickHouse compatibility — check how ClickHouse's `farmHash64()` handles that type internally

---

## Testing

### Unit tests (`FarmHash64Test.java`)

- Reference vectors from `tecnickcom/farmhash64` (empty string, 1-10 characters, 28, 32 bytes)
- 132 bytes — hashLen65plus path
- 445 bytes — farmhashuo path (expected value `-1358451262817452579L`)
- intHash64: verification with XOR seed (`intHash64(0) = 4761183170873013810L`)
- Determinism tests (65, 200 bytes)

### Integration test

- 33 string values from 0 to 1000 bytes long (covering all code paths)
- 12 boundary integer values
- 5 timestamps, 5 dates
- 20 signatures x 10 random combinations + boundary tests
- 12 NULL tests (Trino only, ClickHouse doesn't support NULL in farmHash64)
- **Result: 233 OK, 0 FAIL, 0 ERR**

---

## Pitfalls and bugs found

### 1. `v0 * 9` vs `v0` in post-loop

**Problem**: farmhashna (line 233 in Java) has `y += v0 * 9 + fetch64(...)`, while farmhashuo (line 353) has `y += v0 + fetch64(...)` **without** `* 9`. This difference is critical — confusing them causes hash mismatches for 257-511 byte strings.

**Verification**: confirmed against `farmhash.cc` source — line 568 (na) vs line 683 (uo).

### 2. Boundary 256 vs 257

`farmhashxo::Hash64` (line 750 of farmhash.cc): `if (len <= 256) return na::Hash64(s, len)`. So **257** is the first length that falls into farmhashuo. In our dispatch: `else if (len <= 256)` -> hashLen65plus, `else if (len < 512)` -> uoHash64WithSeeds.

### 3. Boundary 512 — `<` vs `<=`

farmhashte requires at least 512 bytes for one iteration of the 256-byte loop. Line 58: `else if (len < 512)` — meaning 511 goes to uo, while 512 goes to te.

### 4. `_mm_shuffle_epi32(d8, 0x39)` — not shuffle_epi8

In farmhashte's residual handling, `_mm_shuffle_epi32` (32-bit lane permutation) is used, not `_mm_shuffle_epi8` (byte-level). Imm8 = 0x39 = rotation: `{1, 2, 3, 0}` — i.e., shift 32-bit lanes by 1 position.

```java
long shufLo = (d8L >>> 32) | ((d8H & 0xFFFFFFFFL) << 32);
long shufHi = (d8H >>> 32) | ((d8L & 0xFFFFFFFFL) << 32);
```

### 5. Recursive hash64 call in farmhashte

The remainder `len % 256` is hashed by a regular `hash64()` call, which will fall into hashLen65plus or another variant depending on the remainder length. This is **not** infinite recursion — the remainder is always < 256.

### 6. XOR seed in intHash64

Without `x ^= 0x4CF2D2BAAE6DA887L`, integer hash values won't match ClickHouse. This is **not** standard splitmix64.

### 7. Timestamp — division by 1_000_000

Trino stores timestamps as epoch **microseconds**, ClickHouse DateTime as epoch **seconds** (UInt32). Hence `epochMicros / 1_000_000` before intHash64.

---

## Dependencies and build

- Java 17+, Trino SPI
- `io.airlift.slice.Slice` for string handling
- `io.trino.spi.type.Int128` for DECIMAL(20,0)
- Build: `mvn package` -> JAR -> place in Trino's `plugin/farmhash/` directory

---

## References

- [Google FarmHash](https://github.com/google/farmhash) — original C++ source (`farmhash.cc`)
- [ClickHouse FunctionsHashing.h](https://github.com/ClickHouse/ClickHouse/blob/master/src/Functions/FunctionsHashing.h) — IntHash64Impl, Hash128to64, farmHash64 dispatch
- [tecnickcom/farmhash64](https://github.com/tecnickcom/farmhash64) — reference test vectors
