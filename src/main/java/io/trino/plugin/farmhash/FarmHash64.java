package io.trino.plugin.farmhash;

/**
 * Pure Java implementation of Google's FarmHash, matching ClickHouse's farmHash64().
 * <p>
 * Dispatch (empirically verified against ClickHouse):
 * <ul>
 *   <li>0-32 bytes: farmhashna (HashLen0to16, HashLen17to32)</li>
 *   <li>33-64 bytes: farmhashxo::HashLen33to64</li>
 *   <li>65-96 bytes: farmhashxo::HashLen65to96</li>
 *   <li>97-256 bytes: farmhashna (hashLen65plus)</li>
 *   <li>257-511 bytes: farmhashuo::Hash64WithSeeds(s, len, 81, 0)</li>
 *   <li>512+ bytes: farmhashte::Hash64Long(s, len, K2, K1) — SSE4.1 SIMD emulated in Java</li>
 * </ul>
 * <p>
 * Ported from: <a href="https://github.com/google/farmhash/blob/master/src/farmhash.cc">farmhash.cc</a>
 */
public final class FarmHash64
{
    private FarmHash64() {}

    // Some primes between 2^63 and 2^64 for various uses.
    private static final long K0 = 0xc3a5c85c97cb3127L;
    private static final long K1 = 0xb492b66fbe98f273L;
    private static final long K2 = 0x9ae16a3b2f90404fL;

    /**
     * Computes FarmHash64 for the given byte array.
     * Equivalent to ClickHouse's {@code farmHash64(string_value)}.
     */
    public static long hash64(byte[] s)
    {
        return hash64(s, 0, s.length);
    }

    /**
     * Computes FarmHash64 for a region of the given byte array.
     */
    public static long hash64(byte[] s, int off, int len)
    {
        if (len <= 32) {
            if (len <= 16) {
                return hashLen0to16(s, off, len);
            }
            else {
                return hashLen17to32(s, off, len);
            }
        }
        else if (len <= 64) {
            return hashLen33to64(s, off, len);
        }
        else if (len <= 96) {
            return hashLen65to96(s, off, len);
        }
        else if (len <= 256) {
            return hashLen65plus(s, off, len);
        }
        else if (len < 512) {
            return uoHash64WithSeeds(s, off, len, 81, 0);
        }
        return teHash64Long(s, off, len, K2, K1);
    }

    /**
     * Combines two 64-bit hash values into one.
     * Equivalent to ClickHouse's {@code Hash128to64(uint128_t(lo, hi))}.
     * Used for multi-argument farmHash64 calls.
     */
    public static long hash128to64(long lo, long hi)
    {
        final long kMul = 0x9ddfea08eb382d69L;
        long a = (lo ^ hi) * kMul;
        a ^= (a >>> 47);
        long b = (hi ^ a) * kMul;
        b ^= (b >>> 47);
        b *= kMul;
        return b;
    }

    /**
     * ClickHouse's IntHash64Impl::apply for integer/numeric types.
     * ClickHouse XORs with a seed before applying the splitmix64 finalizer.
     * Source: ClickHouse src/Functions/FunctionsHashing.h — IntHash64Impl::apply.
     */
    public static long intHash64(long x)
    {
        x ^= 0x4CF2D2BAAE6DA887L;
        x ^= (x >>> 33);
        x *= 0xff51afd7ed558ccdL;
        x ^= (x >>> 33);
        x *= 0xc4ceb9fe1a85ec53L;
        x ^= (x >>> 33);
        return x;
    }

    // -----------------------------------------------------------------------
    // Length-specific hash functions
    // -----------------------------------------------------------------------

    private static long hashLen0to16(byte[] s, int off, int len)
    {
        if (len >= 8) {
            long mul = K2 + len * 2L;
            long a = fetch64(s, off) + K2;
            long b = fetch64(s, off + len - 8);
            long c = Long.rotateRight(b, 37) * mul + a;
            long d = (Long.rotateRight(a, 25) + b) * mul;
            return hashLen16(c, d, mul);
        }
        if (len >= 4) {
            long mul = K2 + len * 2L;
            long a = fetch32AsLong(s, off);
            return hashLen16(len + (a << 3), fetch32AsLong(s, off + len - 4), mul);
        }
        if (len > 0) {
            int a = s[off] & 0xFF;
            int b = s[off + (len >>> 1)] & 0xFF;
            int c = s[off + len - 1] & 0xFF;
            int y = a + (b << 8);
            int z = len + (c << 2);
            return shiftMix(Integer.toUnsignedLong(y) * K2
                    ^ Integer.toUnsignedLong(z) * K0) * K2;
        }
        return K2;
    }

    private static long hashLen17to32(byte[] s, int off, int len)
    {
        long mul = K2 + len * 2L;
        long a = fetch64(s, off) * K1;
        long b = fetch64(s, off + 8);
        long c = fetch64(s, off + len - 8) * mul;
        long d = fetch64(s, off + len - 16) * K2;
        return hashLen16(
                Long.rotateRight(a + b, 43) + Long.rotateRight(c, 30) + d,
                a + Long.rotateRight(b + K2, 18) + c,
                mul);
    }

    /**
     * farmhashxo::H32 — hashes 32 bytes with seeds.
     * Used by the farmhashxo variant for strings 33-96 bytes.
     */
    private static long xoH32(byte[] s, int off, long mul, long seed0, long seed1)
    {
        long a = fetch64(s, off) * K1;
        long b = fetch64(s, off + 8);
        long c = fetch64(s, off + 24) * mul;
        long d = fetch64(s, off + 16) * K2;
        long u = Long.rotateRight(a + b, 43) + Long.rotateRight(c, 30) + d + seed0;
        long v = a + Long.rotateRight(b + K2, 18) + c + seed1;
        a = shiftMix((u ^ v) * mul);
        b = shiftMix((v ^ a) * mul);
        return b;
    }

    /**
     * farmhashxo::HashLen33to64 — matches ClickHouse's farmHash64() for 33-64 byte strings.
     */
    private static long hashLen33to64(byte[] s, int off, int len)
    {
        long mul0 = K2 - 30;
        long mul1 = K2 - 30 + 2L * len;
        long h0 = xoH32(s, off, mul0, 0, 0);
        long h1 = xoH32(s, off + len - 32, mul1, 0, 0);
        return ((h1 * mul1) + h0) * mul1;
    }

    /**
     * farmhashxo::HashLen65to96 — matches ClickHouse's farmHash64() for 65-96 byte strings.
     */
    private static long hashLen65to96(byte[] s, int off, int len)
    {
        long mul0 = K2 - 114;
        long mul1 = K2 - 114 + 2L * len;
        long h0 = xoH32(s, off, mul0, 0, 0);
        long h1 = xoH32(s, off + 32, mul1, 0, 0);
        long h2 = xoH32(s, off + len - 32, mul1, h0, h1);
        return (h2 * 9 + (h0 >>> 17) + (h1 >>> 21)) * mul1;
    }

    private static long hashLen65plus(byte[] s, int off, int len)
    {
        final long seed = 81;
        long x = seed;
        long y = seed * K1 + 113;
        long z = shiftMix(y * K2 + 113) * K2;
        long v0 = 0;
        long v1 = 0;
        long w0 = 0;
        long w1 = 0;
        x = x * K2 + fetch64(s, off);

        int end = off + ((len - 1) / 64) * 64;
        int last64 = end + ((len - 1) & 63) - 63;
        int pos = off;

        do {
            x = Long.rotateRight(x + y + v0 + fetch64(s, pos + 8), 37) * K1;
            y = Long.rotateRight(y + v1 + fetch64(s, pos + 48), 42) * K1;
            x ^= w1;
            y += v0 + fetch64(s, pos + 40);
            z = Long.rotateRight(z + w0, 33) * K1;

            // v = WeakHashLen32WithSeeds(s + pos, v1 * K1, x + w0)
            long[] vNew = weakHashLen32WithSeeds(s, pos, v1 * K1, x + w0);
            v0 = vNew[0];
            v1 = vNew[1];

            // w = WeakHashLen32WithSeeds(s + pos + 32, z + w1, y + fetch64(s, pos + 16))
            long[] wNew = weakHashLen32WithSeeds(s, pos + 32, z + w1, y + fetch64(s, pos + 16));
            w0 = wNew[0];
            w1 = wNew[1];

            // swap(z, x)
            long tmp = z;
            z = x;
            x = tmp;

            pos += 64;
        }
        while (pos != end);

        long mul = K1 + ((z & 0xFFL) << 1);
        pos = last64;
        w0 += ((len - 1) & 63);
        v0 += w0;
        w0 += v0;

        x = Long.rotateRight(x + y + v0 + fetch64(s, pos + 8), 37) * mul;
        y = Long.rotateRight(y + v1 + fetch64(s, pos + 48), 42) * mul;
        x ^= w1 * 9;
        y += v0 * 9 + fetch64(s, pos + 40);
        z = Long.rotateRight(z + w0, 33) * mul;

        long[] vFinal = weakHashLen32WithSeeds(s, pos, v1 * mul, x + w0);
        v0 = vFinal[0];
        v1 = vFinal[1];

        long[] wFinal = weakHashLen32WithSeeds(s, pos + 32, z + w1, y + fetch64(s, pos + 16));
        w0 = wFinal[0];
        w1 = wFinal[1];

        // swap(z, x)
        long tmp = z;
        z = x;
        x = tmp;

        return hashLen16(
                hashLen16(v0, w0, mul) + shiftMix(y) * K0 + z,
                hashLen16(v1, w1, mul) + x,
                mul);
    }

    // -----------------------------------------------------------------------
    // farmhashuo — for strings 257-511 bytes
    // -----------------------------------------------------------------------

    /**
     * farmhashuo::H — mixes two values with multiply-xor-shift-rotate.
     */
    private static long uoH(long x, long y, long mul, int r)
    {
        long a = (x ^ y) * mul;
        a ^= (a >>> 47);
        long b = (y ^ a) * mul;
        return Long.rotateRight(b, r) * mul;
    }

    /**
     * farmhashuo::Hash64WithSeeds — for strings 257-511 bytes.
     * Matches ClickHouse's farmHash64() via farmhashxo → farmhashuo chain.
     */
    private static long uoHash64WithSeeds(byte[] s, int off, int len, long seed0, long seed1)
    {
        long x = seed0;
        long y = seed1 * K2 + 113;
        long z = shiftMix(y * K2) * K2;
        long v0 = seed0;
        long v1 = seed1;
        long w0 = 0;
        long w1 = 0;
        long u = x - z;
        x *= K2;
        long mul = K2 + (u & 0x82);

        int end = off + ((len - 1) / 64) * 64;
        int last64 = end + ((len - 1) & 63) - 63;
        int pos = off;

        do {
            long a0 = fetch64(s, pos);
            long a1 = fetch64(s, pos + 8);
            long a2 = fetch64(s, pos + 16);
            long a3 = fetch64(s, pos + 24);
            long a4 = fetch64(s, pos + 32);
            long a5 = fetch64(s, pos + 40);
            long a6 = fetch64(s, pos + 48);
            long a7 = fetch64(s, pos + 56);
            x += a0 + a1;
            y += a2;
            z += a3;
            v0 += a4;
            v1 += a5 + a1;
            w0 += a6;
            w1 += a7;

            x = Long.rotateRight(x, 26);
            x *= 9;
            y = Long.rotateRight(y, 29);
            z *= mul;
            v0 = Long.rotateRight(v0, 33);
            v1 = Long.rotateRight(v1, 30);
            w0 ^= x;
            w0 *= 9;
            z = Long.rotateRight(z, 32);
            z += w1;
            w1 += z;
            z *= 9;
            long tmp = u; u = y; y = tmp; // swap(u, y)

            z += a0 + a6;
            v0 += a2;
            v1 += a3;
            w0 += a4;
            w1 += a5 + a6;
            x += a1;
            y += a7;

            y += v0;
            v0 += x - y;
            v1 += w0;
            w0 += v1;
            w1 += x - y;
            x += w1;
            w1 = Long.rotateRight(w1, 34);
            tmp = u; u = z; z = tmp; // swap(u, z)

            pos += 64;
        }
        while (pos != end);

        pos = last64;
        u *= 9;
        v1 = Long.rotateRight(v1, 28);
        v0 = Long.rotateRight(v0, 20);
        w0 += ((len - 1) & 63);
        u += y;
        y += u;
        x = Long.rotateRight(y - x + v0 + fetch64(s, pos + 8), 37) * mul;
        y = Long.rotateRight(y ^ v1 ^ fetch64(s, pos + 48), 42) * mul;
        x ^= w1 * 9;
        y += v0 + fetch64(s, pos + 40);
        z = Long.rotateRight(z + w0, 33) * mul;

        long[] vFinal = weakHashLen32WithSeeds(s, pos, v1 * mul, x + w0);
        v0 = vFinal[0];
        v1 = vFinal[1];

        long[] wFinal = weakHashLen32WithSeeds(s, pos + 32, z + w1, y + fetch64(s, pos + 16));
        w0 = wFinal[0];
        w1 = wFinal[1];

        return uoH(hashLen16(v0 + x, w0 ^ y, mul) + z - u,
                uoH(v1 + y, w1 + z, K2, 30) ^ x,
                K2, 31);
    }

    // -----------------------------------------------------------------------
    // farmhashte — for strings >= 512 bytes (SSE4.1 SIMD emulated in Java)
    // -----------------------------------------------------------------------

    /**
     * Emulates _mm_shuffle_epi8(src, kShuf) — returns low 8 bytes.
     * kShuf indices: {1, 3, 7, 0, 13, 14, 2, 12, 9, 6, 15, 8, 5, 10, 11, 4}
     */
    private static long teShufLo(long srcLo, long srcHi)
    {
        return ((srcLo >>> 8) & 0xFFL)
                | (((srcLo >>> 24) & 0xFFL) << 8)
                | (((srcLo >>> 56) & 0xFFL) << 16)
                | ((srcLo & 0xFFL) << 24)
                | (((srcHi >>> 40) & 0xFFL) << 32)
                | (((srcHi >>> 48) & 0xFFL) << 40)
                | (((srcLo >>> 16) & 0xFFL) << 48)
                | (((srcHi >>> 32) & 0xFFL) << 56);
    }

    /**
     * Emulates _mm_shuffle_epi8(src, kShuf) — returns high 8 bytes.
     */
    private static long teShufHi(long srcLo, long srcHi)
    {
        return ((srcHi >>> 8) & 0xFFL)
                | (((srcLo >>> 48) & 0xFFL) << 8)
                | (((srcHi >>> 56) & 0xFFL) << 16)
                | ((srcHi & 0xFFL) << 24)
                | (((srcLo >>> 40) & 0xFFL) << 32)
                | (((srcHi >>> 16) & 0xFFL) << 40)
                | (((srcHi >>> 24) & 0xFFL) << 48)
                | (((srcLo >>> 32) & 0xFFL) << 56);
    }

    /**
     * Emulates _mm_mullo_epi32: multiplies two 32-bit lanes, keeps low 32 bits each.
     */
    private static long teMul32(long x, long y)
    {
        long x0 = x & 0xFFFFFFFFL;
        long x1 = x >>> 32;
        long y0 = y & 0xFFFFFFFFL;
        long y1 = y >>> 32;
        return ((x0 * y0) & 0xFFFFFFFFL) | (((x1 * y1) & 0xFFFFFFFFL) << 32);
    }

    /**
     * farmhashte::Hash64Long — for strings >= 512 bytes.
     * Emulates SSE4.1 SIMD in pure Java. Each __m128i is two longs (lo, hi).
     */
    @SuppressWarnings("MethodLength")
    private static long teHash64Long(byte[] s, int off, int len, long seed0, long seed1)
    {
        // kMult constant for _mm_mullo_epi32
        final long KML = 0x343E33EDCC9E2D51L;
        final long KMH = 0xBDD633394554FA03L;

        long seed2 = (seed0 + 113) * (seed1 + 9);
        long seed3 = (Long.rotateRight(seed0, 23) + 27) * (Long.rotateRight(seed1, 30) + 111);

        // d0-d11: each __m128i as (Lo, Hi)
        long d0L = seed0, d0H = 0;
        long d1L = seed1, d1H = 0;
        long d2L = teShufLo(d0L, d0H), d2H = teShufHi(d0L, d0H);
        long d3L = teShufLo(d1L, d1H), d3H = teShufHi(d1L, d1H);
        long d4L = d0L ^ d1L, d4H = d0H ^ d1H;
        long d5L = d1L ^ d2L, d5H = d1H ^ d2H;
        long d6L = d2L ^ d4L, d6H = d2H ^ d4H;
        long s2hi = (seed2 >>> 32) & 0xFFFFFFFFL;
        long set1s2hi = s2hi | (s2hi << 32);
        long d7L = set1s2hi, d7H = set1s2hi;
        long d8L = teMul32(KML, d2L), d8H = teMul32(KMH, d2H);
        long s3hi = (seed3 >>> 32) & 0xFFFFFFFFL;
        long set1s3hi = s3hi | (s3hi << 32);
        long d9L = set1s3hi, d9H = set1s3hi;
        long s3lo = seed3 & 0xFFFFFFFFL;
        long set1s3 = s3lo | (s3lo << 32);
        long d10L = set1s3, d10H = set1s3;
        long s2lo = seed2 & 0xFFFFFFFFL;
        long set1s2 = s2lo | (s2lo << 32);
        long d11L = d2L + set1s2, d11H = d2H + set1s2;

        int endPos = off + (len & ~255);
        int pos = off;
        long tmpL, tmpH, zL, zH;

        do {
            // z = Fetch128(s)
            zL = fetch64(s, pos); zH = fetch64(s, pos + 8);
            d0L += zL; d0H += zH;
            tmpL = teShufLo(d1L, d1H); tmpH = teShufHi(d1L, d1H); d1L = tmpL; d1H = tmpH;
            d2L ^= d0L; d2H ^= d0H;
            d4L ^= zL; d4H ^= zH;
            d4L ^= d1L; d4H ^= d1H;
            tmpL = d0L; tmpH = d0H; d0L = d6L; d0H = d6H; d6L = tmpL; d6H = tmpH;

            // z = Fetch128(s + 16)
            zL = fetch64(s, pos + 16); zH = fetch64(s, pos + 24);
            d5L += zL; d5H += zH;
            tmpL = teShufLo(d6L, d6H); tmpH = teShufHi(d6L, d6H); d6L = tmpL; d6H = tmpH;
            tmpL = teShufLo(d8L, d8H); tmpH = teShufHi(d8L, d8H); d8L = tmpL; d8H = tmpH;
            d7L ^= d5L; d7H ^= d5H;
            d0L ^= zL; d0H ^= zH;
            d0L ^= d6L; d0H ^= d6H;
            tmpL = d5L; tmpH = d5H; d5L = d11L; d5H = d11H; d11L = tmpL; d11H = tmpH;

            // z = Fetch128(s + 32)
            zL = fetch64(s, pos + 32); zH = fetch64(s, pos + 40);
            d1L += zL; d1H += zH;
            tmpL = teShufLo(d2L, d2H); tmpH = teShufHi(d2L, d2H); d2L = tmpL; d2H = tmpH;
            tmpL = teShufLo(d4L, d4H); tmpH = teShufHi(d4L, d4H); d4L = tmpL; d4H = tmpH;
            d5L ^= zL; d5H ^= zH;
            d5L ^= d2L; d5H ^= d2H;
            tmpL = d10L; tmpH = d10H; d10L = d4L; d10H = d4H; d4L = tmpL; d4H = tmpH;

            // z = Fetch128(s + 48)
            zL = fetch64(s, pos + 48); zH = fetch64(s, pos + 56);
            d6L += zL; d6H += zH;
            tmpL = teShufLo(d7L, d7H); tmpH = teShufHi(d7L, d7H); d7L = tmpL; d7H = tmpH;
            tmpL = teShufLo(d0L, d0H); tmpH = teShufHi(d0L, d0H); d0L = tmpL; d0H = tmpH;
            d8L ^= d6L; d8H ^= d6H;
            d1L ^= zL; d1H ^= zH;
            d1L += d7L; d1H += d7H;

            // z = Fetch128(s + 64)
            zL = fetch64(s, pos + 64); zH = fetch64(s, pos + 72);
            d2L += zL; d2H += zH;
            tmpL = teShufLo(d5L, d5H); tmpH = teShufHi(d5L, d5H); d5L = tmpL; d5H = tmpH;
            d4L += d2L; d4H += d2H;
            d6L ^= zL; d6H ^= zH;
            d6L ^= d11L; d6H ^= d11H;
            tmpL = d8L; tmpH = d8H; d8L = d2L; d8H = d2H; d2L = tmpL; d2H = tmpH;

            // z = Fetch128(s + 80)
            zL = fetch64(s, pos + 80); zH = fetch64(s, pos + 88);
            d7L ^= zL; d7H ^= zH;
            tmpL = teShufLo(d8L, d8H); tmpH = teShufHi(d8L, d8H); d8L = tmpL; d8H = tmpH;
            tmpL = teShufLo(d1L, d1H); tmpH = teShufHi(d1L, d1H); d1L = tmpL; d1H = tmpH;
            d0L += d7L; d0H += d7H;
            d2L += zL; d2H += zH;
            d2L += d8L; d2H += d8H;
            tmpL = d1L; tmpH = d1H; d1L = d7L; d1H = d7H; d7L = tmpL; d7H = tmpH;

            // z = Fetch128(s + 96)
            zL = fetch64(s, pos + 96); zH = fetch64(s, pos + 104);
            tmpL = teShufLo(d4L, d4H); tmpH = teShufHi(d4L, d4H); d4L = tmpL; d4H = tmpH;
            tmpL = teShufLo(d6L, d6H); tmpH = teShufHi(d6L, d6H); d6L = tmpL; d6H = tmpH;
            d8L = teMul32(KML, d8L); d8H = teMul32(KMH, d8H);
            d5L ^= d11L; d5H ^= d11H;
            d7L ^= zL; d7H ^= zH;
            d7L += d4L; d7H += d4H;
            tmpL = d6L; tmpH = d6H; d6L = d0L; d6H = d0H; d0L = tmpL; d0H = tmpH;

            // z = Fetch128(s + 112)
            zL = fetch64(s, pos + 112); zH = fetch64(s, pos + 120);
            d8L += zL; d8H += zH;
            tmpL = teShufLo(d0L, d0H); tmpH = teShufHi(d0L, d0H); d0L = tmpL; d0H = tmpH;
            tmpL = teShufLo(d2L, d2H); tmpH = teShufHi(d2L, d2H); d2L = tmpL; d2H = tmpH;
            d1L ^= d8L; d1H ^= d8H;
            d10L ^= zL; d10H ^= zH;
            d10L ^= d0L; d10H ^= d0H;
            tmpL = d11L; tmpH = d11H; d11L = d5L; d11H = d5H; d5L = tmpL; d5H = tmpH;

            // z = Fetch128(s + 128)
            zL = fetch64(s, pos + 128); zH = fetch64(s, pos + 136);
            d4L += zL; d4H += zH;
            tmpL = teShufLo(d5L, d5H); tmpH = teShufHi(d5L, d5H); d5L = tmpL; d5H = tmpH;
            tmpL = teShufLo(d7L, d7H); tmpH = teShufHi(d7L, d7H); d7L = tmpL; d7H = tmpH;
            d6L += d4L; d6H += d4H;
            d8L ^= zL; d8H ^= zH;
            d8L ^= d5L; d8H ^= d5H;
            tmpL = d4L; tmpH = d4H; d4L = d10L; d4H = d10H; d10L = tmpL; d10H = tmpH;

            // z = Fetch128(s + 144)
            zL = fetch64(s, pos + 144); zH = fetch64(s, pos + 152);
            d0L += zL; d0H += zH;
            tmpL = teShufLo(d1L, d1H); tmpH = teShufHi(d1L, d1H); d1L = tmpL; d1H = tmpH;
            d2L += d0L; d2H += d0H;
            d4L ^= zL; d4H ^= zH;
            d4L ^= d1L; d4H ^= d1H;

            // z = Fetch128(s + 160)
            zL = fetch64(s, pos + 160); zH = fetch64(s, pos + 168);
            d5L += zL; d5H += zH;
            tmpL = teShufLo(d6L, d6H); tmpH = teShufHi(d6L, d6H); d6L = tmpL; d6H = tmpH;
            tmpL = teShufLo(d8L, d8H); tmpH = teShufHi(d8L, d8H); d8L = tmpL; d8H = tmpH;
            d7L ^= d5L; d7H ^= d5H;
            d0L ^= zL; d0H ^= zH;
            d0L ^= d6L; d0H ^= d6H;
            tmpL = d2L; tmpH = d2H; d2L = d8L; d2H = d8H; d8L = tmpL; d8H = tmpH;

            // z = Fetch128(s + 176)
            zL = fetch64(s, pos + 176); zH = fetch64(s, pos + 184);
            d1L += zL; d1H += zH;
            tmpL = teShufLo(d2L, d2H); tmpH = teShufHi(d2L, d2H); d2L = tmpL; d2H = tmpH;
            tmpL = teShufLo(d4L, d4H); tmpH = teShufHi(d4L, d4H); d4L = tmpL; d4H = tmpH;
            d5L = teMul32(KML, d5L); d5H = teMul32(KMH, d5H);
            d5L ^= zL; d5H ^= zH;
            d5L ^= d2L; d5H ^= d2H;
            tmpL = d7L; tmpH = d7H; d7L = d1L; d7H = d1H; d1L = tmpL; d1H = tmpH;

            // z = Fetch128(s + 192)
            zL = fetch64(s, pos + 192); zH = fetch64(s, pos + 200);
            d6L += zL; d6H += zH;
            tmpL = teShufLo(d7L, d7H); tmpH = teShufHi(d7L, d7H); d7L = tmpL; d7H = tmpH;
            tmpL = teShufLo(d0L, d0H); tmpH = teShufHi(d0L, d0H); d0L = tmpL; d0H = tmpH;
            d8L += d6L; d8H += d6H;
            d1L ^= zL; d1H ^= zH;
            d1L ^= d7L; d1H ^= d7H;
            tmpL = d0L; tmpH = d0H; d0L = d6L; d0H = d6H; d6L = tmpL; d6H = tmpH;

            // z = Fetch128(s + 208)
            zL = fetch64(s, pos + 208); zH = fetch64(s, pos + 216);
            d2L += zL; d2H += zH;
            tmpL = teShufLo(d5L, d5H); tmpH = teShufHi(d5L, d5H); d5L = tmpL; d5H = tmpH;
            d4L ^= d2L; d4H ^= d2H;
            d6L ^= zL; d6H ^= zH;
            d6L ^= d9L; d6H ^= d9H;
            tmpL = d5L; tmpH = d5H; d5L = d11L; d5H = d11H; d11L = tmpL; d11H = tmpH;

            // z = Fetch128(s + 224)
            zL = fetch64(s, pos + 224); zH = fetch64(s, pos + 232);
            d7L += zL; d7H += zH;
            tmpL = teShufLo(d8L, d8H); tmpH = teShufHi(d8L, d8H); d8L = tmpL; d8H = tmpH;
            tmpL = teShufLo(d1L, d1H); tmpH = teShufHi(d1L, d1H); d1L = tmpL; d1H = tmpH;
            d0L ^= d7L; d0H ^= d7H;
            d2L ^= zL; d2H ^= zH;
            d2L ^= d8L; d2H ^= d8H;
            tmpL = d10L; tmpH = d10H; d10L = d4L; d10H = d4H; d4L = tmpL; d4H = tmpH;

            // z = Fetch128(s + 240)
            zL = fetch64(s, pos + 240); zH = fetch64(s, pos + 248);
            d3L += zL; d3H += zH;
            tmpL = teShufLo(d4L, d4H); tmpH = teShufHi(d4L, d4H); d4L = tmpL; d4H = tmpH;
            tmpL = teShufLo(d6L, d6H); tmpH = teShufHi(d6L, d6H); d6L = tmpL; d6H = tmpH;
            d7L = teMul32(KML, d7L); d7H = teMul32(KMH, d7H);
            d5L += d3L; d5H += d3H;
            d7L ^= zL; d7H ^= zH;
            d7L ^= d4L; d7H ^= d4H;
            tmpL = d3L; tmpH = d3H; d3L = d9L; d3H = d9H; d9L = tmpL; d9H = tmpH;

            pos += 256;
        }
        while (pos != endPos);

        // d6 = Add(Mul(kMult, d6), _mm_cvtsi64_si128(n))
        d6L = teMul32(KML, d6L) + (long) len;
        d6H = teMul32(KMH, d6H);

        int remaining = len % 256;
        if (remaining != 0) {
            // d7 = Add(_mm_shuffle_epi32(d8, 0x39), d7)
            long shufLo = (d8L >>> 32) | ((d8H & 0xFFFFFFFFL) << 32);
            long shufHi = (d8H >>> 32) | ((d8L & 0xFFFFFFFFL) << 32);
            d7L += shufLo;
            d7H += shufHi;
            // d8 = Add(Mul(kMult, d8), _mm_cvtsi64_si128(farmhashxo::Hash64(s, n % 256)))
            long residualHash = hash64(s, endPos, remaining);
            d8L = teMul32(KML, d8L) + residualHash;
            d8H = teMul32(KMH, d8H);
        }

        // Final mixing: d_i = Mul(kMult, Shuf(kShuf, Mul(kMult, d_i))) for d0, d3, d9, d1
        d0L = teMul32(KML, d0L); d0H = teMul32(KMH, d0H);
        tmpL = teShufLo(d0L, d0H); tmpH = teShufHi(d0L, d0H);
        d0L = teMul32(KML, tmpL); d0H = teMul32(KMH, tmpH);

        d3L = teMul32(KML, d3L); d3H = teMul32(KMH, d3H);
        tmpL = teShufLo(d3L, d3H); tmpH = teShufHi(d3L, d3H);
        d3L = teMul32(KML, tmpL); d3H = teMul32(KMH, tmpH);

        d9L = teMul32(KML, d9L); d9H = teMul32(KMH, d9H);
        tmpL = teShufLo(d9L, d9H); tmpH = teShufHi(d9L, d9H);
        d9L = teMul32(KML, tmpL); d9H = teMul32(KMH, tmpH);

        d1L = teMul32(KML, d1L); d1H = teMul32(KMH, d1H);
        tmpL = teShufLo(d1L, d1H); tmpH = teShufHi(d1L, d1H);
        d1L = teMul32(KML, tmpL); d1H = teMul32(KMH, tmpH);

        // Combine
        d0L += d11L; d0H += d11H;
        d3L ^= d7L; d3H ^= d7H;
        d9L += d8L; d9H += d8H;
        d1L += d10L; d1H += d10H;
        d4L += d3L; d4H += d3H;
        d5L += d9L; d5H += d9H;
        d6L ^= d1L; d6H ^= d1H;
        d2L += d0L; d2H += d0H;

        // Serialize t[8] = {d0, d3, d9, d1, d4, d5, d6, d2} to 128-byte array
        byte[] t = new byte[128];
        storeLongLE(t, 0, d0L); storeLongLE(t, 8, d0H);
        storeLongLE(t, 16, d3L); storeLongLE(t, 24, d3H);
        storeLongLE(t, 32, d9L); storeLongLE(t, 40, d9H);
        storeLongLE(t, 48, d1L); storeLongLE(t, 56, d1H);
        storeLongLE(t, 64, d4L); storeLongLE(t, 72, d4H);
        storeLongLE(t, 80, d5L); storeLongLE(t, 88, d5H);
        storeLongLE(t, 96, d6L); storeLongLE(t, 104, d6H);
        storeLongLE(t, 112, d2L); storeLongLE(t, 120, d2H);

        return hash64(t, 0, 128);
    }

    /** Writes a long in little-endian order to byte array. */
    private static void storeLongLE(byte[] dst, int pos, long val)
    {
        dst[pos] = (byte) val;
        dst[pos + 1] = (byte) (val >>> 8);
        dst[pos + 2] = (byte) (val >>> 16);
        dst[pos + 3] = (byte) (val >>> 24);
        dst[pos + 4] = (byte) (val >>> 32);
        dst[pos + 5] = (byte) (val >>> 40);
        dst[pos + 6] = (byte) (val >>> 48);
        dst[pos + 7] = (byte) (val >>> 56);
    }

    // -----------------------------------------------------------------------
    // Helper functions
    // -----------------------------------------------------------------------

    /**
     * WeakHashLen32WithSeeds: hashes 32 bytes from s[pos..pos+31] with two seed values.
     * Returns a pair [first, second].
     */
    private static long[] weakHashLen32WithSeeds(byte[] s, int pos, long a, long b)
    {
        long w = fetch64(s, pos);
        long x = fetch64(s, pos + 8);
        long y = fetch64(s, pos + 16);
        long z = fetch64(s, pos + 24);
        a += w;
        b = Long.rotateRight(b + a + z, 21);
        long c = a;
        a += x;
        a += y;
        b += Long.rotateRight(a, 44);
        return new long[] {a + z, b + c};
    }

    private static long shiftMix(long val)
    {
        return val ^ (val >>> 47);
    }

    private static long hashLen16(long u, long v, long mul)
    {
        long a = (u ^ v) * mul;
        a ^= (a >>> 47);
        long b = (v ^ a) * mul;
        b ^= (b >>> 47);
        b *= mul;
        return b;
    }

    // -----------------------------------------------------------------------
    // Little-endian byte reading
    // -----------------------------------------------------------------------

    /** Reads 8 bytes in little-endian order as a long. */
    private static long fetch64(byte[] s, int pos)
    {
        return (s[pos] & 0xFFL)
                | ((s[pos + 1] & 0xFFL) << 8)
                | ((s[pos + 2] & 0xFFL) << 16)
                | ((s[pos + 3] & 0xFFL) << 24)
                | ((s[pos + 4] & 0xFFL) << 32)
                | ((s[pos + 5] & 0xFFL) << 40)
                | ((s[pos + 6] & 0xFFL) << 48)
                | ((s[pos + 7] & 0xFFL) << 56);
    }

    /** Reads 4 bytes in little-endian order, zero-extended to long (matches C uint32_t -> uint64_t promotion). */
    private static long fetch32AsLong(byte[] s, int pos)
    {
        return (s[pos] & 0xFFL)
                | ((s[pos + 1] & 0xFFL) << 8)
                | ((s[pos + 2] & 0xFFL) << 16)
                | ((s[pos + 3] & 0xFFL) << 24);
    }
}
