package io.trino.plugin.farmhash;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Tests for FarmHash64 implementation against reference vectors from
 * <a href="https://github.com/tecnickcom/farmhash64">tecnickcom/farmhash64</a>.
 * <p>
 * This implementation produces values identical to:
 * <ul>
 *   <li>Google's farmhashna::Hash64 (the portable variant)</li>
 *   <li>Guava's Hashing.farmHashFingerprint64()</li>
 *   <li>ClickHouse's farmFingerprint64()</li>
 *   <li>ClickHouse's farmHash64() for strings &le; 64 bytes (all builds)
 *       and for all strings on non-SSE4.2 builds</li>
 * </ul>
 */
class FarmHash64Test
{
    // -----------------------------------------------------------------------
    // Reference test vectors from tecnickcom/farmhash64
    // -----------------------------------------------------------------------

    @Test
    void testEmptyString()
    {
        assertEquals(0x9ae16a3b2f90404fL,
                hash64(""),
                "farmHash64('')");
    }

    @Test
    void testSingleChar()
    {
        assertEquals(0xb3454265b6df75e3L, hash64("a"));
    }

    @Test
    void testTwoChars()
    {
        assertEquals(0xaa8d6e5242ada51eL, hash64("ab"));
    }

    @Test
    void testThreeChars()
    {
        assertEquals(0x24a5b3a074e7f369L, hash64("abc"));
    }

    @Test
    void testFourChars()
    {
        assertEquals(0x1a5502de4a1f8101L, hash64("abcd"));
    }

    @Test
    void testFiveChars()
    {
        assertEquals(0xc22f4663e54e04d4L, hash64("abcde"));
    }

    @Test
    void testSixChars()
    {
        assertEquals(0xc329379e6a03c2cdL, hash64("abcdef"));
    }

    @Test
    void testSevenChars()
    {
        assertEquals(0x3c40c92b1ccb7355L, hash64("abcdefg"));
    }

    @Test
    void testEightChars()
    {
        // Boundary: first case that uses fetch64
        assertEquals(0xfee9d22990c82909L, hash64("abcdefgh"));
    }

    @Test
    void testNineChars()
    {
        assertEquals(0x332c8ed4dae5ba42L, hash64("abcdefghi"));
    }

    @Test
    void testDigits()
    {
        assertEquals(0xad052244b781c4ebL, hash64("0123456789"));
    }

    @Test
    void testDigitsWithSpace()
    {
        assertEquals(0x3ef4c03514208c77L, hash64("0123456789 "));
    }

    @Test
    void test28Bytes()
    {
        // 28 bytes → hashLen17to32 path
        assertEquals(0x8eb3808d1ccfc779L,
                hash64("Nepal premier won't resign."));
    }

    @Test
    void test32Bytes()
    {
        // 32 bytes → boundary of hashLen17to32
        assertEquals(0xb944f8a16261e414L,
                hash64("C is as portable as Stonehedge!!"));
    }

    @Test
    void testLoremIpsum445Bytes()
    {
        // 445 bytes → farmhashuo path (257-511 bytes), matching ClickHouse's farmHash64()
        assertEquals(-1358451262817452579L,
                hash64("Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do "
                        + "eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad "
                        + "minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip "
                        + "ex ea commodo consequat. Duis aute irure dolor in reprehenderit in "
                        + "voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur "
                        + "sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt "
                        + "mollit anim id est laborum."));
    }

    @Test
    void testFugacity132Bytes()
    {
        // 132 bytes → exercises hashLen65plus
        assertEquals(0x098eff6958c5e91aL,
                hash64("The fugacity of a constituent in a mixture of gases at a given "
                        + "temperature is proportional to its mole fraction.  Lewis-Randall Rule"));
    }

    // -----------------------------------------------------------------------
    // Determinism tests
    // -----------------------------------------------------------------------

    @Test
    void testDeterminism65Bytes()
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 65; i++) {
            sb.append('a');
        }
        String s = sb.toString();
        assertEquals(hash64(s), hash64(s), "65-byte hash must be deterministic");
    }

    @Test
    void testDeterminism200Bytes()
    {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 200; i++) {
            sb.append((char) ('a' + (i % 26)));
        }
        String s = sb.toString();
        assertEquals(hash64(s), hash64(s), "200-byte hash must be deterministic");
    }

    // -----------------------------------------------------------------------
    // hash128to64 combining
    // -----------------------------------------------------------------------

    @Test
    void testHash128to64Deterministic()
    {
        long h1 = hash64("hello");
        long h2 = hash64("world");
        long combined = FarmHash64.hash128to64(h1, h2);

        assertEquals(combined, FarmHash64.hash128to64(h1, h2));
        assertNotEquals(h1, combined);
        assertNotEquals(h2, combined);
    }

    // -----------------------------------------------------------------------
    // intHash64
    // -----------------------------------------------------------------------

    @Test
    void testIntHash64Zero()
    {
        // With ClickHouse's XOR seed (0x4CF2D2BAAE6DA887L), intHash64(0) != 0
        assertEquals(4761183170873013810L, FarmHash64.intHash64(0));
    }

    @Test
    void testIntHash64Deterministic()
    {
        long r1 = FarmHash64.intHash64(42);
        long r2 = FarmHash64.intHash64(42);
        assertEquals(r1, r2);
        assertNotEquals(0L, r1, "intHash64(42) should not be 0");
    }

    // -----------------------------------------------------------------------
    // Helper
    // -----------------------------------------------------------------------

    private static long hash64(String s)
    {
        return FarmHash64.hash64(s.getBytes(StandardCharsets.UTF_8));
    }
}
