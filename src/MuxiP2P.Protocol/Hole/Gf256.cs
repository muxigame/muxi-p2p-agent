using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.Arm;
using System.Runtime.Intrinsics.X86;

namespace BatterMC.Protocol;

/// <summary>Arithmetic in GF(256) (polynomial 0x11D) for <see cref="WindowEncoder"/> and <see cref="WindowDecoder"/>.</summary>
public static class Gf256
{
    private static readonly byte[] Exp = new byte[512];
    private static readonly byte[] Log = new byte[256];

    /// <summary>Per factor c: c*0..15, then c*0x00,0x10..0xF0 — the two tables a byte shuffle needs.</summary>
    private static readonly byte[] Nibbles = new byte[256 * 32];

    static Gf256()
    {
        var x = 1;
        for (var i = 0; i < 255; i++)
        {
            Exp[i] = Exp[i + 255] = (byte)x;
            Log[x] = (byte)i;
            x <<= 1;
            if (x > 255) x ^= 0x11D;
        }
        for (var c = 0; c < 256; c++)
            for (var n = 0; n < 16; n++)
            {
                Nibbles[c * 32 + n] = Mul((byte)c, (byte)n);
                Nibbles[c * 32 + 16 + n] = Mul((byte)c, (byte)(n << 4));
            }
    }

    public static byte Mul(byte a, byte b) => a == 0 || b == 0 ? (byte)0 : Exp[Log[a] + Log[b]];

    /// <summary>1/a; a must not be 0.</summary>
    public static byte Inv(byte a) => Exp[255 - Log[a]];

    /// <summary>target += c * source, over the length of <paramref name="source"/>.</summary>
    public static void MulAdd(Span<byte> target, ReadOnlySpan<byte> source, byte c)
    {
        if (c == 0) return;
        target = target[..source.Length];
        var i = 0;
        if (Vector128.IsHardwareAccelerated && source.Length >= 16)
        {
            ref var t = ref MemoryMarshal.GetReference(target);
            ref var s = ref MemoryMarshal.GetReference(source);
            var low = Vector128.LoadUnsafe(ref Nibbles[c * 32]);
            var high = Vector128.LoadUnsafe(ref Nibbles[c * 32 + 16]);
            var mask = Vector128.Create((byte)0x0F);
            for (; i + 16 <= source.Length; i += 16)
            {
                var x = Vector128.LoadUnsafe(ref s, (nuint)i);
                var product = Lookup(low, x & mask) ^ Lookup(high, Vector128.ShiftRightLogical(x, 4) & mask);
                (Vector128.LoadUnsafe(ref t, (nuint)i) ^ product).StoreUnsafe(ref t, (nuint)i);
            }
        }
        var row = Nibbles.AsSpan(c * 32, 32);
        for (; i < source.Length; i++)
            target[i] ^= (byte)(row[source[i] & 15] ^ row[16 + (source[i] >> 4)]);
    }

    /// <summary>row *= c.</summary>
    public static void Scale(Span<byte> row, byte c)
    {
        if (c == 1) return;
        var table = Nibbles.AsSpan(c * 32, 32);
        for (var i = 0; i < row.Length; i++)
            row[i] = (byte)(table[row[i] & 15] ^ table[16 + (row[i] >> 4)]);
    }

    private static Vector128<byte> Lookup(Vector128<byte> table, Vector128<byte> index) =>
        Ssse3.IsSupported ? Ssse3.Shuffle(table, index)
        : AdvSimd.Arm64.IsSupported ? AdvSimd.Arm64.VectorTableLookup(table, index)
        : Vector128.Shuffle(table, index);
}
