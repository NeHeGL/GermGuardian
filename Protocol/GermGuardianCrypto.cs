using System.Security.Cryptography;

namespace GermGuardianTray.Protocol;

/// <summary>
/// Reimplements the vendor's ZEDataEncoder/ZECommandGenerator/ZECommand encryption,
/// reverse engineered by disassembling the original app's compiled binary (Aplix/Hubea
/// "JM1" BLE SDK). See README.md for how this was derived - none of this is documented
/// anywhere; it comes directly from reading ARM64 disassembly of encodeData:withKey:into:
/// and ZECommand.rawCommand.
/// </summary>
public static class GermGuardianCrypto
{
    /// <summary>
    /// Builds the 10-byte "raw command" header ZECommand.rawCommand produces, then
    /// appends the ASPE payload. Wire captures decrypt to commandCode=0xFF and
    /// functionNumber=0x0001000F (not 1).
    /// </summary>
    public static byte[] BuildRawCommand(uint counter, byte[] aspePayload, byte commandCode = 0xFF, uint functionNumber = 0x0001000Fu)
    {
        var header = new byte[10];
        header[0] = 0x00; // !sendToDevice, sendToDevice is always true -> inverted to 0
        WriteUInt32BE(header, 1, counter);
        header[5] = commandCode;
        WriteUInt32BE(header, 6, functionNumber);

        var result = new byte[10 + aspePayload.Length];
        header.CopyTo(result, 0);
        aspePayload.CopyTo(result, 10);
        return result;
    }

    /// <summary>
    /// Full encodeData:withKey:into: equivalent: wraps rawCommand in [len][data][crc16],
    /// zero-pads to a 16-byte boundary, then encrypts with AES-128-CTR using a fresh
    /// random 16-byte nonce/counter-base prepended in the clear.
    /// </summary>
    public static byte[] Encode(byte[] rawCommand, byte[] key16)
    {
        if (key16.Length != 16) throw new ArgumentException("key must be 16 bytes");
        if (rawCommand.Length is 0 or > 0xFFFD) throw new ArgumentException("rawCommand length out of range");

        var innerLen = rawCommand.Length + 2; // matches BUF[16:18) = dataLen+2 in the disassembly
        var encryptedPortionLen = RoundUp16(innerLen + 4); // +2 length field, +2 crc16
        var totalLen = 16 + encryptedPortionLen;

        var buf = new byte[totalLen];
        var nonce = new byte[16];
        RandomNumberGenerator.Fill(nonce);
        nonce.CopyTo(buf, 0);

        WriteUInt16BE(buf, 16, (ushort)innerLen);
        rawCommand.CopyTo(buf, 18);
        var crc = Crc16(buf, 16, 2 + rawCommand.Length);
        WriteUInt16BE(buf, 18 + rawCommand.Length, crc);
        // remaining bytes (if any) are already zero from `new byte[]`

        using var aes = Aes.Create();
        aes.Key = key16;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();

        var numBlocks = totalLen / 16;
        for (var i = 0; i < numBlocks - 1; i++)
        {
            var counterBlock = (byte[])nonce.Clone();
            AddCounter(counterBlock, i);
            var keystream = new byte[16];
            encryptor.TransformBlock(counterBlock, 0, 16, keystream, 0);

            var blockOffset = (i + 1) * 16;
            for (var b = 0; b < 16; b++)
            {
                buf[blockOffset + b] ^= keystream[b];
            }
        }

        return buf;
    }

    /// <summary>
    /// Inverse of Encode: given the wire bytes (random nonce + CTR ciphertext) and the
    /// key, recovers the original rawCommand bytes (header+ASPE payload), verifying CRC16.
    /// Returns null if the checksum doesn't match.
    /// </summary>
    public static byte[]? Decode(byte[] data, byte[] key16)
    {
        if (key16.Length != 16) throw new ArgumentException("key must be 16 bytes");
        if (data.Length < 16 || data.Length % 16 != 0) return null;

        var buf = (byte[])data.Clone();
        var nonce = data[..16];

        using var aes = Aes.Create();
        aes.Key = key16;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();

        var numBlocks = buf.Length / 16;
        for (var i = 0; i < numBlocks - 1; i++)
        {
            var counterBlock = (byte[])nonce.Clone();
            AddCounter(counterBlock, i);
            var keystream = new byte[16];
            encryptor.TransformBlock(counterBlock, 0, 16, keystream, 0);

            var blockOffset = (i + 1) * 16;
            for (var b = 0; b < 16; b++)
            {
                buf[blockOffset + b] ^= keystream[b];
            }
        }

        var innerLen = ReadUInt16BE(buf, 16);
        var rawLen = innerLen - 2;
        if (rawLen <= 0 || 18 + rawLen + 2 > buf.Length) return null;

        var crc = Crc16(buf, 16, 2 + rawLen);
        var storedCrc = ReadUInt16BE(buf, 18 + rawLen);
        if (crc != storedCrc) return null;

        return buf[18..(18 + rawLen)];
    }

    /// <summary>
    /// AES-128-ECB single-block encrypt (no padding). Used by post-selectKey CRAM:
    /// f005 = EncryptEcbBlock(localKey, deviceChallenge).
    /// </summary>
    public static byte[] EncryptEcbBlock(byte[] key16, byte[] block16)
    {
        if (key16.Length != 16) throw new ArgumentException("key must be 16 bytes");
        if (block16.Length != 16) throw new ArgumentException("block must be 16 bytes");

        using var aes = Aes.Create();
        aes.Key = key16;
        aes.Mode = CipherMode.ECB;
        aes.Padding = PaddingMode.None;
        using var encryptor = aes.CreateEncryptor();
        var ciphertext = new byte[16];
        encryptor.TransformBlock(block16, 0, 16, ciphertext, 0);
        return ciphertext;
    }

    /// <summary>
    /// Obsolete invented priming block (nonce‖counter AES). Real first CRAM is cloud IoTS;
    /// second CRAM after selectKey is EncryptEcbBlock(localKey, challenge). Kept only for
    /// diagnostic probes that still reference it.
    /// </summary>
    public static byte[] BuildCounterSyncBlock(uint counterBase, byte[] key16)
    {
        if (key16.Length != 16) throw new ArgumentException("key must be 16 bytes");
        var plaintext = new byte[16];
        RandomNumberGenerator.Fill(plaintext.AsSpan(0, 12));
        WriteUInt32BE(plaintext, 12, counterBase);
        return EncryptEcbBlock(key16, plaintext);
    }

    /// <summary>Big-endian u32 at offset (used for CRAM challenge counter tails).</summary>
    public static uint ReadUInt32BE(byte[] buf, int offset) =>
        (uint)((buf[offset] << 24) | (buf[offset + 1] << 16) | (buf[offset + 2] << 8) | buf[offset + 3]);

    /// <summary>
    /// Adds `i` to the last byte of the 16-byte counter block, propagating a single
    /// level of carry into the second-to-last byte - matches the (slightly non-standard)
    /// carry handling seen in the disassembly.
    /// </summary>
    private static void AddCounter(byte[] block, int i)
    {
        var sum = block[15] + i;
        if (sum >= 0x100)
        {
            block[14] |= 1;
        }
        block[15] = unchecked((byte)sum);
    }

    private static int RoundUp16(int len) => len % 16 == 0 ? len : len + (16 - len % 16);

    private static void WriteUInt16BE(byte[] buf, int offset, ushort value)
    {
        buf[offset] = (byte)(value >> 8);
        buf[offset + 1] = (byte)value;
    }

    private static ushort ReadUInt16BE(byte[] buf, int offset) =>
        (ushort)((buf[offset] << 8) | buf[offset + 1]);

    private static void WriteUInt32BE(byte[] buf, int offset, uint value)
    {
        buf[offset] = (byte)(value >> 24);
        buf[offset + 1] = (byte)(value >> 16);
        buf[offset + 2] = (byte)(value >> 8);
        buf[offset + 3] = (byte)value;
    }

    /// <summary>
    /// Bit-serial CRC16, poly 0x8408, init 0xFFFF - mirrors the disassembled loop
    /// instruction-for-instruction (mix bit from crc^byteRemaining, shift crc right,
    /// conditionally XOR poly, then shift the byte), rather than the more common
    /// "XOR whole byte upfront" formulation, to avoid any risk of a subtle mismatch.
    /// </summary>
    private static ushort Crc16(byte[] data, int offset, int length)
    {
        ushort crc = 0xFFFF;
        const ushort poly = 0x8408;
        for (var i = 0; i < length; i++)
        {
            byte b = data[offset + i];
            for (var bit = 0; bit < 8; bit++)
            {
                var mix = (byte)((crc ^ b) & 1);
                crc >>= 1;
                if (mix != 0)
                {
                    crc ^= poly;
                }
                b >>= 1;
            }
        }
        return crc;
    }
}
