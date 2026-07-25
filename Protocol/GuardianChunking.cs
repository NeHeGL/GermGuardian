namespace GermGuardianTray.Protocol;

/// <summary>
/// The custom BLE-chunk framing the real app wraps every encrypted payload in when
/// writing to the data channel (00000012) or receiving on 00000010 - a 3-byte header per
/// ATT write/notification that this project didn't know about until real traffic from the
/// phone app was captured (sysdiagnose + PacketLogger) and decrypted. See README.md's "The
/// real protocol" section for the full derivation and a worked example from the capture.
/// </summary>
public static class GuardianChunking
{
    /// <summary>ATT_MTU(23) - 3 (ATT opcode+handle) - 3 (this header) = 17, matching every
    /// chunk observed in the real capture.</summary>
    public const int MaxPayloadPerChunk = 17;

    /// <summary>
    /// The <c>sequence</c> byte passed to <see cref="BuildChunks"/> is masked into 6 wire
    /// bits here (0-63) - that part of the wire format is real. But the *caller's* chosen
    /// range for that value is not: live hardware (session.log, 2026-07-19, six independent
    /// connections) showed the purifier deterministically stops ACKing the instant this
    /// value reaches 16, consistent with a firmware reassembly table indexed by only the
    /// low 4 bits. `UI/MainForm.cs`'s `SendCommandAsync` wraps its rolling sequence counter
    /// through 1..15 for exactly this reason - see REVERSE_ENGINEERING.md's "Vendor BLE
    /// chunk framing" section. Do not widen that wrap back toward 63 without re-testing.
    /// </summary>
    public const byte MaxSafeSequence = 15;

    public readonly record struct ChunkHeader(bool IsFirst, bool IsLast, byte Sequence, byte Index, byte PayloadLength);

    /// <summary>Splits an already-encrypted buffer into framed chunks ready to write in order.</summary>
    public static List<byte[]> BuildChunks(byte[] data, byte sequence)
    {
        var chunks = new List<byte[]>();
        var totalChunks = Math.Max(1, (int)Math.Ceiling(data.Length / (double)MaxPayloadPerChunk));
        for (var index = 0; index < totalChunks; index++)
        {
            var offset = index * MaxPayloadPerChunk;
            var len = Math.Min(MaxPayloadPerChunk, data.Length - offset);
            var isFirst = index == 0;
            var isLast = index == totalChunks - 1;
            // role bits observed in the capture: 0b10=first, 0b00=middle, 0b01=last.
            // A single-chunk message (both first and last) would be 0b11 - never observed
            // (every real message needed 3+ chunks), inferred by treating first/last as
            // independent flags rather than a 3-way enum.
            var role = (byte)((isFirst ? 0b10 : 0) | (isLast ? 0b01 : 0));
            var chunk = new byte[3 + len];
            chunk[0] = (byte)((role << 6) | (sequence & 0x3F));
            chunk[1] = (byte)index;
            chunk[2] = (byte)len;
            Array.Copy(data, offset, chunk, 3, len);
            chunks.Add(chunk);
        }
        return chunks;
    }

    public static ChunkHeader ParseHeader(byte[] chunk)
    {
        var b0 = chunk[0];
        var role = (byte)(b0 >> 6);
        return new ChunkHeader(
            IsFirst: (role & 0b10) != 0,
            IsLast: (role & 0b01) != 0,
            Sequence: (byte)(b0 & 0x3F),
            Index: chunk[1],
            PayloadLength: chunk[2]);
    }

    public static byte[] StripHeader(byte[] chunk) => chunk[3..];
}
