namespace GermGuardianTray.Protocol;

/// <summary>
/// Reimplements ZEBleDevice.writeDataCarouselToCharacteristic:fixedBlockSize:data:,
/// reverse engineered from disassembly + confirmed against 2026-07-24 phone HCI.
///
/// Each chunk is prefixed with a 1-byte header: the 1-indexed block number. Bit 7 is set
/// on the <b>final</b> block only (phone f010 writes <c>01</c> then <c>82</c>; f011 reads
/// <c>01</c>/<c>02</c>/<c>83</c>). Earlier code had this polarity inverted and produced
/// <c>81</c>… which the device rejected with ATT 0x03.
/// </summary>
public static class DataCarousel
{
    public static List<byte[]> BuildChunks(byte[] data, int fixedBlockSize)
    {
        if (fixedBlockSize <= 0) throw new ArgumentException("fixedBlockSize must be positive");
        if (data.Length > fixedBlockSize * 15) throw new ArgumentException("data too large for carousel (max 15 blocks)");
        if (data.Length == 0) throw new ArgumentException("data must not be empty");

        var numBlocks = (data.Length + fixedBlockSize - 1) / fixedBlockSize;
        var chunks = new List<byte[]>(numBlocks);

        for (var blockIndex = 1; blockIndex <= numBlocks; blockIndex++)
        {
            var isLast = blockIndex == numBlocks;
            // Phone HCI: final block sets 0x80; intermediate blocks are plain 1-indexed numbers.
            byte header = isLast ? (byte)(blockIndex | 0x80) : (byte)blockIndex;

            var offset = (blockIndex - 1) * fixedBlockSize;
            var chunkLen = Math.Min(fixedBlockSize, data.Length - offset);

            var chunk = new byte[1 + chunkLen];
            chunk[0] = header;
            Array.Copy(data, offset, chunk, 1, chunkLen);
            chunks.Add(chunk);
        }

        return chunks;
    }

    /// <summary>
    /// Reimplements ZEBleDevice.readDataCarouselFromCharacteristic:fixedBlockSize:data: -
    /// confirmed via disassembly to be plain sequential characteristic reads (NOT notify/
    /// subscribe), reassembled using the inverse of <see cref="BuildChunks"/>'s header:
    /// low nibble = 1-indexed block number, bit 7 set on the final block.
    /// </summary>
    public static async Task<byte[]> ReadCarouselAsync(Func<Task<byte[]>> readOnce, int maxBlocks = 15)
    {
        var result = new List<byte>();
        for (var i = 0; i < maxBlocks; i++)
        {
            var raw = await readOnce();
            if (raw.Length < 1) throw new InvalidOperationException("Carousel read returned an empty chunk");
            var header = raw[0];
            var isLast = (header & 0x80) != 0;
            result.AddRange(raw.Skip(1));
            if (isLast) return result.ToArray();
        }
        throw new InvalidOperationException("Carousel read exceeded max blocks without a final chunk");
    }
}
