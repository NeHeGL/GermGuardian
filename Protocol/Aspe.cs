namespace GermGuardianTray.Protocol;

/// <summary>
/// Port of the "ASPE" (Aplix Serial Packet Exchange) framing used by the original
/// GermGuardian/Hubea app (see js/aspe.js in the reversed app source).
/// Frame layout: [packetLength][seqNo][type][...payload][checksum]
/// checksum = sum of all preceding bytes in the frame, mod 256.
/// </summary>
public static class Aspe
{
    public enum MessageType : byte
    {
        SetData = 0x01,
        GetData = 0x02,
        EnableReport = 0x03,
        InputReport = 0x04,
        OutputReport = 0x05,
        SetIdle = 0xEC,
        Rest = 0xED,
        Response = 0xEE,
        DataResponse = 0xEF,
    }

    public enum ResponseType : byte
    {
        Success = 0x01,
        ErrInvalidMessageType = 0x02,
        ErrInvalidDataType = 0x03,
        ErrInvalidParameter = 0x04,
        ErrUnsupportedRequest = 0x05,
        ErrRequestRejected = 0x06,
        ErrChecksum = 0x07,
        ErrUnknown = 0x08,
        ErrFatal = 0x09,
    }

    public sealed class AspeException(string message) : Exception(message);

    public sealed class Message
    {
        public byte PacketLength { get; private set; }
        public byte SeqNo { get; private set; }
        public MessageType Type { get; private set; }
        public byte[] Raw { get; private set; } = [];

        public static Message Fetch(byte[] data)
        {
            var msg = new Message
            {
                PacketLength = data[0],
                SeqNo = data[1],
                Type = (MessageType)data[2],
                Raw = data,
            };
            return msg;
        }

        public bool IsValidChecksum()
        {
            var sum = 0;
            for (var i = 0; i < Raw.Length - 1; i++)
            {
                sum = (sum + Raw[i]) & 0xFF;
            }
            return sum == Raw[^1];
        }

        /// <summary>Payload bytes, excluding the 3-byte header and trailing checksum.</summary>
        public byte[]? GetPayload()
        {
            const int top = 3;
            var end = PacketLength;
            if (top <= end && end <= Raw.Length)
            {
                return Raw[top..end];
            }
            return null;
        }

        /// <summary>For RESPONSE messages: the single response-type byte.</summary>
        public ResponseType? GetResponse()
        {
            if (Type != MessageType.Response) return null;
            var payload = GetPayload();
            if (payload is { Length: > 0 }) return (ResponseType)payload[0];
            return null;
        }

        /// <summary>For DATA_RESPONSE messages: pairs of (dataType, responseType).</summary>
        public List<(byte DataType, ResponseType ResponseType)>? GetDataResponse()
        {
            if (Type != MessageType.DataResponse) return null;
            var payload = GetPayload() ?? [];
            var result = new List<(byte, ResponseType)>();
            for (var i = 0; i + 1 < payload.Length; i += 2)
            {
                result.Add((payload[i], (ResponseType)payload[i + 1]));
            }
            return result;
        }

        /// <summary>For SET_DATA/INPUT_REPORT messages: list of (dataType, payload) blocks.</summary>
        public List<(byte DataType, byte[] Payload)>? GetReportData()
        {
            if (Type != MessageType.SetData && Type != MessageType.InputReport) return null;
            var payload = GetPayload() ?? [];
            var result = new List<(byte, byte[])>();
            var readPos = 0;
            while (readPos < payload.Length)
            {
                var dataLength = payload[readPos++];
                if (dataLength == 0) break;
                if (readPos + dataLength <= payload.Length)
                {
                    var dataType = payload[readPos];
                    var blockPayload = payload[(readPos + 1)..(readPos + dataLength)];
                    result.Add((dataType, blockPayload));
                }
                readPos += dataLength;
            }
            return result;
        }
    }

    /// <summary>
    /// Reads exactly one message from the front of <paramref name="data"/>.
    /// Returns the message and the number of bytes consumed, or null if the buffer
    /// doesn't yet contain a complete frame (caller should wait for more bytes).
    /// Throws AspeException on a malformed/invalid-checksum frame.
    /// </summary>
    public static (Message Message, int BytesConsumed)? FetchMessage(byte[] data)
    {
        var offset = 0;
        // Strip the unencrypted fixed 5-byte header some firmwares prepend (0xFF marker).
        if (data.Length > 0 && data[0] == 0xFF)
        {
            offset = 5;
        }
        if (data.Length - offset < 4)
        {
            return null; // too short, wait for more data
        }
        var packetLength = data[offset];
        if (data.Length - offset <= packetLength)
        {
            return null; // haven't received the full frame yet
        }
        var frame = data[offset..(offset + packetLength + 1)];
        var message = Message.Fetch(frame);
        if (!message.IsValidChecksum())
        {
            throw new AspeException("Invalid ASPE checksum");
        }
        return (message, offset + packetLength + 1);
    }

    /// <summary>Builds a single ASPE message frame (sequence number is always 0, matching the JS impl).</summary>
    public static byte[] BuildMessage(MessageType type, IReadOnlyList<byte> payload)
    {
        var data = new List<byte> { 0 /*seqNo*/, (byte)type };
        data.AddRange(payload);
        var packetLength = data.Count + 1; // +1 for the checksum byte appended below
        data.Insert(0, (byte)packetLength);
        var checksum = CalcChecksum(data, 0, data.Count);
        data.Add(checksum);
        return [.. data];
    }

    private static byte CalcChecksum(List<byte> data, int top, int length)
    {
        var sum = 0;
        for (var i = top; i < top + length; i++)
        {
            sum = (sum + data[i]) & 0xFF;
        }
        return (byte)sum;
    }
}

/// <summary>
/// Builder for the payload of a SET_DATA / GET_DATA message: a sequence of
/// [length][dataType][...value] blocks, mirroring ASPEData in aspe.js.
/// </summary>
public sealed class AspeData
{
    private readonly List<byte> _data = [];
    private readonly List<byte> _types = [];

    public IReadOnlyList<byte> Types => _types;
    public IReadOnlyList<byte> Payload => _data;

    public AspeData AddData(byte dataType, IReadOnlyList<byte> payload)
    {
        var block = new List<byte> { dataType };
        block.AddRange(payload);
        block.Insert(0, (byte)block.Count);
        _types.Add(dataType);
        _data.AddRange(block);
        return this;
    }
}
