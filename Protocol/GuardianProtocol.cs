namespace GermGuardianTray.Protocol;

/// <summary>
/// Device-specific ASPE data types and status layout for the GermGuardian APZ-451
/// purifier, ported from the Purifier object in js/guardian.js.
/// </summary>
public static class GuardianProtocol
{
    public enum DataType : byte
    {
        DeviceStatus = 0x80,
        Power = 0x81,
        Wind = 0x82,
        AutoMode = 0x83,
        Timer = 0x84,
        UvMode = 0x85,
    }

    /// <summary>Hours of use before the original app recommends replacement.</summary>
    public static readonly (int FilterHours, int BulbHours) ReplacementTime = (4380, 7300);

    public sealed record Status
    {
        public bool Power { get; init; }
        /// <summary>Fan speed 1-5, or 0 when powered off.</summary>
        public int Wind { get; init; }
        public bool Auto { get; init; }
        /// <summary>Timer hours: 0 (off) or 1-8.</summary>
        public int Timer { get; init; }
        public bool Uv { get; init; }
        /// <summary>Air quality reading, 0-650.</summary>
        public int AirQuality { get; init; }
        public int FilterUsedTimeHours { get; init; }
        public int UvBulbUsedTimeHours { get; init; }
    }

    /// <summary>
    /// Builds the plaintext "get status" request payload: GET_DATA[DEVICE_STATUS].
    /// NOTE: per the original app, this plaintext frame must still be wrapped by the
    /// vendor's proprietary nonce+AES envelope before transmission - see README "Known limitations".
    /// </summary>
    public static byte[] BuildGetStatusMessage() =>
        Aspe.BuildMessage(Aspe.MessageType.GetData, [(byte)DataType.DeviceStatus]);

    /// <summary>
    /// Builds a single-parameter SET_DATA message for diagnostics and the legacy Control
    /// tab. The real phone dashboard uses <see cref="BuildSetStatusMessage"/> bundles;
    /// single-field sends were an intermediate reliability experiment and must not be
    /// mistaken for the production command shape.
    /// </summary>
    public static byte[] BuildSetPower(bool on) =>
        BuildSingleSet(DataType.Power, [(byte)(on ? 1 : 0)]);

    public static byte[] BuildSetAuto(bool on) =>
        BuildSingleSet(DataType.AutoMode, [(byte)(on ? 1 : 0)]);

    public static byte[] BuildSetWind(int wind)
    {
        if (wind is < 1 or > 5)
            throw new ArgumentOutOfRangeException(nameof(wind), wind, "Wind must be 1-5.");
        return BuildSingleSet(DataType.Wind, [(byte)(wind - 1)]);
    }

    public static byte[] BuildSetTimer(int hours)
    {
        if (hours is < 0 or > 8)
            throw new ArgumentOutOfRangeException(nameof(hours), hours, "Timer must be 0-8.");
        return BuildSingleSet(DataType.Timer, [(byte)hours]);
    }

    public static byte[] BuildSetUv(bool on) =>
        BuildSingleSet(DataType.UvMode, [(byte)(on ? 1 : 0)]);

    private static byte[] BuildSingleSet(DataType type, byte[] value)
    {
        var data = new AspeData();
        data.AddData((byte)type, value);
        return Aspe.BuildMessage(Aspe.MessageType.SetData, data.Payload);
    }

    /// <summary>
    /// Builds ONE bundled SET_DATA exactly like the phone's Purifier._buildDeviceSettingData:
    ///   • Field order is fixed: POWER, AUTO, WIND, TIMER, UV.
    ///   • If power is being set OFF, no other fields are added (MCU won't respond otherwise).
    ///   • WIND is only included for values 1-5 (sent as value-1). While AUTO is on the device
    ///     ignores WIND, so callers pass wind=null when auto=true.
    ///   • TIMER is only included for 0-8.
    /// This is the phone's real command shape — every control tap sends the whole state at once.
    /// </summary>
    public static byte[] BuildSetStatusMessage(bool? power = null, bool? auto = null, int? wind = null, int? timer = null, bool? uv = null)
    {
        var data = new AspeData();
        var powerOn = true;
        if (power is { } p)
        {
            data.AddData((byte)DataType.Power, [(byte)(p ? 1 : 0)]);
            powerOn = p;
        }
        if (powerOn && auto is { } a)
            data.AddData((byte)DataType.AutoMode, [(byte)(a ? 1 : 0)]);
        if (powerOn && wind is { } w && w is >= 1 and <= 5)
            data.AddData((byte)DataType.Wind, [(byte)(w - 1)]);
        if (powerOn && timer is { } t && t is >= 0 and <= 8)
            data.AddData((byte)DataType.Timer, [(byte)t]);
        if (powerOn && uv is { } u)
            data.AddData((byte)DataType.UvMode, [(byte)(u ? 1 : 0)]);
        return Aspe.BuildMessage(Aspe.MessageType.SetData, data.Payload);
    }

    /// <summary>
    /// Parses a DEVICE_STATUS report block (11 bytes) into a Status record.
    /// Layout: [0]power [1]wind [2]auto [3]timer [4]uv [5-6]airQuality(BCD) [7-8]filterHours [9-10]bulbHours
    /// </summary>
    public static Status? ParseDeviceStatus(byte[] payload)
    {
        if (payload.Length != 11) return null;

        var wind = payload[1] == 0xFF ? 0 : payload[1] + 1;
        return new Status
        {
            Power = payload[0] == 1,
            Wind = wind,
            Auto = payload[2] == 1,
            Timer = payload[3],
            Uv = payload[4] == 1,
            AirQuality = BcdToInt(payload[5], payload[6]),
            FilterUsedTimeHours = (payload[7] << 8) | payload[8],
            UvBulbUsedTimeHours = (payload[9] << 8) | payload[10],
        };
    }

    /// <summary>
    /// Attempts to find and parse a DEVICE_STATUS block from a decoded ASPE message
    /// (SET_DATA or INPUT_REPORT), as returned by Message.GetReportData().
    /// </summary>
    public static Status? TryParseFromMessage(Aspe.Message message)
    {
        var reportData = message.GetReportData();
        if (reportData is null) return null;
        foreach (var (dataType, payload) in reportData)
        {
            if (dataType == (byte)DataType.DeviceStatus)
            {
                var status = ParseDeviceStatus(payload);
                if (status is not null) return status;
            }
        }
        return null;
    }

    private static int BcdToInt(byte hi, byte lo)
    {
        int Digit(byte b, int shift) => (b >> shift) & 0xF;
        return Digit(hi, 4) * 1000 + Digit(hi, 0) * 100 + Digit(lo, 4) * 10 + Digit(lo, 0);
    }
}
