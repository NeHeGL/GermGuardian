using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.Advertisement;
using Windows.Storage.Streams;

namespace GermGuardianTray.Ble;

public sealed record DiscoveredDevice
{
    public required ulong Address { get; init; }
    public string? Name { get; set; }
    public short Rssi { get; set; }
    public List<Guid> ServiceUuids { get; init; } = [];
    /// <summary>UUIDs parsed out of Apple iBeacon-format manufacturer data (company ID 0x004C).
    /// Many cheap BLE modules (including Aplix/Hubea) identify themselves this way instead of
    /// via standard advertised service UUIDs.</summary>
    public List<Guid> BeaconUuids { get; init; } = [];
    /// <summary>
    /// Full (proximityUuid, major, minor) tuples for parsed iBeacons - guardian.js's
    /// findRegisterableDevices() derives a device's JM1 unique ID from
    /// <c>(major &lt;&lt; 16 | minor)</c>, not from proximityUuid alone (which is a
    /// fixed per-product constant, not per-device). BeaconUuids above drops major/minor,
    /// so it can't distinguish which physical unit a beacon belongs to - this can.
    /// </summary>
    public List<(Guid ProximityUuid, ushort Major, ushort Minor)> Beacons { get; init; } = [];
    public List<string> ManufacturerDataHex { get; init; } = [];
    public HashSet<BluetoothLEAdvertisementType> AdvertisementTypesSeen { get; init; } = [];
    public DateTimeOffset LastSeen { get; set; }

    public bool EverConnectable => AdvertisementTypesSeen.Contains(BluetoothLEAdvertisementType.ConnectableUndirected) ||
                                    AdvertisementTypesSeen.Contains(BluetoothLEAdvertisementType.ConnectableDirected);

    public string AddressString => string.Join(":", BitConverter.GetBytes(Address).Reverse().Skip(2).Select(b => b.ToString("X2")));
}

/// <summary>Scans for nearby BLE advertisements using BluetoothLEAdvertisementWatcher.</summary>
public sealed class BleScanner : IDisposable
{
    private readonly BluetoothLEAdvertisementWatcher _watcher = new()
    {
        ScanningMode = BluetoothLEScanningMode.Active,
    };

    private readonly Dictionary<ulong, DiscoveredDevice> _devices = [];

    public event Action<DiscoveredDevice>? DeviceUpdated;
    public event Action<string>? ScanError;

    public BleScanner()
    {
        _watcher.Received += OnAdvertisementReceived;
        _watcher.Stopped += (_, args) =>
        {
            if (args.Error != BluetoothError.Success)
            {
                ScanError?.Invoke($"Watcher stopped unexpectedly: {args.Error}");
            }
        };
    }

    public void Start()
    {
        _devices.Clear();
        try
        {
            _watcher.Start();
        }
        catch (Exception ex)
        {
            ScanError?.Invoke($"Failed to start scan: {ex.Message}");
        }
    }

    public void Stop() => _watcher.Stop();

    private void OnAdvertisementReceived(BluetoothLEAdvertisementWatcher sender, BluetoothLEAdvertisementReceivedEventArgs args)
    {
        if (!_devices.TryGetValue(args.BluetoothAddress, out var device))
        {
            device = new DiscoveredDevice { Address = args.BluetoothAddress };
            _devices[args.BluetoothAddress] = device;
        }

        var name = args.Advertisement.LocalName;
        if (!string.IsNullOrEmpty(name))
        {
            device.Name = name;
        }
        device.Rssi = args.RawSignalStrengthInDBm;
        device.LastSeen = DateTimeOffset.Now;
        device.AdvertisementTypesSeen.Add(args.AdvertisementType);

        foreach (var uuid in args.Advertisement.ServiceUuids)
        {
            if (!device.ServiceUuids.Contains(uuid))
            {
                device.ServiceUuids.Add(uuid);
            }
        }

        foreach (var md in args.Advertisement.ManufacturerData)
        {
            var bytes = new byte[md.Data.Length];
            using (var reader = DataReader.FromBuffer(md.Data))
            {
                reader.ReadBytes(bytes);
            }

            var hexDump = $"CompanyId=0x{md.CompanyId:X4} Data={Convert.ToHexString(bytes)}";
            if (!device.ManufacturerDataHex.Contains(hexDump))
            {
                device.ManufacturerDataHex.Add(hexDump);
            }

            if (md.CompanyId == 0x004C && TryParseIBeacon(bytes) is { } beacon)
            {
                if (!device.BeaconUuids.Contains(beacon.ProximityUuid))
                {
                    device.BeaconUuids.Add(beacon.ProximityUuid);
                }
                if (!device.Beacons.Contains(beacon))
                {
                    device.Beacons.Add(beacon);
                }
            }
        }

        DeviceUpdated?.Invoke(device);
    }

    /// <summary>Parses an Apple iBeacon manufacturer-data payload: [0x02][0x15][16-byte UUID][major][minor][power].</summary>
    private static (Guid ProximityUuid, ushort Major, ushort Minor)? TryParseIBeacon(byte[] data)
    {
        if (data.Length < 22 || data[0] != 0x02 || data[1] != 0x15) return null;
        var hex = Convert.ToHexString(data, 2, 16);
        var formatted = $"{hex[..8]}-{hex[8..12]}-{hex[12..16]}-{hex[16..20]}-{hex[20..32]}";
        if (!Guid.TryParse(formatted, out var guid)) return null;
        var major = (ushort)((data[18] << 8) | data[19]);
        var minor = (ushort)((data[20] << 8) | data[21]);
        return (guid, major, minor);
    }

    public void Dispose()
    {
        _watcher.Received -= OnAdvertisementReceived;
        if (_watcher.Status == BluetoothLEAdvertisementWatcherStatus.Started)
        {
            _watcher.Stop();
        }
    }
}
