using System.Text.Json;
using System.Text.Json.Serialization;

namespace GermGuardianTray.Settings;

/// <summary>
/// Persists user-facing device names/numbers and the last-active device, keyed by JM1 ID,
/// to a small JSON file under %LocalAppData%. Numbers are assigned once on first sight and
/// never reused or reshuffled, so "GermGuardian #2" stays #2 even if #1 isn't seen on a
/// later scan.
/// </summary>
public sealed class DeviceNameStore
{
    public sealed record DeviceRecord
    {
        public required string Name { get; set; }
        public required int Number { get; init; }

        /// <summary>Base64 16-byte local BLE pairing key established for this JM1 ID via the
        /// "Pair a new device" flow. Null for devices only known via the hardcoded
        /// `KnownDeviceKeys` dictionary (the one dev/test unit) or not yet paired at all.</summary>
        public string? LocalKeyBase64 { get; set; }

        /// <summary>IoTS masterUUID (hyphen-stripped device-unique GATT service UUID), once
        /// resolved with confidence - see GuardianDeviceSession.ResolveMasterUuid. Persisted so
        /// later connections don't depend on live GATT service discovery finding the right one
        /// again every time (Windows' service cache doesn't reliably return it on every
        /// connection).</summary>
        public string? MasterUuid { get; set; }
    }

    private sealed class StoreData
    {
        public Dictionary<string, DeviceRecord> Devices { get; set; } = [];
        public string? LastActiveJm1Id { get; set; }
    }

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly string _path;
    private StoreData _data;

    public DeviceNameStore(string? path = null)
    {
        _path = path ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "GermGuardianTray",
            "devices.json");
        _data = Load();
    }

    public string? LastActiveJm1Id
    {
        get => _data.LastActiveJm1Id;
        set
        {
            _data.LastActiveJm1Id = value;
            Save();
        }
    }

    /// <summary>Every known device, in stable Number order.</summary>
    public IEnumerable<(string Jm1Id, DeviceRecord Record)> All() =>
        _data.Devices.OrderBy(kv => kv.Value.Number).Select(kv => (kv.Key, kv.Value));

    /// <summary>Returns the existing record for <paramref name="jm1Id"/>, or creates and
    /// persists a new one ("GermGuardian #N") if this is the first time it's been seen.</summary>
    public DeviceRecord GetOrCreate(string jm1Id)
    {
        if (_data.Devices.TryGetValue(jm1Id, out var existing))
            return existing;

        var nextNumber = _data.Devices.Count == 0 ? 1 : _data.Devices.Values.Max(d => d.Number) + 1;
        var record = new DeviceRecord { Name = $"GermGuardian #{nextNumber}", Number = nextNumber };
        _data.Devices[jm1Id] = record;
        Save();
        return record;
    }

    public void Rename(string jm1Id, string newName)
    {
        if (string.IsNullOrWhiteSpace(newName)) return;
        var record = GetOrCreate(jm1Id);
        record.Name = newName.Trim();
        Save();
    }

    /// <summary>Returns the persisted local key for a device previously paired via the
    /// "Pair a new device" flow, or null if none is stored.</summary>
    public byte[]? GetLocalKey(string jm1Id)
    {
        if (!_data.Devices.TryGetValue(jm1Id, out var record) || record.LocalKeyBase64 is not { Length: > 0 } b64)
            return null;
        try { return Convert.FromBase64String(b64); }
        catch { return null; }
    }

    /// <summary>Persists a newly-established local key for a device, so it survives restarts
    /// exactly like the hardcoded KnownDeviceKeys entry does for the one dev/test unit.</summary>
    public void SetLocalKey(string jm1Id, byte[] key)
    {
        var record = GetOrCreate(jm1Id);
        record.LocalKeyBase64 = Convert.ToBase64String(key);
        Save();
    }

    /// <summary>Returns the persisted masterUUID for a device, once previously resolved with
    /// confidence, or null if it's never been correctly resolved yet.</summary>
    public string? GetMasterUuid(string jm1Id) =>
        _data.Devices.TryGetValue(jm1Id, out var record) && record.MasterUuid is { Length: > 0 } uuid
            ? uuid
            : null;

    /// <summary>Persists a masterUUID once resolved with confidence, so later connections don't
    /// depend on live GATT service discovery finding the right one again every time.</summary>
    public void SetMasterUuid(string jm1Id, string masterUuid)
    {
        var record = GetOrCreate(jm1Id);
        record.MasterUuid = masterUuid;
        Save();
    }

    private StoreData Load()
    {
        try
        {
            if (File.Exists(_path))
            {
                var json = File.ReadAllText(_path);
                var loaded = JsonSerializer.Deserialize<StoreData>(json, JsonOptions);
                if (loaded is not null) return loaded;
            }
        }
        catch
        {
            // Best-effort - a corrupt/missing settings file should never break the app.
        }
        return new StoreData();
    }

    private void Save()
    {
        try
        {
            var dir = Path.GetDirectoryName(_path);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            File.WriteAllText(_path, JsonSerializer.Serialize(_data, JsonOptions));
        }
        catch
        {
            // Best-effort - never let settings persistence break the app.
        }
    }
}
