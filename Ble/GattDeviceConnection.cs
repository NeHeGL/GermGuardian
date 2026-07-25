using Windows.Devices.Bluetooth;
using Windows.Devices.Bluetooth.GenericAttributeProfile;
using Windows.Devices.Enumeration;
using Windows.Storage.Streams;

namespace GermGuardianTray.Ble;

public sealed record GattCharacteristicInfo
{
    public required GattCharacteristic Characteristic { get; init; }
    public required Guid ServiceUuid { get; init; }
    public required Guid Uuid { get; init; }
    public required GattCharacteristicProperties Properties { get; init; }

    public bool CanNotify => Properties.HasFlag(GattCharacteristicProperties.Notify) ||
                              Properties.HasFlag(GattCharacteristicProperties.Indicate);
    public bool CanWrite => Properties.HasFlag(GattCharacteristicProperties.Write) ||
                             Properties.HasFlag(GattCharacteristicProperties.WriteWithoutResponse);
    public bool CanRead => Properties.HasFlag(GattCharacteristicProperties.Read);
}

public sealed record GattServiceInfo
{
    public required Guid Uuid { get; init; }
    public required List<GattCharacteristicInfo> Characteristics { get; init; }
}

/// <summary>Outcome of <see cref="GattDeviceConnection.EnsureEncryptedBondAsync"/>.</summary>
public sealed record EncryptedBondResult(
    bool Succeeded,
    bool ForcedRepair,
    DevicePairingProtectionLevel ProtectionLevel,
    string Status,
    bool NeedsReconnect);

/// <summary>
/// Wraps a connected BluetoothLEDevice: service/characteristic discovery, notify
/// subscription, and raw read/write. This layer knows nothing about the Guardian/ASPE
/// protocol - it's a generic GATT client used both for diagnostics and, once the
/// correct characteristics are known, for real communication.
/// </summary>
public sealed class GattDeviceConnection : IDisposable
{
    private BluetoothLEDevice? _device;
    private GattSession? _session;
    private readonly List<GattCharacteristic> _subscribed = [];
    /// <summary>
    /// GattDeviceService instances from the last DiscoverServicesAsync. Must be disposed
    /// (SO 71620883) or subsequent characteristic lookups start returning AccessDenied.
    /// </summary>
    private readonly List<GattDeviceService> _ownedServices = [];

    public event Action<Guid, byte[]>? ValueChanged;
    public event Action? ConnectionStatusChanged;

    public string? DeviceName => _device?.Name;
    public ulong? BluetoothAddress => _device?.BluetoothAddress;
    public BluetoothConnectionStatus Status => _device?.ConnectionStatus ?? BluetoothConnectionStatus.Disconnected;
    public bool IsConnected => Status == BluetoothConnectionStatus.Connected;

    /// <summary>
    /// Progress/diagnostic lines from <see cref="EnsureEncryptedBondAsync"/> (and friends).
    /// The BLE layer stays protocol-agnostic; the UI just relays these into session.log.
    /// </summary>
    public event Action<string>? DiagnosticMessage;

    public async Task ConnectAsync(ulong address)
    {
        Dispose();
        _device = await BluetoothLEDevice.FromBluetoothAddressAsync(address)
            ?? throw new InvalidOperationException("Could not connect - device not found or access denied.");
        _device.ConnectionStatusChanged += (_, _) => ConnectionStatusChanged?.Invoke();

        // Windows treats BLE connections as transient by default (opened on-demand per GATT
        // operation, dropped when idle). Without this, the link disconnects a few seconds
        // after any read/write/discovery finishes.
        _session = await GattSession.FromDeviceIdAsync(_device.BluetoothDeviceId);
        _session.MaintainConnection = true;
    }

    /// <summary>
    /// When false, Windows will not auto-reconnect after the purifier drops the link.
    /// Use after repeated auth failures so we stop hammering a wedged CRAM state.
    /// </summary>
    public void SetMaintainConnection(bool maintain)
    {
        if (_session is not null)
            _session.MaintainConnection = maintain;
    }

    /// <summary>
    /// Experiment: force an OS-level BLE bond at (at least) Encryption protection, from
    /// inside the app, rather than relying on Windows Settings "Just Works" pairing.
    ///
    /// Context (see README): f005 writes fail with ATT 0x03 Write Not Permitted even with
    /// a correct counter-sync block, and a Settings-created bond didn't help. The phone
    /// capture shows LE Start Encryption / Encryption Change on the purifier's link;
    /// Windows appears not to turn encryption on because this device returns generic 0x03
    /// instead of Insufficient Encryption (0x0F). Pairing with an explicit protection
    /// level while the link is up is the next thing that could force the stack to encrypt.
    ///
    /// Desktop (WinForms) can't use the system PairAsync consent UI reliably - CustomPairing
    /// with ConfirmOnly + Accept() is required.
    ///
    /// Important Windows quirk (confirmed live): PairAsync can return Status=Paired while
    /// both DeviceInformationPairing.ProtectionLevel and DevicePairingResult.ProtectionLevelUsed
    /// still report None for BLE Just Works. Treat a successful Pair/AlreadyPaired status as
    /// "bond ceremony completed" and always reconnect afterward; do not gate reconnect on
    /// ProtectionLevel reporting Encryption.
    /// </summary>
    /// <param name="forceRepair">
    /// When true and the device is already paired, unpair first and pair again with
    /// Encryption. Use this once after a Settings bond that didn't yield a working
    /// encrypted link.
    /// </param>
    public async Task<EncryptedBondResult> EnsureEncryptedBondAsync(bool forceRepair = false)
    {
        if (_device is null) throw new InvalidOperationException("Not connected.");

        var pairing = _device.DeviceInformation.Pairing;
        LogDiag($"LINK-SEC: IsPaired={pairing.IsPaired} CanPair={pairing.CanPair} ProtectionLevel={pairing.ProtectionLevel}");

        if (pairing.IsPaired && !forceRepair)
        {
            // ProtectionLevel is unreliable on BLE (often stays None after a real bond).
            // If the caller didn't ask to force-repair, trust an existing bond and let the
            // subsequent f005 write be the real test of whether the link is encrypted.
            LogDiag("LINK-SEC: already bonded - skipping re-pair (pass forceRepair=true to force unpair+re-pair).");
            return new EncryptedBondResult(
                Succeeded: true,
                ForcedRepair: false,
                ProtectionLevel: pairing.ProtectionLevel,
                Status: "already-paired",
                NeedsReconnect: false);
        }

        if (pairing.IsPaired && forceRepair)
        {
            LogDiag("LINK-SEC: UnpairAsync (clearing existing bond so we can re-pair with Encryption)...");
            var unpair = await pairing.UnpairAsync();
            LogDiag($"LINK-SEC: UnpairAsync -> {unpair.Status}");
            if (unpair.Status is not DeviceUnpairingResultStatus.Unpaired
                and not DeviceUnpairingResultStatus.AlreadyUnpaired)
            {
                return new EncryptedBondResult(
                    Succeeded: false,
                    ForcedRepair: true,
                    ProtectionLevel: pairing.ProtectionLevel,
                    Status: $"unpair-failed:{unpair.Status}",
                    NeedsReconnect: false);
            }
            pairing = _device.DeviceInformation.Pairing;
        }

        if (!pairing.CanPair && !pairing.IsPaired)
        {
            LogDiag("LINK-SEC: CanPair=false and not paired - Windows will not allow an app-initiated bond.");
            return new EncryptedBondResult(
                Succeeded: false,
                ForcedRepair: forceRepair,
                ProtectionLevel: pairing.ProtectionLevel,
                Status: "cannot-pair",
                NeedsReconnect: false);
        }

        var custom = pairing.Custom;
        void OnPairingRequested(DeviceInformationCustomPairing sender, DevicePairingRequestedEventArgs args)
        {
            LogDiag($"LINK-SEC: PairingRequested kind={args.PairingKind} pin={(string.IsNullOrEmpty(args.Pin) ? "(none)" : args.Pin)}");
            args.Accept();
        }

        custom.PairingRequested += OnPairingRequested;
        DevicePairingResult? result = null;
        try
        {
            // Try Encryption first; escalate to EncryptionAndAuthentication if the first
            // ceremony reports ProtectionLevelUsed=None (Windows occasionally ignores the
            // requested minimum for BLE Just Works).
            foreach (var level in new[]
                     {
                         DevicePairingProtectionLevel.Encryption,
                         DevicePairingProtectionLevel.EncryptionAndAuthentication,
                     })
            {
                LogDiag($"LINK-SEC: CustomPairing.PairAsync(ConfirmOnly, {level})...");
                result = await custom.PairAsync(DevicePairingKinds.ConfirmOnly, level);
                pairing = _device.DeviceInformation.Pairing;
                LogDiag($"LINK-SEC: PairAsync -> Status={result.Status} ProtectionLevelUsed={result.ProtectionLevelUsed} " +
                        $"Pairing.ProtectionLevel={pairing.ProtectionLevel} IsPaired={pairing.IsPaired}");

                if (result.Status is not (DevicePairingResultStatus.Paired or DevicePairingResultStatus.AlreadyPaired))
                {
                    continue;
                }

                // Ceremony completed. Escalating further won't help if Windows already bonded.
                break;
            }
        }
        finally
        {
            custom.PairingRequested -= OnPairingRequested;
        }

        if (result is null)
        {
            return new EncryptedBondResult(
                Succeeded: false,
                ForcedRepair: forceRepair,
                ProtectionLevel: pairing.ProtectionLevel,
                Status: "no-attempt",
                NeedsReconnect: false);
        }

        var paired = result.Status is DevicePairingResultStatus.Paired or DevicePairingResultStatus.AlreadyPaired;
        return new EncryptedBondResult(
            Succeeded: paired,
            ForcedRepair: forceRepair,
            ProtectionLevel: result.ProtectionLevelUsed != DevicePairingProtectionLevel.Default
                ? result.ProtectionLevelUsed
                : pairing.ProtectionLevel,
            Status: $"{result.Status}/used={result.ProtectionLevelUsed}",
            NeedsReconnect: paired && forceRepair);
    }

    /// <summary>
    /// Final low-odds WinRT A/B: system <see cref="DeviceInformationPairing.PairAsync(DevicePairingProtectionLevel)"/>
    /// (not CustomPairing). Microsoft Q&amp;A claims EncryptionAndAuthentication + dispose/reconnect
    /// can upgrade authenticated GATT attributes where CustomPairing does not. WinForms may show
    /// a system consent UI; Accept is not available on this path.
    /// </summary>
    public async Task<EncryptedBondResult> TrySystemPairAsync(
        DevicePairingProtectionLevel minProtectionLevel,
        bool forceUnpair = true)
    {
        if (_device is null) throw new InvalidOperationException("Not connected.");

        var pairing = _device.DeviceInformation.Pairing;
        LogDiag($"SYS-PAIR: IsPaired={pairing.IsPaired} CanPair={pairing.CanPair} " +
                $"ProtectionLevel={pairing.ProtectionLevel} requesting={minProtectionLevel}");

        if (pairing.IsPaired && forceUnpair)
        {
            LogDiag("SYS-PAIR: UnpairAsync (clean slate for system PairAsync A/B)...");
            var unpair = await pairing.UnpairAsync();
            LogDiag($"SYS-PAIR: UnpairAsync -> {unpair.Status}");
            if (unpair.Status is not DeviceUnpairingResultStatus.Unpaired
                and not DeviceUnpairingResultStatus.AlreadyUnpaired)
            {
                return new EncryptedBondResult(
                    Succeeded: false,
                    ForcedRepair: true,
                    ProtectionLevel: pairing.ProtectionLevel,
                    Status: $"unpair-failed:{unpair.Status}",
                    NeedsReconnect: false);
            }
            pairing = _device.DeviceInformation.Pairing;
        }

        if (pairing.IsPaired && !forceUnpair)
        {
            return new EncryptedBondResult(
                Succeeded: true,
                ForcedRepair: false,
                ProtectionLevel: pairing.ProtectionLevel,
                Status: "already-paired",
                NeedsReconnect: false);
        }

        if (!pairing.CanPair && !pairing.IsPaired)
        {
            return new EncryptedBondResult(
                Succeeded: false,
                ForcedRepair: forceUnpair,
                ProtectionLevel: pairing.ProtectionLevel,
                Status: "cannot-pair",
                NeedsReconnect: false);
        }

        LogDiag($"SYS-PAIR: DeviceInformationPairing.PairAsync({minProtectionLevel}) " +
                "(system UI may appear - approve if prompted)...");
        var result = await pairing.PairAsync(minProtectionLevel);
        pairing = _device.DeviceInformation.Pairing;
        LogDiag($"SYS-PAIR: PairAsync -> Status={result.Status} ProtectionLevelUsed={result.ProtectionLevelUsed} " +
                $"Pairing.ProtectionLevel={pairing.ProtectionLevel} IsPaired={pairing.IsPaired}");

        var paired = result.Status is DevicePairingResultStatus.Paired or DevicePairingResultStatus.AlreadyPaired;
        return new EncryptedBondResult(
            Succeeded: paired,
            ForcedRepair: forceUnpair,
            ProtectionLevel: result.ProtectionLevelUsed != DevicePairingProtectionLevel.Default
                ? result.ProtectionLevelUsed
                : pairing.ProtectionLevel,
            Status: $"{result.Status}/used={result.ProtectionLevelUsed}",
            NeedsReconnect: paired);
    }

    /// <summary>Snapshot of bond fields WinRT exposes on the current BluetoothLEDevice.</summary>
    public string FormatPairingSnapshot()
    {
        if (_device is null) return "not-connected";
        var p = _device.DeviceInformation.Pairing;
        return $"IsPaired={p.IsPaired} CanPair={p.CanPair} ProtectionLevel={p.ProtectionLevel}";
    }

    private void LogDiag(string message) => DiagnosticMessage?.Invoke(message);

    public async Task<List<GattServiceInfo>> DiscoverServicesAsync()
    {
        if (_device is null) throw new InvalidOperationException("Not connected.");

        // Drop prior service objects so Windows releases GATT access (SO 71620883).
        ClearOwnedServices();

        var result = new List<GattServiceInfo>();
        var servicesResult = await _device.GetGattServicesAsync(BluetoothCacheMode.Uncached);
        if (servicesResult.Status != GattCommunicationStatus.Success)
        {
            throw new InvalidOperationException($"GetGattServicesAsync failed: {servicesResult.Status}");
        }

        foreach (var service in servicesResult.Services)
        {
            _ownedServices.Add(service);
            // ONE GetCharacteristicsAsync per service for the whole session window.
            // Re-calling GetCharacteristicsForUuidAsync later per write is what triggers
            // AccessDenied on desktop WinRT (see SO 71620883).
            var charsResult = await service.GetCharacteristicsAsync(BluetoothCacheMode.Uncached);
            var chars = new List<GattCharacteristicInfo>();
            if (charsResult.Status == GattCommunicationStatus.Success)
            {
                foreach (var ch in charsResult.Characteristics)
                {
                    chars.Add(new GattCharacteristicInfo
                    {
                        Characteristic = ch,
                        ServiceUuid = service.Uuid,
                        Uuid = ch.Uuid,
                        Properties = ch.CharacteristicProperties,
                    });
                }
            }
            else
            {
                LogDiag($"GATT: GetCharacteristicsAsync({service.Uuid}) -> {charsResult.Status}");
            }
            result.Add(new GattServiceInfo { Uuid = service.Uuid, Characteristics = chars });
        }
        return result;
    }

    /// <summary>
    /// Use the characteristic handle captured during <see cref="DiscoverServicesAsync"/>.
    /// Do NOT re-query GetCharacteristicsForUuidAsync here — on desktop WinRT the second
    /// (and later) characteristic enumeration often returns AccessDenied and can destabilize
    /// the link (https://stackoverflow.com/questions/71620883). After a disconnect/reconnect,
    /// callers must run DiscoverServicesAsync again to refresh handles.
    /// </summary>
    private static Task<GattCharacteristic> GetLiveCharacteristicAsync(GattCharacteristicInfo info)
        => Task.FromResult(info.Characteristic);

    private void ClearOwnedServices()
    {
        foreach (var svc in _ownedServices)
        {
            try { svc.Dispose(); }
            catch { /* best-effort */ }
        }
        _ownedServices.Clear();
    }

    public async Task SubscribeAsync(GattCharacteristicInfo info)
    {
        var cccd = await TryWriteCccdAsync(info);
        if (!cccd.Ok)
        {
            throw new InvalidOperationException($"Subscribe failed: {cccd.Detail}");
        }
        var ch = await GetLiveCharacteristicAsync(info);
        if (!_subscribed.Contains(ch))
        {
            ch.ValueChanged += OnCharacteristicValueChanged;
            _subscribed.Add(ch);
        }
    }

    /// <summary>
    /// Non-throwing CCCD write so inventory probes can distinguish CCCD ATT 0x03 from
    /// characteristic-value Write Not Permitted.
    /// </summary>
    public async Task<(bool Ok, string Detail)> TryWriteCccdAsync(GattCharacteristicInfo info)
    {
        var ch = await GetLiveCharacteristicAsync(info);
        var value = info.Properties.HasFlag(GattCharacteristicProperties.Notify)
            ? GattClientCharacteristicConfigurationDescriptorValue.Notify
            : GattClientCharacteristicConfigurationDescriptorValue.Indicate;
        // Prefer WithResult when available so ATT ProtocolError surfaces (0x03 vs 0x0F).
        try
        {
            var writeResult = await ch.WriteClientCharacteristicConfigurationDescriptorWithResultAsync(value);
            if (writeResult.Status == GattCommunicationStatus.Success)
            {
                return (true, $"CCCD={value}");
            }

            var proto = writeResult.ProtocolError.HasValue
                ? $" ATT=0x{writeResult.ProtocolError.Value:X2}"
                : "";
            return (false, $"{writeResult.Status}{proto} CCCD={value}");
        }
        catch (Exception ex)
        {
            // Older contract fallback
            var status = await ch.WriteClientCharacteristicConfigurationDescriptorAsync(value);
            if (status == GattCommunicationStatus.Success)
            {
                return (true, $"CCCD={value}");
            }
            return (false, $"{status} CCCD={value} ({ex.GetType().Name}: {ex.Message})");
        }
    }

    /// <summary>Lists descriptors under a characteristic (CCCD, User Description, etc.).</summary>
    public async Task<List<(Guid Uuid, string Detail)>> ListDescriptorsAsync(GattCharacteristicInfo info)
    {
        var ch = await GetLiveCharacteristicAsync(info);
        var result = await ch.GetDescriptorsAsync(BluetoothCacheMode.Uncached);
        var list = new List<(Guid, string)>();
        if (result.Status != GattCommunicationStatus.Success)
        {
            list.Add((Guid.Empty, $"GetDescriptorsAsync -> {result.Status}"));
            return list;
        }

        foreach (var d in result.Descriptors)
        {
            list.Add((d.Uuid, d.Uuid.ToString()));
        }
        return list;
    }

    private void OnCharacteristicValueChanged(GattCharacteristic sender, GattValueChangedEventArgs args)
    {
        ValueChanged?.Invoke(sender.Uuid, args.CharacteristicValue.ToArray());
    }

    public async Task<byte[]> ReadAsync(GattCharacteristicInfo info)
    {
        var result = await TryReadAsync(info);
        if (!result.Ok)
        {
            throw new InvalidOperationException($"Read failed: {result.Detail}");
        }
        return result.Value!;
    }

    /// <summary>
    /// Non-throwing read used by security-trigger probes so we can capture ATT
    /// ProtocolError codes (especially 0x0F Insufficient Encryption).
    /// </summary>
    public async Task<(bool Ok, string Detail, byte[]? Value)> TryReadAsync(GattCharacteristicInfo info)
    {
        try
        {
            var ch = await GetLiveCharacteristicAsync(info);
            var result = await ch.ReadValueAsync(BluetoothCacheMode.Uncached);
            if (result.Status == GattCommunicationStatus.Success)
            {
                return (true, "Success", result.Value.ToArray());
            }

            var proto = result.ProtocolError.HasValue
                ? $" ATT=0x{result.ProtocolError.Value:X2}"
                : "";
            return (false, $"{result.Status}{proto}", null);
        }
        catch (OperationCanceledException)
        {
            return (false, "Canceled (link dropped)", null);
        }
        catch (Exception ex)
        {
            return (false, $"{ex.GetType().Name}: {ex.Message}", null);
        }
    }

    public Task WriteAsync(GattCharacteristicInfo info, byte[] data) => WriteAsync(info, data, forceWriteWithoutResponse: false);

    /// <param name="forceWriteWithoutResponse">
    /// Some real-device characteristics (e.g. 0000f000 - see README "The real protocol")
    /// advertise both Write and WriteWithoutResponse, but the firmware only actually
    /// accepts the without-response variant and rejects a real Write Request on the same
    /// characteristic with ATT "Write Not Permitted" - confirmed by capturing the real
    /// phone app, which always uses WriteCommand there. The default (auto-preferring
    /// Write-with-response whenever available) is still correct for every other
    /// characteristic observed so far.
    /// </param>
    public async Task WriteAsync(GattCharacteristicInfo info, byte[] data, bool forceWriteWithoutResponse)
    {
        var result = await TryWriteAsync(info, data, forceWriteWithoutResponse);
        if (!result.Ok)
        {
            throw new InvalidOperationException($"Write failed: {result.Detail}");
        }
    }

    /// <summary>
    /// Non-throwing write used by workaround probes so we can log ATT ProtocolError codes
    /// without aborting the rest of a probe sweep.
    /// </summary>
    public async Task<(bool Ok, string Detail)> TryWriteAsync(
        GattCharacteristicInfo info, byte[] data, bool forceWriteWithoutResponse)
    {
        try
        {
            var ch = await GetLiveCharacteristicAsync(info);
            var withResponse = !forceWriteWithoutResponse && info.Properties.HasFlag(GattCharacteristicProperties.Write);
            var option = withResponse ? GattWriteOption.WriteWithResponse : GattWriteOption.WriteWithoutResponse;
            var buffer = data.AsBuffer();

            // WriteWithoutResponse: use WriteValueAsync. WriteValueWithResultAsync on WoR
            // can report Success without reliably flushing the ATT Write Command on some
            // WinRT stacks — Get Status happened to land, SET_DATA power did not.
            if (!withResponse)
            {
                var worStatus = await ch.WriteValueAsync(buffer, option);
                return worStatus == GattCommunicationStatus.Success
                    ? (true, $"{option}")
                    : (false, $"{worStatus} via {option}");
            }

            // WriteValueWithResultAsync surfaces ProtocolError (e.g. 0x03) when present.
            var writeResult = await ch.WriteValueWithResultAsync(buffer, option);
            if (writeResult.Status == GattCommunicationStatus.Success)
            {
                return (true, $"{option}");
            }

            var proto = writeResult.ProtocolError.HasValue
                ? $" ATT=0x{writeResult.ProtocolError.Value:X2}"
                : "";
            return (false, $"{writeResult.Status}{proto} via {option}");
        }
        catch (OperationCanceledException)
        {
            return (false, "Canceled (link dropped)");
        }
        catch (Exception ex)
        {
            return (false, $"{ex.GetType().Name}: {ex.Message}");
        }
    }

    public void Dispose()
    {
        foreach (var ch in _subscribed)
        {
            ch.ValueChanged -= OnCharacteristicValueChanged;
        }
        _subscribed.Clear();
        ClearOwnedServices();
        _session?.Dispose();
        _session = null;
        _device?.Dispose();
        _device = null;
    }
}

file static class BufferExtensions
{
    public static byte[] ToArray(this IBuffer buffer)
    {
        var reader = DataReader.FromBuffer(buffer);
        var bytes = new byte[buffer.Length];
        reader.ReadBytes(bytes);
        return bytes;
    }

    public static IBuffer AsBuffer(this byte[] data)
    {
        var writer = new DataWriter();
        writer.WriteBytes(data);
        return writer.DetachBuffer();
    }
}
